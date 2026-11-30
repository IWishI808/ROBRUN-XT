#include <stdarg.h>
/*
 * features.c — read-only game features (ESP, loot) over the physical engine.
 *
 * External port of the RINGX internal knowledge:
 *   GameObjectManager -> "UnityEntry" -> UnityEntry -> Game -> GameModel
 *   -> BattleModel -> BattleEntitiesModel -> WorldEntitiesModel
 * then dictionary walks over WorldEntitiesModel:
 *   +0x18  _battleCharacters   (players)
 *   +0x318 _bots               (bots)
 *   +0x50  BattleEntitiesModel._models (merged pairs)
 *   +0x98  static loot         +0xA0 random loot
 *   +0xB0  loot nodes          +0xB8 panels
 * Positions come from the entity models (sim +0x58 -> +0x10 vec3, fallback
 * +0x60 -> +0x10 -> +0x18); the camera view/projection matrices at
 * camera+0x70 / +0xB0 drive the world-to-screen projection.
 *
 * Everything is plain reads through engine_mem_access on the target CR3 —
 * a dead pointer is just ENGINE_ERR, never a crash.
 */

int g_esp_on = 1;              /* menu toggles */
int g_loot_on = 1;
int g_esp_ready = 0;           /* world chain resolved at least once */

static engine_cache f_cache;
static int f_cache_ready;
void feat_tick(void);

int _fltused = 1;   /* signal float usage to the linker (no CRT) */

static void f_strcpy(char* d, const char* s) { while ((*d++ = *s++)) { } }
static float f_sqrtf(float x) {
    if (x <= 0.f) return 0.f;
    float r = x > 1.f ? x : 1.f;
    for (int i = 0; i < 24; i++) r = 0.5f * (r + x / r);
    return r;
}
/* tiny formatter: %s, %d, %u, %llu */
static void f_snprintf(char* out, int cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int o = 0;
    for (const char* f = fmt; *f && o < cap - 1; f++) {
        if (*f != '%') { out[o++] = *f; continue; }
        f++;
        if (*f == 's') {
            const char* sp = va_arg(ap, const char*);
            while (*sp && o < cap - 1) out[o++] = *sp++;
        } else if (*f == 'd') {
            int v = va_arg(ap, int);
            char tmp[16]; int t = 0;
            if (v < 0) { out[o++] = '-'; v = -v; }
            do { tmp[t++] = (char)('0' + v % 10); v /= 10; } while (v && t < 15);
            while (t && o < cap - 1) out[o++] = tmp[--t];
        } else if (*f == 'u' || *f == 'l') {
            unsigned long long v;
            if (*f == 'l' && f[1] == 'l') { f++; v = va_arg(ap, unsigned long long); }
            else if (*f == 'u') v = va_arg(ap, unsigned);
            else v = va_arg(ap, unsigned long);
            char tmp[24]; int t = 0;
            do { tmp[t++] = (char)('0' + (int)(v % 10)); v /= 10; } while (v && t < 23);
            while (t && o < cap - 1) out[o++] = tmp[--t];
        } else {
            out[o++] = *f;
        }
    }
    out[o] = 0;
    va_end(ap);
}

/* ---------- safe read helpers (user address space) ---------- */
static int f_ok(u64 p) {
    return p >= 0x10000ull && p < 0x7FFFFFFF0000ull && (p & 1) == 0;
}
static int f_r(u64 a, void* buf, u64 n) {
    if (!f_ok(a)) return 0;
    return engine_mem_access(&g_ctx, &g_ops, &f_cache, g_tgt_cr3, a, buf, n, 0)
           == ENGINE_OK;
}
static u64 f_r8(u64 a) { u64 v = 0; f_r(a, &v, 8); return v; }
static u32 f_r4(u64 a) { u32 v = 0; f_r(a, &v, 4); return v; }
static int f_r32(u64 a) { int v = 0; f_r(a, &v, 4); return v; }
static float f_rf(u64 a) { float v = 0; f_r(a, &v, 4); return v; }
static u8 f_rb(u64 a) { u8 v = 0; f_r(a, &v, 1); return v; }

typedef struct { float x, y, z; } fvec3;
static int f_rv3(u64 a, fvec3* v) { return f_r(a, v, 12); }
static int f_vec_ok(fvec3 v) {
    return v.x > -20000.f && v.x < 20000.f && v.y > -20000.f &&
           v.y < 20000.f && v.z > -20000.f && v.z < 20000.f &&
           !(v.x == 0.f && v.y == 0.f && v.z == 0.f);
}

/* IL2CPP class name: obj -> klass, name = *(char**)(klass + 0x10) */
static int f_cls(u64 obj, char* out, int cap) {
    out[0] = 0;
    if (!f_ok(obj)) return 0;
    u64 k = f_r8(obj);
    if (!f_ok(k & ~7ull)) return 0;
    u64 np = f_r8((k & ~7ull) + 0x10);
    if (!f_ok(np)) return 0;
    if (!f_r(np, out, (u64)(cap - 1))) return 0;
    out[cap - 1] = 0;
    return out[0] != 0;
}
static int f_cls_is(u64 obj, const char* want) {
    char b[64];
    if (!f_cls(obj, b, sizeof(b))) return 0;
    for (int i = 0; want[i] || b[i]; i++)
        if (b[i] != want[i]) return 0;
    return 1;
}

/* ---------- target-process module walk (the game's own PEB) ---------- */
static u64 s_target_peb;
static u64 f_target_peb(void) {
    if (!s_target_peb && g_prm)
        s_target_peb = ((u64)g_prm->reserved3 << 32) | g_prm->reserved4;
    return s_target_peb;
}
/* entry name: UNICODE_STRING (len@x, buf@x+8) — its position inside the
   LDR entry moved across Win11 builds, so scan the plausible window */
static int f_entry_name_is(u64 entry, const char* lower, u64 n) {
    for (u64 off = 0x10; off <= 0xB0; off += 8) {
        u16 blen = 0;
        f_r(entry + off, &blen, 2);
        if ((blen >> 1) != n || n > 63) continue;
        u64 buf = f_r8(entry + off + 8);
        if (!f_ok(buf)) continue;
        u16 w[64];
        if (!f_r(buf, w, blen < 128 ? blen : 128)) continue;
        int ok = 1;
        for (u64 k = 0; k < n; k++) {
            char c = (char)(w[k] | 0x20);
            if (c != lower[k]) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

/* the DllBase is the only qword near the node that points at an "MZ" image */
static u64 f_entry_dllbase(u64 node) {
    for (u64 off = 0; off <= 0xB0; off += 8) {
        u64 v = f_r8(node - 0x30 + off);
        if (!f_ok(v)) continue;
        u8 mz[2] = { 0, 0 };
        if (!f_r(v, mz, 2)) continue;
        if (mz[0] == 'M' && mz[1] == 'Z') return v;
    }
    return 0;
}

/* does this potential LDR entry node carry a readable "*.dll" UNICODE_STRING? */
static int f_entry_has_dll(u64 entry) {
    for (u64 off = 0x20; off <= 0xB0; off += 8) {
        u16 blen = 0;
        f_r(entry + off, &blen, 2);
        if ((blen & 1) || blen < 8 || blen > 240) continue;
        u64 buf = f_r8(entry + off + 8);
        if (!f_ok(buf)) continue;
        u16 w[124];
        if (!f_r(buf, w, blen > 248 ? 248 : blen)) continue;
        u64 n = blen >> 1;
        if (n >= 4 &&
            (char)(w[n - 4] | 0x20) == '.' && (char)(w[n - 3] | 0x20) == 'd' &&
            (char)(w[n - 2] | 0x20) == 'l' && (char)(w[n - 1] | 0x20) == 'l')
            return 1;
    }
    return 0;
}

static u64 f_find_ldr_head(u64 ldr) {
    for (u64 off = 0x08; off <= 0x300; off += 8) {
        u64 h = ldr + off;
        u64 cur = f_r8(h);
        if (!f_ok(cur) || cur == h) continue;
        if (!f_entry_has_dll(cur)) continue;
        u64 next = f_r8(cur);
        if (!f_ok(next) && next != h) continue;
        return h;
    }
    return 0;
}

static u64 f_mod(const char* lower) {
    u64 peb = f_target_peb();
    if (g_prm) g_prm->out_dbg[40] = (u8)(0xA0 | (f_ok(peb) ? 1 : 0));
    if (!f_ok(peb)) return 0;
    u64 ldr = f_r8(peb + 0x18);
    if (g_prm) g_prm->out_dbg[41] = (u8)(0xB0 | (f_ok(ldr) ? 1 : 0));
    if (!f_ok(ldr)) return 0;
    u64 n = 0;
    while (lower[n]) n++;

    if (g_prm) {
        u64 quick[6] = { 0 };
        f_r(peb, &quick[0], 8);
        f_r(peb + 0x18, &quick[1], 8);
        f_r(peb + 0x20, &quick[2], 8);
        f_r(ldr, &quick[3], 8);
        f_r(ldr + 0x10, &quick[4], 8);
        f_r(ldr + 0x20, &quick[5], 8);
        mem_copy((u8*)g_prm->out_written + 24, quick, 48);
    }

    u64 head = f_find_ldr_head(ldr);
    if (g_prm) g_prm->out_dbg[42] = (u8)(0xC0 | (head ? 1 : 0));
    if (!head) return 0;
    u64 cur = f_r8(head);
    if (g_prm) g_prm->out_dbg[43] = (u8)(0xD0 | (f_ok(cur) ? 1 : 0));
    for (int i = 0; i < 512 && f_ok(cur) && cur != head; i++) {
        if (f_entry_name_is(cur, lower, n)) {
            u64 base = f_entry_dllbase(cur);
            if (base) return base;
        }
        cur = f_r8(cur + 0x00);
    }
    return 0;
}

/* ---------- Unity GameObjectManager walks ---------- */
static u64 f_find_go(u64 gom, const char* want) {
    static const unsigned list_off[3] = { 0x18, 0x08, 0x28 };
    for (int li = 0; li < 3; li++) {
        u64 head = f_r8(gom + list_off[li]);
        if (!f_ok(head)) continue;
        u64 node = f_r8(head + 0x08);
        for (int step = 0; step < 2048 && f_ok(node) && node != head; step++) {
            u64 go = f_r8(node + 0x10);
            if (f_ok(go)) {
                u64 np = f_r8(go + 0x50);
                if (f_ok(np)) {
                    char nm[64];
                    if (f_r(np, nm, sizeof(nm) - 1)) {
                        nm[63] = 0;
                        int i = 0;
                        while (want[i] && nm[i] == want[i]) i++;
                        if (!want[i]) return go;
                    }
                }
            }
            u64 next = f_r8(node + 0x08);
            if (next == node) break;
            node = next;
        }
    }
    return 0;
}

static u64 f_find_component(u64 go, const char* cls) {
    u32 cnt = f_r4(go + 0x30);
    if (cnt == 0 || cnt > 512) return 0;
    u64 arr = f_r8(go + 0x20);
    if (!f_ok(arr)) return 0;
    for (u32 i = 0; i < cnt; i++) {
        u64 nc = f_r8(arr + (u64)i * 16 + 0x08);
        if (!f_ok(nc)) continue;
        u64 mono = f_r8(nc + 0x28) & ~7ull;
        if (!f_ok(mono)) {
            u64 p18 = f_r8(nc + 0x18) & ~7ull;
            if (f_ok(p18)) mono = f_r8(p18);
        }
        if (f_ok(mono) && f_cls_is(mono, cls)) return mono;
    }
    return 0;
}

/* ---------- camera ---------- */
static u64 s_cam;
static float s_vp[16];
static int   s_vp_ok;
static fvec3 s_cam_pos;

static int f_camera_matrices(u64 cam) {
    float view[16], proj[16];
    if (!f_r(cam + 0x70, view, sizeof(view)) || !f_r(cam + 0xB0, proj, sizeof(proj)))
        return 0;
    if (!(proj[5] > 0.1f && proj[5] < 20.0f)) return 0;
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            s_vp[c * 4 + r] = proj[r] * view[c * 4 + 0] + proj[4 + r] * view[c * 4 + 1] +
                              proj[8 + r] * view[c * 4 + 2] + proj[12 + r] * view[c * 4 + 3];
    float tx = view[12], ty = view[13], tz = view[14];
    s_cam_pos.x = -(view[0] * tx + view[1] * ty + view[2] * tz);
    s_cam_pos.y = -(view[4] * tx + view[5] * ty + view[6] * tz);
    s_cam_pos.z = -(view[8] * tx + view[9] * ty + view[10] * tz);
    s_vp_ok = 1;
    return 1;
}

static int f_w2s(fvec3 w, float sw, float sh, float* ox, float* oy) {
    float cx = w.x * s_vp[0] + w.y * s_vp[4] + w.z * s_vp[8] + s_vp[12];
    float cy = w.x * s_vp[1] + w.y * s_vp[5] + w.z * s_vp[9] + s_vp[13];
    float cw = w.x * s_vp[3] + w.y * s_vp[7] + w.z * s_vp[11] + s_vp[15];
    if (cw < 0.1f || cw > 50000.f) return 0;
    *ox = (cx / cw * 0.5f + 0.5f) * sw;
    *oy = (0.5f - cy / cw * 0.5f) * sh;
    return 1;
}

/* ---------- world chain ---------- */
static u64 s_unity, s_ue_go, s_ue, s_world_ent;
static u64 s_local_id;
static u64 s_battle_ent;
static u32 s_resolve_fail;

static u64 f_resolve_chain(void) {
    if (s_resolve_fail > 40) { s_resolve_fail--; return 0; }
    u64 up = f_mod("unityplayer.dll");
    u64 ga = f_mod("gameassembly.dll");
    if (!up || !ga) { s_resolve_fail = 30; return 0; }

    if (!f_ok(s_ue) || !f_cls_is(s_ue, "UnityEntry")) {
        s_ue = 0; s_ue_go = 0; s_world_ent = 0; s_battle_ent = 0; s_local_id = 0; s_cam = 0;
        u64 gom = f_r8(up + 0x2230768);
        if (!f_ok(gom)) { s_resolve_fail = 30; return 0; }
        s_ue_go = f_find_go(gom, "UnityEntry");
        if (!s_ue_go) s_ue_go = f_find_go(gom, "[Entry]");
        if (!s_ue_go) { s_resolve_fail = 20; return 0; }
        s_ue = f_find_component(s_ue_go, "UnityEntry");
        if (!s_ue) { s_ue_go = 0; s_resolve_fail = 20; return 0; }
    }

    u64 game = f_r8(s_ue + 0x28);
    if (!f_ok(game) || !f_cls_is(game, "Game")) {
        s_ue = 0;
        s_resolve_fail = 20;
        return 0;
    }
    u64 gm = f_r8(game + 0xD0);
    if (!f_ok(gm) || !f_cls_is(gm, "GameModel")) {
        gm = f_r8(game + 0xD8);
        if (!f_ok(gm) || !f_cls_is(gm, "GameModel")) return 0;
    }
    u64 bm = f_r8(gm + 0x10);
    if (!f_ok(bm) || !f_cls_is(bm, "BattleModel")) return 0;
    u64 be = f_r8(bm + 0x90);
    if (!f_ok(be) || !f_cls_is(be, "BattleEntitiesModel")) be = 0;
    u64 we = be ? f_r8(be + 0x60) : 0;
    if (!f_ok(we) || !f_cls_is(we, "WorldEntitiesModel")) {
        we = f_r8(bm + 0x518);
        if (!f_ok(we) || !f_cls_is(we, "WorldEntitiesModel")) return 0;
    }
    s_battle_ent = be;
    s_world_ent = we;

    /* local player id (for self filtering and distances) */
    if (be) {
        u64 pe = f_r8(be + 0xD0);
        if (!f_ok(pe)) pe = f_r8(be + 0xE0);
        if (f_ok(pe) && f_cls_is(pe, "PlayerEntityModel")) {
            int id = f_r32(pe + 0x10);
            if (id > 0) s_local_id = (u64)id;
        }
    }
    s_resolve_fail = 0;
    return we;
}

/* ---------- dictionaries ---------- */
/* Unity Dictionary layout: +0x18 entries array, +0x20 count,
   elem stride 24: hash @+0, key @+8, value @+0x10 */
typedef void (*f_elem_fn)(u64 key, u64 value, void* ctx);
static void f_walk_dict(u64 dict, f_elem_fn fn, void* ctx, int cap) {
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > cap) return;
    u64 base = entries + 0x20;
    for (int i = 0; i < count; i++) {
        u64 elem = base + (u64)i * 24;
        int hash = f_r32(elem);
        if (hash < 0) continue;
        u64 val = f_r8(elem + 0x10);
        if (!f_ok(val)) continue;
        fn((u64)f_r32(elem + 0x08), val, ctx);
    }
}

/* ---------- snapshots ---------- */
#define F_MAX_ACT 96
#define F_MAX_LOOT 256

typedef struct {
    fvec3 pos;
    char  label[24];
    int   hp, maxhp;
    int   is_bot;
    int   valid;
} f_actor;
static f_actor f_actors[F_MAX_ACT];
static int f_actor_count;

typedef struct {
    fvec3 pos;
    const char* kind;
    int rarity;
    char label[24];
} f_loot;
static f_loot f_lootbuf[F_MAX_LOOT];
static int f_loot_count;

static int f_dist2_ok(fvec3 p, float maxd) {
    float dx = p.x - s_cam_pos.x, dy = p.y - s_cam_pos.y, dz = p.z - s_cam_pos.z;
    return (dx * dx + dy * dy + dz * dz) <= maxd * maxd;
}

/* position via model transform chains (sim preferred) */
static int f_model_pos(u64 sim, fvec3* out) {
    fvec3 p;
    u64 t = f_r8(sim + 0x58);
    if (f_ok(t) && f_rv3(t + 0x10, &p) && f_vec_ok(p)) { *out = p; return 1; }
    u64 rt = f_r8(sim + 0x60);
    if (f_ok(rt)) {
        u64 cell = f_r8(rt + 0x10);
        if (f_ok(cell) && f_rv3(cell + 0x18, &p) && f_vec_ok(p)) { *out = p; return 1; }
        if (f_rv3(rt + 0x10, &p) && f_vec_ok(p)) { *out = p; return 1; }
    }
    return 0;
}

static int f_model_hp(u64 model, int* hp, int* maxhp) {
    *hp = -1; *maxhp = -1;
    u64 data = f_r8(model + 0x40);
    if (!f_ok(data)) return 0;
    u64 hm = f_r8(data + 0x1B0);
    if (f_ok(hm) && f_cls_is(hm, "HealthModel")) {
        u64 hd = f_r8(hm + 0x10);
        if (f_ok(hd)) {
            int v = f_r32(hd + 0x18);
            if (v >= 0 && v <= 100000) {
                *hp = v;
                int m = f_r32(hm + 0x20);
                if (m > 0 && m <= 100000) *maxhp = m;
                return 1;
            }
        }
    }
    return 0;
}

static void f_add_actor(u64 id, u64 srv, u64 sim, int is_bot) {
    if (f_actor_count >= F_MAX_ACT) return;
    if (!f_ok(srv) && !f_ok(sim)) return;
    if (id && s_local_id && id == s_local_id) return;

    f_actor* a = &f_actors[f_actor_count];
    memset(a, 0, sizeof(*a));
    if (!f_model_pos(f_ok(sim) ? sim : srv, &a->pos)) return;
    if (!f_dist2_ok(a->pos, 300.f)) return;

    a->is_bot = is_bot;
    if (is_bot)
        f_strcpy(a->label, "BOT");
    else if (id)
        f_snprintf(a->label, sizeof(a->label), "P%llu", (unsigned long long)id);
    else
        f_strcpy(a->label, "PLAYER");

    if (!is_bot) {
        f_model_hp(f_ok(srv) ? srv : sim, &a->hp, &a->maxhp);
    }
    a->valid = 1;
    f_actor_count++;
}

static void f_add_player(u64 key, u64 val, void* ctx) {
    (void)ctx;
    {
        if (f_cls_is(val, "PlayerEntityModel")) {
            u64 srv = 0, sim = 0;
            static const unsigned cand[4] = { 0x18, 0x20, 0x28, 0x30 };
            for (int c = 0; c < 4; c++) {
                u64 p = f_r8(val + cand[c]);
                if (f_ok(p) && f_cls_is(p, "BattleCharacterModel")) {
                    if (!srv) srv = p; else if (p != srv && !sim) sim = p;
                }
            }
            int id = f_r32(val + 0x10);
            f_add_actor((u64)(id > 0 ? id : (int)key), srv, sim, 0);
            return;
        }
        if (f_cls_is(val, "BattleCharacterEntityModel")) {
            int id = f_r32(val + 0x10);
            u64 srv = f_r8(val + 0x28), sim = f_r8(val + 0x30);
            if (f_ok(srv) && !f_cls_is(srv, "BattleCharacterModel") && !f_cls_is(srv, "BattleBotModel")) srv = 0;
            if (f_ok(sim) && !f_cls_is(sim, "BattleCharacterModel") && !f_cls_is(sim, "BattleBotModel")) sim = 0;
            f_add_actor((u64)(id > 0 ? id : (int)key), srv, sim, 0);
            return;
        }
        if (f_cls_is(val, "BattleCharacterModel")) {
            f_add_actor(key, val, 0, 0);
            return;
        }
        if (f_cls_is(val, "BattleBotModel")) {
            f_add_actor(key, val, 0, 1);
            return;
        }
    }
}

static void f_collect_actors(void) {
    f_actor_count = 0;
    if (!f_ok(s_world_ent)) return;
    f_walk_dict(f_r8(s_world_ent + 0x18), f_add_player, 0, 4096);   /* chars */
    f_walk_dict(f_r8(s_world_ent + 0x318), f_add_player, 0, 4096); /* bots */
    if (f_ok(s_battle_ent))
        f_walk_dict(f_r8(s_battle_ent + 0x50), f_add_player, 0, 4096);
}

/* loot kinds: positions vary per model class (RINGX semantics) */
static void f_add_loot(int id, fvec3 p, const char* kind, int rarity) {
    if (f_loot_count >= F_MAX_LOOT || !f_vec_ok(p)) return;
    if (!f_dist2_ok(p, 150.f)) return;
    f_loot* l = &f_lootbuf[f_loot_count];
    l->pos = p;
    l->kind = kind;
    l->rarity = rarity;
    int d = (int)((p.x - s_cam_pos.x) * (p.x - s_cam_pos.x) +
                  (p.y - s_cam_pos.y) * (p.y - s_cam_pos.y) +
                  (p.z - s_cam_pos.z) * (p.z - s_cam_pos.z));
    f_snprintf(l->label, sizeof(l->label), "%s", kind);
    f_loot_count++;
}

void f_add_loot_node(u64 key, u64 val, void* ctx) {
    (void)ctx; (void)key;
    if (!f_cls_is(val, "LootNodeModel")) return;
    u64 empty = f_r8(val + 0x30);
    if (f_ok(empty)) {
        u64 ed = f_r8(empty + 0x10);
        if (f_ok(ed) && f_rb(ed + 0x18) != 0) return;      /* empty */
    }
    u64 loc = f_r8(val + 0x10);
    fvec3 p;
    if (f_ok(loc) && f_rv3(loc + 0x38, &p)) {
        int id = f_r32(loc + 0x08);
        f_add_loot(id, p, "NODE", 2);
    }
}

void f_add_random_loot(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (!f_cls_is(val, "RandomLootObjectModel")) return;
    u64 taken = f_r8(val + 0x10);
    if (f_ok(taken) && f_rb(taken + 0x18) != 0) return;    /* taken */
    u64 desc = f_r8(val + 0x20);
    fvec3 p;
    if (f_ok(desc) && f_rv3(desc + 0x24, &p))
        f_add_loot((int)key, p, "LOOT", 1);
}

void f_add_static_loot(u64 key, u64 val, void* ctx) {
    (void)ctx; (void)key;
    if (!f_cls_is(val, "StaticLootObjectModel")) return;
    u64 desc = f_r8(val + 0x20);
    fvec3 p;
    if (f_ok(desc) && f_rv3(desc + 0x24, &p))
        f_add_loot((int)key, p, "ITEM", 1);
}

void f_add_panel(u64 key, u64 val, void* ctx) {
    (void)ctx; (void)key;
    if (!f_cls_is(val, "SecurityPanelModel")) return;
    u64 loc = f_r8(val + 0x10);
    fvec3 p;
    if (f_ok(loc) && f_rv3(loc + 0x38, &p))
        f_add_loot((int)key, p, "PANEL", 5);
}

static void f_collect_loot(void) {
    f_loot_count = 0;
    if (!f_ok(s_world_ent) || !g_loot_on) return;
    f_walk_dict(f_r8(s_world_ent + 0xB0), f_add_loot_node, 0, 4096);
    f_walk_dict(f_r8(s_world_ent + 0xA0), f_add_random_loot, 0, 4096);
    f_walk_dict(f_r8(s_world_ent + 0x98), f_add_static_loot, 0, 4096);
    f_walk_dict(f_r8(s_world_ent + 0xB8), f_add_panel, 0, 4096);
}

/* ---------- overlay window ---------- */
static u64  f_ov_hwnd;
static int  f_ov_w, f_ov_h;

typedef int  (__stdcall *fn_GetSystemMetrics)(int);
typedef u64  (__stdcall *fn_SetTimer2)(u64, u64, u32, u64);
typedef int  (__stdcall *fn_SetLayeredWinAttr)(u64, u32, u8, u32);
typedef int  (__stdcall *fn_UpdateWindow2)(u64);
static fn_GetSystemMetrics  f_GetSystemMetrics;
static fn_SetTimer2         f_SetTimer2;
static fn_SetLayeredWinAttr f_SetLayeredWinAttr;

#define F_COLORKEY 0x00101010u          /* near-black key for layered window */
#define F_RGB(r,g,b) ((u32)((r) | ((g) << 8) | ((b) << 16)))

static struct { u32 c; u64 b; } f_brushes[10];
static u64 f_brush(u32 color) {
    for (int i = 0; i < 10; i++)
        if (f_brushes[i].c == color && f_brushes[i].b) return f_brushes[i].b;
    for (int i = 0; i < 10; i++) {
        if (!f_brushes[i].b) {
            f_brushes[i].c = color;
            f_brushes[i].b = p_CreateSolidBrush((u64)color);
            return f_brushes[i].b;
        }
    }
    return 0;
}
static void f_rect(void* hdc, int x, int y, int w, int h, u32 color) {
    u64 br = f_brush(color);
    if (!br) return;
    struct { int l, t, r, b; } rc = { x, y, x + w, y + h };
    p_FillRect((u64)hdc, &rc, br);
}

static void f_text(void* hdc, int x, int y, const char* s, u32 color) {
    /* ascii → utf16 */
    u16 wb[96];
    int i = 0;
    while (s[i] && i < 95) { wb[i] = (u16)(u8)s[i]; i++; }
    wb[i] = 0;
    struct { int l, t, r, b; } rc = { x, y, x + 320, y + 14 };
    p_DrawTextW((u64)hdc, wb, -1, &rc, 0);
    (void)color;
}

static u64 __stdcall f_ov_wndproc(u64 hwnd, u32 msg, u64 wp, u64 lp) {
    switch (msg) {
    case 0x0113:                     /* WM_TIMER: tick data, request paint */
        if (g_prm) g_prm->out_pattern[42] = 1;
        feat_tick();
        if (g_prm) g_prm->out_pattern[43]++;
        if (p_InvalidateRect) p_InvalidateRect(hwnd, 0, 0);
        return 0;
    case 0x000F: {                   /* WM_PAINT: draw the current snapshot */
        static struct { u64 hdc; u64 fErase; long r[4]; u32 restore; u32 inc; u8 pad[16]; } ps;
        u64 hdc = p_BeginPaint(hwnd, &ps);
        if (hdc) {
            f_rect((void*)hdc, 0, 0, f_ov_w, f_ov_h, F_COLORKEY);
            float sw = (float)f_ov_w, sh = (float)f_ov_h;

            if (g_loot_on && s_vp_ok) {
                for (int i = 0; i < f_loot_count; i++) {
                    float sx, sy;
                    fvec3 p = f_lootbuf[i].pos;
                    p.y += 0.1f;
                    if (!f_w2s(p, sw, sh, &sx, &sy)) continue;
                    float dxx = p.x - s_cam_pos.x, dyy = p.y - s_cam_pos.y,
                          dzz = p.z - s_cam_pos.z;
                    int dist = (int)(0.5f + (float)f_sqrtf(dxx * dxx + dyy * dyy + dzz * dzz));
                    static const u32 rar[6] = { F_RGB(200,200,200), F_RGB(140,220,140),
                        F_RGB(120,170,255), F_RGB(230,140,230), F_RGB(255,200,90),
                        F_RGB(255,120,90) };
                    u32 colr = rar[f_lootbuf[i].rarity > 5 ? 0 : f_lootbuf[i].rarity];
                    f_rect((void*)hdc, (int)sx - 2, (int)sy - 2, 5, 5, colr);
                    char buf[48];
                    f_snprintf(buf, sizeof(buf), "%s %dm", f_lootbuf[i].label, dist);
                    f_text((void*)hdc, (int)sx + 6, (int)sy - 6, buf, colr);
                }
            }

            if (g_esp_on && s_vp_ok) {
                for (int i = 0; i < f_actor_count; i++) {
                    f_actor* a = &f_actors[i];
                    if (!a->valid) continue;
                    fvec3 head = a->pos, feet = a->pos;
                    head.y += 1.75f;
                    float sx, sy, hx, hy;
                    if (!f_w2s(a->pos, sw, sh, &sx, &sy)) continue;
                    if (!f_w2s(head, sw, sh, &hx, &hy)) continue;
                    float dxx = a->pos.x - s_cam_pos.x, dyy = a->pos.y - s_cam_pos.y,
                          dzz = a->pos.z - s_cam_pos.z;
                    float dist = (float)f_sqrtf(dxx * dxx + dyy * dyy + dzz * dzz);
                    if (dist > 250.f) continue;
                    float h = sy - hy;
                    if (h < 4.f) h = 4.f;
                    float w = h * 0.45f;
                    u32 col = a->is_bot ? F_RGB(255,150,150) : F_RGB(120,220,255);
                    /* cornered box */
                    int x1 = (int)(sx - w / 2), y1 = (int)hy;
                    int bw = (int)w, bh = (int)h, cw2 = (int)(w / 3), ch2 = (int)(h / 4);
                    f_rect((void*)hdc, x1, y1, bw, 1, col);
                    f_rect((void*)hdc, x1, y1 + bh, bw, 1, col);
                    f_rect((void*)hdc, x1, y1, 1, bh, col);
                    f_rect((void*)hdc, x1 + bw, y1, 1, bh, col);
                    (void)cw2; (void)ch2;
                    /* health bar */
                    if (a->hp >= 0 && a->maxhp > 0) {
                        int pct = a->hp * 100 / a->maxhp;
                        if (pct > 100) pct = 100;
                        f_rect((void*)hdc, x1, y1 - 4, bw, 2, F_RGB(60, 60, 60));
                        f_rect((void*)hdc, x1, y1 - 4, bw * pct / 100, 2,
                               pct > 50 ? F_RGB(120, 230, 120) : pct > 25
                                        ? F_RGB(240, 220, 90) : F_RGB(240, 90, 90));
                    }
                    char buf[48];
                    f_snprintf(buf, sizeof(buf), "%s %dm", a->label, (int)dist);
                    f_text((void*)hdc, x1, y1 - 16, buf, col);
                }
            }
            p_EndPaint(hwnd, &ps);
        }
        return 0;
    }
    case 0x0002:                     /* WM_DESTROY */
        p_PostQuitMessage(0);
        return 0;
    }
    if (p_DefWindowProcW) return p_DefWindowProcW(hwnd, msg, wp, lp);
    return 0;
}

static void f_ov_stage(u8 v) { if (g_prm) g_prm->out_pattern[40] = v; }

static u64 feat_thread(void* unused) {
    (void)unused;
    f_ov_stage(1);
    u64 u32b = find_module("user32.dll");
    if (!u32b) return 0;

    /* resolve our own copies (the menu thread may not have run yet) */
    if (!p_RegisterClassW) p_RegisterClassW = (void*)resolve(u32b, "RegisterClassW");
    if (!p_CreateWindowExW) p_CreateWindowExW = (void*)resolve(u32b, "CreateWindowExW");
    if (!p_DefWindowProcW) p_DefWindowProcW = (void*)resolve(u32b, "DefWindowProcW");
    if (!p_ShowWindow) p_ShowWindow = (void*)resolve(u32b, "ShowWindow");
    if (!p_GetMessageW) p_GetMessageW = (int*)resolve(u32b, "GetMessageW");
    if (!p_TranslateMessage) p_TranslateMessage = (void*)resolve(u32b, "TranslateMessage");
    if (!p_DispatchMessageW) p_DispatchMessageW = (void*)resolve(u32b, "DispatchMessageW");
    if (!p_PostQuitMessage) p_PostQuitMessage = (void*)resolve(u32b, "PostQuitMessage");
    if (!p_BeginPaint) p_BeginPaint = (void*)resolve(u32b, "BeginPaint");
    if (!p_EndPaint) p_EndPaint = (void*)resolve(u32b, "EndPaint");
    if (!p_FillRect) p_FillRect = (void*)resolve(u32b, "FillRect");
    if (!p_DrawTextW) p_DrawTextW = (void*)resolve(u32b, "DrawTextW");
    if (!p_SetWindowPos) p_SetWindowPos = (void*)resolve(u32b, "SetWindowPos");
    if (!p_CreateSolidBrush) p_CreateSolidBrush = (void*)resolve(u32b, "CreateSolidBrush");

    f_GetSystemMetrics = (fn_GetSystemMetrics)resolve(u32b, "GetSystemMetrics");
    f_SetTimer2 = (fn_SetTimer2)resolve(u32b, "SetTimer");
    f_SetLayeredWinAttr = (fn_SetLayeredWinAttr)resolve(u32b, "SetLayeredWindowAttributes");
    if (!f_GetSystemMetrics || !f_SetTimer2 || !f_SetLayeredWinAttr ||
        !p_RegisterClassW || !p_CreateWindowExW || !p_GetMessageW || !p_FillRect)
        return 0;
    f_ov_stage(2);

    f_ov_w = f_GetSystemMetrics(0);
    f_ov_h = f_GetSystemMetrics(1);

    static const u16 clsname[] = L"RREXT_OV";
    struct {
        u32 style; u64 wndproc; int clsExtra; int wndExtra; u64 instance;
        u64 icon; u64 cursor; u64 background; u64 menu; u64 name;
    } wc;
    memset(&wc, 0, sizeof(wc));
    wc.style = 0;
    wc.wndproc = (u64)&f_ov_wndproc;
    wc.instance = *(u64*)(__readgsqword(0x60) + 0x10);
    wc.name = (u64)clsname;
    if (!p_RegisterClassW(&wc)) { f_ov_stage(3); return 0; }
    f_ov_stage(30);

    /* WS_EX_TOPMOST|TRANSPARENT(click-through)|TOOLWINDOW|LAYERED|NOACTIVATE */
    u64 hwnd = p_CreateWindowExW(0x8 | 0x20 | 0x80 | 0x80000 | 0x08000000,
                                 clsname, L"RR-EXT ESP",
                                 0x80000000u /*POPUP*/ | 0x10000000u /*VISIBLE*/,
                                 0, 0, f_ov_w, f_ov_h, 0, 0, wc.instance, 0);
    if (!hwnd) {
        f_ov_stage(41);
        if (g_prm) g_prm->out_pattern[41] = (u8)(resolve(find_module("ntdll.dll"), "RtlGetLastWin32Error") ? *(u32*)((u64)resolve(find_module("ntdll.dll"), "RtlGetLastWin32Error")) : 0);
        return 0;
    }
    f_ov_stage(50);
    p_SetWindowPos(hwnd, (u64)-1 /*TOPMOST*/, 0, 0, f_ov_w, f_ov_h, 0x0010 | 0x0002);
    f_SetLayeredWinAttr(hwnd, F_COLORKEY, 0, 1 /*LWA_COLORKEY*/);
    p_ShowWindow(hwnd, 5);
    if (!f_SetTimer2(hwnd, 7, 60, 0)) {
        f_ov_stage(51);
        return 0;
    }
    f_ov_stage(60);
    f_ov_hwnd = hwnd;

    struct { u64 hwnd; u32 msg; u32 pad; u64 wp; u64 lp; u32 time; u32 pt[2]; u32 lp2; } msg;
    while (p_GetMessageW(&msg, 0, 0, 0) > 0) {
        p_TranslateMessage(&msg);
        p_DispatchMessageW(&msg);
    }
    return 0;
}

/* ---------- public tick (called from the menu timer) ---------- */
void feat_tick(void) {
    if (!g_tgt_cr3 || !g_prm) return;
    if (!f_cache_ready) {
        engine_cache_init(&f_cache);
        f_cache_ready = 1;
    }

    static u32 tick;
    tick++;
    if ((tick % 20) == 0 || !s_vp_ok) {
        u64 up = f_mod("unityplayer.dll");
        u64 cam_global = up ? up + 0x21150C0 : 0;
        if (cam_global) {
            s_vp_ok = 0;
            u64 gom = f_r8(up + 0x2230768);
            u64 cam = 0;
            if (f_ok(gom)) {
                /* camera via the tagged GameObjects list (hash 0x01F266EC/tag 5) */
                u32 mask = f_r4(gom + 0x08);
                u64 buckets = f_r8(gom + 0x00);
                if (f_ok(buckets) && mask && mask < 0x100000) {
                    u32 idx = mask & 0x01F266EEu, step = 0;
                    for (u32 probe = 0; probe <= mask + 8 && probe < 4096; probe++) {
                        u64 ea = buckets + (u64)idx * 3;
                        u32 h = f_r4(ea);
                        if (h == 0x01F266ECu && f_r4(ea + 0x08) == 5) {
                            u64 head = f_r8(ea + 0x10);
                            u64 node = head ? f_r8(head + 0x08) : 0;
                            for (int n = 0; n < 256 && f_ok(node) && node != head; n++) {
                                u64 go = f_r8(node + 0x10);
                                if (f_ok(go)) {
                                    u64 arr = f_r8(go + 0x20);
                                    u32 cc = f_r4(go + 0x30);
                                    if (f_ok(arr) && cc > 0 && cc <= 256) {
                                        for (u32 c = 0; c < cc; c++) {
                                            u64 cp = f_r8(arr + (u64)c * 16 + 0x08);
                                            if (f_ok(cp)) {
                                                u32 tid = f_r4(arr + (u64)c * 16);
                                                u64 cbase = f_r4(up + 0x21150C0);
                                                u32 ccount = f_r4(up + 0x21150C4);
                                                if (ccount && (tid - cbase) < ccount) {
                                                    cam = cp;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                if (cam) break;
                                u64 next = f_r8(node + 0x08);
                                if (next == node) break;
                                node = next;
                            }
                            if (cam) break;
                        }
                        if (h == 0xFFFFFFFFu) break;
                        step += 8;
                        idx = mask & (idx + step);
                    }
                }
            }
            s_cam = cam;
            if (g_prm) {
                g_prm->out_pattern[48] = (u8)(f_ok(gom) ? 1 : 0);
                g_prm->out_pattern[49] = (u8)(cam ? 1 : 0);
            }
            if (cam) f_camera_matrices(cam);
        }
    }

    u64 we = f_resolve_chain();
    if (g_prm) {
        g_prm->out_pattern[44] = (u8)(s_vp_ok ? 1 : 0);
        g_prm->out_pattern[45] = (u8)(we ? 1 : 0);   /* world resolved */
        g_prm->out_pattern[46] = (u8)(f_actor_count > 255 ? 255 : f_actor_count);
        g_prm->out_pattern[47] = (u8)(f_loot_count > 255 ? 255 : f_loot_count);
    }
    if (!we) { f_actor_count = 0; f_loot_count = 0; return; }
    g_esp_ready = 1;
    if (g_esp_on)
        f_collect_actors();
    else
        f_actor_count = 0;
    f_collect_loot();
}

int feat_start(void) {
    typedef NTSTATUS (*fn_th)(u64, void*, u8, u32, u64, u64, void*, void*, u64*, void*);
    u64 nt = find_module("ntdll.dll");
    if (!nt) return -1;
    fn_th ct = (fn_th)resolve(nt, "RtlCreateUserThread");
    if (!ct) return -1;
    u64 th = 0;
    if (ct((u64)-1, 0, 0, 0, 0, 0, (void*)&feat_thread, 0, &th, 0) != 0)
        return -1;
    return 0;
}
