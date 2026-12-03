#include <stdarg.h>
#include "features_diag.h"
#include "../common/il2cpp_meta.h"
/*
 * features.c — external game features & physical memory backend for ROB RUN.
 *
 * Uses the ARTIC physical memory engine (AsIO2.sys 40-byte protocol 0xA040A480 /
 * 0xA0402450 + 1 GiB identity window in mpnotify's page tables) via
 * engine_mem_access on the target CR3 (g_tgt_cr3).
 *
 * Ported chains from ROBRUN-RINGX internal:
 *   - World chain: GameObjectManager -> UnityEntry -> Game -> GameModel ->
 *     BattleModel -> BattleEntitiesModel -> WorldEntitiesModel + BattleUpdater /
 *     BattleEntitiesUpdater
 *   - Players & Bots: _battleCharacters (+0x18), _bots (+0x318), _models (+0x50),
 *     roles, nicknames, clan tags, weapons, rarity, health, armor, crouch,
 *     knocked out, vehicle occupancy, hiding state, 3D look direction, skeleton
 *     spine chain, and Unity TransformHierarchy 5-joint / 17-bone rig
 *   - Combat: Memory Aimbot (Cubic Bezier + Multi-Octave Human Noise ->
 *     PlayerRotationInputModel & BattleInputModel), Silent Aim, Triggerbot,
 *     No Recoil (SpriteRecoilModelUpdater + RecoilModel), No Spread
 *     (PlayerFakeSpreadModelUpdater + ShotArgsModel), Protected Friends
 *   - Visuals: Corner/Full Boxes, 3D Skeleton, 6-style Player Chams, Head Dot,
 *     View FOV Cone, Snaplines, Role/Weapon/Armor/Downed Badges, Weapon Icons,
 *     3-style Offscreen Threat Arrows, Aiming-At-You Warning (Banner + Arrows +
 *     Laser Sightline), Last-Seen Markers, Shot Tracers, 2D Rotating Radar
 *   - World: Loot Nodes (+0xB0), Loose Loot (+0xA0), Static Loot (+0x98),
 *     Cargo (+0xC8/+0x100/+0x260), Containers (+0x20), Doors (+0x48),
 *     Dropped Bags (+0x38), Vehicle Loot (+0x40), Alarm Cameras, Security Panels,
 *     Cars (+0x60) & Helicopters (+0x68) with 3D Chams, Casino Roulette (+0x478),
 *     6 Service/Financial Stations, Base Plots (+0x150/+0x380), SkySettings Fog/Glow
 *   - Utility: Instant Container Reveal (InventoryCellsRevealUpdater),
 *     Custom Camera FOV (CinemachineVCam/Brain), 3D 6-DOF Freecam
 */

int g_esp_on = 1;
int g_loot_on = 1;
int g_esp_ready = 0;

static engine_cache f_cache;
static int f_cache_ready;
void feat_tick(void);

int _fltused = 1;

static void f_strcpy(char* d, const char* s) {
    if (!d) return;
    if (!s) { *d = 0; return; }
    while ((*d++ = *s++)) {}
}

static int f_streq(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static int f_streq_i(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}

static int f_strstr(const char* h, const char* n) {
    if (!h || !n || !*n) return 0;
    for (; *h; h++) {
        const char* p1 = h;
        const char* p2 = n;
        while (*p1 && *p2 && *p1 == *p2) { p1++; p2++; }
        if (!*p2) return 1;
    }
    return 0;
}

static int f_strstr_i(const char* h, const char* n) {
    if (!h || !n || !*n) return 0;
    for (; *h; h++) {
        const char* p1 = h;
        const char* p2 = n;
        while (*p1 && *p2) {
            char c1 = (*p1 >= 'A' && *p1 <= 'Z') ? (char)(*p1 + 32) : *p1;
            char c2 = (*p2 >= 'A' && *p2 <= 'Z') ? (char)(*p2 + 32) : *p2;
            if (c1 != c2) break;
            p1++; p2++;
        }
        if (!*p2) return 1;
    }
    return 0;
}

static float f_sqrtf(float x) {
    return rr_sqrtf(x);
}

static int f_isfinite(float v) {
    union { float f; u32 u; } cv;
    cv.f = v;
    return (cv.u & 0x7F800000u) != 0x7F800000u;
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
            if (sp) while (*sp && o < cap - 1) out[o++] = *sp++;
        } else if (*f == 'd') {
            int v = va_arg(ap, int);
            char tmp[16]; int t = 0;
            if (v < 0) { out[o++] = '-'; v = -v; }
            do { tmp[t++] = (char)('0' + v % 10); v /= 10; } while (v && t < 15);
            while (t && o < cap - 1) out[o++] = tmp[--t];
        } else if (*f == 'u' || *f == 'l') {
            unsigned long long v;
            if (*f == 'l' && f[1] == 'l') { f += 2; v = va_arg(ap, unsigned long long); }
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

/* ---------- safe physical read & write helpers ---------- */
static int f_ok(u64 p) {
    return p >= 0x10000ull && p < 0x7FFFFFFF0000ull && (p & 1) == 0;
}
static int f_r(u64 a, void* buf, u64 n) {
    if (!f_ok(a)) return 0;
    int rc = engine_mem_access(&g_ctx, &g_ops, &f_cache, g_tgt_cr3, a, buf, n, 0);
    if (rc == ENGINE_OK) {
        g_ui.rw_read_count++;
        g_ui.rw_last_read_va = a;
        fdiag_note_read_ok();
        return 1;
    }
    g_ui.rw_read_fail++;
    /* Record the VA that actually failed, with the walk stage it died at. The
       legacy g_gom_diag.last_fail_va holds rw_last_read_va, which is only ever
       set on SUCCESS — that mismatch sent earlier debugging after phantom bugs. */
    fdiag_note_read_fail(a, (uint32_t)engine_last_walk_stage, (uint32_t)rc, g_tgt_cr3);
    return 0;
}
static int f_w(u64 a, const void* buf, u64 n) {
    if (!f_ok(a)) return 0;
    int rc = engine_mem_access(&g_ctx, &g_ops, &f_cache, g_tgt_cr3, a, (void*)buf, n, 1);
    if (rc == ENGINE_OK) {
        g_ui.rw_write_count++;
        g_ui.rw_last_write_va = a;
        return 1;
    }
    g_ui.rw_write_fail++;
    return 0;
}
static u64 f_r8(u64 a) { u64 v = 0; f_r(a, &v, 8); return v; }
/* f_r8() cannot tell "read failed" from "the value is zero". Every walk that
   follows a pointer MUST use these instead: treating a failed link read as a
   null pointer silently truncates a linked list (that is exactly how the
   GameObjectManager walk was losing 308 nodes and missing UnityEntry). */
static int f_r8_ok(u64 a, u64* out) {
    u64 v = 0;
    if (!f_r(a, &v, 8)) return 0;
    *out = v;
    return 1;
}
/* Drop the translation cache so a failed read is retried with fresh page tables
   instead of the possibly-stale cached PDPT/PD/PT pages. */
static void f_kcache_flush(void);

static void f_cache_drop(void) {
    engine_cache_init(&f_cache);
    f_cache.cr3 = g_tgt_cr3;
    f_cache.generation = g_ctx.generation;
    f_cache_ready = 1;
    /* Page tables just changed underneath us; any class name learned before
       this point may have come from a stale translation. */
    f_kcache_flush();
}
static u32 f_r4(u64 a) { u32 v = 0; f_r(a, &v, 4); return v; }
static int f_r32(u64 a) { int v = 0; f_r(a, &v, 4); return v; }
static long long f_r64s(u64 a) { long long v = 0; f_r(a, &v, 8); return v; }
static float f_rf(u64 a) { float v = 0.0f; f_r(a, &v, 4); return v; }
static u8 f_rb(u64 a) { u8 v = 0; f_r(a, &v, 1); return v; }

static int f_w8(u64 a, u64 v) { return f_w(a, &v, 8); }
static int f_w32(u64 a, int v) { return f_w(a, &v, 4); }
static int f_wf(u64 a, float v) { return f_w(a, &v, 4); }
static int f_wb(u64 a, u8 v) { return f_w(a, &v, 1); }

typedef struct { float x, y, z; } fvec3;
typedef struct { float x, y, z, w; } fquat4;

static int f_rv3(u64 a, fvec3* v) { return f_r(a, v, 12); }
static int f_wv3(u64 a, fvec3 v) { return f_w(a, &v, 12); }
static int f_vec_ok(fvec3 v) {
    return f_isfinite(v.x) && f_isfinite(v.y) && f_isfinite(v.z) &&
           v.x > -35000.f && v.x < 35000.f && v.y > -35000.f &&
           v.y < 35000.f && v.z > -35000.f && v.z < 35000.f &&
           !(v.x == 0.f && v.y == 0.f && v.z == 0.f);
}

/* IL2CPP class name with fast 256-slot cache */
typedef struct {
    u64  klass;
    char name[48];
} f_klass_cache_entry;
static f_klass_cache_entry s_kcache[256];

/* Safe null-terminated ASCII read that never crosses an unmapped 4 KiB page boundary */
static int f_read_ascii(u64 addr, char* out, int cap) {
    if (!out || cap <= 0) return 0;
    out[0] = 0;
    if (addr < 0x10000ull || addr >= 0x7FFFFFFF0000ull) return 0;
    int o = 0;
    u64 cur = addr;
    while (o < cap - 1) {
        u64 page_rem = 0x1000ull - (cur & 0xFFFull);
        u64 want = (u64)((cap - 1) - o);
        u64 chunk = (want < page_rem) ? want : page_rem;
        char tmp[64];
        if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
        if (engine_mem_access(&g_ctx, &g_ops, &f_cache, g_tgt_cr3, cur, tmp, chunk, 0) != ENGINE_OK)
            break;
        g_ui.rw_read_count++;
        int found_null = 0;
        for (u64 i = 0; i < chunk && o < cap - 1; i++) {
            if (tmp[i] == 0) { found_null = 1; break; }
            out[o++] = tmp[i];
        }
        if (found_null) break;
        cur += chunk;
    }
    out[o] = 0;
    return o > 0;
}

/* A class name is a C identifier-ish ASCII token. Anything else is a read that
   landed on garbage (stale translation, GC window, wrong offset) and must never
   be cached: caching it poisons that klass for the rest of the session, after
   which f_cls_is() can never match it again — which is exactly how a working
   chain turned into "UnityEntry not found" mid-session. */
static int f_name_plausible(const char* s) {
    return fdiag_name_plausible(s);
}

/* Class names are cached per target; a new target (or a dropped translation
   cache) invalidates every learned name. */
static void f_kcache_flush(void) {
    mem_set(s_kcache, 0, sizeof(s_kcache));
}

static int f_cls(u64 obj, char* out, int cap) {
    out[0] = 0;
    if (!f_ok(obj)) return 0;
    u64 k = 0;
    if (!f_r8_ok(obj, &k)) {
        f_cache_drop();
        if (!f_r8_ok(obj, &k)) return 0;
    }
    k &= ~7ull;
    if (!f_ok(k)) return 0;

    u32 slot = (u32)(((k >> 4) ^ (k >> 13)) & 255u);
    if (s_kcache[slot].klass == k && s_kcache[slot].name[0]) {
        int i = 0;
        while (s_kcache[slot].name[i] && i < cap - 1) {
            out[i] = s_kcache[slot].name[i];
            i++;
        }
        out[i] = 0;
        return i > 0;
    }

    char buf[48];
    u64 np = 0;
    int got = f_r8_ok(k + 0x10, &np) && f_read_ascii(np, buf, sizeof(buf));
    if (!got) {
        /* A failed class-name read is NOT "this object is not of that class".
           Retry with fresh page tables before drawing that conclusion. */
        f_cache_drop();
        if (!f_r8_ok(k + 0x10, &np) || !f_read_ascii(np, buf, sizeof(buf)))
            return 0;
    }

    if (!f_name_plausible(buf)) {
        /* Do not cache, and do not answer: this read is not a class name. */
        return 0;
    }

    s_kcache[slot].klass = k;
    for (int i = 0; i < 48; i++) s_kcache[slot].name[i] = buf[i];

    int i = 0;
    while (buf[i] && i < cap - 1) { out[i] = buf[i]; i++; }
    out[i] = 0;
    return i > 0;
}

static int f_cls_is(u64 obj, const char* want) {
    char b[48];
    if (!f_cls(obj, b, sizeof(b))) return 0;
    return f_streq(b, want);
}

static int f_read_il2cpp_str(u64 str_obj, char* out, int cap) {
    if (!out || cap <= 0) return 0;
    out[0] = 0;
    if (!f_ok(str_obj)) return 0;
    int len = f_r32(str_obj + 0x10);
    if (len <= 0 || len > 128) return 0;
    int rcnt = (len < cap - 1) ? len : (cap - 1);
    u16 wbuf[128];
    if (!f_r(str_obj + 0x14, wbuf, (u64)rcnt * 2)) return 0;
    int pos = 0;
    for (int i = 0; i < rcnt && pos < cap - 1; i++) {
        u16 wc = wbuf[i];
        if (wc == 0) break;
        out[pos++] = (wc < 128) ? (char)wc : '?';
    }
    out[pos] = 0;
    return pos > 0;
}

/* ---------- target-process module walk (the game's own PEB) ---------- */
static u64 s_target_peb;
static u64 s_mod_up;
static u64 s_mod_ga;

static u64 f_target_peb(void) {
    if (!s_target_peb && g_prm)
        s_target_peb = ((u64)g_prm->reserved3 << 32) | g_prm->reserved4;
    return s_target_peb;
}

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

static u64 f_entry_dllbase(u64 node) {
    /* Fast path: PE header is resident and starts with 'MZ'. */
    for (u64 off = 0; off <= 0xB0; off += 8) {
        u64 v = f_r8(node - 0x30 + off);
        if (!f_ok(v) || (v & 0xFFFFull) != 0) continue;
        u8 mz[2] = { 0, 0 };
        if (f_r(v, mz, 2) && mz[0] == 'M' && mz[1] == 'Z') return v;
    }
    /* Fallback: Windows often trims untouched PE header (+0x0) pages when the
       game loses focus (e.g. clicking another monitor). In LDR_DATA_TABLE_ENTRY,
       DllBase (+0x30) is 64 KiB-aligned, EntryPoint (+0x38) is 0 or inside
       [DllBase, DllBase + SizeOfImage), and SizeOfImage (+0x40) is 1 MiB..1 GiB. */
    for (u64 off = 0; off <= 0xB0; off += 8) {
        u64 v = f_r8(node - 0x30 + off);
        if (!f_ok(v) || (v & 0xFFFFull) != 0 || v < 0x10000000ull) continue;
        u64 ep = f_r8(node - 0x30 + off + 8);
        u32 sz = f_r4(node - 0x30 + off + 0x10);
        if (sz < 0x100000u || sz > 0x40000000u) continue;
        if (ep == 0 || (ep >= v && ep < v + sz)) return v;
    }
    return 0;
}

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

/* The GameObjectManager list is not small: on a live ROB RUN session it exceeds
   8192 nodes and the old 8192 cap silently truncated every search, so a real
   object past the cap was reported "absent". The sentinel (node == head) is the
   real terminator; this cap only exists to bound a corrupt/cyclic list. */
#define F_GOM_WALK_CAP 262144

/* Bounded component scan used by the name-independent fallback. */
static u64 f_comp_by_class(u64 go, const char* cls, u32 max_comp) {
    u32 cnt = f_r4(go + 0x30);
    if (cnt == 0 || cnt > 512) return 0;
    u64 arr = f_r8(go + 0x20);
    if (!f_ok(arr)) return 0;
    u32 lim = (cnt < max_comp) ? cnt : max_comp;
    for (u32 i = 0; i < lim; i++) {
        u64 nc = 0;
        if (!f_r8_ok(arr + (u64)i * 16ull + 0x08, &nc) || !f_ok(nc)) continue;
        u64 mono = f_r8(nc + 0x28) & ~7ull;
        if (!f_ok(mono)) {
            u64 p18 = f_r8(nc + 0x18) & ~7ull;
            if (f_ok(p18)) mono = f_r8(p18);
        }
        if (f_ok(mono) && f_cls_is(mono, cls)) return mono;
    }
    return 0;
}

/* Read a GameObject's name, retrying once with a dropped translation cache.
   Returns 1 only when the name was really read — a failed read is NOT an empty
   name, and callers must not treat the two the same. */
static int f_go_name(u64 go, char* nm, int cap) {
    u64 np = 0;
    if (!f_r8_ok(go + 0x50, &np)) {
        f_cache_drop();
        if (!f_r8_ok(go + 0x50, &np)) return 0;
    }
    if (np < 0x10000ull) return 0;
    if (f_read_ascii(np, nm, cap)) return 1;
    f_cache_drop();
    return f_read_ascii(np, nm, cap);
}

/* Follow a list link. Returns 0 only when the link could not be read at all,
   which is a HARD stop (not a null pointer). */
static int f_link(u64 node, unsigned off, u64* out) {
    if (f_r8_ok(node + off, out)) return 1;
    f_cache_drop();
    return f_r8_ok(node + off, out);
}

static u64 f_find_go(u64 gom, const char* want) {
    static const unsigned list_off[3] = { 0x18, 0x08, 0x28 };
    for (int li = 0; li < 3; li++) {
        u64 head = 0;
        if (!f_r8_ok(gom + list_off[li], &head) || !f_ok(head)) continue;
        for (int dir = 0; dir < 2; dir++) {
            unsigned link_off = dir ? 0x00u : 0x08u;
            u64 node = 0;
            if (!f_link(head, link_off, &node)) continue;
            for (int step = 0; step < F_GOM_WALK_CAP && f_ok(node) && node != head; step++) {
                u64 go = 0;
                if (f_r8_ok(node + 0x10, &go) && f_ok(go)) {
                    char nm[64];
                    if (f_go_name(go, nm, sizeof(nm))) {
                        if (f_strstr(nm, want)) return go;
                    }
                }
                u64 next = 0;
                if (!f_link(node, link_off, &next)) {
                    /* The list continues past a page we could not read. Record
                       it instead of pretending the list ended here. */
                    fdiag_note_truncated(li);
                    break;
                }
                if (next == node) break;
                node = next;
            }
        }
    }
    return 0;
}

/* Name-independent fallback: find the GameObject that owns a component of the
   given IL2CPP class. This is what makes the chain resolve even when a
   GameObject's name page is unreadable — the exact failure mode that left
   UnityEntry unresolved on customer machines while the same build worked
   elsewhere. Expensive, so it runs only after the name search failed and only
   as often as the resolver's own backoff allows. */
static u64 f_find_go_by_class(u64 gom, const char* cls, u64* out_comp) {
    static const unsigned list_off[3] = { 0x18, 0x08, 0x28 };
    if (out_comp) *out_comp = 0;
    for (int li = 0; li < 3; li++) {
        u64 head = 0;
        if (!f_r8_ok(gom + list_off[li], &head) || !f_ok(head)) continue;
        u64 node = 0;
        if (!f_link(head, 0x08u, &node)) continue;
        for (int step = 0; step < F_GOM_WALK_CAP && f_ok(node) && node != head; step++) {
            u64 go = 0;
            if (f_r8_ok(node + 0x10, &go) && f_ok(go)) {
                u64 comp = f_comp_by_class(go, cls, 96);
                if (comp) {
                    if (out_comp) *out_comp = comp;
                    return go;
                }
            }
            u64 next = 0;
            if (!f_link(node, 0x08u, &next)) break;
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

/* Il2CppClass pointer of the component we resolved. Unity keeps class structs
   alive for the whole process, so this is a stable identity token: comparing it
   is one 8-byte read, where the old path needed native->managed->klass->name->strcmp
   and failed outright when the name page was unreadable. */
static u64 s_ue_klass;
static u32 s_ue_klass_misses;

/* Live Il2CppClass* table populated from loader-parsed global-metadata.dat
   indices + GameAssembly.dll's s_TypeInfoDefinitionTable. Each entry is
   resolved in 1 read and cached permanently for the lifetime of the target. */
static u64 s_meta_table_va;
static u64 s_meta_klasses[RR_KLASS_COUNT];

static void f_meta_bind_klasses(void) {
    if (!f_ok(s_mod_ga) || !g_params || !g_params->il2cpp_type_info_table_rva) return;
    if (!f_ok(s_meta_table_va)) {
        u64 tv = 0;
        if (f_r8_ok(s_mod_ga + (u64)g_params->il2cpp_type_info_table_rva, &tv) && f_ok(tv))
            s_meta_table_va = tv;
        else
            return;
    }
    for (int i = 0; i < RR_KLASS_COUNT; i++) {
        if (s_meta_klasses[i]) continue;
        int32_t idx = g_params->il2cpp_type_def_idx[i];
        if (idx < 0) continue;
        u64 kp = 0;
        if (f_r8_ok(s_meta_table_va + (u64)(uint32_t)idx * 8ull, &kp) && f_ok(kp))
            s_meta_klasses[i] = kp;
    }
    if (!s_ue_klass && s_meta_klasses[RR_K_UNITY_ENTRY]) {
        s_ue_klass = s_meta_klasses[RR_K_UNITY_ENTRY];
        fdiag_set_ue_klass(s_ue_klass, s_mod_ga);
    }
}

static int f_is_klass_or_name(u64 obj, int kid, const char* fallback_name) {
    if (!f_ok(obj)) return 0;
    if (kid >= 0 && kid < RR_KLASS_COUNT && s_meta_klasses[kid]) {
        u64 k = 0;
        if (f_r8_ok(obj, &k) && (k & ~7ull) == s_meta_klasses[kid]) return 1;
        return 0;
    }
    return f_cls_is(obj, fallback_name);
}

/* The GameObject component array is an array of { Il2CppClass* type; void* comp; }.
   Matching on the type pointer identifies a component in ONE read, with no managed
   dereference and no class-name lookup — the exact hops that were failing. */
static u64 f_comp_by_klass(u64 go, u64 klass, u32 max_comp) {
    u32 cnt = f_r4(go + 0x30);
    if (cnt == 0 || cnt > 512) return 0;
    u64 arr = f_r8(go + 0x20);
    if (!f_ok(arr)) return 0;
    u32 lim = (cnt < max_comp) ? cnt : max_comp;
    for (u32 i = 0; i < lim; i++) {
        u64 nc = 0;
        if (!f_r8_ok(arr + (u64)i * 16ull + 0x08, &nc) || !f_ok(nc)) continue;
        u64 mono = f_r8(nc + 0x28) & ~7ull;
        if (!f_ok(mono)) {
            u64 p18 = f_r8(nc + 0x18) & ~7ull;
            if (f_ok(p18)) mono = f_r8(p18);
        }
        if (!f_ok(mono)) continue;
        u64 k = 0;
        if (f_r8_ok(mono, &k) && (k & ~7ull) == klass) return mono;
    }
    return 0;
}

/* Same, but walks the GameObjectManager list looking for the owning object. */
static u64 f_find_go_by_klass(u64 gom, u64 klass, u64* out_comp) {
    static const unsigned list_off[3] = { 0x18, 0x08, 0x28 };
    if (out_comp) *out_comp = 0;
    if (!klass) return 0;
    for (int li = 0; li < 3; li++) {
        u64 head = 0;
        if (!f_r8_ok(gom + list_off[li], &head) || !f_ok(head)) continue;
        for (int dir = 0; dir < 2; dir++) {
            unsigned link_off = dir ? 0x00u : 0x08u;
            u64 node = 0;
            if (!f_link(head, link_off, &node)) continue;
            for (int step = 0; step < F_GOM_WALK_CAP && f_ok(node) && node != head; step++) {
                u64 go = 0;
                if (f_r8_ok(node + 0x10, &go) && f_ok(go)) {
                    u64 comp = f_comp_by_klass(go, klass, 96);
                    if (comp) { if (out_comp) *out_comp = comp; return go; }
                }
                u64 next = 0;
                if (!f_link(node, link_off, &next)) break;
                if (next == node) break;
                node = next;
            }
        }
    }
    return 0;
}

/* ---------- Camera & World-To-Screen ---------- */
static u64   s_cam;
static float s_vp[16];
static int   s_vp_ok;
static fvec3 s_cam_pos;
static fvec3 s_cam_fwd   = { 0.0f, 0.0f, 1.0f };
static fvec3 s_cam_right = { 1.0f, 0.0f, 0.0f };
static fvec3 s_cam_up    = { 0.0f, 1.0f, 0.0f };
static float s_cam_tan_half_fov = 0.57735f;

static u64 f_find_main_camera_native(u64 gom) {
    if (!f_ok(gom) || !s_mod_up) return 0;
    u32 cam_type_base  = f_r4(s_mod_up + 0x215C080);
    u32 cam_type_count = f_r4(s_mod_up + 0x215C084);
    if (cam_type_count == 0 || cam_type_count > 64) return 0;

    u64 buckets = f_r8(gom + 0x00);
    u32 mask    = f_r4(gom + 0x08);
    if (!f_ok(buckets) || mask == 0 || mask > 0x100000u) return 0;

    const u32 k_hash = 0x01F266ECu;
    const u32 k_tag  = 5u;
    u32 idx = mask & 0x01F266EEu;
    u32 step = 0;
    u64 tag_head = 0;
    u32 max_probes = (mask + 8 < 4096u) ? (mask + 8) : 4096u;

    for (u32 probe = 0; probe <= max_probes; probe++) {
        u64 entry_addr = buckets + (u64)idx * 3ull;
        u32 h = f_r4(entry_addr);
        if (h == k_hash && f_r4(entry_addr + 0x08) == k_tag) {
            tag_head = f_r8(entry_addr + 0x10);
            break;
        }
        if (h == 0xFFFFFFFFu) break;
        step += 8;
        idx = mask & (idx + step);
    }
    if (!f_ok(tag_head)) return 0;
    u64 node = f_r8(tag_head + 0x08);
    for (int n = 0; n < 256 && f_ok(node) && node != tag_head; n++) {
        u64 go = f_r8(node + 0x10);
        if (f_ok(go)) {
            u64 comp_arr = f_r8(go + 0x20);
            u32 comp_cnt = f_r4(go + 0x30);
            if (f_ok(comp_arr) && comp_cnt > 0 && comp_cnt <= 256) {
                for (u32 c = 0; c < comp_cnt; c++) {
                    u32 tid = f_r4(comp_arr + (u64)c * 16ull);
                    if ((tid - cam_type_base) < cam_type_count) {
                        u64 cptr = f_r8(comp_arr + (u64)c * 16ull + 0x08);
                        if (f_ok(cptr)) return cptr;
                    }
                }
            }
        }
        u64 next = f_r8(node + 0x08);
        if (next == node) break;
        node = next;
    }
    return 0;
}

static int f_camera_matrices(u64 cam) {
    float view[16], proj[16];
    if (!f_r(cam + 0x70, view, sizeof(view)) || !f_r(cam + 0xB0, proj, sizeof(proj)))
        return 0;
    if (!(proj[5] > 0.1f && proj[5] < 20.0f)) return 0;
    /* Reject orthographic UI cameras (UiCamera has proj[15]=1, proj[11]=0). */
    if (proj[15] > 0.05f || proj[15] < -0.05f) return 0;
    if (proj[11] > -0.1f && proj[11] < 0.1f) return 0;
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            s_vp[c * 4 + r] = proj[r] * view[c * 4 + 0] + proj[4 + r] * view[c * 4 + 1] +
                              proj[8 + r] * view[c * 4 + 2] + proj[12 + r] * view[c * 4 + 3];
    float tx = view[12], ty = view[13], tz = view[14];
    s_cam_pos.x = -(view[0] * tx + view[1] * ty + view[2] * tz);
    s_cam_pos.y = -(view[4] * tx + view[5] * ty + view[6] * tz);
    s_cam_pos.z = -(view[8] * tx + view[9] * ty + view[10] * tz);

    float fx = -view[2], fy = -view[6], fz = -view[10];
    float flen = f_sqrtf(fx * fx + fy * fy + fz * fz);
    if (flen > 1e-4f) { s_cam_fwd.x = fx / flen; s_cam_fwd.y = fy / flen; s_cam_fwd.z = fz / flen; }

    float rx = view[0], ry = view[4], rz = view[8];
    float rlen = f_sqrtf(rx * rx + ry * ry + rz * rz);
    if (rlen > 1e-4f) { s_cam_right.x = rx / rlen; s_cam_right.y = ry / rlen; s_cam_right.z = rz / rlen; }

    float ux = view[1], uy = view[5], uz = view[9];
    float ulen = f_sqrtf(ux * ux + uy * uy + uz * uz);
    if (ulen > 1e-4f) { s_cam_up.x = ux / ulen; s_cam_up.y = uy / ulen; s_cam_up.z = uz / ulen; }

    s_cam_tan_half_fov = 1.0f / proj[5];
    if (s_cam_tan_half_fov < 0.2f) s_cam_tan_half_fov = 0.2f;
    if (s_cam_tan_half_fov > 2.2f) s_cam_tan_half_fov = 2.2f;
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
    return f_isfinite(*ox) && f_isfinite(*oy) &&
           *ox >= -300.0f && *ox <= sw + 300.0f &&
           *oy >= -300.0f && *oy <= sh + 300.0f;
}

/* ---------- World Chain & Updaters ---------- */
static u64 s_gom, s_ue_go, s_ue, s_game_obj, s_game_model, s_battle_model;
static u64 s_battle_ent, s_world_ent, s_global_model;
static u64 s_battle_updater, s_battle_ent_updater;
static int s_local_id;
static u64 s_local_srv_model, s_local_sim_model;
static u32 s_resolve_fail;
static u32 s_frame_counter;

static void f_reset_match_state(void);

static u64 s_bm_scan_bm;
static u32 s_bm_rot_off;
static u32 s_bm_binp_off;
static u32 s_bm_bcm_off;

static u64 f_bm_find_field(u32 default_off, u32 max_off, int kid, const char* cls, u32* cached_off) {
    if (!f_ok(s_battle_model)) return 0;
    if (s_bm_scan_bm != s_battle_model) {
        s_bm_scan_bm = s_battle_model;
        s_bm_rot_off = 0;
        s_bm_binp_off = 0;
        s_bm_bcm_off = 0;
    }
    u32 try_off = (*cached_off && *cached_off != 0xFFFFFFFFu) ? *cached_off : default_off;
    u64 cand = f_r8(s_battle_model + try_off);
    if (f_ok(cand) && f_is_klass_or_name(cand, kid, cls)) {
        *cached_off = try_off;
        return cand;
    }
    if (*cached_off == 0xFFFFFFFFu) return 0;
    for (u32 off = 0x10u; off <= max_off; off += 8u) {
        if (off == try_off) continue;
        u64 p = f_r8(s_battle_model + off);
        if (f_ok(p) && f_is_klass_or_name(p, kid, cls)) {
            *cached_off = off;
            return p;
        }
    }
    *cached_off = 0xFFFFFFFFu;
    return 0;
}

/* One-read liveness check for the cached chain + match continuity.
   Returns 1 only while UnityEntry AND the current match's BattleModel /
   WorldEntitiesModel remain valid (so switching lobbies/matches re-resolves
   the new BattleModel instead of staying stuck on the old match). */
static u32 s_chain_alive_miss;
static int f_chain_alive(void) {
    if (!s_ue_klass || !f_ok(s_ue)) return 0;
    u64 k = 0;
    if (!f_r8_ok(s_ue, &k)) {
        if (++s_chain_alive_miss < 120u) return 1;
        return 0;
    }
    s_chain_alive_miss = 0;
    if ((k & ~7ull) != s_ue_klass) return 0;

    if (f_ok(s_game_model)) {
        u64 cur_bm = 0;
        if (f_r8_ok(s_game_model + 0x10, &cur_bm) && cur_bm != s_battle_model) {
            f_reset_match_state();
            return 0;
        }
    }
    if (f_ok(s_world_ent) && s_meta_klasses[RR_K_WORLD_ENTITIES_MODEL]) {
        u64 wk = 0;
        if (f_r8_ok(s_world_ent, &wk) && (wk & ~7ull) != s_meta_klasses[RR_K_WORLD_ENTITIES_MODEL]) {
            f_reset_match_state();
            return 0;
        }
    }
    return 1;
}


static int f_is_valid_be_updater(u64 cand, u64 bm, u64 be) {
    if (!f_ok(cand)) return 0;
    u64 be_ptr = f_r8(cand + 0x18) & ~7ull;
    u64 bm_ptr = f_r8(cand + 0x70) & ~7ull;
    if (be_ptr != be || bm_ptr != bm) return 0;
    return f_is_klass_or_name(cand, RR_K_BATTLE_ENTITIES_UPDATER, "BattleEntitiesUpdater");
}

static u64 f_search_updater_tree(u64 node, u64 bm, u64 be, int depth) {
    if (!f_ok(node) || depth > 10) return 0;
    char cls[48];
    if (!f_cls(node, cls, sizeof(cls))) return 0;

    if (f_streq(cls, "BattleEntitiesUpdater")) {
        if (f_is_valid_be_updater(node, bm, be)) return node;
    }
    if (f_streq(cls, "StartGameProcessor")) {
        return f_search_updater_tree(f_r8(node + 0x20), bm, be, depth + 1);
    }
    if (f_streq(cls, "ScreenManager")) {
        static const unsigned offs[3] = { 0x50, 0x48, 0x58 };
        for (int k = 0; k < 3; k++) {
            u64 f = f_search_updater_tree(f_r8(node + offs[k]), bm, be, depth + 1);
            if (f) return f;
        }
        return 0;
    }
    if (f_streq(cls, "BattleUpdater")) {
        s_battle_updater = node;
        u64 beu = f_r8(node + 0x90);
        if (f_is_valid_be_updater(beu, bm, be)) return beu;
        for (unsigned off = 0x70; off <= 0x2A8; off += 8) {
            u64 sub = f_r8(node + off);
            if (f_is_valid_be_updater(sub, bm, be)) return sub;
        }
        u64 arr = f_r8(node + 0x380);
        int alen = f_ok(arr) ? f_r32(arr + 0x18) : 0;
        if (alen > 0 && alen <= 256) {
            for (int i = 0; i < alen; i++) {
                u64 f = f_search_updater_tree(f_r8(arr + 0x20 + (u64)i * 8), bm, be, depth + 1);
                if (f) return f;
            }
        }
        return 0;
    }
    if (f_streq(cls, "StartGameScreenUpdater")) {
        static const unsigned offs[4] = { 0xB8, 0x98, 0xA0, 0xA8 };
        for (int k = 0; k < 4; k++) {
            u64 f = f_search_updater_tree(f_r8(node + offs[k]), bm, be, depth + 1);
            if (f) return f;
        }
        return 0;
    }
    if (f_streq(cls, "BattleScreensUpdater") || f_streq(cls, "BattleScreenUpdater")) {
        static const unsigned offs[3] = { 0x18, 0x20, 0x28 };
        for (int k = 0; k < 3; k++) {
            u64 f = f_search_updater_tree(f_r8(node + offs[k]), bm, be, depth + 1);
            if (f) return f;
        }
        return 0;
    }
    if (f_streq(cls, "CompositeUpdater")) {
        return f_search_updater_tree(f_r8(node + 0x10), bm, be, depth + 1);
    }
    /* List<IUpdater> */
    u64 items = f_r8(node + 0x10);
    int cnt = f_r32(node + 0x18);
    if (f_ok(items) && cnt > 0 && cnt <= 256) {
        int cap = f_r32(items + 0x18);
        if (cap >= cnt && cap <= 512) {
            for (int i = 0; i < cnt; i++) {
                u64 f = f_search_updater_tree(f_r8(items + 0x20 + (u64)i * 8), bm, be, depth + 1);
                if (f) return f;
            }
        }
    }
    return 0;
}

static u32 s_last_updater_scan_tick;

static void f_resolve_updaters(void) {
    if (f_is_valid_be_updater(s_battle_ent_updater, s_battle_model, s_battle_ent))
        return;

    if ((s_frame_counter - s_last_updater_scan_tick) < 30u && s_last_updater_scan_tick != 0)
        return;
    s_last_updater_scan_tick = s_frame_counter;

    s_battle_ent_updater = 0;
    s_battle_updater = 0;
    if (!f_ok(s_game_obj) || !f_ok(s_battle_model) || !f_ok(s_battle_ent)) return;

    static const unsigned proc_offs[3] = { 0x90, 0x98, 0x20 };
    for (int k = 0; k < 3; k++) {
        u64 proc = f_r8(s_game_obj + proc_offs[k]);
        if (f_ok(proc)) {
            u64 found = f_search_updater_tree(proc, s_battle_model, s_battle_ent, 0);
            if (found) { s_battle_ent_updater = found; return; }
        }
    }
}

typedef struct {
    char magic[8];
    u64 mod_up;
    u64 mod_ga;
    u64 gom;
    u64 heads[3];
    u64 first_nodes[3];
    u64 first_gos[3];
    u64 last_fail_va;
    u64 last_pml4e;
    u32 last_walk_stage;
    u32 rf;
    u32 steps[3];
    u32 names_ok[3];
    u32 match_ue;
    u32 match_br;
    u64 ue_go;
    u64 ue_comp;
    char samples[24][32];
} f_gom_diag_t;
static volatile f_gom_diag_t g_gom_diag = { "GOMDIAG" };


/* Walk the GameObjectManager list and record what it actually contains.
   Called from every failure path: without it a report cannot distinguish
   "object absent" from "search stopped early". */
static void f_gom_census(void)
{
        static const unsigned loff[3] = { 0x18, 0x08, 0x28 };
        int sidx = 0;
        for (int li = 0; li < 3; li++) {
            u64 hd = 0;
            if (!f_r8_ok(s_gom + loff[li], &hd) || !f_ok(hd)) continue;
            g_gom_diag.heads[li] = hd;
            u64 nd = 0;
            if (!f_link(hd, 0x08u, &nd) || !f_ok(nd)) continue;
            g_gom_diag.first_nodes[li] = nd;
            g_gom_diag.first_gos[li] = f_r8(nd + 0x10);
            u32 stp = 0, nok = 0, ue_hits = 0, br_hits = 0;
            u64 cur = nd;
            for (; stp < F_GOM_WALK_CAP && f_ok(cur) && cur != hd; stp++) {
                u64 go = 0;
                if (f_r8_ok(cur + 0x10, &go) && f_ok(go)) {
                    char nm[32];
                    if (f_go_name(go, nm, sizeof(nm))) {
                        nok++;
                        if (f_strstr(nm, "UnityEntry")) ue_hits++;
                        if (f_strstr(nm, "[Entry]")) br_hits++;
                        if (sidx < 24) {
                            for (int c = 0; c < 31; c++) { g_gom_diag.samples[sidx][c] = nm[c]; if (!nm[c]) break; }
                            g_gom_diag.samples[sidx][31] = 0;
                            sidx++;
                        }
                        if (li == 0) fdiag_note_name(go, nm);
                    }
                }
                u64 nxt = 0;
                if (!f_link(cur, 0x08u, &nxt)) { fdiag_note_truncated(li); break; }
                if (nxt == cur) break;
                cur = nxt;
            }
            g_gom_diag.steps[li] = stp;
            g_gom_diag.names_ok[li] = nok;
            g_gom_diag.match_ue = ue_hits;
            g_gom_diag.match_br = br_hits;
            fdiag_set_list(li, hd, stp, nok, ue_hits, br_hits);
        }
    }

static u64 f_resolve_chain(void) {
    /* Steady state: the component we resolved is still the same class, so the
       chain is unchanged. One read instead of a 19k-node walk. */
    if (s_ue_klass && s_world_ent && f_chain_alive()) {
        s_ue_klass_misses = 0;
        f_resolve_updaters();
        return s_world_ent;
    }
    if (s_resolve_fail > 0) { s_resolve_fail--; return 0; }
    if (!s_mod_up) s_mod_up = f_mod("unityplayer.dll");
    if (!s_mod_ga) s_mod_ga = f_mod("gameassembly.dll");
    g_gom_diag.mod_up = s_mod_up;
    g_gom_diag.mod_ga = s_mod_ga;
    fdiag_chain_begin();
    fdiag_set_chain_stage(g_ui.diag_chain_stage);
    if (!s_mod_up || !s_mod_ga) {
        fdiag_set_verdict(FDIAG_VERDICT_NO_MODULES);
        g_ui.diag_chain_stage = 0;
        f_strcpy(g_ui.diag_chain_status, "Waiting for UnityPlayer.dll / GameAssembly.dll");
        s_resolve_fail = 10;
        return 0;
    }

    s_gom = f_r8(s_mod_up + 0x2277BB8);
    g_gom_diag.gom = s_gom;
    fdiag_set_modules(s_mod_up, s_mod_ga, s_gom);
    f_meta_bind_klasses();
    if (!f_ok(s_gom)) {
        fdiag_set_verdict(FDIAG_VERDICT_NO_GOM);
        g_ui.diag_chain_stage = 1;
        f_strcpy(g_ui.diag_chain_status, "Modules OK | Waiting for GameObjectManager");
        s_resolve_fail = 10;
        return 0;
    }

    if (!f_ok(s_ue) || !f_is_klass_or_name(s_ue, RR_K_UNITY_ENTRY, "UnityEntry")) {
        s_ue = 0; s_ue_go = 0; s_world_ent = 0; s_battle_ent = 0; s_battle_model = 0;
        s_battle_updater = 0; s_battle_ent_updater = 0;
        s_local_id = 0; s_local_srv_model = 0; s_local_sim_model = 0;
        /* If we already learned the class pointer this session, identify by it:
           one read per component, no names, immune to unreadable name pages. */
        if (s_ue_klass) {
            u64 comp = 0;
            u64 go = f_find_go_by_klass(s_gom, s_ue_klass, &comp);
            if (go && comp) {
                s_ue_go = go;
                s_ue = comp;
                fdiag_set_flag(FDIAG_FLAG_UE_BY_KLASS);
            }
        }
        if (!s_ue_go) s_ue_go = f_find_go(s_gom, "UnityEntry");
        if (s_ue_go) fdiag_set_flag(FDIAG_FLAG_UE_BY_NAME);
        if (!s_ue_go) {
            s_ue_go = f_find_go(s_gom, "[Entry]");
            if (s_ue_go) fdiag_set_flag(FDIAG_FLAG_UE_BY_NAME);
        }
        /* Name lookup is the fragile part: it dies when the GameObject's name
           page is one of the unreadable ones. Resolve by IL2CPP class instead —
           the class pointer lives in the component, which is a different page. */
        if (!s_ue_go) {
            u64 comp = 0;
            s_ue_go = f_find_go_by_class(s_gom, "UnityEntry", &comp);
            if (s_ue_go) {
                s_ue = comp;
                g_gom_diag.ue_go = s_ue_go;
                g_gom_diag.ue_comp = s_ue;
                fdiag_set_flag(FDIAG_FLAG_UE_BY_CLASS);
                fdiag_set_resolved(s_ue_go, s_ue, s_cam);
            }
        }
        g_gom_diag.ue_go = s_ue_go;
        /* Census only when this pass is going to fail: the list can exceed 100k
           nodes, so walking it every pass would burn reads for no benefit. A
           component miss resets s_ue_go, so the next pass still reports. */
        if (!s_ue_go) f_gom_census();

        if (!s_ue_go) {
            g_gom_diag.last_fail_va = g_ui.rw_last_read_va;
            g_gom_diag.last_pml4e = engine_last_pml4e;
            g_gom_diag.last_walk_stage = (u32)engine_last_walk_stage;
            g_gom_diag.rf = g_ui.rw_read_fail;
            g_ui.diag_chain_stage = 2;
            /* Distinguish the two states that used to look identical: the object
               is genuinely absent from this scene, or its name page was one of
               the unreadable ones. A walk whose names fail >5% of the time is
               racing the list as Unity mutates it, and must be retried, not
               reported as "broken". */
            {
                u32 nodes = g_gom_diag.steps[0];
                u32 names = g_gom_diag.names_ok[0];
                int unstable = nodes > 32 && (u64)names * 100ull < (u64)nodes * 95ull;
                if (unstable) {
                    fdiag_set_verdict(FDIAG_VERDICT_LIST_UNSTABLE);
                    f_strcpy(g_ui.diag_chain_status,
                             "GOM list churning | Retrying UnityEntry search");
                } else {
                    fdiag_set_verdict(FDIAG_VERDICT_ENTRY_ABSENT);
                    f_strcpy(g_ui.diag_chain_status,
                             "GOM OK | UnityEntry not in this scene (menu/lobby)");
                }
            }
            s_resolve_fail = 8;
            return 0;
        }
        if (!s_ue && s_ue_klass) s_ue = f_comp_by_klass(s_ue_go, s_ue_klass, 96);
        if (!s_ue) s_ue = f_find_component(s_ue_go, "UnityEntry");
        /* The name search is a SUBSTRING match, so it can land on an unrelated
           object whose name merely contains "UnityEntry". If that object has no
           UnityEntry component, the name hit was a false positive: fall through
           to the class scan, which identifies the real owner regardless of name. */
        if (!s_ue) {
            u64 go2 = 0, comp2 = 0;
            go2 = f_find_go_by_class(s_gom, "UnityEntry", &comp2);
            if (go2 && comp2) {
                s_ue_go = go2;
                s_ue = comp2;
                fdiag_set_flag(FDIAG_FLAG_UE_BY_CLASS);
            }
        }
        /* Learn the class pointer the moment we resolve once. From here on the
           whole chain is identified by a single 8-byte comparison. */
        if (s_ue) {
            u64 k = 0;
            if (f_r8_ok(s_ue, &k) && f_ok(k & ~7ull)) {
                s_ue_klass = k & ~7ull;
                fdiag_set_ue_klass(s_ue_klass, s_mod_ga);
            }
        }
        g_gom_diag.ue_go = s_ue_go;
        g_gom_diag.ue_comp = s_ue;
        if (!s_ue) {
            if (s_ue_klass) s_ue_klass_misses++;
            /* Record why the component lookup failed: count/array fields and the
               classes actually present on the object. */
            fdiag_probe_reset(s_ue_go);
            {
                u64 arr = 0;
                int have_arr = f_r8_ok(s_ue_go + 0x20, &arr);
                u32 cnt = f_r4(s_ue_go + 0x30);
                fdiag_probe_add(0x30, (u64)cnt, have_arr ? "" : "ARR_READ_FAIL");
                fdiag_probe_add(0x20, arr, "");
                if (have_arr && f_ok(arr) && cnt > 0 && cnt <= 512) {
                    u32 lim = cnt < 8u ? cnt : 8u;
                    for (u32 ci = 0; ci < lim; ci++) {
                        u64 nc = 0;
                        char cb[48];
                        int have = 0;
                        if (f_r8_ok(arr + (u64)ci * 16ull + 0x08, &nc) && f_ok(nc)) {
                            u64 mono = f_r8(nc + 0x28) & ~7ull;
                            if (!f_ok(mono)) {
                                u64 p18 = f_r8(nc + 0x18) & ~7ull;
                                if (f_ok(p18)) mono = f_r8(p18);
                            }
                            if (f_ok(mono)) {
                                have = f_cls(mono, cb, sizeof(cb));
                                if (!have) {
                                    /* Where does the class name read die? */
                                    u64 kp = 0, np = 0;
                                    if (f_r8_ok(mono, &kp)) {
                                        kp &= ~7ull;
                                        if (f_ok(kp)) (void)f_r8_ok(kp + 0x10, &np);
                                    }
                                    fdiag_probe_add(0x100u + ci, mono, "");
                                    fdiag_probe_detail(0x100u + ci, kp, np);
                                    continue;
                                }
                            }
                        }
                        fdiag_probe_add(0x100u + ci, nc, have ? cb : "");
                    }
                }
            }
            f_gom_census();
            s_ue_go = 0;
            g_ui.diag_chain_stage = 2;
            f_strcpy(g_ui.diag_chain_status, "UnityEntry GO found | Waiting for component");
            s_resolve_fail = 8;
            return 0;
        }
    }

    u64 game = f_r8(s_ue + 0x28);
    if (!f_ok(game) || !f_is_klass_or_name(game, RR_K_GAME, "Game")) {
        s_ue = 0;
        g_ui.diag_chain_stage = 3;
        f_strcpy(g_ui.diag_chain_status, "UnityEntry OK | Waiting for Game instance");
        s_resolve_fail = 8;
        return 0;
    }
    s_game_obj = game;

    u64 gm = 0;
    u64 gm_unverified = 0;   /* right offset, class name unreadable */
    fdiag_probe_reset(game);
    /* Offsets are authoritative: GameAssembly metadata for class Game gives
       0xD0 TpmEkProbeRunner, 0xD8 BuiltInModel, 0xE0 GameModel,
       0xE8 PaymentsProcessor. Verify by class where possible, but a failed
       class-name read must not veto the field — it is the same silent-miss
       trap that lost UnityEntry. */
    static const unsigned gm_offs[4] = { 0xE0u, 0xD8u, 0xD0u, 0xE8u };
    for (int k = 0; k < 4; k++) {
        u64 cand = 0;
        if (!f_r8_ok(game + gm_offs[k], &cand) || !f_ok(cand)) continue;
        char cb[48];
        int have = f_cls(cand, cb, sizeof(cb));
        fdiag_probe_add(gm_offs[k], cand, have ? cb : "");
        if (!have) {
            /* Record where the class-name lookup died so the next run can tell a
               genuinely dead object from a page the walker could not translate. */
            u64 kp = 0, np = 0;
            if (f_r8_ok(cand, &kp)) {
                kp &= ~7ull;
                if (f_ok(kp)) (void)f_r8_ok(kp + 0x10, &np);
            }
            fdiag_probe_detail(gm_offs[k], kp, np);
        }
        if (f_is_klass_or_name(cand, RR_K_GAME_MODEL, "GameModel")) { gm = cand; break; }
        if (!have && gm_offs[k] == 0xE0u && !gm_unverified) gm_unverified = cand;
    }
    /* Structural confirmation for the unverified case: GameModel.BattleModel is
       a readable class. If that resolves, the pointer at 0xE0 really is the
       GameModel and only its own class-name page was unreadable. */
    if (!gm && gm_unverified) {
        u64 bm_c = 0;
        if (f_r8_ok(gm_unverified + 0x10, &bm_c) && f_ok(bm_c) &&
            f_is_klass_or_name(bm_c, RR_K_BATTLE_MODEL, "BattleModel")) {
            gm = gm_unverified;
            fdiag_set_flag(FDIAG_FLAG_GM_BY_STRUCTURE);
        }
    }
    if (!gm) {
        /* The fixed offsets are the fast path. When they miss (new build, or a
           field that moved), scan and record every class found so the operator
           sees the real layout instead of a bare "waiting for GameModel". */
        for (unsigned off = 0x10u; off <= 0x200u; off += 8u) {
            u64 cand = 0;
            if (!f_r8_ok(game + off, &cand) || !f_ok(cand)) continue;
            char cb[48];
            int have = f_cls(cand, cb, sizeof(cb));
            if (!have) continue;
            fdiag_probe_add(off, cand, cb);
            if (f_is_klass_or_name(cand, RR_K_GAME_MODEL, "GameModel")) { gm = cand; break; }
        }
    }
    if (!gm) {
        g_ui.diag_chain_stage = 4;
        f_strcpy(g_ui.diag_chain_status, "Game OK | Waiting for GameModel (+0xE0)");
        return 0;
    }
    s_game_model = gm;

    u64 bm = 0;
    if (!f_r8_ok(gm + 0x10, &bm) || !f_ok(bm)) {
        s_battle_model = 0;
        s_world_ent = 0;
        g_ui.diag_chain_stage = 5;
        f_strcpy(g_ui.diag_chain_status, "In Main Menu / Lobby (BattleModel not loaded)");
        return 0;
    }
    if (!f_is_klass_or_name(bm, RR_K_BATTLE_MODEL, "BattleModel")) {
        /* BattleModel is genuinely null in the menu; a non-null pointer whose
           class page is unreadable is still a live BattleModel. Confirm through
           its own BattleEntitiesModel / WorldEntitiesModel children. */
        u64 be_c = 0, we_c = 0;
        int structural = 0;
        if (f_r8_ok(bm + 0x90, &be_c) && f_ok(be_c) && f_is_klass_or_name(be_c, RR_K_BATTLE_ENTITIES_MODEL, "BattleEntitiesModel"))
            structural = 1;
        if (!structural && f_r8_ok(bm + 0x518, &we_c) && f_ok(we_c) &&
            f_is_klass_or_name(we_c, RR_K_WORLD_ENTITIES_MODEL, "WorldEntitiesModel"))
            structural = 1;
        if (!structural) {
            s_battle_model = 0;
            s_world_ent = 0;
            g_ui.diag_chain_stage = 5;
            f_strcpy(g_ui.diag_chain_status, "In Main Menu / Lobby (BattleModel not loaded)");
            return 0;
        }
        fdiag_set_flag(FDIAG_FLAG_BM_BY_STRUCTURE);
    }
    s_battle_model = bm;

    u64 be = f_r8(bm + 0x90);
    if (!f_ok(be) || !f_is_klass_or_name(be, RR_K_BATTLE_ENTITIES_MODEL, "BattleEntitiesModel")) be = 0;
    u64 we = be ? f_r8(be + 0x60) : 0;
    if (!f_ok(we) || !f_is_klass_or_name(we, RR_K_WORLD_ENTITIES_MODEL, "WorldEntitiesModel")) {
        we = f_r8(bm + 0x518);
        if (!f_ok(we) || !f_is_klass_or_name(we, RR_K_WORLD_ENTITIES_MODEL, "WorldEntitiesModel")) {
            g_ui.diag_chain_stage = 6;
            f_strcpy(g_ui.diag_chain_status, "BattleModel OK | Waiting for WorldEntitiesModel");
            return 0;
        }
    }
    s_battle_ent = be;
    s_world_ent = we;
    s_global_model = be ? f_r8(be + 0xB0) : 0;

    if (be) {
        u64 pe = f_r8(be + 0xD0);
        if (!f_ok(pe)) pe = f_r8(be + 0xE0);
        if (f_ok(pe) && f_is_klass_or_name(pe, RR_K_PLAYER_ENTITY_MODEL, "PlayerEntityModel")) {
            int id = f_r32(pe + 0x10);
            if (id > 0) s_local_id = id;
        }
    }
    f_resolve_updaters();
    g_ui.diag_chain_stage = 7;
    f_strcpy(g_ui.diag_chain_status, "In Match | WorldEntitiesModel Active");
    fdiag_set_verdict(FDIAG_VERDICT_OK);
    fdiag_set_resolved(g_gom_diag.ue_go, g_gom_diag.ue_comp, s_cam);
    s_resolve_fail = 0;
    return we;
}

/* ---------- Dictionary & Delegate Unwrap Helpers ---------- */
typedef struct {
    int hash;
    int pad0;
    u64 key;
    u64 val;
} f_dict_slot;

typedef void (*f_elem_fn)(u64 key, u64 value, void* ctx);
static void f_walk_dict(u64 dict, f_elem_fn fn, void* ctx, int cap) {
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > cap) return;
    u64 base = entries + 0x20;
    f_dict_slot chunk[64];
    for (int i = 0; i < count; i += 64) {
        int n = (count - i < 64) ? (count - i) : 64;
        if (!f_r(base + (u64)i * 24ull, chunk, (u64)n * 24ull))
            break;
        for (int j = 0; j < n; j++) {
            if (chunk[j].hash < 0 || !f_ok(chunk[j].val)) continue;
            fn((u64)(u32)chunk[j].key, chunk[j].val, ctx);
        }
    }
}

static u64 f_unwrap_display_class(u64 ptr, unsigned field_off) {
    if (!f_ok(ptr)) return 0;
    char cls[48];
    if (!f_cls(ptr, cls, sizeof(cls))) return 0;
    u64 target = ptr;
    if (f_strstr(cls, "Func")) {
        target = f_r8(ptr + 0x20);
        if (!f_ok(target) || !f_cls(target, cls, sizeof(cls))) return 0;
    }
    if (f_strstr(cls, "DisplayClass5_0")) {
        u64 en = f_r8(target + 0x10);
        int idx = f_r32(target + 0x18);
        char scls[48];
        if (f_ok(en) && idx >= 0 && f_cls(en, scls, sizeof(scls)) && f_strstr(scls, "Enum")) {
            u64 list = f_r8(en + 0x10);
            u64 arr  = f_ok(list) ? f_r8(list + 0x10) : 0;
            int cnt  = f_ok(list) ? f_r32(list + 0x18) : 0;
            if (f_ok(arr) && cnt > 0 && cnt <= 100000 && idx < cnt) {
                u64 elem = f_r8(arr + 0x20 + (u64)idx * 8);
                if (f_ok(elem)) return elem;
            }
        }
        return 0;
    }
    if (f_strstr(cls, "DisplayClass")) {
        u64 inner = f_r8(target + field_off);
        if (f_ok(inner)) return inner;
        if (field_off != 0x10) { inner = f_r8(target + 0x10); if (f_ok(inner)) return inner; }
        if (field_off != 0x18) { inner = f_r8(target + 0x18); if (f_ok(inner)) return inner; }
        return 0;
    }
    return target;
}

/* ---------- Vehicles Collection ---------- */
#define F_MAX_VEH 48
typedef struct {
    fvec3 pos;
    fvec3 pivot;
    fvec3 box_center;
    fvec3 right;
    fvec3 up;
    fvec3 forward;
    float hx, hy, hz;
    int   entity_id;
    int   kind; /* 1=Car, 2=Helicopter */
    int   occ_count;
    int   has_seat_data;
    int   occ_ids[8];
    char  name[32];
} f_vehicle;

static f_vehicle f_vehicles[F_MAX_VEH];
static int       f_vehicle_count;

static void f_read_vehicle_seats(u64 seats_model, f_vehicle* v) {
    v->occ_count = 0;
    v->has_seat_data = 0;
    for (int i = 0; i < 8; i++) v->occ_ids[i] = -1;
    if (!f_ok(seats_model)) return;
    u64 ref_map   = f_r8(seats_model + 0x10);
    u64 seat_list = f_ok(ref_map) ? f_r8(ref_map + 0x18) : 0;
    u64 items_arr = f_ok(seat_list) ? f_r8(seat_list + 0x10) : 0;
    int seat_cnt  = f_ok(seat_list) ? f_r32(seat_list + 0x18) : 0;
    if (!f_ok(items_arr) || seat_cnt <= 0 || seat_cnt > 16) return;
    v->has_seat_data = 1;
    for (int i = 0; i < seat_cnt; i++) {
        u64 sdata = f_r8(items_arr + 0x20 + (u64)i * 8);
        if (!f_ok(sdata)) continue;
        u64 occ_cell = f_r8(sdata + 0x20);
        if (!f_ok(occ_cell) || f_rb(occ_cell + 0x18) != 1) continue;
        u64 id_cell = f_r8(sdata + 0x28);
        int eid = f_ok(id_cell) ? f_r32(id_cell + 0x18) : -1;
        if (eid >= 0) {
            if (v->occ_count < 8) v->occ_ids[v->occ_count] = eid;
            v->occ_count++;
        }
    }
}

static void f_collect_vehicles(void) {
    f_vehicle_count = 0;
    if (!f_ok(s_world_ent)) return;
    static const struct { unsigned dict_off; unsigned pos_off; unsigned seats_off; unsigned name_off; int kind; const char* def_name; } specs[2] = {
        { 0x60, 0xC0, 0xE0, 0x78, 1, "Car" },
        { 0x68, 0x70, 0x90, 0x48, 2, "Helicopter" }
    };
    for (int vs = 0; vs < 2; vs++) {
        u64 dict = f_r8(s_world_ent + specs[vs].dict_off);
        if (!f_ok(dict)) continue;
        u64 entries = f_r8(dict + 0x18);
        int count   = f_r32(dict + 0x20);
        if (!f_ok(entries) || count <= 0 || count > 256) continue;
        u64 base = entries + 0x20;
        for (int i = 0; i < count && f_vehicle_count < F_MAX_VEH; i++) {
            u64 elem = base + (u64)i * 24;
            if (f_r32(elem) < 0) continue;
            int eid = f_r32(elem + 0x08);
            u64 vm  = f_r8(elem + 0x10);
            if (!f_ok(vm)) continue;

            f_vehicle v;
            mem_set(&v, 0, sizeof(v));
            v.entity_id = eid;
            v.kind      = specs[vs].kind;
            v.right     = (fvec3){ 1.0f, 0.0f, 0.0f };
            v.up        = (fvec3){ 0.0f, 1.0f, 0.0f };
            v.forward   = (fvec3){ 0.0f, 0.0f, 1.0f };
            v.hx        = (v.kind == 2) ? 2.10f : 1.05f;
            v.hy        = (v.kind == 2) ? 1.05f : 0.72f;
            v.hz        = (v.kind == 2) ? 4.10f : 2.28f;

            u64 pos_obj = f_r8(vm + specs[vs].pos_off);
            int has_pos = 0;
            if (f_ok(pos_obj)) {
                fvec3 com = {0,0,0}, piv = {0,0,0};
                if (f_rv3(pos_obj + 0x38, &com) && f_vec_ok(com)) {
                    v.pos = com;
                    has_pos = 1;
                }
                if (f_rv3(pos_obj + 0x54, &piv) && f_vec_ok(piv)) {
                    v.pivot = piv;
                    if (!has_pos) { v.pos = piv; has_pos = 1; }
                }
                if (!has_pos && f_rv3(pos_obj + 0x10, &v.pos) && f_vec_ok(v.pos))
                    has_pos = 1;

                fquat4 q = {0,0,0,1};
                if (f_r(pos_obj + 0x44, &q, 16) || f_r(pos_obj + 0x60, &q, 16)) {
                    float nsq = q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w;
                    if (f_isfinite(nsq) && nsq > 0.75f && nsq < 1.25f) {
                        float xx = q.x*q.x, yy = q.y*q.y, zz = q.z*q.z;
                        float xy = q.x*q.y, xz = q.x*q.z, yz = q.y*q.z;
                        float wx = q.w*q.x, wy = q.w*q.y, wz = q.w*q.z;
                        v.right   = (fvec3){ 1.0f - 2.0f*(yy+zz), 2.0f*(xy+wz),        2.0f*(xz-wy) };
                        v.up      = (fvec3){ 2.0f*(xy-wz),        1.0f - 2.0f*(xx+zz), 2.0f*(yz+wx) };
                        v.forward = (fvec3){ 2.0f*(xz+wy),        2.0f*(yz-wx),        1.0f - 2.0f*(xx+yy) };
                    }
                }
            }
            if (!has_pos) {
                pos_obj = f_r8(vm + 0x20);
                if (f_ok(pos_obj) && f_rv3(pos_obj + 0x10, &v.pos) && f_vec_ok(v.pos))
                    has_pos = 1;
            }
            if (!has_pos) continue;
            v.box_center = v.pos;

            u64 nh = f_r8(vm + specs[vs].name_off);
            u64 ns = f_ok(nh) ? f_r8(nh + 0x10) : 0;
            if (!f_read_il2cpp_str(ns, v.name, sizeof(v.name)))
                f_strcpy(v.name, specs[vs].def_name);

            if (v.kind == 1) {
                if (f_strstr(v.name, "Van") || f_strstr(v.name, "Titan")) {
                    v.hx = 1.14f; v.hy = 0.96f; v.hz = 2.60f;
                } else if (f_strstr(v.name, "Wild") || f_strstr(v.name, "Outrider")) {
                    v.hx = 1.10f; v.hy = 0.84f; v.hz = 2.50f;
                } else if (f_strstr(v.name, "RoyalJ")) {
                    v.hx = 1.08f; v.hy = 0.80f; v.hz = 2.38f;
                } else if (f_strstr(v.name, "Buletti") || f_strstr(v.name, "Romanov") ||
                           f_strstr(v.name, "Spark")   || f_strstr(v.name, "Tensa") ||
                           f_strstr(v.name, "Fukurou")) {
                    v.hx = 1.05f; v.hy = 0.63f; v.hz = 2.25f;
                } else {
                    v.hx = 1.03f; v.hy = 0.72f; v.hz = 2.32f;
                }
            }
            if (f_vec_ok(v.pivot) && v.pivot.y < v.pos.y - 0.15f) {
                float lift = v.hy + 0.05f;
                v.box_center.x = v.pivot.x + v.up.x * lift;
                v.box_center.y = v.pivot.y + v.up.y * lift;
                v.box_center.z = v.pivot.z + v.up.z * lift;
                v.pos = v.box_center;
            } else {
                float shift = (v.kind == 2) ? 0.10f : -0.06f;
                v.box_center.x = v.pos.x + v.up.x * shift;
                v.box_center.y = v.pos.y + v.up.y * shift;
                v.box_center.z = v.pos.z + v.up.z * shift;
            }

            u64 sm = f_r8(vm + specs[vs].seats_off);
            if (f_ok(sm)) f_read_vehicle_seats(sm, &v);

            f_vehicles[f_vehicle_count++] = v;
        }
    }
}

/* ---------- Players & Bots Snapshot ---------- */
#define F_MAX_ACT 64
#define F_ROLE_UNKNOWN  0
#define F_ROLE_COP      1
#define F_ROLE_ROBBER   2
#define F_ROLE_CITIZEN  3
#define F_ROLE_PRISONER 4
#define F_ROLE_SETTLER  5
#define F_ROLE_CLAN     6
#define F_ROLE_HUBBER   7

typedef struct {
    u64   srv_addr;
    u64   sim_addr;
    u64   slot_desc;
    int   entity_id;
    long long public_id;
    fvec3 pos;
    fvec3 head;
    fvec3 look_dir;
    float yaw;
    int   hp, maxhp;
    int   has_hp;
    int   has_armor;
    int   is_local;
    int   is_bot;
    int   is_dead;
    int   is_knocked;
    int   is_crouching;
    int   is_in_vehicle;
    int   vehicle_id;
    int   hide_state;
    int   is_clan_mate;
    int   is_police_coworker;
    int   is_friend;
    int   role;
    char  nickname[48];
    char  clan_name[32];
    char  role_name[24];
    char  weapon_name[32];
    int   weapon_rarity;
    char  vehicle_name[32];
    fvec3 spine[16];
    int   spine_count;
    fvec3 bones[17]; /* 0=Pelvis,1=Spine,2=Chest,3=Neck,4=Head,5..7=LArm,8..10=RArm,11..13=LLeg,14..16=RLeg */
    int   has_bones;
    int   valid;
} f_actor;

static f_actor f_actors[F_MAX_ACT];
static int     f_actor_count;
static int     f_local_actor_idx = -1;

static int f_classify_role(const char* rstr) {
    if (!rstr || !rstr[0]) return F_ROLE_UNKNOWN;
    if (f_strstr_i(rstr, "cop") || f_strstr_i(rstr, "police") || f_strstr_i(rstr, "officer") ||
        f_strstr_i(rstr, "swat") || f_strstr_i(rstr, "sheriff") || f_strstr_i(rstr, "guard") ||
        f_strstr_i(rstr, "vigilant"))
        return F_ROLE_COP;
    if (f_strstr_i(rstr, "robber") || f_strstr_i(rstr, "bandit") || f_strstr_i(rstr, "criminal") ||
        f_strstr_i(rstr, "thief"))
        return F_ROLE_ROBBER;
    if (f_strstr_i(rstr, "clanbattle")) return F_ROLE_CLAN;
    if (f_strstr_i(rstr, "prisoner"))   return F_ROLE_PRISONER;
    if (f_strstr_i(rstr, "citizen"))    return F_ROLE_CITIZEN;
    if (f_strstr_i(rstr, "settler"))    return F_ROLE_SETTLER;
    if (f_strstr_i(rstr, "hubber"))     return F_ROLE_HUBBER;
    return F_ROLE_UNKNOWN;
}

static void f_clean_weapon_label(const char* raw, char* out, int cap) {
    if (!out || cap <= 0) return;
    out[0] = 0;
    if (!raw || !raw[0]) return;
    static const char* const prefs[10] = {
        "Weapon_", "weapon_", "Item_", "item_", "Wpn_", "wpn_", "Gun_", "gun_", "Equip_", "equip_"
    };
    const char* s = raw;
    for (int p = 0; p < 10; p++) {
        const char* pre = prefs[p];
        int k = 0;
        while (pre[k] && s[k] == pre[k]) k++;
        if (!pre[k] && s[k]) { s += k; break; }
    }
    int o = 0;
    for (int i = 0; s[i] && o < cap - 1; i++) {
        if (s[i] == '_') {
            if (f_strstr_i(&s[i], "_Weapon") || f_strstr_i(&s[i], "_Item") ||
                f_strstr_i(&s[i], "_Desc")   || f_strstr_i(&s[i], "_Default") ||
                f_strstr_i(&s[i], "_Prefab"))
                break;
            if (o > 0 && out[o - 1] != ' ') out[o++] = ' ';
            continue;
        }
        char c = s[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        out[o++] = c;
    }
    while (o > 0 && out[o - 1] == ' ') o--;
    out[o] = 0;
}

/* Nickname & Clan resolution from CharacterSlotsModel */
typedef struct {
    u64  bm;
    int  eid;
    u32  stamp;
    long long pub_id;
    u64  slot_desc;
    char nick[48];
    char clan[32];
} f_nick_cache;
static f_nick_cache s_ncache[64];

static int f_scan_slot_dict(u64 dict, int eid, char* out_nick, char* out_clan, long long* out_pub, u64* out_slot) {
    if (!f_ok(dict)) return 0;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 512) return 0;
    u64 base = entries + 0x20;
    for (int i = 0; i < count; i++) {
        u64 elem = base + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 sval = f_r8(elem + 0x10);
        if (!f_ok(sval)) continue;
        u64 sdata = f_r8(sval + 0x10);
        if (!f_ok(sdata)) sdata = sval;

        u64 id_cell = f_r8(sdata + 0x20);
        int seid = f_ok(id_cell) ? f_r32(id_cell + 0x18) : -1;
        if (seid != eid) continue;

        /* BattleCharacterSlotModel.<Description>k__BackingField (+0x18) */
        if (sdata != sval && out_slot) {
            u64 sdesc = f_r8(sval + 0x18);
            if (f_ok(sdesc)) *out_slot = sdesc;
        }

        u64 pub_cell = f_r8(sdata + 0x28);
        if (f_ok(pub_cell) && out_pub) *out_pub = f_r64s(pub_cell + 0x18);

        /* BattleCharacterSlotModel.<Nickname>k__BackingField (+0x20, System.String) */
        if (sdata != sval) {
            u64 nstr = f_r8(sval + 0x20);
            if (f_ok(nstr)) f_read_il2cpp_str(nstr, out_nick, 48);
        }

        /* BattleCharacterSlotData.<ClanTag>k__BackingField (+0x30 -> IPrimitiveData<string>) */
        u64 ccell = f_r8(sdata + 0x30);
        if (f_ok(ccell)) {
            u64 cstr = f_r8(ccell + 0x18);
            if (!f_ok(cstr)) cstr = f_r8(ccell + 0x10);
            if (f_ok(cstr)) f_read_il2cpp_str(cstr, out_clan, 32);
        }
        if (out_nick[0]) return 1;
    }
    return 0;
}

static void f_resolve_nick_clan(int eid, char* out_nick, char* out_clan, long long* out_pub, u64* out_slot) {
    out_nick[0] = 0;
    out_clan[0] = 0;
    if (out_pub)  *out_pub  = 0;
    if (out_slot) *out_slot = 0;
    if (eid <= 0) return;

    u32 slot = ((u32)eid ^ ((u32)eid >> 6)) & 63u;
    f_nick_cache* ce = &s_ncache[slot];
    if (ce->bm == s_battle_model && ce->eid == eid && ce->nick[0] &&
        (s_frame_counter - ce->stamp) < 30u) {
        f_strcpy(out_nick, ce->nick);
        f_strcpy(out_clan, ce->clan);
        if (out_pub)  *out_pub  = ce->pub_id;
        if (out_slot) *out_slot = ce->slot_desc;
        return;
    }

    long long pub = 0;
    u64 sdesc = 0;
    int found = 0;
    u64 sm = s_battle_ent ? f_r8(s_battle_ent + 0x80) : 0;
    if (f_ok(sm)) {
        found = f_scan_slot_dict(f_r8(sm + 0x18), eid, out_nick, out_clan, &pub, &sdesc) ||
                f_scan_slot_dict(f_r8(sm + 0x10), eid, out_nick, out_clan, &pub, &sdesc);
    }
    if (!found && f_ok(s_battle_model)) {
        sm = f_r8(s_battle_model + 0x248);
        if (f_ok(sm))
            found = f_scan_slot_dict(f_r8(sm + 0x18), eid, out_nick, out_clan, &pub, &sdesc) ||
                    f_scan_slot_dict(f_r8(sm + 0x10), eid, out_nick, out_clan, &pub, &sdesc);
    }
    if (!found && f_ok(s_battle_model)) {
        sm = f_r8(s_battle_model + 0x4D0);
        if (f_ok(sm))
            found = f_scan_slot_dict(f_r8(sm + 0x10), eid, out_nick, out_clan, &pub, &sdesc) ||
                    f_scan_slot_dict(f_r8(sm + 0x18), eid, out_nick, out_clan, &pub, &sdesc);
    }
    if (!found && f_ok(s_battle_model)) {
        u64 pa = f_r8(s_battle_model + 0x448);
        sm = f_ok(pa) ? f_r8(pa + 0x28) : 0;
        if (f_ok(sm))
            found = f_scan_slot_dict(f_r8(sm + 0x18), eid, out_nick, out_clan, &pub, &sdesc) ||
                    f_scan_slot_dict(f_r8(sm + 0x10), eid, out_nick, out_clan, &pub, &sdesc);
    }
    if (found && out_nick[0]) {
        ce->bm        = s_battle_model;
        ce->eid       = eid;
        ce->stamp     = s_frame_counter;
        ce->pub_id    = pub;
        ce->slot_desc = sdesc;
        f_strcpy(ce->nick, out_nick);
        f_strcpy(ce->clan, out_clan);
        if (out_pub)  *out_pub  = pub;
        if (out_slot) *out_slot = sdesc;
    }
}

/* Unity TransformHierarchy world-space joint reader + SkeletonModel (+0x138) spine chain */
typedef struct {
    float p[4];
    float q[4];
    float s[4];
} f_node_trs;

static int f_eval_hierarchy_node(u64 mat, u64 par, int cap, int idx, fvec3* out_pt);

static int f_eval_transform_world(u64 tr_comp, fvec3* out_pt) {
    if (!f_ok(tr_comp)) return 0;
    u64 nat = f_r8(tr_comp + 0x10);
    if (!f_ok(nat)) return 0;
    u64 h   = f_r8(nat + 0x28);
    int idx = f_r32(nat + 0x30);
    if (!f_ok(h) || idx < 0 || idx >= 2048) return 0;

    int cap = f_r32(h + 0x10);
    u64 mat = f_r8(h + 0x18);
    u64 par = f_r8(h + 0x20);
    return f_eval_hierarchy_node(mat, par, cap, idx, out_pt);
}

static int f_eval_hierarchy_node(u64 mat, u64 par, int cap, int idx, fvec3* out_pt) {
    if (!f_ok(mat) || !f_ok(par) || cap <= 0 || cap > 4096 || idx < 0 || idx >= cap)
        return 0;
    f_node_trs chain[32];
    int count = 0;
    int cur = idx;
    while (cur >= 0 && cur < cap && count < 32) {
        if (!f_r(mat + (u64)cur * sizeof(f_node_trs), &chain[count], sizeof(f_node_trs)))
            return 0;
        cur = f_r32(par + (u64)cur * 4ull);
        count++;
    }
    if (cur != -1 || count == 0) return 0;

    fvec3 v = { chain[0].p[0], chain[0].p[1], chain[0].p[2] };
    for (int i = 1; i < count; i++) {
        const f_node_trs* m = &chain[i];
        float x = v.x * m->s[0], y = v.y * m->s[1], z = v.z * m->s[2];
        float qx = m->q[0], qy = m->q[1], qz = m->q[2], qw = m->q[3];
        float tx = 2.0f * (qy * z - qz * y);
        float ty = 2.0f * (qz * x - qx * z);
        float tz = 2.0f * (qx * y - qy * x);
        v.x = m->p[0] + x + qw * tx + (qy * tz - qz * ty);
        v.y = m->p[1] + y + qw * ty + (qz * tx - qx * tz);
        v.z = m->p[2] + z + qw * tz + (qx * ty - qy * tx);
    }
    if (!f_vec_ok(v)) return 0;
    *out_pt = v;
    return 1;
}

typedef struct {
    int eid;
    u64 h;
    u64 spine0_nat;
    int bone_idx[17];
    int ready;
} f_rig_cache_entry;

static f_rig_cache_entry s_rig_cache[64];
static int               s_rig_parents[2048];
static u64               s_rig_slots[2048];

static const char* const s_rig_joint_names[17] = {
    "M_spine_1_jnt", "M_spine_2_jnt", "M_spine_3_jnt", "M_neck_jnt", "M_head_1_jnt",
    "L_arm_1_jnt",   "L_arm_2_jnt",   "L_arm_3_jnt",
    "R_arm_1_jnt",   "R_arm_2_jnt",   "R_arm_3_jnt",
    "L_leg_1_jnt",   "L_leg_2_jnt",   "L_leg_3_jnt",
    "R_leg_1_jnt",   "R_leg_2_jnt",   "R_leg_3_jnt"
};

static int f_rig_is_descendant(const int* parents, int count, int idx, int ancestor) {
    int cur = idx;
    for (int d = 0; d < 128 && cur >= 0 && cur < count; d++) {
        if (cur == ancestor) return 1;
        cur = parents[cur];
    }
    return 0;
}

static int f_resolve_live_17_bones(int eid, u64 trs[5], fvec3 out_bones[17], fvec3 actor_pos) {
    u64 nat0 = f_r8(trs[0] + 0x10);
    if (!f_ok(nat0)) return 0;
    u64 h = f_r8(nat0 + 0x28);
    int spine0_idx = f_r32(nat0 + 0x30);
    if (!f_ok(h) || spine0_idx < 0) return 0;

    int cap = f_r32(h + 0x10);
    u64 mat = f_r8(h + 0x18);
    u64 par = f_r8(h + 0x20);
    u64 ptr = f_r8(h + 0x30);
    if (cap < 5 || cap > 2048 || !f_ok(mat) || !f_ok(par) || !f_ok(ptr) || spine0_idx >= cap)
        return 0;

    int slot = ((unsigned)eid) & 63u;
    f_rig_cache_entry* rc = &s_rig_cache[slot];
    if (!rc->ready || rc->eid != eid || rc->h != h || rc->spine0_nat != nat0) {
        if (!f_r(par, s_rig_parents, (u64)cap * 4ull) ||
            !f_r(ptr, s_rig_slots,   (u64)cap * 8ull))
            return 0;

        for (int b = 0; b < 17; b++) rc->bone_idx[b] = -1;
        /* Seed the 5 spine joints directly from trs[0..4] */
        for (int k = 0; k < 5; k++) {
            u64 nk = f_r8(trs[k] + 0x10);
            if (f_ok(nk) && f_r8(nk + 0x28) == h) {
                int ik = f_r32(nk + 0x30);
                if (ik >= 0 && ik < cap) rc->bone_idx[k] = ik;
            }
        }
        /* Walk up to character root so both upper-body and leg chains are included */
        int root_idx = spine0_idx;
        for (int d = 0; d < 128; d++) {
            int p = s_rig_parents[root_idx];
            if (p < 0 || p >= cap || p == root_idx) break;
            root_idx = p;
        }
        /* Scan descendants of root_idx for the 12 limb joints */
        int found_limbs = 0;
        for (int i = 0; i < cap && found_limbs < 12; i++) {
            if (!f_rig_is_descendant(s_rig_parents, cap, i, root_idx)) continue;
            u64 tnat = s_rig_slots[i];
            if (!f_ok(tnat)) continue;
            u64 go = f_r8(tnat + 0x20);
            if (!f_ok(go)) continue;
            char nm[32];
            if (!f_read_ascii(f_r8(go + 0x50), nm, sizeof(nm))) continue;
            for (int b = 5; b < 17; b++) {
                if (rc->bone_idx[b] < 0 && f_streq(nm, s_rig_joint_names[b])) {
                    rc->bone_idx[b] = i;
                    found_limbs++;
                    break;
                }
            }
        }
        rc->eid        = eid;
        rc->h          = h;
        rc->spine0_nat = nat0;
        rc->ready      = (found_limbs >= 10) ? 1 : 0;
        if (!rc->ready) return 0;
    }

    for (int b = 0; b < 17; b++) {
        if (rc->bone_idx[b] < 0) return 0;
        if (!f_eval_hierarchy_node(mat, par, cap, rc->bone_idx[b], &out_bones[b])) {
            rc->ready = 0;
            return 0;
        }
        float dx = out_bones[b].x - actor_pos.x;
        float dy = out_bones[b].y - actor_pos.y;
        float dz = out_bones[b].z - actor_pos.z;
        if (dx*dx + dy*dy + dz*dz > 25.0f) {
            rc->ready = 0;
            return 0;
        }
    }
    return 1;
}

typedef struct {
    int eid;
    u64 view_ptr;
} f_char_view_entry;
static f_char_view_entry s_char_views[96];
static int               s_char_view_count;

static void f_build_char_view_table(void) {
    s_char_view_count = 0;
    if (!f_ok(s_battle_ent_updater)) return;
    u64 dict = f_r8(s_battle_ent_updater + 0x110);
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 512) return;
    u64 base = entries + 0x20;
    for (int i = 0; i < count && s_char_view_count < 96; i++) {
        u64 elem = base + (u64)i * 24ull;
        if (f_r32(elem) < 0) continue;
        int key = f_r32(elem + 0x08);
        u64 vp  = f_r8(elem + 0x10);
        if (key > 0 && f_ok(vp)) {
            s_char_views[s_char_view_count].eid      = key;
            s_char_views[s_char_view_count].view_ptr = vp;
            s_char_view_count++;
        }
    }
}

static u64 f_find_char_view(int eid) {
    if (eid <= 0) return 0;
    for (int i = 0; i < s_char_view_count; i++) {
        if (s_char_views[i].eid == eid)
            return s_char_views[i].view_ptr;
    }
    return 0;
}

static void f_build_actor_bones(u64 char_model, f_actor* a) {
    a->spine_count = 0;
    a->has_bones   = 0;

    /* Tier 1: Live Unity TransformHierarchy 5-joint spine from BattleCharacterEntityView */
    u64 cview = f_find_char_view(a->entity_id);
    if (f_ok(cview)) {
        static const unsigned anim_offs[2] = { 0x28, 0x20 };
        for (int ai = 0; ai < 2 && a->spine_count == 0; ai++) {
            u64 anim = f_r8(cview + anim_offs[ai]);
            if (!f_ok(anim)) continue;
            u64 head_obj  = f_r8(anim + 0x28);
            u64 torso_obj = f_r8(anim + 0x30);
            if (!f_ok(head_obj) || !f_ok(torso_obj)) {
                head_obj  = f_r8(anim + 0x20);
                torso_obj = f_r8(anim + 0x28);
            }
            if (!f_ok(head_obj) || !f_ok(torso_obj)) continue;

            u64 trs[5];
            trs[0] = f_r8(torso_obj + 0x20); /* M_spine_1_jnt (pelvis) */
            trs[1] = f_r8(torso_obj + 0x28); /* M_spine_2_jnt */
            trs[2] = f_r8(torso_obj + 0x30); /* M_spine_3_jnt (chest) */
            trs[3] = f_r8(head_obj  + 0x20); /* M_neck_jnt */
            trs[4] = f_r8(head_obj  + 0x28); /* M_head_1_jnt */

            fvec3 live17[17];
            if (f_resolve_live_17_bones(a->entity_id, trs, live17, a->pos)) {
                for (int k = 0; k < 5; k++) a->spine[k] = live17[k];
                for (int b = 0; b < 17; b++) a->bones[b] = live17[b];
                a->spine_count = 5;
                a->head = (fvec3){ live17[4].x, live17[4].y + 0.10f, live17[4].z };
                a->has_bones = 1;
                return;
            }

            fvec3 pts[5];
            int all_ok = 1;
            for (int k = 0; k < 5; k++) {
                if (!f_eval_transform_world(trs[k], &pts[k])) { all_ok = 0; break; }
                float dx = pts[k].x - a->pos.x, dy = pts[k].y - a->pos.y, dz = pts[k].z - a->pos.z;
                if (dx*dx + dy*dy + dz*dz > 25.0f) { all_ok = 0; break; }
            }
            if (all_ok) {
                for (int k = 0; k < 5; k++) a->spine[k] = pts[k];
                a->spine_count = 5;
                a->head = (fvec3){ pts[4].x, pts[4].y + 0.10f, pts[4].z };
            }
        }
    }

    /* Tier 2: SkeletonModel (+0x138) quaternion chain */
    u64 skel_model = (a->spine_count == 0) ? f_r8(char_model + 0x138) : 0;
    if (f_ok(skel_model)) {
        u64 skel_desc = f_r8(skel_model + 0x10);
        u64 float_arr = f_r8(skel_model + 0x18);
        if (f_ok(skel_desc) && f_ok(float_arr)) {
            int num_nodes = f_r32(skel_desc + 0x10);
            int stride    = f_r32(skel_desc + 0x14);
            int quat_off  = f_r32(skel_desc + 0x18);
            int len_off   = f_r32(skel_desc + 0x20);
            if (num_nodes >= 2 && num_nodes <= 16 && stride >= 9 && stride <= 16 &&
                quat_off >= 0 && quat_off + 3 < stride && len_off >= 0 && len_off < stride) {
                float buf[256];
                int total = num_nodes * stride;
                if (total <= 256 && f_r(float_arr + 0x20, buf, (u64)total * 4)) {
                    float sy = rr_sinf(a->yaw), cy = rr_cosf(a->yaw);
                    float qx = 0.0f, qy = 0.0f, qz = 0.0f, qw = 1.0f;
                    float lx = 0.0f, ly = 0.0f, lz = 0.0f;
                    int ok = 1;
                    for (int i = 0; i < num_nodes; i++) {
                        int base = i * stride;
                        float dqx = buf[base + quat_off + 0];
                        float dqy = buf[base + quat_off + 1];
                        float dqz = buf[base + quat_off + 2];
                        float dqw = buf[base + quat_off + 3];
                        float slen = buf[base + len_off];
                        float nsq = dqx*dqx + dqy*dqy + dqz*dqz + dqw*dqw;
                        if (!f_isfinite(nsq) || nsq < 0.25f || nsq > 2.25f ||
                            !f_isfinite(slen) || slen < 0.0f || slen > 2.5f) {
                            ok = 0; break;
                        }
                        float nqx = qw*dqx + qx*dqw + qy*dqz - qz*dqy;
                        float nqy = qw*dqy - qx*dqz + qy*dqw + qz*dqx;
                        float nqz = qw*dqz + qx*dqy - qy*dqx + qz*dqw;
                        float nqw = qw*dqw - qx*dqx - qy*dqy - qz*dqz;
                        qx = nqx; qy = nqy; qz = nqz; qw = nqw;
                        if (i > 0) {
                            lx += 2.0f * (qx*qz + qw*qy) * slen;
                            ly += 2.0f * (qy*qz - qw*qx) * slen;
                            lz += (1.0f - 2.0f * (qx*qx + qy*qy)) * slen;
                        }
                        a->spine[i].x = a->pos.x + lx * cy + lz * sy;
                        a->spine[i].y = a->pos.y + ly;
                        a->spine[i].z = a->pos.z - lx * sy + lz * cy;
                    }
                    if (ok) {
                        a->spine_count = num_nodes;
                        a->head.x = a->spine[num_nodes - 1].x;
                        a->head.y = a->spine[num_nodes - 1].y + 0.12f;
                        a->head.z = a->spine[num_nodes - 1].z;
                    }
                }
            }
        }
    }

    /* Populate 17-bone array from spine + yaw-oriented limbs */
    float total_h = a->is_knocked ? 0.90f : (a->is_crouching ? 1.25f : 1.75f);
    float sy = rr_sinf(a->yaw), cy = rr_cosf(a->yaw);
    #define MAKE_J(rx, uf, fz) ((fvec3){ \
        a->pos.x + (rx) * cy + (fz) * sy, \
        a->pos.y + total_h * (uf), \
        a->pos.z - (rx) * sy + (fz) * cy })

    if (a->spine_count >= 2) {
        a->bones[0] = a->spine[0];
        a->bones[1] = a->spine[a->spine_count / 3];
        a->bones[2] = a->spine[a->spine_count / 2];
        a->bones[3] = a->spine[(a->spine_count >= 3) ? (a->spine_count - 2) : (a->spine_count - 1)];
        a->bones[4] = a->spine[a->spine_count - 1];
    } else {
        a->bones[0] = MAKE_J(0.0f, 0.50f, 0.0f);
        a->bones[1] = MAKE_J(0.0f, 0.61f, 0.0f);
        a->bones[2] = MAKE_J(0.0f, 0.72f, 0.0f);
        a->bones[3] = MAKE_J(0.0f, 0.82f, 0.0f);
        a->bones[4] = MAKE_J(0.0f, 0.93f, 0.02f);
    }
    fvec3 neck = a->bones[3];
    fvec3 pelv = a->bones[0];
    a->bones[5]  = (fvec3){ neck.x - 0.20f*cy, neck.y - 0.03f, neck.z + 0.20f*sy };
    a->bones[6]  = (fvec3){ neck.x - 0.27f*cy + 0.05f*sy, neck.y - 0.24f, neck.z + 0.27f*sy + 0.05f*cy };
    a->bones[7]  = (fvec3){ neck.x - 0.22f*cy + 0.14f*sy, neck.y - 0.42f, neck.z + 0.22f*sy + 0.14f*cy };
    a->bones[8]  = (fvec3){ neck.x + 0.20f*cy, neck.y - 0.03f, neck.z - 0.20f*sy };
    a->bones[9]  = (fvec3){ neck.x + 0.27f*cy + 0.05f*sy, neck.y - 0.24f, neck.z - 0.27f*sy + 0.05f*cy };
    a->bones[10] = (fvec3){ neck.x + 0.22f*cy + 0.14f*sy, neck.y - 0.42f, neck.z - 0.22f*sy + 0.14f*cy };
    a->bones[11] = (fvec3){ pelv.x - 0.12f*cy, pelv.y - 0.02f, pelv.z + 0.12f*sy };
    a->bones[12] = MAKE_J(-0.13f, 0.26f, a->is_crouching ? 0.12f : 0.03f);
    a->bones[13] = MAKE_J(-0.13f, 0.02f, 0.00f);
    a->bones[14] = (fvec3){ pelv.x + 0.12f*cy, pelv.y - 0.02f, pelv.z - 0.12f*sy };
    a->bones[15] = MAKE_J( 0.13f, 0.26f, a->is_crouching ? 0.12f : 0.03f);
    a->bones[16] = MAKE_J( 0.13f, 0.02f, 0.00f);
    a->has_bones = 1;
    #undef MAKE_J
}

typedef struct {
    int eid;
    u64 srv;
    u64 sim;
    int is_bot;
    int is_local;
} f_raw_char;
static f_raw_char s_raw_chars[96];
static int        s_raw_char_count;

static void f_merge_raw_char(int eid, u64 srv, u64 sim, int is_bot, int is_local) {
    if (!f_ok(srv) && !f_ok(sim)) return;
    int rid = eid;
    if (rid <= 0 && f_ok(srv)) rid = f_r32(srv + 0x38);
    if (rid <= 0 && f_ok(sim)) rid = f_r32(sim + 0x38);

    for (int i = 0; i < s_raw_char_count; i++) {
        int same_id  = (rid > 0 && s_raw_chars[i].eid == rid);
        int same_srv = (f_ok(srv) && (s_raw_chars[i].srv == srv || s_raw_chars[i].sim == srv));
        int same_sim = (f_ok(sim) && (s_raw_chars[i].sim == sim || s_raw_chars[i].srv == sim));
        if (same_id || same_srv || same_sim) {
            if (rid > 0 && s_raw_chars[i].eid <= 0) s_raw_chars[i].eid = rid;
            if (f_ok(srv) && !f_ok(s_raw_chars[i].srv)) s_raw_chars[i].srv = srv;
            if (f_ok(sim) && !f_ok(s_raw_chars[i].sim)) s_raw_chars[i].sim = sim;
            if (is_local) s_raw_chars[i].is_local = 1;
            if (is_bot)   s_raw_chars[i].is_bot   = 1;
            return;
        }
    }
    if (s_raw_char_count < 96) {
        s_raw_chars[s_raw_char_count].eid      = rid;
        s_raw_chars[s_raw_char_count].srv      = srv;
        s_raw_chars[s_raw_char_count].sim      = sim;
        s_raw_chars[s_raw_char_count].is_bot   = is_bot;
        s_raw_chars[s_raw_char_count].is_local = is_local;
        s_raw_char_count++;
    }
}

static void f_add_player_cb(u64 key, u64 val, void* ctx) {
    int merge_only = (ctx != 0);
    if (f_is_klass_or_name(val, RR_K_PLAYER_ENTITY_MODEL, "PlayerEntityModel")) {
        u64 srv = 0, sim = 0;
        static const unsigned cand[4] = { 0x18, 0x20, 0x28, 0x30 };
        for (int c = 0; c < 4; c++) {
            u64 p = f_r8(val + cand[c]);
            if (f_ok(p) && f_is_klass_or_name(p, RR_K_BATTLE_CHAR_MODEL, "BattleCharacterModel")) {
                if (!srv) srv = p; else if (p != srv && !sim) sim = p;
            }
        }
        int id = f_r32(val + 0x10);
        int eid = (id > 0) ? id : (int)key;
        if (eid > 0) s_local_id = eid;
        if (f_ok(srv)) s_local_srv_model = srv;
        if (f_ok(sim)) s_local_sim_model = sim;
        f_merge_raw_char(eid, srv, sim, 0, 1);
        return;
    }
    char cls[48];
    if (!f_cls(val, cls, sizeof(cls))) return;

    if (f_streq(cls, "BattleCharacterEntityModel")) {
        int id = f_r32(val + 0x10);
        int eid = (id > 0) ? id : (int)key;
        u64 srv = f_r8(val + 0x28), sim = f_r8(val + 0x30);
        int bot = 0;
        if (f_ok(srv)) {
            if (f_cls_is(srv, "BattleBotModel")) bot = 1;
            else if (!f_is_klass_or_name(srv, RR_K_BATTLE_CHAR_MODEL, "BattleCharacterModel")) srv = 0;
        }
        if (f_ok(sim)) {
            if (f_cls_is(sim, "BattleBotModel")) bot = 1;
            else if (!f_is_klass_or_name(sim, RR_K_BATTLE_CHAR_MODEL, "BattleCharacterModel")) sim = 0;
        }
        if (!f_ok(srv) && !f_ok(sim)) return;
        if (merge_only && s_raw_char_count > 0) {
            int matched = 0;
            for (int k = 0; k < s_raw_char_count; k++) {
                if ((eid > 0 && s_raw_chars[k].eid == eid) ||
                    (f_ok(srv) && (s_raw_chars[k].srv == srv || s_raw_chars[k].sim == srv)) ||
                    (f_ok(sim) && (s_raw_chars[k].sim == sim || s_raw_chars[k].srv == sim))) {
                    matched = 1; break;
                }
            }
            if (!matched) return;
        }
        f_merge_raw_char(eid, srv, sim, bot, 0);
        return;
    }
    if (!merge_only) {
        if (f_streq(cls, "BattleCharacterModel")) {
            f_merge_raw_char((int)key, val, 0, 0, 0);
        } else if (f_streq(cls, "BattleBotModel")) {
            f_merge_raw_char((int)key, val, 0, 1, 0);
        }
    }
}

typedef struct {
    int       eid;
    long long pub_id;
    char      nick[48];
} f_teammate_ref;

static f_teammate_ref s_friend_refs[RR_MAX_FRIENDS];
static int            s_friend_ref_count;

static void f_add_teammate_ref(f_teammate_ref* list, int* cnt, int cap,
                               int eid, long long pub_id, const char* nick) {
    if (eid <= 0 && pub_id <= 0 && (!nick || !nick[0])) return;
    for (int i = 0; i < *cnt; i++) {
        if ((eid > 0 && list[i].eid == eid) ||
            (pub_id > 0 && list[i].pub_id == pub_id) ||
            (nick && nick[0] && list[i].nick[0] && f_streq_i(list[i].nick, nick))) {
            if (eid > 0 && list[i].eid <= 0) list[i].eid = eid;
            if (pub_id > 0 && list[i].pub_id <= 0) list[i].pub_id = pub_id;
            if (nick && nick[0] && !list[i].nick[0]) f_strcpy(list[i].nick, nick);
            return;
        }
    }
    if (*cnt < cap) {
        list[*cnt].eid = eid;
        list[*cnt].pub_id = pub_id;
        list[*cnt].nick[0] = 0;
        if (nick && nick[0]) f_strcpy(list[*cnt].nick, nick);
        (*cnt)++;
    }
}

static void f_scan_party_model(u64 party_model, f_teammate_ref* out_list, int* out_cnt, int cap) {
    if (!f_ok(party_model) || !f_cls_is(party_model, "PartyModel")) return;
    static const unsigned dict_offs[2] = { 0x38, 0x28 };
    for (int d = 0; d < 2; d++) {
        u64 dict = f_r8(party_model + dict_offs[d]);
        u64 entries = f_ok(dict) ? f_r8(dict + 0x18) : 0;
        int count   = f_ok(dict) ? f_r32(dict + 0x20) : 0;
        if (!f_ok(entries) || count <= 0 || count > 16) continue;
        for (int i = 0; i < count; i++) {
            u64 elem = entries + 0x20 + (u64)i * 24;
            if (f_r32(elem) < 0) continue;
            u64 mm = f_r8(elem + 0x10);
            if (!f_ok(mm)) continue;
            long long mpub = (d == 0) ? f_r64s(elem + 0x08) : 0;
            int meid = -1;
            char mnick[48]; mnick[0] = 0;

            u64 pm_data = f_r8(mm + 0x10);
            if (f_ok(pm_data)) {
                u64 pc = f_r8(pm_data + 0x20);
                long long pv = f_ok(pc) ? f_r64s(pc + 0x18) : 0;
                if (pv > 0) mpub = pv;
                u64 nc = f_r8(pm_data + 0x28);
                u64 ns = f_ok(nc) ? f_r8(nc + 0x18) : 0;
                if (f_ok(nc) && !f_ok(ns)) ns = f_r8(nc + 0x10);
                if (f_ok(ns)) f_read_il2cpp_str(ns, mnick, sizeof(mnick));
            }
            u64 bpm = f_r8(mm + 0x38);
            if (!f_ok(bpm)) {
                u64 ci = f_r8(mm + 0x30);
                if (f_ok(ci)) bpm = f_r8(ci + 0x10);
            }
            if (f_ok(bpm)) {
                u64 ec = f_r8(bpm + 0x40);
                int ev = f_ok(ec) ? f_r32(ec + 0x18) : -1;
                if (ev > 0) meid = ev;
            }
            f_add_teammate_ref(out_list, out_cnt, cap, meid, mpub, mnick);
        }
    }
    u64 order_list = f_r8(party_model + 0x40);
    u64 items_arr  = f_ok(order_list) ? f_r8(order_list + 0x10) : 0;
    int list_size  = f_ok(order_list) ? f_r32(order_list + 0x18) : 0;
    if (f_ok(items_arr) && list_size > 0 && list_size <= 16) {
        for (int i = 0; i < list_size; i++) {
            long long pv = f_r64s(items_arr + 0x20 + (u64)i * 8);
            if (pv > 0) f_add_teammate_ref(out_list, out_cnt, cap, -1, pv, 0);
        }
    }
}

static int f_cb_team_contains(u64 team_members, u64 slot_desc, const char* nick) {
    if (!f_ok(team_members)) return 0;
    u64 dict = f_r8(team_members + 0x20);
    u64 entries = f_ok(dict) ? f_r8(dict + 0x18) : 0;
    int count   = f_ok(dict) ? f_r32(dict + 0x20) : 0;
    if (!f_ok(entries) || count <= 0 || count > 64) return 0;
    for (int i = 0; i < count; i++) {
        u64 elem = entries + 0x20 + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 kslot = f_r8(elem + 0x08);
        if (f_ok(slot_desc) && kslot == slot_desc) return 1;
        if (nick && nick[0]) {
            u64 cbm = f_r8(elem + 0x10);
            u64 cbd = f_ok(cbm) ? f_r8(cbm + 0x10) : 0;
            u64 nc  = f_ok(cbd) ? f_r8(cbd + 0x38) : 0;
            u64 ns  = f_ok(nc)  ? f_r8(nc + 0x18)  : 0;
            if (f_ok(nc) && !f_ok(ns)) ns = f_r8(nc + 0x10);
            char mnick[48];
            if (f_ok(ns) && f_read_il2cpp_str(ns, mnick, sizeof(mnick)) &&
                mnick[0] && f_streq_i(mnick, nick))
                return 1;
        }
    }
    return 0;
}

static int f_match_teammate(const f_teammate_ref* list, int cnt, const f_actor* a) {
    for (int k = 0; k < cnt; k++) {
        if ((a->entity_id > 0 && list[k].eid == a->entity_id) ||
            (a->public_id > 0 && list[k].pub_id == a->public_id) ||
            (a->nickname[0] && list[k].nick[0] && f_streq_i(list[k].nick, a->nickname)))
            return 1;
    }
    return 0;
}

static void f_collect_actors(void) {
    f_actor_count = 0;
    f_local_actor_idx = -1;
    g_ui.live_actor_count = 0;
    if (!f_ok(s_world_ent)) return;

    f_build_char_view_table();
    s_raw_char_count = 0;
    f_walk_dict(f_r8(s_world_ent + 0x18),  f_add_player_cb, 0, 4096);
    f_walk_dict(f_r8(s_world_ent + 0x318), f_add_player_cb, 0, 4096);
    if (f_ok(s_battle_ent))
        f_walk_dict(f_r8(s_battle_ent + 0x50), f_add_player_cb, (void*)1, 4096);

    for (int i = 0; i < s_raw_char_count && f_actor_count < F_MAX_ACT; i++) {
        u64 srv = s_raw_chars[i].srv;
        u64 sim = s_raw_chars[i].sim;
        u64 pri = f_ok(srv) ? srv : sim;
        u64 sec = (pri == srv) ? sim : srv;
        if (!f_ok(pri)) continue;

        u64 models[2] = { pri, sec };
        u64 tmodels[2] = { f_ok(sim) ? sim : pri, (f_ok(sim) && pri != sim) ? pri : 0 };

        f_actor a;
        mem_set(&a, 0, sizeof(a));
        a.srv_addr  = pri;
        a.sim_addr  = f_ok(sim) ? sim : pri;
        a.entity_id = s_raw_chars[i].eid;
        a.is_bot    = s_raw_chars[i].is_bot;
        a.hp        = -1;
        a.maxhp     = 100;
        a.weapon_rarity = -1;

        if (s_raw_chars[i].is_local ||
            (s_local_id > 0 && a.entity_id == s_local_id) ||
            (f_ok(s_local_srv_model) && (srv == s_local_srv_model || sim == s_local_srv_model)) ||
            (f_ok(s_local_sim_model) && (srv == s_local_sim_model || sim == s_local_sim_model))) {
            a.is_local = 1;
        }
        for (int m = 0; m < 2 && !a.is_local; m++) {
            if (!f_ok(models[m])) continue;
            u64 opm = f_r8(models[m] + 0x260);
            if (f_ok(opm)) {
                char pcls[48];
                if (f_cls(opm, pcls, sizeof(pcls)) && f_strstr(pcls, "PlayerBattleModel")) {
                    a.is_local = 1;
                    break;
                }
            }
        }

        /* Transform (+0x58 -> +0x10 Vec3, +0x20 yaw, fallback +0x60) */
        int has_tr = 0;
        for (int m = 0; m < 2 && !has_tr; m++) {
            u64 mp = tmodels[m];
            if (!f_ok(mp)) continue;
            u64 ft = f_r8(mp + 0x58);
            if (f_ok(ft) && f_rv3(ft + 0x10, &a.pos) && f_vec_ok(a.pos)) {
                has_tr = 1;
                float ry = f_rf(ft + 0x20);
                if (f_isfinite(ry)) a.yaw = ry;
            }
            if (!has_tr) {
                u64 rt = f_r8(mp + 0x60);
                if (f_ok(rt)) {
                    u64 cell = f_r8(rt + 0x10);
                    if (f_ok(cell) && f_rv3(cell + 0x18, &a.pos) && f_vec_ok(a.pos)) has_tr = 1;
                    else if (f_rv3(rt + 0x10, &a.pos) && f_vec_ok(a.pos)) has_tr = 1;
                }
            }
        }

        /* Check if seated in a vehicle */
        for (int vi = 0; vi < f_vehicle_count; vi++) {
            const f_vehicle* v = &f_vehicles[vi];
            for (int si = 0; si < v->occ_count && si < 8; si++) {
                if (a.entity_id > 0 && v->occ_ids[si] == a.entity_id) {
                    a.is_in_vehicle = 1;
                    a.vehicle_id    = v->entity_id;
                    a.pos           = v->pos;
                    has_tr          = 1;
                    f_strcpy(a.vehicle_name, v->name);
                    break;
                }
            }
        }
        if (!has_tr) continue;

        /* 3D Look Direction (+0x70 / +0x78) */
        a.look_dir = (fvec3){ rr_sinf(a.yaw), 0.0f, rr_cosf(a.yaw) };
        for (int m = 0; m < 2; m++) {
            u64 mp = tmodels[m];
            if (!f_ok(mp)) continue;
            u64 lm = f_r8(mp + 0x70);
            fvec3 rl = {0,0,0};
            int got = (f_ok(lm) && f_rv3(lm + 0x10, &rl));
            if (!got) {
                lm = f_r8(mp + 0x78);
                if (f_ok(lm)) {
                    u64 ld = f_r8(lm + 0x10);
                    if (f_ok(ld)) got = f_rv3(ld + 0x18, &rl);
                    if (!got) got = f_rv3(lm + 0x10, &rl);
                }
            }
            if (got && f_isfinite(rl.x) && f_isfinite(rl.y) && f_isfinite(rl.z)) {
                float lsq = rl.x*rl.x + rl.y*rl.y + rl.z*rl.z;
                if (lsq > 0.15f && lsq < 4.0f) {
                    float inv = 1.0f / f_sqrtf(lsq);
                    a.look_dir = (fvec3){ rl.x * inv, rl.y * inv, rl.z * inv };
                    break;
                }
            }
        }

        /* Dead (+0xF0), Knocked (+0x2A0), Crouch (+0x160) */
        for (int m = 0; m < 2; m++) {
            u64 mp = models[m];
            if (!f_ok(mp)) continue;
            if (!a.is_dead) {
                u64 dm = f_r8(mp + 0xF0);
                if (f_ok(dm)) {
                    if (f_cls_is(dm, "BoolData") && f_rb(dm + 0x18) == 1) a.is_dead = 1;
                    else {
                        u64 dd = f_r8(dm + 0x10);
                        if (f_ok(dd) && f_rb(dd + 0x18) == 1) a.is_dead = 1;
                    }
                }
            }
            if (!a.is_knocked) {
                u64 kom = f_r8(mp + 0x2A0);
                if (f_ok(kom)) {
                    u64 etm = f_r8(kom + 0x10), etd = f_ok(etm) ? f_r8(etm + 0x10) : 0;
                    u64 phm = f_r8(kom + 0x18), phd = f_ok(phm) ? f_r8(phm + 0x10) : 0;
                    u64 pdesc = f_ok(phd) ? f_r8(phd + 0x18) : 0;
                    if (f_ok(etd) && f_r64s(etd + 0x18) != 0 &&
                        f_ok(pdesc) && f_cls_is(pdesc, "KnockoutPhaseDescription") &&
                        f_r32(pdesc + 0x18) == 0)
                        a.is_knocked = 1;
                }
            }
            if (!a.is_crouching) {
                u64 cm = f_r8(mp + 0x160);
                u64 cc = f_ok(cm) ? f_r8(cm + 0x10) : 0;
                if (f_ok(cc) && f_rb(cc + 0x18) != 0) a.is_crouching = 1;
            }
        }
        if (a.is_dead) continue;

        /* Health, Armor, Role, Weapon */
        char raw_wpn[32];
        raw_wpn[0] = 0;
        for (int m = 0; m < 2; m++) {
            u64 mp = models[m];
            if (!f_ok(mp)) continue;

            if (!a.has_hp) {
                u64 pm = f_r8(mp + 0x10);
                u64 hm = f_ok(pm) ? f_r8(pm + 0x1B0) : 0;
                if (f_ok(hm) && f_is_klass_or_name(hm, RR_K_HEALTH_MODEL, "HealthModel")) {
                    u64 hd = f_r8(hm + 0x10);
                    int v = f_ok(hd) ? f_r32(hd + 0x18) : -1;
                    if (v >= 0 && v <= 10000) {
                        a.hp = v;
                        a.has_hp = 1;
                        int mh = f_r32(hm + 0x20);
                        if (mh > 0 && mh <= 10000) a.maxhp = mh;
                    }
                }
            }

            u64 cdata = f_r8(mp + 0x40);
            if (f_ok(cdata)) {
                if (!a.has_hp) {
                    u64 hm = f_r8(cdata + 0x1B0);
                    if (f_ok(hm) && f_is_klass_or_name(hm, RR_K_HEALTH_MODEL, "HealthModel")) {
                        u64 hd = f_r8(hm + 0x10);
                        int v = f_ok(hd) ? f_r32(hd + 0x18) : -1;
                        if (v >= 0 && v <= 10000) {
                            a.hp = v;
                            a.has_hp = 1;
                            int mh = f_r32(hm + 0x20);
                            if (mh > 0 && mh <= 10000) a.maxhp = mh;
                        }
                    }
                }
                u64 com = f_r8(cdata + 0x20);
                if (f_ok(com)) {
                    if (!a.role_name[0]) {
                        u64 rc = f_r8(com + 0x20);
                        u64 rd = f_ok(rc) ? f_r8(rc + 0x18) : 0;
                        u64 rs = f_ok(rd) ? f_r8(rd + 0x10) : 0;
                        if (f_read_il2cpp_str(rs, a.role_name, sizeof(a.role_name)))
                            a.role = f_classify_role(a.role_name);
                    }
                    if (!raw_wpn[0]) {
                        u64 wc = f_r8(com + 0xB8);
                        if (f_ok(wc)) {
                            u64 wd = f_unwrap_display_class(f_r8(wc + 0x18), 0x10);
                            if (f_ok(wd)) {
                                if (f_cls_is(wd, "InventoryItemDescription")) {
                                    int rar = f_r32(wd + 0x30);
                                    if (rar >= 0 && rar <= 6) a.weapon_rarity = rar;
                                }
                                f_read_il2cpp_str(f_r8(wd + 0x10), raw_wpn, sizeof(raw_wpn));
                            }
                            if (!raw_wpn[0])
                                f_read_il2cpp_str(f_r8(wc + 0x10), raw_wpn, sizeof(raw_wpn));
                        }
                    }
                }
                u64 pub = f_r8(cdata + 0x30);
                if (f_ok(pub)) {
                    u64 ac = f_r8(pub + 0x38);
                    if (f_ok(ac) && f_rb(ac + 0x18) != 0) a.has_armor = 1;
                    if (!raw_wpn[0]) {
                        static const unsigned swo[2] = { 0x20, 0x30 };
                        for (int sw = 0; sw < 2 && !raw_wpn[0]; sw++) {
                            u64 swc = f_r8(pub + swo[sw]);
                            u64 swd = f_ok(swc) ? f_unwrap_display_class(f_r8(swc + 0x18), 0x10) : 0;
                            if (f_ok(swd)) f_read_il2cpp_str(f_r8(swd + 0x10), raw_wpn, sizeof(raw_wpn));
                        }
                    }
                }
                u64 priv = f_r8(cdata + 0x28);
                if (!a.has_hp && f_ok(priv)) {
                    u64 hpc = f_r8(priv + 0x38);
                    if (!f_ok(hpc)) hpc = f_r8(priv + 0x28);
                    int v = f_ok(hpc) ? f_r32(hpc + 0x18) : -1;
                    if (v >= 0 && v <= 10000) { a.hp = v; a.has_hp = 1; }
                }
            }
            if (!a.role_name[0]) {
                u64 rm = f_r8(mp + 0x210);
                if (f_ok(rm)) {
                    u64 rc = f_r8(rm + 0x10);
                    u64 rd = f_ok(rc) ? f_r8(rc + 0x18) : f_r8(rm + 0x18);
                    u64 rs = f_ok(rd) ? f_r8(rd + 0x10) : 0;
                    if (f_read_il2cpp_str(rs, a.role_name, sizeof(a.role_name)))
                        a.role = f_classify_role(a.role_name);
                }
            }
        }

        if (!a.role_name[0] && !a.is_local && !a.is_bot) continue;

        f_clean_weapon_label(raw_wpn, a.weapon_name, sizeof(a.weapon_name));
        if (!a.weapon_name[0]) f_strcpy(a.weapon_name, "UNARMED");

        f_resolve_nick_clan(a.entity_id, a.nickname, a.clan_name, &a.public_id, &a.slot_desc);
        /* Fallback nickname from BattleCharacterModel.<Nickname> (+0x1C0) or BattleCharacterPublicData.<Nickname> (+0x50) */
        if (!a.nickname[0]) {
            for (int m = 0; m < 2 && !a.nickname[0]; m++) {
                u64 mp = models[m];
                if (!f_ok(mp)) continue;
                u64 nm = f_r8(mp + 0x1C0);
                if (f_ok(nm)) {
                    u64 nc = f_r8(nm + 0x10);
                    u64 ns = f_ok(nc) ? f_r8(nc + 0x18) : f_r8(nm + 0x18);
                    if (f_ok(ns)) f_read_il2cpp_str(ns, a.nickname, sizeof(a.nickname));
                }
                if (!a.nickname[0]) {
                    u64 cdata = f_r8(mp + 0x40);
                    u64 pub   = f_ok(cdata) ? f_r8(cdata + 0x30) : 0;
                    u64 nc    = f_ok(pub)   ? f_r8(pub + 0x50)   : 0;
                    u64 ns    = f_ok(nc)    ? f_r8(nc + 0x18)    : 0;
                    if (f_ok(ns)) f_read_il2cpp_str(ns, a.nickname, sizeof(a.nickname));
                }
            }
        }
        if (!a.nickname[0]) {
            if (a.is_bot) f_strcpy(a.nickname, "Bot");
            else if (a.role == F_ROLE_COP)      f_strcpy(a.nickname, "Police Officer");
            else if (a.role == F_ROLE_ROBBER)   f_strcpy(a.nickname, "Robber");
            else if (a.role == F_ROLE_PRISONER) f_strcpy(a.nickname, "Prisoner");
            else if (a.role == F_ROLE_CITIZEN || a.role == F_ROLE_SETTLER) f_strcpy(a.nickname, "Citizen");
            else if (a.role == F_ROLE_CLAN)     f_strcpy(a.nickname, "Clan Fighter");
            else if (a.role_name[0])            f_strcpy(a.nickname, a.role_name);
            else f_snprintf(a.nickname, sizeof(a.nickname), "Player #%d", a.entity_id);
        }

        a.head = (fvec3){ a.pos.x, a.pos.y + (a.is_crouching ? 1.15f : 1.75f), a.pos.z };
        f_build_actor_bones(f_ok(tmodels[0]) ? tmodels[0] : pri, &a);

        a.is_friend = rr_ui_is_friend(&g_ui, a.entity_id);
        a.valid = 1;
        if (a.is_local && f_local_actor_idx < 0)
            f_local_actor_idx = f_actor_count;
        f_actors[f_actor_count++] = a;
    }

    /* Fallback local player detection (closest within 12m of camera) */
    if (f_local_actor_idx < 0 && s_vp_ok) {
        float best_d2 = 144.0f;
        for (int i = 0; i < f_actor_count; i++) {
            float dx = f_actors[i].pos.x - s_cam_pos.x;
            float dy = f_actors[i].pos.y - s_cam_pos.y;
            float dz = f_actors[i].pos.z - s_cam_pos.z;
            float d2 = dx*dx + dy*dy + dz*dz;
            if (d2 < best_d2) { best_d2 = d2; f_local_actor_idx = i; }
        }
        if (f_local_actor_idx >= 0)
            f_actors[f_local_actor_idx].is_local = 1;
    }

    /* Tag Party Mates, Persistent Friends, Clan Mates, Clan Battle Allies, Police Coworkers */
    f_teammate_ref party_mates[16];
    int party_count = 0;
    f_teammate_ref clan_mates[64];
    int clan_count = 0;
    u64 ally_cb_team = 0;

    f_actor* loc = (f_local_actor_idx >= 0) ? &f_actors[f_local_actor_idx] : 0;
    if (loc) {
        if (loc->public_id <= 0 && f_ok(s_global_model)) {
            u64 pid_m = f_r8(s_global_model + 0x80);
            u64 pid_d = f_ok(pid_m) ? f_r8(pid_m + 0x20) : 0;
            long long spid = f_ok(pid_d) ? f_r64s(pid_d + 0x18) : 0;
            if (spid > 0) loc->public_id = spid;
        }
        if (f_ok(s_global_model))
            f_scan_party_model(f_r8(s_global_model + 0xC8), party_mates, &party_count, 16);

        u64 party_acc = f_ok(s_battle_model) ? f_r8(s_battle_model + 0x448) : 0;
        u64 inner_party = f_ok(party_acc) ? f_r8(party_acc + 0x18) : 0;
        if (f_ok(inner_party)) {
            if (f_cls_is(inner_party, "PartyModel")) {
                f_scan_party_model(inner_party, party_mates, &party_count, 16);
            } else if (f_cls_is(inner_party, "Parties")) {
                u64 dict = f_r8(inner_party + 0x18);
                u64 entries = f_ok(dict) ? f_r8(dict + 0x18) : 0;
                int count   = f_ok(dict) ? f_r32(dict + 0x20) : 0;
                u64 local_po = 0;
                if (f_ok(entries) && count > 0 && count <= 256 && loc->entity_id > 0) {
                    for (int k = 0; k < count; k++) {
                        u64 el = entries + 0x20 + (u64)k * 24;
                        if (f_r32(el) >= 0 && f_r32(el + 0x08) == loc->entity_id) {
                            local_po = f_r8(el + 0x10);
                            break;
                        }
                    }
                    if (f_ok(local_po)) {
                        for (int k = 0; k < count; k++) {
                            u64 el = entries + 0x20 + (u64)k * 24;
                            if (f_r32(el) >= 0 && f_r8(el + 0x10) == local_po) {
                                int keid = f_r32(el + 0x08);
                                if (keid > 0) f_add_teammate_ref(party_mates, &party_count, 16, keid, 0, 0);
                            }
                        }
                    }
                }
            }
        }

        if (f_ok(s_global_model)) {
            u64 clan_mod = f_r8(s_global_model + 0xD0);
            if (f_ok(clan_mod)) {
                if (!loc->clan_name[0]) {
                    u64 cdata = f_r8(clan_mod + 0x30);
                    u64 tcell = f_ok(cdata) ? f_r8(cdata + 0x30) : 0;
                    u64 tstr  = f_ok(tcell) ? f_r8(tcell + 0x18) : 0;
                    if (f_ok(tcell) && !f_ok(tstr)) tstr = f_r8(tcell + 0x10);
                    if (f_ok(tstr)) f_read_il2cpp_str(tstr, loc->clan_name, sizeof(loc->clan_name));
                }
                if (!loc->clan_name[0]) {
                    u64 reg_c = f_r8(clan_mod + 0x68);
                    u64 uclan = f_ok(reg_c) ? f_r8(reg_c + 0x38) : 0;
                    u64 tcell = f_ok(uclan) ? f_r8(uclan + 0x30) : 0;
                    u64 tstr  = f_ok(tcell) ? f_r8(tcell + 0x18) : 0;
                    if (f_ok(tcell) && !f_ok(tstr)) tstr = f_r8(tcell + 0x10);
                    if (f_ok(tstr)) f_read_il2cpp_str(tstr, loc->clan_name, sizeof(loc->clan_name));
                }
                u64 cmdict = f_r8(clan_mod + 0xC8);
                u64 entries = f_ok(cmdict) ? f_r8(cmdict + 0x18) : 0;
                int count   = f_ok(cmdict) ? f_r32(cmdict + 0x20) : 0;
                if (f_ok(entries) && count > 0 && count <= 128) {
                    for (int k = 0; k < count && clan_count < 64; k++) {
                        u64 el = entries + 0x20 + (u64)k * 24;
                        if (f_r32(el) < 0) continue;
                        long long pub = f_r64s(el + 0x08);
                        u64 cmm = f_r8(el + 0x10);
                        char cnick[48]; cnick[0] = 0;
                        if (f_ok(cmm)) {
                            u64 cmd = f_r8(cmm + 0x10);
                            u64 nc  = f_ok(cmd) ? f_r8(cmd + 0x30) : 0;
                            u64 ns  = f_ok(nc)  ? f_r8(nc + 0x18)  : 0;
                            if (f_ok(nc) && !f_ok(ns)) ns = f_r8(nc + 0x10);
                            if (f_ok(ns)) f_read_il2cpp_str(ns, cnick, sizeof(cnick));
                        }
                        if (pub > 0 || cnick[0])
                            f_add_teammate_ref(clan_mates, &clan_count, 64, -1, pub, cnick);
                    }
                }
            }
        }

        u64 teams_cache = f_ok(s_battle_model) ? f_r8(s_battle_model + 0x400) : 0;
        if (f_ok(teams_cache)) {
            u64 atk = f_r8(teams_cache + 0x10);
            u64 def = f_r8(teams_cache + 0x18);
            if (f_cb_team_contains(atk, loc->slot_desc, loc->nickname)) ally_cb_team = atk;
            else if (f_cb_team_contains(def, loc->slot_desc, loc->nickname)) ally_cb_team = def;
        }
    }

    if (g_ui.friend_count == 0)
        s_friend_ref_count = 0;

    int loc_is_cop = loc && (loc->role == F_ROLE_COP);
    int loc_has_clan = loc && (loc->clan_name[0] != 0);

    for (int i = 0; i < f_actor_count; i++) {
        f_actor* a = &f_actors[i];
        if (a->is_local) continue;

        /* Sync friend public_id/nickname so respawns with new entityId remain protected */
        if (rr_ui_is_friend(&g_ui, a->entity_id)) {
            a->is_friend = 1;
            f_add_teammate_ref(s_friend_refs, &s_friend_ref_count, RR_MAX_FRIENDS,
                               a->entity_id, a->public_id, a->nickname);
        } else if (g_ui.friend_count > 0 && f_match_teammate(s_friend_refs, s_friend_ref_count, a)) {
            a->is_friend = 1;
            rr_ui_set_friend(&g_ui, a->entity_id, 1);
        }

        if (!a->is_friend && party_count > 0 && f_match_teammate(party_mates, party_count, a))
            a->is_friend = 1;

        if ((loc_has_clan && a->clan_name[0] && f_streq_i(a->clan_name, loc->clan_name)) ||
            (clan_count > 0 && f_match_teammate(clan_mates, clan_count, a)) ||
            (f_ok(ally_cb_team) && f_cb_team_contains(ally_cb_team, a->slot_desc, a->nickname)))
            a->is_clan_mate = 1;

        if (loc_is_cop && a->role == F_ROLE_COP)
            a->is_police_coworker = 1;

        if (g_ui.live_actor_count < 64 && a->entity_id > 0) {
            rr_ui_actor_entry* ue = &g_ui.live_actors[g_ui.live_actor_count++];
            ue->entity_id = a->entity_id;
            ue->role      = a->role;
            ue->is_bot    = a->is_bot;
            ue->is_friend = a->is_friend;
            float dx = a->pos.x - s_cam_pos.x, dy = a->pos.y - s_cam_pos.y, dz = a->pos.z - s_cam_pos.z;
            ue->distance  = f_sqrtf(dx*dx + dy*dy + dz*dz);
            f_strcpy(ue->name, a->nickname);
            f_strcpy(ue->role_name, a->role_name[0] ? a->role_name : (a->is_bot ? "BOT" : "PLAYER"));
        }
    }
}

/* ---------- Loot, World Objects, Stations, Bases, and Roulette ---------- */
#define F_MAX_LOOT     384
#define F_MAX_STATIONS 96
#define F_MAX_BASES    12

#define F_LKIND_LOOSE     1
#define F_LKIND_NODE      2
#define F_LKIND_CONTAINER 3
#define F_LKIND_DOOR      4
#define F_LKIND_DROPPED   5
#define F_LKIND_VEHLOOT   6
#define F_LKIND_CARGO     7
#define F_LKIND_CAMERA    8
#define F_LKIND_PANEL     9

typedef struct {
    fvec3 pos;
    int   kind;
    int   rarity; /* 0..5 = Common..Exotic */
    int   state;
    int   count;
    int   price;
    int   entity_id;
    char  name[48];
} f_loot_item;

static f_loot_item f_lootbuf[F_MAX_LOOT];
static int         f_loot_count;

typedef struct {
    fvec3       pos;
    int         kind; /* 0=Sell,1=Cargo,2=Trader,3=Bank,4=Withdrawal,5=Launderer */
    const char* label;
} f_station;

static f_station f_stations[F_MAX_STATIONS];
static int       f_station_count;

typedef struct {
    fvec3 pos;
    int   plot_id;
    unsigned long long owner_id;
    char  owner[48];
    char  clan_tag[16];
    int   buildings;
    int   storage_filled, storage_total;
    int   rack_filled, rack_total;
    int   farm_count;
    char  farm_name[36];
    int   dirty_cash, clean_cash;
    int   defense_count;
} f_base_plot;

static f_base_plot f_bases[F_MAX_BASES];
static int         f_base_count;

static int  f_roulette_present;
static int  f_roulette_number;
static char f_roulette_phase[32];

static int f_dist2_ok(fvec3 p, float maxd) {
    if (!s_vp_ok) return 1;
    float dx = p.x - s_cam_pos.x, dy = p.y - s_cam_pos.y, dz = p.z - s_cam_pos.z;
    return (dx * dx + dy * dy + dz * dz) <= maxd * maxd;
}

static float f_loot_scan_range(void) {
    return (g_ui.loot_max_distance > 15.f) ? (g_ui.loot_max_distance + 25.f) : 400.f;
}

static void f_format_pretty_name(const char* raw, char* out, int cap) {
    if (!out || cap <= 0) return;
    out[0] = 0;
    if (!raw || !raw[0]) return;
    int o = 0, cap_next = 1;
    for (int i = 0; raw[i] && o < cap - 1; i++) {
        char c = raw[i];
        if (c == '_' || c == '-') {
            if (o > 0 && out[o - 1] != ' ') out[o++] = ' ';
            cap_next = 1;
            continue;
        }
        if (cap_next && c >= 'a' && c <= 'z') c = (char)(c - 32);
        cap_next = (c == ' ');
        out[o++] = c;
    }
    out[o] = 0;
}

static int f_read_item_price(u64 item_desc) {
    if (!f_ok(item_desc)) return 0;
    static const unsigned poffs[3] = { 0x88, 0x78, 0x98 };
    for (int i = 0; i < 3; i++) {
        u64 fn = f_r8(item_desc + poffs[i]);
        if (!f_ok(fn)) continue;
        char cls[48];
        u64 target = fn;
        if (f_cls(fn, cls, sizeof(cls)) && f_strstr(cls, "Func"))
            target = f_r8(fn + 0x20);
        if (f_ok(target) && f_cls(target, cls, sizeof(cls)) && f_strstr(cls, "DisplayClass327_0")) {
            int p = f_r32(target + 0x18);
            if (p > 0 && p <= 50000000) return p;
        }
        u64 pobj = f_unwrap_display_class(fn, 0x10);
        if (!f_ok(pobj)) continue;
        if (f_cls_is(pobj, "InventoryItemsPriceDescription")) {
            u64 in = f_r8(pobj + 0x20);
            if (!f_ok(in)) in = f_r8(pobj + 0x10);
            pobj = in;
        }
        u64 dict = f_ok(pobj) ? f_r8(pobj + 0x10) : 0;
        u64 entries = f_ok(dict) ? f_r8(dict + 0x18) : 0;
        int cnt = f_ok(dict) ? f_r32(dict + 0x20) : 0;
        if (f_ok(entries) && cnt > 0 && cnt <= 16) {
            for (int k = 0; k < cnt; k++) {
                u64 e = entries + 0x20 + (u64)k * 24;
                if (f_r32(e) >= 0) {
                    int amt = f_r32(e + 0x10);
                    if (amt > 0 && amt <= 50000000) return amt;
                }
            }
        }
    }
    return 0;
}

static int f_loot_cat_allowed(const char* name) {
    if (!name || !name[0]) return g_ui.loot_cat_other;
    if (f_strstr_i(name, "ammo") || f_strstr_i(name, "shell")) return g_ui.loot_cat_ammo;
    if (f_strstr_i(name, "grenade")) return g_ui.loot_cat_grenades;
    if (f_strstr_i(name, "injector") || f_strstr_i(name, "painkiller") || f_strstr_i(name, "afak") ||
        f_strstr_i(name, "first aid") || f_strstr_i(name, "firstaid") || f_strstr_i(name, "medicine") ||
        f_strstr_i(name, "medkit") || f_strstr_i(name, "bandage"))
        return g_ui.loot_cat_medicine;
    if (f_strstr_i(name, "backpack") || f_strstr_i(name, "vest") || f_strstr_i(name, "belt") ||
        f_strstr_i(name, "armor") || f_strstr_i(name, "equipment") || f_strstr_i(name, "helmet"))
        return g_ui.loot_cat_equipment;
    if (f_strstr_i(name, "jp 7") || f_strstr_i(name, "jp7") || f_strstr_i(name, "dp 9") || f_strstr_i(name, "dp9") ||
        f_strstr_i(name, "kl 545") || f_strstr_i(name, "kl545") || f_strstr_i(name, "lmg") || f_strstr_i(name, "cb 45") ||
        f_strstr_i(name, "harris") || f_strstr_i(name, "rc 556") || f_strstr_i(name, "starh") || f_strstr_i(name, "reaper") ||
        f_strstr_i(name, "scalar") || f_strstr_i(name, "pdw") || f_strstr_i(name, "ordr") || f_strstr_i(name, "lbr") ||
        f_strstr_i(name, "tag 12") || f_strstr_i(name, "drm") || f_strstr_i(name, "mc 10") || f_strstr_i(name, "vulture") ||
        f_strstr_i(name, "blade") || f_strstr_i(name, "carbine"))
        return g_ui.loot_cat_weapons;
    if (f_strstr_i(name, "key") || f_strstr_i(name, "lockpick") || f_strstr_i(name, "drill") ||
        f_strstr_i(name, "decoder") || f_strstr_i(name, "cutter") || f_strstr_i(name, "burner") ||
        f_strstr_i(name, "flipper") || f_strstr_i(name, "pump"))
        return g_ui.loot_cat_tools;
    if (f_strstr_i(name, "cash") || f_strstr_i(name, "chip"))
        return g_ui.loot_cat_cash;
    if (f_strstr_i(name, "watch") || f_strstr_i(name, "ring") || f_strstr_i(name, "necklace") ||
        f_strstr_i(name, "phone") || f_strstr_i(name, "laptop") || f_strstr_i(name, "gold") ||
        f_strstr_i(name, "gem") || f_strstr_i(name, "jewelry") || f_strstr_i(name, "card") ||
        f_strstr_i(name, "drug") || f_strstr_i(name, "wallet") || f_strstr_i(name, "painting") ||
        f_strstr_i(name, "camera") || f_strstr_i(name, "console"))
        return g_ui.loot_cat_valuables;
    return g_ui.loot_cat_other;
}

static int f_populate_inv_desc(u64 item_desc, f_loot_item* it) {
    if (!f_ok(item_desc) || !f_cls_is(item_desc, "InventoryItemDescription")) return 0;
    char raw[48];
    if (!f_read_il2cpp_str(f_r8(item_desc + 0x10), raw, sizeof(raw))) return 0;
    int raw_rar = f_r32(item_desc + 0x30);
    if (raw_rar < 0 || raw_rar > 6) return 0;
    int rar_idx = (raw_rar >= 2) ? (raw_rar - 1) : 0; /* 0..5 = Common..Exotic */
    if ((g_ui.loot_rarity_mask & (1u << rar_idx)) == 0) return 0;
    f_format_pretty_name(raw, it->name, sizeof(it->name));
    if (!f_loot_cat_allowed(it->name)) return 0;
    it->rarity = rar_idx;
    it->price  = f_read_item_price(item_desc);
    if (it->price > 0 && it->count > 1) it->price *= it->count;
    return 1;
}

static int f_populate_loot_obj_desc(u64 ldesc, f_loot_item* it) {
    if (!f_ok(ldesc) || !f_cls_is(ldesc, "LootObjectItemDescription")) return 0;
    int cnt = f_r32(ldesc + 0x28);
    if (cnt > 0 && cnt <= 1000000) it->count = cnt;
    u64 idesc = f_unwrap_display_class(f_r8(ldesc + 0x20), 0x10);
    return f_populate_inv_desc(idesc, it);
}

static void f_format_cargo_name(const char* raw, char* out, int cap) {
    static const struct { const char* id; const char* lbl; } aliases[16] = {
        { "CargoElectronics",       "Electronic Crate" },
        { "CargoElectronicsCommon", "Electronic Crate" },
        { "BushGrowing1",           "Growing Bush" },
        { "BushGrowing2",           "Growing Bush" },
        { "BushGrowing3",           "Growing Bush" },
        { "BushMature1",            "Mature Bush" },
        { "BushMature2",            "Mature Bush" },
        { "BushMature3",            "Mature Bush" },
        { "CargoAlcoholGrade1",     "Alcohol Crate" },
        { "CargoAlcoholGrade2",     "Alcohol Crate" },
        { "CargoAlcoholGrade3",     "Alcohol Crate" },
        { "DrugsBag0",              "Powder Bag" },
        { "DrugsBag1",              "Powder Bag" },
        { "DrugsBag2",              "Powder Bag" },
        { "Reagents1",              "Reagent Canisters" },
        { "Reagents2",              "Quality Reagents" },
    };
    if (raw) {
        for (int i = 0; i < 16; i++) {
            if (f_streq_i(raw, aliases[i].id)) {
                f_strcpy(out, aliases[i].lbl);
                return;
            }
        }
    }
    f_format_pretty_name(raw, out, cap);
}

static int f_populate_cargo_desc(u64 cdesc, f_loot_item* it) {
    if (!f_ok(cdesc) || !f_cls_is(cdesc, "CargoDescription")) return 0;
    char raw[48];
    if (!f_read_il2cpp_str(f_r8(cdesc + 0x10), raw, sizeof(raw))) return 0;
    int raw_rar = f_r32(cdesc + 0x20);
    if (raw_rar < 0 || raw_rar > 6) return 0;
    int rar_idx = (raw_rar >= 2) ? (raw_rar - 1) : 0;
    if ((g_ui.loot_rarity_mask & (1u << rar_idx)) == 0) return 0;
    f_format_cargo_name(raw, it->name, sizeof(it->name));
    it->rarity = rar_idx;
    int ex = f_r32(cdesc + 0x34);
    if (ex > 0 && ex <= 50000000) it->price = ex;
    return 1;
}

static void f_push_loot(const f_loot_item* it) {
    if (f_loot_count >= F_MAX_LOOT) return;
    if (it->entity_id > 0) {
        for (int i = 0; i < f_loot_count; i++) {
            if (f_lootbuf[i].kind == it->kind && f_lootbuf[i].entity_id == it->entity_id)
                return;
        }
    }
    f_lootbuf[f_loot_count++] = *it;
}

static int f_read_cargo_world_pos(u64 cargo_model, fvec3* out_pos) {
    u64 offset_model = f_r8(cargo_model + 0x38);
    if (!f_ok(offset_model) || !f_cls_is(offset_model, "OffsetPositionModel")) return 0;
    u64 transform = f_r8(offset_model + 0x10);
    if (!f_ok(transform) || !f_cls_is(transform, "TransformModel")) return 0;
    float axes[3];
    for (int i = 0; i < 3; i++) {
        u64 fd = f_r8(transform + 0x10 + (u64)i * 8);
        if (!f_ok(fd) || !f_cls_is(fd, "FloatData")) return 0;
        axes[i] = f_rf(fd + 0x18);
        if (!f_isfinite(axes[i])) return 0;
    }
    fvec3 off;
    if (!f_rv3(offset_model + 0x18, &off)) return 0;
    out_pos->x = axes[0] + off.x;
    out_pos->y = axes[1] + off.y;
    out_pos->z = axes[2] + off.z;
    return f_vec_ok(*out_pos);
}

static void f_cb_world_cargo(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "CargoModel")) return;
    int model_id = f_r32(val + 0x18);
    if (model_id != (int)key) return;
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_CARGO;
    it.entity_id = (int)key;
    if (!f_read_cargo_world_pos(val, &it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;
    u64 cdesc = f_r8(val + 0x28);
    if (f_populate_cargo_desc(cdesc, &it))
        f_push_loot(&it);
}

static void f_cb_loot_node(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "LootNodeModel")) return;
    u64 empty = f_r8(val + 0x30);
    u64 ed = f_ok(empty) ? f_r8(empty + 0x10) : 0;
    if (!f_ok(ed) || f_rb(ed + 0x18) != 0) return;
    u64 loc = f_r8(val + 0x10);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_NODE;
    it.entity_id = (int)key;
    if (!f_ok(loc) || !f_rv3(loc + 0x38, &it.pos) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;

    u64 ldesc = f_unwrap_display_class(f_r8(loc + 0x30), 0x18);
    if (f_ok(ldesc) && f_cls_is(ldesc, "LootNodeLootDescription")) {
        int amt = f_r32(ldesc + 0x2C);
        if (amt > 0 && amt <= 1000000) it.count = amt;
        u64 idesc = f_unwrap_display_class(f_r8(ldesc + 0x30), 0x10);
        if (f_populate_inv_desc(idesc, &it))
            f_push_loot(&it);
        return;
    }
}

static void f_cb_random_loot(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "RandomLootObjectModel")) return;
    u64 td = f_r8(val + 0x10);
    if (!f_ok(td) || f_rb(td + 0x18) != 0) return;
    u64 desc = f_r8(val + 0x20);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_LOOSE;
    it.entity_id = (int)key;
    if (!f_ok(desc) || !f_rv3(desc + 0x24, &it.pos) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;

    u64 refd = f_r8(val + 0x18);
    u64 lid  = f_ok(refd) ? f_r8(refd + 0x18) : 0;
    if (f_populate_loot_obj_desc(lid, &it))
        f_push_loot(&it);
}

static void f_cb_static_loot(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "StaticLootObjectModel")) return;
    u64 td = f_r8(val + 0x10);
    if (!f_ok(td) || f_rb(td + 0x18) != 0) return;
    u64 desc = f_r8(val + 0x18);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_LOOSE;
    it.entity_id = (int)key;
    if (!f_ok(desc) || !f_rv3(desc + 0x30, &it.pos) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;

    u64 lid = f_unwrap_display_class(f_r8(desc + 0x28), 0x10);
    if (f_populate_loot_obj_desc(lid, &it))
        f_push_loot(&it);
}

static void f_cb_bldg_cargo(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (f_loot_count >= F_MAX_LOOT) return;
    char cls[48];
    if (!f_cls(val, cls, sizeof(cls))) return;
    int is_st = f_streq(cls, "BuildingStaticCargoModel");
    int is_rn = f_streq(cls, "BuildingRandomCargoModel");
    if (!is_st && !is_rn) return;
    if (is_st) {
        u64 td = f_r8(val + 0x10);
        if (!f_ok(td) || f_rb(td + 0x18) != 0) return;
    }
    u64 desc = f_r8(val + 0x18);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_CARGO;
    it.entity_id = (int)key;
    if (!f_ok(desc) || !f_rv3(desc + 0x24, &it.pos) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;

    u64 cdesc = is_st ? f_unwrap_display_class(f_r8(desc + 0x30), 0x10)
                      : f_r8(f_r8(val + 0x10) + 0x18);
    if (f_populate_cargo_desc(cdesc, &it))
        f_push_loot(&it);
}

static void f_cb_event_cargo(u64 key, u64 val, void* ctx) {
    (void)ctx;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "LocationEventCargoSpawnPointModel")) return;
    u64 act = f_r8(val + 0x10), opn = f_r8(val + 0x18);
    if (!f_ok(act) || !f_ok(opn) || f_rb(act + 0x18) == 0 || f_rb(opn + 0x18) != 0) return;
    u64 desc = f_r8(val + 0x20);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_CARGO;
    it.entity_id = (int)key;
    if (!f_ok(desc) || !f_rv3(desc + 0x24, &it.pos) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;
    u64 cdesc = f_unwrap_display_class(f_r8(desc + 0x40), 0x10);
    if (f_populate_cargo_desc(cdesc, &it))
        f_push_loot(&it);
}

static void f_cb_alarm_cam(u64 key, u64 val, void* ctx) {
    (void)ctx; (void)key;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "CameraModel")) return;
    u64 desc = f_r8(val + 0x28);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_CAMERA;
    if (!f_ok(desc) || !f_rv3(desc + 0x30, &it.pos) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;
    it.entity_id = f_r32(desc + 0x20);
    u64 bd = f_r8(val + 0x10), ad = f_r8(val + 0x20);
    u8 broken = f_ok(bd) ? f_rb(bd + 0x18) : 0;
    long long ats = f_ok(ad) ? f_r64s(ad + 0x18) : 0;
    it.state = broken ? 2 : (ats > 0 ? 1 : 0);
    f_strcpy(it.name, "Alarm Camera");
    f_push_loot(&it);
}

static void f_cb_sec_panel(u64 key, u64 val, void* ctx) {
    (void)ctx; (void)key;
    if (f_loot_count >= F_MAX_LOOT || !f_cls_is(val, "SecurityPanelModel")) return;
    u64 desc = f_r8(val + 0x18);
    if (!f_ok(desc)) desc = f_r8(val + 0x10);
    f_loot_item it;
    mem_set(&it, 0, sizeof(it));
    it.kind = F_LKIND_PANEL;
    it.rarity = 5;
    if (!f_ok(desc) || (!f_rv3(desc + 0x30, &it.pos) && !f_rv3(desc + 0x38, &it.pos)) || !f_vec_ok(it.pos)) return;
    if (!f_dist2_ok(it.pos, f_loot_scan_range())) return;
    u64 hd = f_r8(val + 0x10);
    it.state = (f_ok(hd) && f_rb(hd + 0x18) != 0) ? 3 : 0;
    f_strcpy(it.name, "Security Panel");
    f_push_loot(&it);
}

static void f_scan_world_obj_dict(unsigned dict_off, unsigned pos_off, int kind, const char* def_lbl) {
    u64 dict = f_r8(s_world_ent + dict_off);
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 4096) return;
    u64 base = entries + 0x20;
    int added = 0;
    for (int i = 0; i < count && f_loot_count < F_MAX_LOOT && added < 64; i++) {
        u64 elem = base + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 m = f_r8(elem + 0x10);
        if (!f_ok(m)) continue;
        u64 pm = f_r8(m + pos_off);
        f_loot_item it;
        mem_set(&it, 0, sizeof(it));
        it.kind = kind;
        if (!f_ok(pm) || !f_rv3(pm + 0x10, &it.pos) || !f_vec_ok(it.pos)) continue;
        if (!f_dist2_ok(it.pos, f_loot_scan_range())) continue;
        if (kind == F_LKIND_CONTAINER) {
            u64 em = f_r8(m + 0x38), ed = f_ok(em) ? f_r8(em + 0x10) : 0;
            if (f_ok(ed) && f_rb(ed + 0x18) != 0) continue;
            it.rarity = 4;
        } else if (kind == F_LKIND_VEHLOOT) {
            u64 cm = f_r8(m + 0x38), cd = f_ok(cm) ? f_r8(cm + 0x10) : 0;
            if (f_ok(cd) && f_rb(cd + 0x18) == 0) continue;
            it.rarity = 2;
        } else if (kind == F_LKIND_DROPPED) {
            it.rarity = 1;
        }
        f_strcpy(it.name, def_lbl);
        if (kind == F_LKIND_DOOR) {
            u64 dsm = f_r8(m + 0x30), rd = f_ok(dsm) ? f_r8(dsm + 0x10) : 0;
            u64 sd = f_ok(rd) ? f_r8(rd + 0x18) : 0;
            char sbuf[24];
            if (f_ok(sd) && f_read_il2cpp_str(f_r8(sd + 0x10), sbuf, sizeof(sbuf)))
                f_snprintf(it.name, sizeof(it.name), "Door: %s", sbuf);
        }
        f_push_loot(&it);
        added++;
    }
}

static void f_scan_station_dict(unsigned dict_off, int kind, unsigned pos_off,
                                const char* exp_cls, unsigned desc_off, const char* exp_mcls,
                                const char* label) {
    u64 dict = f_r8(s_world_ent + dict_off);
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 512) return;
    u64 base = entries + 0x20;
    for (int i = 0; i < count && f_station_count < F_MAX_STATIONS; i++) {
        u64 elem = base + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 desc = f_r8(elem + 0x10);
        if (!f_ok(desc)) continue;
        if (desc_off != 0) {
            if (!exp_mcls || !f_cls_is(desc, exp_mcls)) continue;
            desc = f_r8(desc + desc_off);
            if (!f_ok(desc)) continue;
        }
        if (!f_cls_is(desc, exp_cls)) continue;
        fvec3 p;
        if (!f_rv3(desc + pos_off, &p) || !f_vec_ok(p)) continue;
        f_station* st = &f_stations[f_station_count++];
        st->pos   = p;
        st->kind  = kind;
        st->label = label;
    }
}

static void f_collect_stations(void) {
    f_station_count = 0;
    if (!f_ok(s_world_ent)) return;
    if (g_ui.station_cargo_services)
        f_scan_station_dict(0xF0, 1, 0x3C, "LocationCargoExchangeWorkbenchDescription", 0x20, "CargoExchangeWorkbenchModel", "Cargo Service");
    if (g_ui.station_sell)
        f_scan_station_dict(0x3E0, 0, 0x34, "LocationCargoSellerDescription", 0, 0, "Sell Station");
    if (g_ui.station_traders)
        f_scan_station_dict(0x450, 2, 0x3C, "LocationBarterTraderDescription", 0, 0, "Barter Trader");
    if (g_ui.station_banks)
        f_scan_station_dict(0x468, 3, 0x18, "LocationBankManagerDescription", 0, 0, "Bank");
    if (g_ui.station_cash_withdrawal)
        f_scan_station_dict(0x460, 4, 0x1C, "LocationCashWithdrawalDescription", 0, 0, "Cash Withdrawal");
    if (g_ui.station_launderers)
        f_scan_station_dict(0x458, 5, 0x24, "LocationCharacterLaunderingDescription", 0, 0, "Character Launderer");
}

static void f_collect_roulette(void) {
    f_roulette_present = 0;
    f_roulette_number  = 0;
    f_roulette_phase[0] = 0;
    if (!g_ui.roulette_enabled || !f_ok(s_world_ent)) return;
    u64 dict = f_r8(s_world_ent + 0x478);
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 32) return;
    u64 base = entries + 0x20;
    for (int i = 0; i < count; i++) {
        u64 elem = base + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 model = f_r8(elem + 0x10);
        if (!f_ok(model) || !f_cls_is(model, "RouletteModel")) continue;
        u64 data = f_r8(model + 0x10);
        if (!f_ok(data) || !f_cls_is(data, "RouletteData")) continue;
        u64 wdata = f_r8(data + 0x30);
        if (!f_ok(wdata) || !f_cls_is(wdata, "IntData")) continue;
        int num = f_r32(wdata + 0x18);
        if (num < 0 || num > 36) continue;
        f_roulette_present = 1;
        f_roulette_number  = num;
        u64 pdata = f_r8(data + 0x38);
        u64 pdesc = f_ok(pdata) ? f_r8(pdata + 0x18) : 0;
        char raw_p[32];
        if (f_ok(pdesc) && f_read_il2cpp_str(f_r8(pdesc + 0x10), raw_p, sizeof(raw_p)))
            f_format_pretty_name(raw_p, f_roulette_phase, sizeof(f_roulette_phase));
        if (num > 0) break;
    }
}

static void f_collect_bases(void) {
    f_base_count = 0;
    if (!g_ui.base_enabled || !f_ok(s_world_ent)) return;
    u64 settlement = f_ok(s_battle_model) ? f_r8(s_battle_model + 0x378) : 0;
    if (!f_ok(settlement) && f_ok(s_battle_ent)) settlement = f_r8(s_battle_ent + 0x38);
    u64 slots_dict = f_ok(settlement) ? f_r8(settlement + 0x18) : 0;

    u64 dict = f_r8(s_world_ent + 0x150);
    if (!f_ok(dict)) dict = f_r8(s_world_ent + 0x380);
    if (!f_ok(dict)) return;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 256) return;
    u64 base = entries + 0x20;

    for (int i = 0; i < count && f_base_count < F_MAX_BASES; i++) {
        u64 elem = base + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        int pid = f_r32(elem + 0x08);
        u64 pm  = f_r8(elem + 0x10);
        if (!f_ok(pm)) continue;
        u64 sdesc = f_r8(pm + 0x20);
        u64 desc  = f_r8(pm + 0x28);
        fvec3 pos;
        if (!f_ok(desc) || !f_rv3(desc + 0x10, &pos) || !f_vec_ok(pos)) continue;
        if (!f_dist2_ok(pos, g_ui.base_max_distance > 25.f ? g_ui.base_max_distance : 150.f)) continue;

        u64 pdata = f_r8(pm + 0x10);
        u64 pod   = f_ok(pdata) ? f_r8(pdata + 0x28) : 0;
        unsigned long long owner_id = f_ok(pod) ? (unsigned long long)f_r64s(pod + 0x18) : 0;

        char owner[48]; owner[0] = 0;
        char ctag[16];  ctag[0]  = 0;
        if (f_ok(slots_dict) && f_ok(sdesc)) {
            u64 sent = f_r8(slots_dict + 0x18);
            int scnt = f_r32(slots_dict + 0x20);
            if (f_ok(sent) && scnt > 0 && scnt <= 256) {
                for (int k = 0; k < scnt; k++) {
                    u64 se = sent + 0x20 + (u64)k * 24;
                    if (f_r32(se) < 0) continue;
                    u64 skey = f_r8(se + 0x08), smod = f_r8(se + 0x10);
                    if (f_ok(smod) && (skey == sdesc || f_r8(smod + 0x40) == sdesc)) {
                        u64 com = f_r8(smod + 0x30);
                        if (f_ok(com)) {
                            u64 cod = f_r8(com + 0x38);
                            if (f_ok(cod)) {
                                unsigned long long cid = (unsigned long long)f_r64s(cod + 0x18);
                                if (cid) owner_id = cid;
                            }
                            u64 oc = f_r8(com + 0x40);
                            if (f_ok(oc)) f_read_il2cpp_str(f_r8(oc + 0x18), owner, sizeof(owner));
                            u64 cc = f_r8(com + 0x58);
                            if (f_ok(cc)) f_read_il2cpp_str(f_r8(cc + 0x18), ctag, sizeof(ctag));
                        }
                        break;
                    }
                }
            }
        }
        if (owner_id == 0 && !owner[0]) continue;
        if (!owner[0]) f_strcpy(owner, "Settler");

        f_base_plot* bp = &f_bases[f_base_count++];
        mem_set(bp, 0, sizeof(*bp));
        bp->pos      = pos;
        bp->plot_id  = pid > 0 ? pid : f_r32(pm + 0x18);
        bp->owner_id = owner_id;
        f_strcpy(bp->owner, owner);
        f_strcpy(bp->clan_tag, ctag);

        u64 main_bldg = f_r8(pm + 0x58);
        u64 wall_bldg = f_r8(pm + 0x68);
        bp->buildings = (f_ok(main_bldg) ? 1 : 0) + (f_ok(wall_bldg) ? 1 : 0);
        if (f_ok(main_bldg)) {
            u64 mw = f_r8(main_bldg + 0x60);
            u64 mwd = f_ok(mw) ? f_r8(mw + 0x10) : 0;
            if (f_ok(mwd)) {
                u64 dc = f_r8(mwd + 0x20), cc = f_r8(mwd + 0x28);
                if (f_ok(dc)) bp->dirty_cash = f_r32(dc + 0x18);
                if (f_ok(cc)) bp->clean_cash = f_r32(cc + 0x18);
            }
        }
    }
}

static void f_collect_loot(void) {
    f_loot_count = 0;
    if (!f_ok(s_world_ent)) return;
    if (g_ui.loot_enabled) {
        if (g_ui.loot_nodes) f_walk_dict(f_r8(s_world_ent + 0xB0), f_cb_loot_node, 0, 4096);
        if (g_ui.loot_loose) {
            f_walk_dict(f_r8(s_world_ent + 0xA0), f_cb_random_loot, 0, 4096);
            f_walk_dict(f_r8(s_world_ent + 0x98), f_cb_static_loot, 0, 4096);
        }
        if (g_ui.loot_cargo) {
            f_walk_dict(f_r8(s_world_ent + 0xC8),  f_cb_world_cargo, 0, 4096);
            f_walk_dict(f_r8(s_world_ent + 0x100), f_cb_bldg_cargo,  0, 4096);
            f_walk_dict(f_r8(s_world_ent + 0x260), f_cb_event_cargo, 0, 4096);
        }
        if (g_ui.loot_containers)
            f_scan_world_obj_dict(0x20, 0x28, F_LKIND_CONTAINER, "Container");
        if (g_ui.loot_dropped)
            f_scan_world_obj_dict(0x38, 0x28, F_LKIND_DROPPED, "Dropped Bag");
        if (g_ui.loot_vehicle)
            f_scan_world_obj_dict(0x40, 0x28, F_LKIND_VEHLOOT, "Vehicle Trunk");
    }
    if ((g_ui.loot_enabled || g_ui.object_enabled) && g_ui.loot_doors)
        f_scan_world_obj_dict(0x48, 0x38, F_LKIND_DOOR, "Door");
    if (g_ui.alarm_cameras && f_ok(s_battle_ent)) {
        u64 pb = f_r8(s_battle_ent + 0x40);
        if (f_ok(pb)) f_walk_dict(f_r8(pb + 0x50), f_cb_alarm_cam, 0, 4096);
    }
    if (g_ui.security_panels)
        f_walk_dict(f_r8(s_world_ent + 0xB8), f_cb_sec_panel, 0, 4096);
}

/* ---------- External Memory Write Features (Aimbot, Triggerbot, Recoil, Spread, Reveal, FOV, Atmosphere, Freecam) ---------- */

static int f_key_down(int vk) {
    if (vk <= 0 || !g_get_async_key_state) return 0;
    return (g_get_async_key_state(vk) & 0x8000) != 0;
}

static u64 f_find_updater_in_tree(u64 root, const char* exp_cls, int depth) {
    if (!f_ok(root) || depth > 7) return 0;
    if (f_cls_is(root, exp_cls)) return root;
    if (f_cls_is(root, "CompositeUpdater") ||
        f_cls_is(root, "BattleCameraUpdater") ||
        f_cls_is(root, "BattleCharacterEntityViewUpdater") ||
        f_cls_is(root, "CommonBattleCharacterEntityViewUpdater"))
        return f_find_updater_in_tree(f_r8(root + 0x10), exp_cls, depth + 1);

    u64 items = f_r8(root + 0x10);
    int cnt   = f_r32(root + 0x18);
    if (f_ok(items) && cnt > 0 && cnt <= 256) {
        int cap = f_r32(items + 0x18);
        if (cap >= cnt && cap <= 512) {
            for (int i = 0; i < cnt; i++) {
                u64 f = f_find_updater_in_tree(f_r8(items + 0x20 + (u64)i * 8), exp_cls, depth + 1);
                if (f) return f;
            }
        }
    }
    return 0;
}

static u64 f_find_player_child_updater(const char* exp_cls) {
    u64 pu = f_ok(s_battle_updater) ? f_r8(s_battle_updater + 0x110) : 0;
    if (f_ok(pu)) {
        u64 found = f_find_updater_in_tree(f_r8(pu + 0x68), exp_cls, 0);
        if (found) return found;
    }
    u64 dict = f_ok(s_battle_ent_updater) ? f_r8(s_battle_ent_updater + 0x30)
             : (f_ok(s_battle_updater) ? f_r8(s_battle_updater + 0xC0) : 0);
    if (!f_ok(dict)) return 0;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 256) return 0;
    u64 loc_char = (f_local_actor_idx >= 0) ? f_actors[f_local_actor_idx].srv_addr : 0;
    for (int i = 0; i < count; i++) {
        u64 elem = entries + 0x20 + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 peu = f_r8(elem + 0x10);
        if (!f_ok(peu) || !f_cls_is(peu, "PlayerEntityModelUpdater")) continue;
        if (f_ok(loc_char) && f_r8(peu + 0x10) != loc_char) continue;
        for (unsigned off = 0x20; off <= 0x70; off += 8) {
            u64 f = f_find_updater_in_tree(f_r8(peu + off), exp_cls, 0);
            if (f) return f;
        }
    }
    return 0;
}

/* 1. No Recoil & No Spread */
static void f_apply_no_recoil_and_spread(void) {
    if (g_ui.no_recoil_enabled && g_ui.no_recoil_percent > 0) {
        u64 rec_upd = f_ok(s_battle_updater) ? f_r8(s_battle_updater + 0x168) : 0;
        if (!f_ok(rec_upd) || !f_cls_is(rec_upd, "SpriteRecoilModelUpdater"))
            rec_upd = f_find_player_child_updater("SpriteRecoilModelUpdater");
        if (f_ok(rec_upd)) {
            float factor = (g_ui.no_recoil_percent >= 100) ? 0.0f : (1.0f - (float)g_ui.no_recoil_percent * 0.01f);
            if (factor <= 0.001f) {
                u8 zero_state[0x2D];
                mem_set(zero_state, 0, sizeof(zero_state));
                f_w(rec_upd + 0x38, zero_state, sizeof(zero_state));
                u64 rmod = f_r8(rec_upd + 0x30);
                if (f_ok(rmod)) f_w8(rmod + 0x10, 0);
            } else {
                u64 rmod = f_r8(rec_upd + 0x30);
                if (f_ok(rmod)) {
                    float rx = f_rf(rmod + 0x10) * factor;
                    float ry = f_rf(rmod + 0x14) * factor;
                    f_wf(rmod + 0x10, rx);
                    f_wf(rmod + 0x14, ry);
                }
            }
        }
    }

    if (g_ui.no_spread_enabled && g_ui.no_spread_percent > 0) {
        float factor = (g_ui.no_spread_percent >= 100) ? 0.0f : (1.0f - (float)g_ui.no_spread_percent * 0.01f);
        u64 sp_upd = f_find_player_child_updater("PlayerFakeSpreadModelUpdater");
        if (f_ok(sp_upd)) {
            if (factor <= 0.001f) {
                u8 zero_sp[0x14];
                mem_set(zero_sp, 0, sizeof(zero_sp));
                f_w(sp_upd + 0x4C, zero_sp, sizeof(zero_sp));
                u64 fm = f_r8(sp_upd + 0x10);
                if (f_ok(fm)) {
                    float z3[3] = { 0.0f, 0.0f, 0.0f };
                    f_w(fm + 0x10, z3, 12);
                }
            } else {
                float tsp = f_rf(sp_upd + 0x5C);
                if (f_isfinite(tsp)) f_wf(sp_upd + 0x5C, tsp * factor);
            }
        }
        if (f_local_actor_idx >= 0) {
            u64 lchar = f_actors[f_local_actor_idx].srv_addr;
            u64 pmod  = f_ok(lchar) ? f_r8(lchar + 0x10) : 0;
            u64 sargs = f_ok(pmod) ? f_r8(pmod + 0x220) : 0;
            if (f_ok(sargs)) {
                float cur_sp = f_rf(sargs + 0x14);
                if (f_isfinite(cur_sp) && cur_sp != 0.0f)
                    f_wf(sargs + 0x14, cur_sp * factor);
                if (factor <= 0.001f)
                    f_w8(sargs + 0x20, 0);
            }
        }
    }
}

/* 2. Instant Container Reveal */
static u64 f_find_reveal_in_pool(u64 pool) {
    if (!f_ok(pool)) return 0;
    u64 dict = f_r8(pool + 0x10);
    if (!f_ok(dict)) return 0;
    u64 entries = f_r8(dict + 0x18);
    int count   = f_r32(dict + 0x20);
    if (!f_ok(entries) || count <= 0 || count > 256) return 0;
    for (int i = 0; i < count; i++) {
        u64 elem = entries + 0x20 + (u64)i * 24;
        if (f_r32(elem) < 0) continue;
        u64 op = f_r8(elem + 0x10);
        if (!f_ok(op)) continue;
        u64 fr = f_r8(op + 0x20);
        if (f_ok(fr) && f_cls_is(fr, "InventoryCellsRevealUpdater")) return fr;
        u64 list  = f_r8(op + 0x10);
        u64 items = f_ok(list) ? f_r8(list + 0x10) : 0;
        int icnt  = f_ok(list) ? f_r32(list + 0x18) : 0;
        if (f_ok(items) && icnt > 0 && icnt <= 64) {
            for (int j = 0; j < icnt; j++) {
                u64 obj = f_r8(items + 0x20 + (u64)j * 8);
                if (f_ok(obj) && f_cls_is(obj, "InventoryCellsRevealUpdater")) return obj;
            }
        }
    }
    return 0;
}

static void f_apply_fast_reveal(void) {
    if (!g_ui.fast_reveal_enabled || !f_ok(s_battle_ent_updater)) return;
    u64 rev = f_find_reveal_in_pool(f_r8(s_battle_ent_updater + 0x58));
    if (!f_ok(rev) || f_rb(rev + 0x40) == 0) return;

    u64 list  = f_r8(rev + 0x20);
    int count = f_ok(list) ? f_r32(list + 0x18) : 0;
    u64 items = f_ok(list) ? f_r8(list + 0x10) : 0;
    if (!f_ok(items) || count <= 0 || count > 512) return;

    #pragma pack(push, 4)
    struct {
        int   state;
        float scan_dur;
        u64   shine_dur;
        u64   icon_dur;
        float scan_end;
        float shine_end;
        float icon_end;
    } st;
    #pragma pack(pop)

    for (int i = 0; i < count; i++) {
        u64 slot = f_r8(items + 0x20 + (u64)i * 8);
        if (!f_ok(slot) || !f_r(slot + 0x80, &st, sizeof(st))) continue;
        if (st.state == 0 || st.state == 1) {
            if (st.state == 1 && st.scan_dur == 0.0f && st.scan_end == 0.0f) continue;
            st.state    = 1;
            st.scan_dur = 0.0f;
            st.scan_end = 0.0f;
            f_w(slot + 0x80, &st, sizeof(st));
        } else if (st.state == 2) {
            if (st.shine_end == 0.0f && st.icon_end == 0.0f) continue;
            st.shine_end = 0.0f;
            st.icon_end  = 0.0f;
            f_w(slot + 0x80, &st, sizeof(st));
        }
    }
}

/* 3. Custom Camera FOV */
static int s_was_fov_applied;

static void f_write_fov_if_valid(u64 addr, float target_fov) {
    float cur = f_rf(addr);
    if (f_isfinite(cur) && cur >= 10.0f && cur <= 175.0f) {
        if (cur < target_fov - 0.05f || cur > target_fov + 0.05f)
            f_wf(addr, target_fov);
    }
}

static void f_patch_lens_fov(u64 cam_obj, float target_fov, int depth) {
    if (!f_ok(cam_obj) || depth > 5) return;
    char cls[48];
    if (f_cls(cam_obj, cls, sizeof(cls))) {
        if (f_streq(cls, "CinemachineVirtualCamera")) {
            f_write_fov_if_valid(cam_obj + 0xB8,  target_fov);
            f_write_fov_if_valid(cam_obj + 0x108, target_fov);
            return;
        }
        if (f_streq(cls, "MixingCamera") || f_streq(cls, "ZoomCamera")) {
            f_write_fov_if_valid(cam_obj + 0xC0, target_fov);
            u64 arr = f_r8(cam_obj + 0xA8);
            int cnt = f_ok(arr) ? f_r32(arr + 0x18) : 0;
            if (cnt > 0 && cnt <= 32) {
                for (int i = 0; i < cnt; i++)
                    f_patch_lens_fov(f_r8(arr + 0x20 + (u64)i * 8), target_fov, depth + 1);
            }
            if (f_streq(cls, "ZoomCamera")) {
                f_patch_lens_fov(f_r8(cam_obj + 0x1C8), target_fov, depth + 1);
                f_patch_lens_fov(f_r8(cam_obj + 0x1D0), target_fov, depth + 1);
            }
            return;
        }
        if (f_streq(cls, "CinemachineBrain")) {
            f_write_fov_if_valid(cam_obj + 0xB0, target_fov);
            f_patch_lens_fov(f_r8(cam_obj + 0xA0), target_fov, depth + 1);
            return;
        }
        if (f_streq(cls, "BattleScreenView")) {
            f_patch_lens_fov(f_r8(cam_obj + 0xA8),  target_fov, depth + 1);
            f_patch_lens_fov(f_r8(cam_obj + 0x118), target_fov, depth + 1);
            for (unsigned off = 0xD0; off <= 0x110; off += 8)
                f_patch_lens_fov(f_r8(cam_obj + off), target_fov, depth + 1);
            return;
        }
    }
}

static void f_apply_custom_fov(void) {
    if (!g_ui.custom_camera_fov_enabled && !s_was_fov_applied) return;
    float tfov = g_ui.custom_camera_fov_enabled ? rr_clampf(g_ui.custom_camera_fov, 50.0f, 140.0f) : 60.0f;

    if (f_ok(s_battle_ent_updater)) {
        u64 mbu = f_r8(s_battle_ent_updater + 0x100);
        if (f_ok(mbu)) {
            f_patch_lens_fov(f_r8(mbu + 0x10), tfov, 0);
            f_patch_lens_fov(f_r8(mbu + 0x60), tfov, 0);
        }
        u64 sc = f_r8(s_battle_ent_updater + 0x68);
        if (f_ok(sc)) {
            u64 s1 = f_r8(sc + 0x28), s2 = f_r8(sc + 0x578);
            if (f_ok(s1)) { f_patch_lens_fov(s1, tfov, 0); f_patch_lens_fov(f_r8(s1 + 0x20), tfov, 0); }
            if (f_ok(s2)) { f_patch_lens_fov(s2, tfov, 0); f_patch_lens_fov(f_r8(s2 + 0x20), tfov, 0); }
        }
    }
    if (f_ok(s_battle_updater)) {
        f_patch_lens_fov(f_r8(s_battle_updater + 0x10), tfov, 0);
        u64 atu = f_r8(s_battle_updater + 0x1B8);
        if (f_ok(atu)) f_patch_lens_fov(f_r8(atu + 0x48), tfov, 0);
    }
    if (f_ok(s_cam)) {
        u64 cgo = f_r8(s_cam + 0x30);
        if (f_ok(cgo)) {
            u64 br = f_find_component(cgo, "CinemachineBrain");
            if (f_ok(br)) f_patch_lens_fov(br, tfov, 0);
        }
    }
    s_was_fov_applied = g_ui.custom_camera_fov_enabled;
}

/* 4. World Atmosphere (SkySettings Fog & Sky Glow) */
static u64 s_sky_ctrl;
static u64 s_sky_settings;
static u64 s_sky_world;
static u32 s_sky_search_tick;
static u8  s_orig_sky[11][16];

static void f_apply_world_atmosphere(void) {
    static const unsigned k_sky_offs[11] = {
        0x84, 0x98, 0x240, 0x258, 0x268, 0x278, 0x288, 0x2CC, 0x2D8, 0x2E0, 0x324
    };
    static const unsigned k_sky_sz[11] = {
        1, 4, 1, 16, 16, 16, 16, 4, 4, 1, 1
    };

    int custom_fog = g_ui.world_custom_fog && !g_ui.world_no_fog;
    int active     = g_ui.world_no_fog || custom_fog || (g_ui.world_sky_glow > 0.5f);

    if (s_sky_settings != 0) {
        int valid = active && s_sky_world == s_world_ent &&
                    f_ok(s_sky_ctrl) && f_cls_is(s_sky_ctrl, "SkyController") &&
                    f_r8(s_sky_ctrl + 0x20) == s_sky_settings &&
                    f_ok(s_sky_settings) && f_cls_is(s_sky_settings, "SkySettings");
        if (!valid) {
            if (f_ok(s_sky_settings) && f_cls_is(s_sky_settings, "SkySettings")) {
                for (int i = 0; i < 11; i++)
                    f_w(s_sky_settings + k_sky_offs[i], s_orig_sky[i], k_sky_sz[i]);
            }
            s_sky_settings = 0;
            s_sky_ctrl     = 0;
        }
    }
    if (!active || !f_ok(s_world_ent) || !f_ok(s_gom)) return;

    if (s_sky_settings == 0) {
        if (s_sky_world == s_world_ent && (s_frame_counter - s_sky_search_tick) < 90u) return;
        s_sky_search_tick = s_frame_counter;
        s_sky_world       = s_world_ent;

        u64 ctrl = 0;
        static const unsigned loffs[3] = { 0x18, 0x08, 0x28 };
        for (int li = 0; li < 3 && !ctrl; li++) {
            u64 head = f_r8(s_gom + loffs[li]);
            if (!f_ok(head)) continue;
            u64 node = f_r8(head + 0x08);
            for (int step = 0; step < 2048 && f_ok(node) && node != head; step++) {
                u64 go = f_r8(node + 0x10);
                if (f_ok(go)) {
                    ctrl = f_find_component(go, "SkyController");
                    if (f_ok(ctrl)) break;
                }
                u64 next = f_r8(node + 0x08);
                if (next == node) break;
                node = next;
            }
        }
        u64 cand = f_ok(ctrl) ? f_r8(ctrl + 0x20) : 0;
        if (!f_ok(cand) || !f_cls_is(cand, "SkySettings")) return;
        for (int i = 0; i < 11; i++) {
            if (!f_r(cand + k_sky_offs[i], s_orig_sky[i], k_sky_sz[i])) return;
        }
        s_sky_ctrl     = ctrl;
        s_sky_settings = cand;
    }

    u8 b_on = 1, b_off = 0;
    float glow_v = g_ui.world_sky_glow * 0.01f;
    float dens_v = g_ui.world_fog_density * 0.001f;
    float dist_v = g_ui.world_fog_distance;
    float fcol[4] = { 0.58f, 0.22f, 0.98f, 1.0f };
    if (g_ui.world_fog_theme == 1)      { fcol[0] = 0.12f; fcol[1] = 0.85f; fcol[2] = 1.00f; }
    else if (g_ui.world_fog_theme == 2) { fcol[0] = 0.95f; fcol[1] = 0.15f; fcol[2] = 0.28f; }
    else if (g_ui.world_fog_theme == 3) { fcol[0] = 0.12f; fcol[1] = 0.92f; fcol[2] = 0.48f; }
    else if (g_ui.world_fog_theme == 4) { fcol[0] = 1.00f; fcol[1] = 0.55f; fcol[2] = 0.18f; }

    int sg_on = (g_ui.world_sky_glow > 0.5f);
    const void* vals[11] = {
        sg_on ? (const void*)&b_on     : s_orig_sky[0],
        sg_on ? (const void*)&glow_v   : s_orig_sky[1],
        g_ui.world_no_fog ? (const void*)&b_off : (custom_fog ? (const void*)&b_on : s_orig_sky[2]),
        custom_fog ? (const void*)fcol : s_orig_sky[3],
        custom_fog ? (const void*)fcol : s_orig_sky[4],
        custom_fog ? (const void*)fcol : s_orig_sky[5],
        custom_fog ? (const void*)fcol : s_orig_sky[6],
        custom_fog ? (const void*)&dens_v : s_orig_sky[7],
        custom_fog ? (const void*)&dist_v : s_orig_sky[8],
        custom_fog ? (const void*)&b_off  : s_orig_sky[9],
        custom_fog ? (const void*)&b_off  : s_orig_sky[10]
    };
    for (int i = 0; i < 11; i++)
        f_w(s_sky_settings + k_sky_offs[i], vals[i], k_sky_sz[i]);
}

/* 5. 3D Freecam */
static int   s_freecam_active;
static fvec3 s_freecam_pos;
static float s_freecam_yaw;
static float s_freecam_pitch;
static float s_freecam_lock_yaw;
static float s_freecam_lock_pitch;
static u32   s_freecam_last_ms;
static u64   s_freecam_last_bm;

static void f_update_freecam(u64 rot_input, u64 battle_input, u32 now_ms) {
    if (!g_ui.freecam_enabled || !f_ok(s_battle_model)) {
        if (s_freecam_active && f_ok(rot_input)) {
            float q[4];
            rr_euler_to_quat(s_freecam_lock_yaw, s_freecam_lock_pitch, 0.0f, q);
            f_wf(rot_input + 0x10, s_freecam_lock_yaw);
            f_wf(rot_input + 0x14, s_freecam_lock_pitch);
            f_w(rot_input + 0x1C, q, 16);
        }
        s_freecam_active = 0;
        return;
    }

    float cyaw   = f_ok(rot_input) ? f_rf(rot_input + 0x10) : 0.0f;
    float cpitch = f_ok(rot_input) ? f_rf(rot_input + 0x14) : 0.0f;
    if (!s_freecam_active || s_freecam_last_bm != s_battle_model) {
        s_freecam_pos        = s_vp_ok ? s_cam_pos : (f_local_actor_idx >= 0 ? f_actors[f_local_actor_idx].head : (fvec3){0,2,0});
        s_freecam_yaw        = cyaw;
        s_freecam_pitch      = cpitch;
        s_freecam_lock_yaw   = cyaw;
        s_freecam_lock_pitch = cpitch;
        s_freecam_last_ms    = now_ms;
        s_freecam_last_bm    = s_battle_model;
        s_freecam_active     = 1;
    }

    u32 dt_ms = (now_ms > s_freecam_last_ms) ? (now_ms - s_freecam_last_ms) : 16u;
    if (dt_ms > 60u) dt_ms = 60u;
    s_freecam_last_ms = now_ms;
    float dt = (float)dt_ms * 0.001f;

    s_freecam_yaw   = cyaw;
    s_freecam_pitch = cpitch;

    float sy = rr_sinf(s_freecam_yaw),   cy = rr_cosf(s_freecam_yaw);
    float sp = rr_sinf(s_freecam_pitch), cp = rr_cosf(s_freecam_pitch);
    fvec3 fwd   = { sy * cp, -sp, cy * cp };
    fvec3 right = { cy,      0.0f, -sy };
    fvec3 up    = { sy * sp,  cp, cy * sp };

    if (!g_ui.menu_open) {
        float in_f = 0.0f, in_s = 0.0f, in_u = 0.0f;
        if (f_key_down('W') || f_key_down('Z')) in_f += 1.0f;
        if (f_key_down('S'))                    in_f -= 1.0f;
        if (f_key_down('D'))                    in_s += 1.0f;
        if (f_key_down('A') || f_key_down('Q')) in_s -= 1.0f;
        if (f_key_down(0x20) || f_key_down('E')) in_u += 1.0f; /* Space / E */
        if (f_key_down(0x11) || f_key_down('C')) in_u -= 1.0f; /* Ctrl / C */

        fvec3 md = {
            fwd.x * in_f + right.x * in_s,
            fwd.y * in_f + right.y * in_s + in_u,
            fwd.z * in_f + right.z * in_s
        };
        float lsq = md.x*md.x + md.y*md.y + md.z*md.z;
        if (lsq > 1e-4f) {
            float inv = 1.0f / f_sqrtf(lsq);
            float spd = g_ui.freecam_speed < 2.0f ? 2.0f : g_ui.freecam_speed;
            if (f_key_down(0x10)) spd *= 2.5f; /* Shift boost */
            s_freecam_pos.x += md.x * inv * spd * dt;
            s_freecam_pos.y += md.y * inv * spd * dt;
            s_freecam_pos.z += md.z * inv * spd * dt;
        }
    }

    /* Freeze character input on server while flying */
    if (f_ok(battle_input)) {
        float z2[2] = { 0.0f, 0.0f };
        float lk[2] = { s_freecam_lock_yaw, s_freecam_lock_pitch };
        f_w(battle_input + 0x10, z2, 8);
        f_w(battle_input + 0x18, lk, 8);
        f_wb(battle_input + 0x60, 0);
        f_wb(battle_input + 0x34, 0);
    }
    u64 mim = f_r8(s_battle_model + 0x48);
    if (f_ok(mim)) {
        float z2[2] = { 0.0f, 0.0f };
        f_w(mim + 0x10, z2, 8);
    }

    /* Write Freecam state to BattleCameraModel (+0x358 or discovered offset) */
    u64 bcm = f_bm_find_field(0x358u, 0x580u, RR_K_BATTLE_CAMERA, "BattleCameraModel", &s_bm_bcm_off);
    if (f_ok(bcm)) {
        float q[4];
        rr_euler_to_quat(s_freecam_yaw, s_freecam_pitch, 0.0f, q);
        f_wv3(bcm + 0x10, s_freecam_pos);
        f_w(bcm + 0x1C, q, 16);
        f_wv3(bcm + 0x3C, fwd);
        f_wv3(bcm + 0x48, right);
        f_wv3(bcm + 0x54, up);
    }
}

/* 6. Aimbot (Memory Aimbot + Silent Aim + Cubic Bezier + Multi-Octave Noise) & Triggerbot */
static int   s_locked_aim_id;
static float s_bezier_init_err;
static float s_bezier_arc_sign = 1.0f;
static u32   s_bezier_last_ms;
static u32   s_aim_last_ms;
static u32   s_trig_next_ms;

static fvec3 f_get_actor_aim_bone(const f_actor* a) {
    if (a->has_bones && !a->is_in_vehicle) {
        if (g_ui.aim_bone == 0) {
            fvec3 h = a->bones[4];
            h.y += 0.04f;
            return h;
        }
        if (g_ui.aim_bone == 1) return a->bones[3];
        if (g_ui.aim_bone == 2) return a->bones[2];
        if (g_ui.aim_bone == 3) return a->bones[0];
    }
    float th = (a->is_crouching || a->is_in_vehicle) ? 1.25f : 1.75f;
    float bf = 0.90f;
    if (g_ui.aim_bone == 1) bf = 0.80f;
    else if (g_ui.aim_bone == 2) bf = 0.68f;
    else if (g_ui.aim_bone == 3) bf = 0.50f;
    return (fvec3){ a->pos.x, a->pos.y + th * bf, a->pos.z };
}

static int f_is_aim_eligible(const f_actor* a) {
    if (!a->valid || a->is_local || a->is_dead) return 0;
    if (g_ui.aim_skip_knocked && a->is_knocked) return 0;
    if (a->is_friend || rr_ui_is_friend(&g_ui, a->entity_id)) return 0;
    if (!g_ui.aim_target_clan && a->is_clan_mate) return 0;
    if (!g_ui.aim_target_police && a->is_police_coworker) return 0;
    if (g_ui.only_robbers && a->role != F_ROLE_ROBBER) return 0;
    return 1;
}

static void f_apply_combat_aim_and_trigger(float sw, float sh, int* out_best_idx, float* out_sx, float* out_sy) {
    *out_best_idx = -1;
    if (!s_vp_ok || !f_ok(s_battle_model)) return;

    u32 now_ms = SDL_GetTicks();
    u64 rot_input = f_bm_find_field(0x40u, 0x180u, RR_K_PLAYER_ROT_INPUT, "PlayerRotationInputModel", &s_bm_rot_off);
    if (!f_ok(rot_input) && f_ok(s_battle_updater)) {
        u64 au = f_r8(s_battle_updater + 0x1B8);
        if (f_ok(au)) {
            u64 cand = f_r8(au + 0x38);
            if (f_ok(cand) && f_is_klass_or_name(cand, RR_K_PLAYER_ROT_INPUT, "PlayerRotationInputModel"))
                rot_input = cand;
        }
    }

    u64 battle_input = f_bm_find_field(0x50u, 0x180u, RR_K_BATTLE_INPUT, "BattleInputModel", &s_bm_binp_off);

    /* Freecam check first */
    f_update_freecam(rot_input, battle_input, now_ms);
    if (s_freecam_active) return;

    float scx = sw * 0.5f, scy = sh * 0.5f;
    float fov_r = g_ui.aim_fov_px < 15.0f ? 15.0f : g_ui.aim_fov_px;

    int mem_held = g_ui.memory_aim_enabled && !g_ui.menu_open && f_key_down(g_ui.aim_key);
    int sil_held = g_ui.silent_aim_enabled && !g_ui.menu_open && f_key_down(g_ui.silent_aim_key);
    int aim_held = mem_held || sil_held;

    if (!aim_held) s_locked_aim_id = 0;

    int best_idx = -1;
    float best_score = 1e30f;

    /* 1. Sticky lock retention */
    if (aim_held && s_locked_aim_id > 0) {
        for (int i = 0; i < f_actor_count; i++) {
            const f_actor* a = &f_actors[i];
            if (a->entity_id == s_locked_aim_id && f_is_aim_eligible(a)) {
                float dx = a->pos.x - s_cam_pos.x, dy = a->pos.y - s_cam_pos.y, dz = a->pos.z - s_cam_pos.z;
                float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
                if (dist <= g_ui.aim_max_distance) {
                    float sx = 0, sy = 0;
                    if (f_w2s(f_get_actor_aim_bone(a), sw, sh, &sx, &sy)) {
                        float ex = sx - scx, ey = sy - scy;
                        if (ex*ex + ey*ey <= fov_r * fov_r) {
                            best_idx = i;
                            *out_sx = sx;
                            *out_sy = sy;
                        }
                    }
                }
                break;
            }
        }
        if (best_idx < 0) s_locked_aim_id = 0;
    }

    /* 2. Search best target in FOV */
    if (best_idx < 0) {
        for (int i = 0; i < f_actor_count; i++) {
            const f_actor* a = &f_actors[i];
            if (!f_is_aim_eligible(a)) continue;
            float dx = a->pos.x - s_cam_pos.x, dy = a->pos.y - s_cam_pos.y, dz = a->pos.z - s_cam_pos.z;
            float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
            if (dist > g_ui.aim_max_distance) continue;

            fvec3 aim_pt = f_get_actor_aim_bone(a);
            float sx = 0, sy = 0;
            if (!f_w2s(aim_pt, sw, sh, &sx, &sy)) continue;
            float ex = sx - scx, ey = sy - scy;
            float fd = f_sqrtf(ex*ex + ey*ey);
            if (fd > fov_r) continue;

            float score = g_ui.aim_closest_first ? dist : fd;
            if (score < best_score) {
                best_score = score;
                best_idx = i;
                *out_sx = sx;
                *out_sy = sy;
            }
        }
    }

    *out_best_idx = best_idx;

    /* 3. Execute Aimbot rotation writes when holding Aim Key */
    if (aim_held && best_idx >= 0 && f_ok(rot_input)) {
        const f_actor* tgt = &f_actors[best_idx];
        s_locked_aim_id = tgt->entity_id;
        fvec3 aim_world = f_get_actor_aim_bone(tgt);

        fvec3 eye = s_cam_pos;
        u64 bcm = f_bm_find_field(0x358u, 0x580u, RR_K_BATTLE_CAMERA, "BattleCameraModel", &s_bm_bcm_off);
        if (f_ok(bcm)) {
            fvec3 bcp;
            if (f_rv3(bcm + 0x10, &bcp) && f_vec_ok(bcp)) eye = bcp;
        }

        float dx = aim_world.x - eye.x;
        float dy = aim_world.y - eye.y;
        float dz = aim_world.z - eye.z;
        float horiz = f_sqrtf(dx*dx + dz*dz);
        if (horiz >= 0.05f) {
            float des_yaw   = rr_atan2f(dx, dz);
            float des_pitch = -rr_atan2f(dy, horiz);
            float cur_yaw   = f_rf(rot_input + 0x10);
            float cur_pitch = f_rf(rot_input + 0x14);

            if (f_isfinite(cur_yaw) && f_isfinite(cur_pitch)) {
                u32 dt_ms = (s_aim_last_ms != 0 && now_ms > s_aim_last_ms) ? (now_ms - s_aim_last_ms) : 16u;
                if (dt_ms < 2u)  dt_ms = 2u;
                if (dt_ms > 28u) dt_ms = 28u;
                s_aim_last_ms = now_ms;

                if (sil_held) {
                    /* Silent Aim: write look directly to BattleInputModel (+0x18/+0x1C/+0x32) */
                    static u32 s_sil_rng = 0xA53C9E4Du;
                    s_sil_rng ^= now_ms * 0x45D9F3Bu;
                    s_sil_rng ^= s_sil_rng << 13;
                    s_sil_rng ^= s_sil_rng >> 17;
                    s_sil_rng ^= s_sil_rng << 5;
                    int roll = (int)(s_sil_rng % 100u);
                    if (roll < g_ui.aim_silent_hit_chance && f_ok(battle_input)) {
                        if (f_rb(battle_input + 0x34) != 0)
                            f_w32(battle_input + 0x38, 0);
                        f_wf(battle_input + 0x18, des_yaw);
                        f_wf(battle_input + 0x1C, des_pitch);
                        f_wb(battle_input + 0x32, 1);
                    }
                }
                if (mem_held) {
                    /* Memory Aimbot: Cubic Bezier + Multi-Octave Human Noise */
                    float err_yaw   = rr_wrap_pi(des_yaw - cur_yaw);
                    float err_pitch = des_pitch - cur_pitch;
                    float err_dist  = f_sqrtf(err_yaw*err_yaw + err_pitch*err_pitch);

                    float st_yaw = err_yaw, st_pitch = err_pitch, spd_mult = 1.0f;
                    if ((g_ui.aim_bezier_enabled || g_ui.aim_noise_enabled) && err_dist > 0.0002f) {
                        if ((now_ms - s_bezier_last_ms) > 85u || s_bezier_init_err < 0.001f || err_dist > s_bezier_init_err * 1.18f) {
                            s_bezier_init_err = (err_dist > 0.025f) ? err_dist : 0.025f;
                            s_bezier_arc_sign = (err_yaw >= 0.0f) ? 1.0f : -1.0f;
                        }
                        s_bezier_last_ms = now_ms;

                        float t = rr_clampf(1.0f - (err_dist / s_bezier_init_err), 0.0f, 1.0f);
                        float t_look = rr_clampf(t + (1.0f - t) * 0.32f, 0.0f, 1.0f);
                        float t_sec = (float)(now_ms % 600000u) * 0.001f;

                        float bf = t_look, bp = 0.0f;
                        rr_ui_eval_bezier(&g_ui, t_look, t_sec, 1, &bf, &bp);

                        float dyaw   = err_yaw / err_dist;
                        float dpitch = err_pitch / err_dist;
                        float pyaw   = -dpitch * s_bezier_arc_sign;
                        float ppitch =  dyaw   * s_bezier_arc_sign;

                        float denom    = ((1.0f - t) > 0.06f) ? (1.0f - t) : 0.06f;
                        float fwd_gain = rr_clampf((bf - t) / (denom * 0.32f), 0.35f, 1.85f);
                        float perp_rad = bp * (err_dist * 0.72f + 0.012f);

                        st_yaw   = err_yaw   * fwd_gain + pyaw   * perp_rad;
                        st_pitch = err_pitch * fwd_gain + ppitch * perp_rad;

                        if (g_ui.aim_bezier_enabled) {
                            float sp  = rr_clampf(g_ui.aim_bezier_speed_profile, 0.20f, 3.00f);
                            float rem = rr_clampf(1.0f - t * 0.82f, 0.08f, 1.0f);
                            spd_mult  = rr_clampf(0.45f + 0.95f * rr_pow_approx(rem, sp - 1.0f), 0.35f, 2.15f);
                        }
                    }

                    float dt = (float)dt_ms;
                    float eff_sm = (g_ui.aim_smooth < 1.0f) ? 1.0f : g_ui.aim_smooth;
                    float resp_ms = 16.0f + (eff_sm - 1.0f) * 11.5f;
                    float alpha_y = rr_clampf((dt / (resp_ms + dt)) * spd_mult, 0.01f, 0.92f);
                    float alpha_p = f_key_down(0x01)
                        ? rr_clampf((dt / (resp_ms * 0.82f + dt)) * spd_mult, 0.01f, 0.94f)
                        : alpha_y;

                    float step_y = st_yaw   * alpha_y;
                    float step_p = st_pitch * alpha_p;
                    float max_step = dt * 0.042f;
                    step_y = rr_clampf(step_y, -max_step, max_step);
                    step_p = rr_clampf(step_p, -max_step, max_step);

                    float new_yaw   = rr_wrap_pi(cur_yaw + step_y);
                    float new_pitch = rr_clampf(cur_pitch + step_p, -1.553343f, 1.553343f);
                    float cur_roll  = f_rf(rot_input + 0x18);
                    if (!f_isfinite(cur_roll)) cur_roll = 0.0f;

                    float q[4];
                    rr_euler_to_quat(new_yaw, new_pitch, cur_roll, q);
                    f_wf(rot_input + 0x10, new_yaw);
                    f_wf(rot_input + 0x14, new_pitch);
                    f_w(rot_input + 0x1C, q, 16);
                    f_wf(rot_input + 0x2C, step_y);
                    f_wf(rot_input + 0x30, step_p);

                    if (f_ok(battle_input)) {
                        f_wf(battle_input + 0x18, new_yaw);
                        f_wf(battle_input + 0x1C, new_pitch);
                        f_wb(battle_input + 0x32, 1);
                    }
                }
            }
        }
    }

    /* 4. Triggerbot */
    if (g_ui.trigger_enabled && !g_ui.menu_open && f_key_down(g_ui.trigger_key) && now_ms >= s_trig_next_ms) {
        float focal_px = sh * 0.85f;
        int hit = 0;
        for (int i = 0; i < f_actor_count && !hit; i++) {
            const f_actor* a = &f_actors[i];
            if (!f_is_aim_eligible(a)) continue;
            float dx = a->pos.x - s_cam_pos.x, dy = a->pos.y - s_cam_pos.y, dz = a->pos.z - s_cam_pos.z;
            float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
            if (dist < 0.5f || dist > g_ui.trigger_max_distance) continue;

            fvec3 pts[3] = { a->head, a->bones[2], a->bones[0] };
            float rads[3] = { 0.16f, 0.24f, 0.23f };
            for (int p = 0; p < 3; p++) {
                float sx = 0, sy = 0;
                if (!f_w2s(pts[p], sw, sh, &sx, &sy)) continue;
                float hr = rr_clampf((rads[p] / dist) * focal_px, 3.5f, 28.0f);
                float ex = sx - scx, ey = sy - scy;
                if (ex*ex + ey*ey <= hr*hr) { hit = 1; break; }
            }
        }
        if (hit) {
            if (f_ok(battle_input)) f_wb(battle_input + 0x34, 1);
            u64 si_upd = f_find_player_child_updater("ShotIntentionUpdater");
            if (f_ok(si_upd)) {
                u64 sinp = f_r8(si_upd + 0x20);
                if (f_ok(sinp) && f_cls_is(sinp, "InputModel"))
                    f_wb(sinp + 0x10, 1);
            }
            u32 cd = (u32)(g_ui.trigger_cooldown_ms < 80 ? 80 : g_ui.trigger_cooldown_ms);
            s_trig_next_ms = now_ms + cd;
        }
    }
}

/* ---------- Overlay ESP & HUD Rendering ---------- */

static rr_color f_rgba(float r, float g, float b, float a) {
    rr_color c = { r, g, b, a };
    return c;
}

static void f_rounded_rect(float x, float y, float w, float h, float rad, rr_color c) {
    (void)rad;
    rdr_rect(x, y, w, h, c);
}

static void f_rounded_rect_outline(float x, float y, float w, float h, float rad, float thick, rr_color c) {
    (void)rad;
    rdr_rect_outline(x, y, w, h, thick, c);
}

static const rr_color F_COL_WHITE    = { 0.97f, 0.98f, 0.99f, 1.0f };
static const rr_color F_COL_FRIEND   = { 0.180f, 0.960f, 0.620f, 1.0f }; /* #2EF59E Party/Friend Mint */
static const rr_color F_COL_ORANGE   = { 1.000f, 0.650f, 0.200f, 1.0f }; /* Downed Orange/Gold */
static const rr_color F_COL_GOLD     = { 1.000f, 0.800f, 0.180f, 1.0f };
static const rr_color F_COL_COP      = { 0.353f, 0.667f, 1.000f, 1.0f }; /* #5AAAFF Police Blue */
static const rr_color F_COL_COWORKER = { 0.337f, 1.000f, 0.965f, 1.0f }; /* #56FFF6 Police Coworker Cyan */
static const rr_color F_COL_ROBBER   = { 1.000f, 0.337f, 0.337f, 1.0f }; /* #FF5656 Robber Red */
static const rr_color F_COL_CITIZEN  = { 0.250f, 0.900f, 0.450f, 1.0f }; /* Citizen Green */
static const rr_color F_COL_PRISONER = { 1.000f, 0.540f, 0.160f, 1.0f };
static const rr_color F_COL_PURPLE   = { 0.855f, 0.600f, 1.000f, 1.0f }; /* #DA99FF Clan Purple */
static const rr_color F_COL_BOT      = { 0.720f, 0.750f, 0.800f, 1.0f }; /* Civilian Grey */
static const rr_color F_COL_CYAN     = { 0.130f, 0.830f, 0.930f, 1.0f };
static const rr_color F_COL_GREEN    = { 0.080f, 0.840f, 0.480f, 1.0f };
static const rr_color F_COL_RED      = { 0.960f, 0.240f, 0.280f, 1.0f };

static const rr_role_esp_cfg* f_actor_role_cfg(const f_actor* a) {
    if (a->role == F_ROLE_COP) return &g_ui.role_police;
    if (a->role == F_ROLE_ROBBER || a->role == F_ROLE_CLAN || a->role == F_ROLE_PRISONER)
        return &g_ui.role_robber;
    return &g_ui.role_civilian;
}

static rr_color f_actor_color(const f_actor* a) {
    if (a->is_knocked)  return F_COL_ORANGE;
    if (a->is_friend || rr_ui_is_friend(&g_ui, a->entity_id)) return F_COL_FRIEND;
    if (a->is_clan_mate) return F_COL_PURPLE;
    if (a->is_police_coworker) return F_COL_COWORKER;
    if (a->role == F_ROLE_COP)      return F_COL_COP;
    if (a->role == F_ROLE_ROBBER)   return F_COL_ROBBER;
    if (a->role == F_ROLE_CITIZEN || a->role == F_ROLE_SETTLER) return F_COL_CITIZEN;
    if (a->role == F_ROLE_PRISONER) return F_COL_PRISONER;
    if (a->role == F_ROLE_CLAN)     return F_COL_PURPLE;
    return F_COL_BOT;
}

enum {
    F_WICON_UNARMED = 0,
    F_WICON_PISTOL,
    F_WICON_SMG,
    F_WICON_RIFLE,
    F_WICON_SHOTGUN,
    F_WICON_SNIPER,
    F_WICON_MELEE,
    F_WICON_EXPLOSIVE
};

static int f_classify_weapon_icon(const char* wpn) {
    if (!wpn || !wpn[0] || f_streq_i(wpn, "UNARMED")) return F_WICON_UNARMED;
    if (f_strstr_i(wpn, "ORDR") || f_strstr_i(wpn, "DRM") || f_strstr_i(wpn, "VULTURE") ||
        f_strstr_i(wpn, "SNIPER") || f_strstr_i(wpn, "AWP") || f_strstr_i(wpn, "SVD") ||
        f_strstr_i(wpn, "M24") || f_strstr_i(wpn, "BARRETT") || f_strstr_i(wpn, "KAR") ||
        f_strstr_i(wpn, "SCOUT") || f_strstr_i(wpn, "DMR"))
        return F_WICON_SNIPER;
    if (f_strstr_i(wpn, "TAG12") || f_strstr_i(wpn, "TAG 12") || f_strstr_i(wpn, "HARRIS") ||
        f_strstr_i(wpn, "REAPER") || f_strstr_i(wpn, "SHOTGUN") || f_strstr_i(wpn, "PUMP") ||
        f_strstr_i(wpn, "REMINGTON") || f_strstr_i(wpn, "MOSSBERG") || f_strstr_i(wpn, "SAIGA") ||
        f_strstr_i(wpn, "SPAS") || f_strstr_i(wpn, "12G") || f_strstr_i(wpn, "BENELLI"))
        return F_WICON_SHOTGUN;
    if (f_strstr_i(wpn, "PDW90") || f_strstr_i(wpn, "PDW") || f_strstr_i(wpn, "MC10") ||
        f_strstr_i(wpn, "MC 10") || f_strstr_i(wpn, "SMG") || f_strstr_i(wpn, "MP5") ||
        f_strstr_i(wpn, "UZI") || f_strstr_i(wpn, "MAC") || f_strstr_i(wpn, "VECTOR") ||
        f_strstr_i(wpn, "MP7") || f_strstr_i(wpn, "P90") || f_strstr_i(wpn, "TMP") ||
        f_strstr_i(wpn, "UMP") || f_strstr_i(wpn, "BIZON") || f_strstr_i(wpn, "SCORPION") ||
        f_strstr_i(wpn, "THOMPSON"))
        return F_WICON_SMG;
    if (f_strstr_i(wpn, "KL545") || f_strstr_i(wpn, "KL 545") || f_strstr_i(wpn, "RC556") ||
        f_strstr_i(wpn, "RC 556") || f_strstr_i(wpn, "LMG") || f_strstr_i(wpn, "STARH") ||
        f_strstr_i(wpn, "SCALAR") || f_strstr_i(wpn, "JP7") || f_strstr_i(wpn, "JP 7") ||
        f_strstr_i(wpn, "CARBINE") || f_strstr_i(wpn, "AK") || f_strstr_i(wpn, "M4") ||
        f_strstr_i(wpn, "M16") || f_strstr_i(wpn, "AR") || f_strstr_i(wpn, "SCAR") ||
        f_strstr_i(wpn, "FAL") || f_strstr_i(wpn, "FAMAS") || f_strstr_i(wpn, "GALIL") ||
        f_strstr_i(wpn, "RIFLE") || f_strstr_i(wpn, "AUG") || f_strstr_i(wpn, "G36") ||
        f_strstr_i(wpn, "RPK") || f_strstr_i(wpn, "M249"))
        return F_WICON_RIFLE;
    if (f_strstr_i(wpn, "BLADE") || f_strstr_i(wpn, "KNIFE") || f_strstr_i(wpn, "BAT") ||
        f_strstr_i(wpn, "BATON") || f_strstr_i(wpn, "CROWBAR") || f_strstr_i(wpn, "AXE") ||
        f_strstr_i(wpn, "HAMMER") || f_strstr_i(wpn, "MACHETE") || f_strstr_i(wpn, "DAGGER") ||
        f_strstr_i(wpn, "MELEE") || f_strstr_i(wpn, "CLUB") || f_strstr_i(wpn, "SHOVEL") ||
        f_strstr_i(wpn, "KATANA") || f_strstr_i(wpn, "PIPE") || f_strstr_i(wpn, "WRENCH"))
        return F_WICON_MELEE;
    if (f_strstr_i(wpn, "GRENADE") || f_strstr_i(wpn, "C4") || f_strstr_i(wpn, "BOMB") ||
        f_strstr_i(wpn, "MOLOTOV") || f_strstr_i(wpn, "FLASH") || f_strstr_i(wpn, "SMOKE") ||
        f_strstr_i(wpn, "RPG") || f_strstr_i(wpn, "MINE"))
        return F_WICON_EXPLOSIVE;
    return F_WICON_PISTOL;
}

static void f_draw_weapon_icon(int kind, float x, float y, rr_color c) {
    rr_color c75 = f_rgba(c.r, c.g, c.b, c.a * 0.75f);
    switch (kind) {
    case F_WICON_RIFLE:
        rdr_rect(x + 0.0f, y + 4.0f, 3.5f, 3.2f, c);
        rdr_rect(x + 3.0f, y + 3.2f, 6.5f, 3.0f, c);
        rdr_rect(x + 9.5f, y + 3.8f, 6.5f, 1.5f, c);
        rdr_rect(x + 14.5f, y + 3.0f, 1.2f, 2.3f, c);
        rdr_rect(x + 4.5f, y + 1.8f, 3.0f, 1.4f, c);
        rdr_rect(x + 3.5f, y + 6.2f, 1.8f, 3.2f, c);
        rdr_line(x + 7.2f, y + 6.0f, x + 8.4f, y + 9.8f, 1.8f, c);
        break;
    case F_WICON_SNIPER:
        rdr_rect(x + 0.0f, y + 4.2f, 3.8f, 2.8f, c);
        rdr_rect(x + 3.5f, y + 3.6f, 5.5f, 2.4f, c);
        rdr_rect(x + 9.0f, y + 4.1f, 7.2f, 1.3f, c);
        rdr_rect(x + 4.2f, y + 1.4f, 4.8f, 1.6f, c);
        rdr_rect(x + 5.2f, y + 2.8f, 2.6f, 0.9f, c);
        rdr_rect(x + 3.8f, y + 6.0f, 1.6f, 3.0f, c);
        rdr_rect(x + 6.6f, y + 6.0f, 2.0f, 2.4f, c);
        rdr_line(x + 12.8f, y + 5.4f, x + 14.2f, y + 9.0f, 1.2f, c);
        break;
    case F_WICON_SHOTGUN:
        rdr_rect(x + 0.0f, y + 4.5f, 3.8f, 2.8f, c);
        rdr_rect(x + 3.5f, y + 3.5f, 5.2f, 2.8f, c);
        rdr_rect(x + 8.7f, y + 3.5f, 7.2f, 1.3f, c);
        rdr_rect(x + 8.7f, y + 5.0f, 5.8f, 1.1f, c);
        rdr_rect(x + 9.6f, y + 4.8f, 3.6f, 1.8f, c);
        rdr_rect(x + 3.2f, y + 6.2f, 1.8f, 2.8f, c);
        break;
    case F_WICON_SMG:
        rdr_rect(x + 1.0f, y + 4.0f, 2.5f, 1.4f, c);
        rdr_rect(x + 3.5f, y + 3.0f, 6.8f, 3.2f, c);
        rdr_rect(x + 10.3f, y + 3.8f, 3.8f, 1.5f, c);
        rdr_rect(x + 4.2f, y + 6.2f, 1.8f, 3.2f, c);
        rdr_rect(x + 7.6f, y + 6.2f, 1.7f, 3.8f, c);
        break;
    case F_WICON_PISTOL:
        rdr_rect(x + 3.0f, y + 2.6f, 9.2f, 2.6f, c);
        rdr_rect(x + 3.4f, y + 1.8f, 1.2f, 0.9f, c);
        rdr_rect(x + 10.8f, y + 1.8f, 1.0f, 0.9f, c);
        rdr_line(x + 4.4f, y + 5.0f, x + 3.3f, y + 9.4f, 2.4f, c);
        rdr_rect(x + 5.2f, y + 5.2f, 2.4f, 1.6f, c75);
        break;
    case F_WICON_MELEE:
        rdr_line(x + 2.5f, y + 8.5f, x + 5.5f, y + 6.2f, 2.2f, c);
        rdr_line(x + 4.5f, y + 4.8f, x + 6.8f, y + 7.6f, 1.6f, c);
        rdr_line(x + 5.8f, y + 6.0f, x + 14.2f, y + 1.6f, 2.4f, c);
        break;
    case F_WICON_EXPLOSIVE:
        rdr_circle(x + 8.0f, y + 6.0f, 3.4f, c, 10);
        rdr_rect(x + 6.8f, y + 1.4f, 2.4f, 1.6f, c);
        rdr_line(x + 9.2f, y + 1.8f, x + 11.8f, y + 4.5f, 1.2f, c);
        break;
    default:
        rdr_circle_outline(x + 8.0f, y + 5.2f, 3.2f, 10, 1.3f, c75);
        rdr_rect(x + 6.6f, y + 4.4f, 2.8f, 1.6f, c75);
        break;
    }
}

static const char* f_actor_badge_label(const f_actor* a) {
    if (a->is_friend || rr_ui_is_friend(&g_ui, a->entity_id)) return "FRIEND";
    if (a->is_clan_mate && a->is_police_coworker) return "CLAN / POLICE";
    if (a->is_clan_mate)       return "CLAN MEMBER";
    if (a->is_police_coworker) return "POLICE COWORKER";
    if (a->role == F_ROLE_COP) return "COP";
    if (a->role == F_ROLE_ROBBER) return "ROBBER";
    if (a->role == F_ROLE_CITIZEN || a->role == F_ROLE_SETTLER) return "CITIZEN";
    if (a->role == F_ROLE_PRISONER) return "PRISONER";
    if (a->role == F_ROLE_CLAN)     return "CLAN FIGHTER";
    if (a->role == F_ROLE_HUBBER)   return "CIVILIAN";
    return a->role_name[0] ? a->role_name : "PLAYER";
}

static rr_color f_rarity_color(int r) {
    if (r >= 0 && r < 6) {
        return f_rgba(g_ui.loot_rarity_colors[r][0],
                      g_ui.loot_rarity_colors[r][1],
                      g_ui.loot_rarity_colors[r][2], 1.0f);
    }
    return f_rgba(0.82f, 0.86f, 0.94f, 1.0f);
}

static void f_draw_corner_box(float x, float y, float w, float h, float thick, rr_color col) {
    float cw = w * 0.26f;
    float ch = h * 0.22f;
    if (cw < 3.0f) cw = 3.0f;
    if (ch < 3.0f) ch = 3.0f;
    rr_color sh = f_rgba(0.0f, 0.0f, 0.0f, col.a * 0.75f);
    rdr_rect_outline(x - 1.0f, y - 1.0f, w + 2.0f, h + 2.0f, 1.0f, sh);
    rdr_rect(x, y, cw, thick, col);
    rdr_rect(x, y, thick, ch, col);
    rdr_rect(x + w - cw, y, cw, thick, col);
    rdr_rect(x + w - thick, y, thick, ch, col);
    rdr_rect(x, y + h - thick, cw, thick, col);
    rdr_rect(x, y + h - ch, thick, ch, col);
    rdr_rect(x + w - cw, y + h - thick, cw, thick, col);
    rdr_rect(x + w - thick, y + h - ch, thick, ch, col);
}

static void f_draw_3d_box(fvec3 center, fvec3 right, fvec3 up, fvec3 fwd,
                          float hx, float hy, float hz, float sw, float sh,
                          rr_color edge_col, rr_color fill_col) {
    fvec3 c[8];
    float sx[8], sy[8];
    for (int i = 0; i < 8; i++) {
        float rx = (i & 1) ? hx : -hx;
        float ry = (i & 2) ? hy : -hy;
        float rz = (i & 4) ? hz : -hz;
        c[i].x = center.x + right.x * rx + up.x * ry + fwd.x * rz;
        c[i].y = center.y + right.y * rx + up.y * ry + fwd.y * rz;
        c[i].z = center.z + right.z * rx + up.z * ry + fwd.z * rz;
        if (!f_w2s(c[i], sw, sh, &sx[i], &sy[i])) return;
    }
    if (fill_col.a > 0.005f) {
        static const int faces[6][4] = {
            {0,1,3,2}, {4,5,7,6}, {0,1,5,4}, {2,3,7,6}, {0,2,6,4}, {1,3,7,5}
        };
        for (int f = 0; f < 6; f++) {
            rdr_quad(sx[faces[f][0]], sy[faces[f][0]],
                     sx[faces[f][1]], sy[faces[f][1]],
                     sx[faces[f][2]], sy[faces[f][2]],
                     sx[faces[f][3]], sy[faces[f][3]], fill_col);
        }
    }
    static const int edges[12][2] = {
        {0,1},{1,3},{3,2},{2,0},
        {4,5},{5,7},{7,6},{6,4},
        {0,4},{1,5},{2,6},{3,7}
    };
    for (int e = 0; e < 12; e++)
        rdr_line(sx[edges[e][0]], sy[edges[e][0]], sx[edges[e][1]], sy[edges[e][1]], 1.4f, edge_col);
}

static void f_draw_actor_skeleton(const f_actor* a, float sw, float sh, rr_color col) {
    if (!a->has_bones) return;
    static const int pairs[14][2] = {
        {4,3}, {3,2}, {2,1}, {1,0},
        {3,5}, {5,6}, {6,7},
        {3,8}, {8,9}, {9,10},
        {0,11},{11,12},{12,13},
        {0,14}
    };
    static const int pairs_rleg[2][2] = { {14,15}, {15,16} };
    float sx[17], sy[17];
    int ok[17];
    for (int i = 0; i < 17; i++)
        ok[i] = f_w2s(a->bones[i], sw, sh, &sx[i], &sy[i]);

    rr_color sh_c = f_rgba(0.0f, 0.0f, 0.0f, col.a * 0.65f);
    for (int p = 0; p < 14; p++) {
        int i0 = pairs[p][0], i1 = pairs[p][1];
        if (ok[i0] && ok[i1]) {
            rdr_line(sx[i0] + 1.0f, sy[i0] + 1.0f, sx[i1] + 1.0f, sy[i1] + 1.0f, 2.2f, sh_c);
            rdr_line(sx[i0], sy[i0], sx[i1], sy[i1], 1.5f, col);
        }
    }
    for (int p = 0; p < 2; p++) {
        int i0 = pairs_rleg[p][0], i1 = pairs_rleg[p][1];
        if (ok[i0] && ok[i1]) {
            rdr_line(sx[i0] + 1.0f, sy[i0] + 1.0f, sx[i1] + 1.0f, sy[i1] + 1.0f, 2.2f, sh_c);
            rdr_line(sx[i0], sy[i0], sx[i1], sy[i1], 1.5f, col);
        }
    }
}

static void f_draw_actor_chams(const f_actor* a, float bx, float by, float bw, float bh,
                               float sw, float sh, rr_color col) {
    float op = rr_clampf(g_ui.chams_opacity > 1.0f ? (g_ui.chams_opacity * 0.01f) : g_ui.chams_opacity, 0.08f, 0.92f);
    int st = g_ui.chams_style;
    if (st == 0) {
        rdr_gradient_rect(bx + 1.0f, by + 1.0f, bw - 2.0f, bh - 2.0f,
                          col_alpha(col, op * 0.50f), col_alpha(col, op * 0.14f), 1);
    } else if (st == 1) {
        float sy = rr_sinf(a->yaw), cy = rr_cosf(a->yaw);
        fvec3 right = { cy, 0.0f, -sy };
        fvec3 up    = { 0.0f, 1.0f, 0.0f };
        fvec3 fwd   = { sy, 0.0f, cy };
        float hh    = (a->is_crouching ? 1.25f : 1.75f) * 0.5f;
        fvec3 ctr   = { a->pos.x, a->pos.y + hh, a->pos.z };
        f_draw_3d_box(ctr, right, up, fwd, 0.34f, hh, 0.26f, sw, sh,
                      col_alpha(col, op * 0.95f), col_alpha(col, op * 0.25f));
    } else {
        rdr_gradient_rect(bx + 2.0f, by + 2.0f, bw - 4.0f, bh - 4.0f,
                          col_alpha(col, op * 0.42f), col_alpha(C_PRIMARY_GLOW, op * 0.20f), 1);
        if (st == 5) {
            for (float gy = by + 6.0f; gy < by + bh - 4.0f; gy += 7.0f)
                rdr_rect(bx + 2.0f, gy, bw - 4.0f, 1.0f, col_alpha(col, op * 0.45f));
        }
        f_draw_actor_skeleton(a, sw, sh, col_alpha(F_COL_WHITE, op * 0.90f));
    }
}

static void f_draw_oof_arrow(float scx, float scy, float ang, float rad, rr_color col) {
    float sz = g_ui.oof_size < 10.0f ? 14.0f : g_ui.oof_size;
    float ca = rr_cosf(ang), sa = rr_sinf(ang);
    float tx = scx + ca * rad;
    float ty = scy + sa * rad;
    float bx = scx + ca * (rad - sz);
    float by = scy + sa * (rad - sz);
    float px = -sa * (sz * 0.52f), py = ca * (sz * 0.52f);

    if (g_ui.oof_style == 2) {
        rdr_circle(tx, ty, 6.0f, col_alpha(col, 0.35f), 14);
    }
    rdr_triangle(tx, ty, bx + px, by + py, bx - px, by - py, col_alpha(col, 0.88f));
}

static void f_draw_crosshair(float scx, float scy) {
    if (!g_ui.crosshair_enabled) return;
    rr_color col = f_rgba(g_ui.crosshair_color[0], g_ui.crosshair_color[1], g_ui.crosshair_color[2], 0.95f);
    if (g_ui.crosshair_rainbow) {
        float t = (float)(SDL_GetTicks() % 6000u) * 0.0010472f;
        col.r = 0.5f + 0.5f * rr_sinf(t);
        col.g = 0.5f + 0.5f * rr_sinf(t + 2.094395f);
        col.b = 0.5f + 0.5f * rr_sinf(t + 4.188790f);
    }
    float sz  = rr_clampf(g_ui.crosshair_size, 2.0f, 40.0f);
    float gap = rr_clampf(g_ui.crosshair_gap, 0.0f, 25.0f);
    float th  = rr_clampf(g_ui.crosshair_thickness, 1.0f, 6.0f);
    if (g_ui.crosshair_pulse) {
        float p = 0.5f + 0.5f * rr_sinf((float)(SDL_GetTicks() % 2000u) * 0.00314159f);
        gap += p * 3.0f;
    }
    float ang = 0.0f;
    if (g_ui.crosshair_spin) {
        float spd = g_ui.crosshair_spin_speed < 0.2f ? 1.0f : g_ui.crosshair_spin_speed;
        ang = (float)(SDL_GetTicks() % 10000u) * 0.0006283f * spd;
    }
    rr_color sh = f_rgba(0.0f, 0.0f, 0.0f, 0.80f);
    int st = g_ui.crosshair_style;
    if (st == 1) {
        /* Circle + Cross */
        if (g_ui.crosshair_outline)
            rdr_circle_outline(scx, scy, gap + sz * 0.65f, 36, th + 1.8f, sh);
        rdr_circle_outline(scx, scy, gap + sz * 0.65f, 36, th, col);
    } else if (st == 3) {
        /* Chevron */
        float x0 = scx - sz, y0 = scy + sz * 0.65f;
        float x1 = scx + sz, y1 = scy + sz * 0.65f;
        if (g_ui.crosshair_outline) {
            rdr_line(x0, y0, scx, scy, th + 2.0f, sh);
            rdr_line(scx, scy, x1, y1, th + 2.0f, sh);
        }
        rdr_line(x0, y0, scx, scy, th, col);
        rdr_line(scx, scy, x1, y1, th, col);
    }
    if (st != 3) {
        int arms = (st == 2) ? 3 : 4; /* st==2: T-Cross (skip top arm) */
        for (int i = 0; i < 4; i++) {
            if (arms == 3 && i == 3) continue;
            float a = ang + (float)i * 1.5707963f + ((st == 4) ? 0.785398f : 0.0f);
            float ca = rr_cosf(a), sa = rr_sinf(a);
            float x0 = scx + ca * gap,        y0 = scy + sa * gap;
            float x1 = scx + ca * (gap + sz), y1 = scy + sa * (gap + sz);
            if (g_ui.crosshair_outline)
                rdr_line(x0, y0, x1, y1, th + 2.0f, sh);
            rdr_line(x0, y0, x1, y1, th, col);
        }
    }
    if (g_ui.crosshair_dot) {
        if (g_ui.crosshair_outline)
            rdr_circle(scx, scy, th + 1.2f, sh, 10);
        rdr_circle(scx, scy, th * 0.8f + 0.6f, col, 10);
    }
}

static void f_draw_watermark(float sw) {
    if (!g_ui.draw_watermark) return;
    char wbuf[96];
    f_snprintf(wbuf, sizeof(wbuf), "ROB RUN EXTERNAL  |  %d Players  |  %d Loot",
               f_actor_count, f_loot_count);
    float tw = rr_ui_measure_text(wbuf, 0.78f);
    float bw = tw + 22.0f;
    float bx = sw - bw - 16.0f;
    float by = 14.0f;
    f_rounded_rect(bx, by, bw, 24.0f, 5.0f, f_rgba(0.04f, 0.055f, 0.10f, 0.90f));
    rdr_rect(bx, by, 3.0f, 24.0f, C_PRIMARY);
    f_rounded_rect_outline(bx, by, bw, 24.0f, 5.0f, 1.0f, col_alpha(C_PRIMARY, 0.42f));
    rdr_text(bx + 11.0f, by + 5.0f, wbuf, C_TEXT, 0.78f, 1);
}

static void f_draw_radar(float sw, float sh) {
    if (!g_ui.radar_enabled || !s_vp_ok) return;
    (void)sh;
    float sz  = rr_clampf(g_ui.radar_size, 120.0f, 360.0f);
    float rx  = (g_ui.radar_x > 4.0f && g_ui.radar_x + sz < sw) ? g_ui.radar_x : (sw - sz - 22.0f);
    float ry  = (g_ui.radar_y > 4.0f) ? g_ui.radar_y : 50.0f;
    float cx  = rx + sz * 0.5f;
    float cy  = ry + sz * 0.5f;
    float rad = sz * 0.5f - 6.0f;
    float rng = g_ui.radar_range < 25.0f ? 25.0f : g_ui.radar_range;

    f_rounded_rect(rx, ry, sz, sz, 10.0f, f_rgba(0.03f, 0.05f, 0.09f, 0.88f));
    f_rounded_rect_outline(rx, ry, sz, sz, 10.0f, 1.2f, col_alpha(C_PRIMARY, 0.38f));

    rdr_circle_outline(cx, cy, rad * 0.5f, 28, 1.0f, f_rgba(0.20f, 0.28f, 0.42f, 0.35f));
    rdr_circle_outline(cx, cy, rad,        36, 1.0f, f_rgba(0.20f, 0.28f, 0.42f, 0.50f));
    rdr_rect(cx, ry + 6.0f, 1.0f, sz - 12.0f, f_rgba(0.20f, 0.28f, 0.42f, 0.35f));
    rdr_rect(rx + 6.0f, cy, sz - 12.0f, 1.0f, f_rgba(0.20f, 0.28f, 0.42f, 0.35f));

    rdr_line(cx, cy, cx - rad * 0.55f, cy - rad * 0.82f, 1.0f, col_alpha(C_PRIMARY, 0.30f));
    rdr_line(cx, cy, cx + rad * 0.55f, cy - rad * 0.82f, 1.0f, col_alpha(C_PRIMARY, 0.30f));

    float cam_yaw = g_ui.radar_rotate ? rr_atan2f(s_cam_fwd.x, s_cam_fwd.z) : 0.0f;
    float cyaw = rr_cosf(cam_yaw), syaw = rr_sinf(cam_yaw);

    if (g_ui.radar_world) {
        for (int i = 0; i < f_loot_count; i++) {
            const f_loot_item* it = &f_lootbuf[i];
            float dx = it->pos.x - s_cam_pos.x;
            float dz = it->pos.z - s_cam_pos.z;
            float rx_m = dx * cyaw - dz * syaw;
            float rz_m = dx * syaw + dz * cyaw;
            float px = (rx_m / rng) * rad;
            float py = -(rz_m / rng) * rad;
            if (px*px + py*py > rad*rad) continue;
            rdr_circle(cx + px, cy + py, 2.2f, f_rarity_color(it->rarity), 8);
        }
        for (int i = 0; i < f_vehicle_count; i++) {
            const f_vehicle* v = &f_vehicles[i];
            float dx = v->pos.x - s_cam_pos.x;
            float dz = v->pos.z - s_cam_pos.z;
            float rx_m = dx * cyaw - dz * syaw;
            float rz_m = dx * syaw + dz * cyaw;
            float px = (rx_m / rng) * rad;
            float py = -(rz_m / rng) * rad;
            if (px*px + py*py > rad*rad) continue;
            rdr_rect(cx + px - 2.5f, cy + py - 2.5f, 5.0f, 5.0f, F_COL_CYAN);
        }
    }

    for (int i = 0; i < f_actor_count; i++) {
        const f_actor* a = &f_actors[i];
        if (!a->valid || a->is_local) continue;
        const rr_role_esp_cfg* rcfg = f_actor_role_cfg(a);
        if (!rcfg->enabled) continue;
        float dx = a->pos.x - s_cam_pos.x;
        float dz = a->pos.z - s_cam_pos.z;
        float rx_m = dx * cyaw - dz * syaw;
        float rz_m = dx * syaw + dz * cyaw;
        float px = (rx_m / rng) * rad;
        float py = -(rz_m / rng) * rad;
        float d2 = px*px + py*py;
        if (d2 > rad*rad) {
            float inv = rad / f_sqrtf(d2);
            px *= inv; py *= inv;
        }
        rr_color col = f_actor_color(a);
        rdr_circle(cx + px, cy + py, 3.8f, col, 10);
        float rel_yaw = a->yaw - cam_yaw;
        rdr_line(cx + px, cy + py,
                 cx + px + rr_sinf(rel_yaw) * 7.5f,
                 cy + py - rr_cosf(rel_yaw) * 7.5f, 1.3f, F_COL_WHITE);
    }

    rdr_circle(cx, cy, 3.5f, F_COL_WHITE, 10);
}

static void f_draw_roulette_hud(float sw) {
    if (!g_ui.roulette_enabled || !f_roulette_present) return;
    float w = 230.0f, h = 48.0f;
    float x = (sw - w) * 0.5f, y = 52.0f;
    f_rounded_rect(x, y, w, h, 8.0f, f_rgba(0.04f, 0.06f, 0.11f, 0.90f));
    f_rounded_rect_outline(x, y, w, h, 8.0f, 1.2f, F_COL_GOLD);

    static const int reds[18] = {1,3,5,7,9,12,14,16,18,19,21,23,25,27,30,32,34,36};
    int is_red = 0;
    for (int i = 0; i < 18; i++) if (reds[i] == f_roulette_number) { is_red = 1; break; }
    rr_color ncol = (f_roulette_number == 0) ? F_COL_GREEN : (is_red ? F_COL_RED : C_TEXT);
    const char* cname = (f_roulette_number == 0) ? "GREEN" : (is_red ? "RED" : "BLACK");

    char line1[64], line2[64];
    f_snprintf(line1, sizeof(line1), "ROULETTE WINNING: %d (%s)", f_roulette_number, cname);
    f_snprintf(line2, sizeof(line2), "Phase: %s", f_roulette_phase[0] ? f_roulette_phase : "Active");
    rdr_text(x + 12.0f, y + 7.0f,  line1, ncol,       0.84f, 1);
    rdr_text(x + 12.0f, y + 26.0f, line2, C_TEXT_SEC, 0.76f, 1);
}

/* 7. Live Physical Memory Read & Write Self-Test (triggered from Settings tab) */
static void f_run_live_rw_self_test(void) {
    if (!g_ui.rw_test_requested) return;
    g_ui.rw_test_requested = 0;

    if (!g_tgt_cr3 || !g_ctx.identity_va) {
        g_ui.rw_test_status = -1;
        f_strcpy(g_ui.rw_test_summary, "FAIL: Target CR3 or 1 GiB identity window not active");
        rr_ui_toast_push(&g_ui, RR_TOAST_ERROR, g_ui.rw_test_summary);
        return;
    }

    /* Case A: Marker buffer allocated in target process (--marker mode) */
    if (f_ok(g_marker_va) && g_marker_size >= 8) {
        u64 orig = 0, readback = 0;
        u64 probe = 0x5252455854525721ull ^ (u64)s_frame_counter;
        int ok = f_r(g_marker_va, &orig, 8) &&
                 f_w(g_marker_va, &probe, 8) &&
                 f_r(g_marker_va, &readback, 8) &&
                 (readback == probe);
        if (orig) f_w(g_marker_va, &orig, 8);
        if (!ok) {
            g_ui.rw_test_status = -1;
            if (g_prm) g_prm->out_dbg[49] = 0xEE;
            f_strcpy(g_ui.rw_test_summary, "FAIL: Marker physical R/W mismatch");
            rr_ui_toast_push(&g_ui, RR_TOAST_ERROR, g_ui.rw_test_summary);
            return;
        }
        g_ui.rw_test_status = 1;
        if (g_prm) g_prm->out_dbg[49] = 0xAA;
        f_snprintf(g_ui.rw_test_summary, sizeof(g_ui.rw_test_summary),
                   "PASS: Marker R/W Verified (R:%u W:%u 0 IOCTLs)",
                   g_ui.rw_read_count, g_ui.rw_write_count);
        rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, g_ui.rw_test_summary);
        return;
    }

    /* Case B: Live ROB RUN match — verify PlayerRotationInputModel / BattleModel R/W round-trip */
    u64 rot_input = f_ok(s_battle_model)
        ? f_bm_find_field(0x40u, 0x180u, RR_K_PLAYER_ROT_INPUT, "PlayerRotationInputModel", &s_bm_rot_off)
        : 0;
    if (!f_ok(rot_input) && f_ok(s_battle_updater)) {
        u64 au = f_r8(s_battle_updater + 0x1B8);
        if (f_ok(au)) {
            u64 cand = f_r8(au + 0x38);
            if (f_ok(cand) && f_is_klass_or_name(cand, RR_K_PLAYER_ROT_INPUT, "PlayerRotationInputModel"))
                rot_input = cand;
        }
    }
    if (f_ok(rot_input)) {
        float orig_dy = f_rf(rot_input + 0x2C);
        float test_dy = 0.0001337f;
        int ok = f_wf(rot_input + 0x2C, test_dy);
        float rb_dy = f_rf(rot_input + 0x2C);
        f_wf(rot_input + 0x2C, orig_dy);
        if (ok && rb_dy == test_dy) {
            g_ui.rw_test_status = 1;
            if (g_prm) g_prm->out_dbg[49] = 0xBB;
            f_snprintf(g_ui.rw_test_summary, sizeof(g_ui.rw_test_summary),
                       "PASS: PlayerRotationInputModel R/W OK (R:%u W:%u)",
                       g_ui.rw_read_count, g_ui.rw_write_count);
            rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, g_ui.rw_test_summary);
            return;
        }
    }

    /* Case C: Target PEB / Module header physical R/W round-trip */
    u64 peb = f_target_peb();
    u64 tbase = g_prm ? g_prm->out_target_base : 0;
    u16 mz = 0;
    if (f_ok(tbase) && f_r(tbase, &mz, 2) && mz == 0x5A4Du && f_ok(peb)) {
        /* PEB+0x68 (NtGlobalFlag) non-destructive write-back */
        u32 orig_flg = 0, rb_flg = 0;
        if (f_r(peb + 0x68, &orig_flg, 4) &&
            f_w(peb + 0x68, &orig_flg, 4) &&
            f_r(peb + 0x68, &rb_flg, 4) &&
            rb_flg == orig_flg) {
            g_ui.rw_test_status = 1;
            if (g_prm) g_prm->out_dbg[49] = 0xCC;
            f_snprintf(g_ui.rw_test_summary, sizeof(g_ui.rw_test_summary),
                       "PASS: PEB & MZ R/W Verified (R:%u W:%u 0 IOCTLs)",
                       g_ui.rw_read_count, g_ui.rw_write_count);
            rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, g_ui.rw_test_summary);
            return;
        }
    }

    g_ui.rw_test_status = -1;
    f_strcpy(g_ui.rw_test_summary, "FAIL: Could not verify R/W on target address space");
    if (g_prm) g_prm->out_dbg[49] = 0xEE;
    rr_ui_toast_push(&g_ui, RR_TOAST_ERROR, g_ui.rw_test_summary);
}

/* 8. Loot Vacuum / Nearest Pickup, Auto Heal, Auto Armor, Auto Join PD */
static u32 s_last_pickup_ms;
static u32 s_last_heal_ms;
static int s_last_pd_join = -1;

static u32 f_ga_export_rva(const char* want_name) {
    if (!f_ok(s_mod_ga)) return 0;
    u32 e_lfanew = f_r4(s_mod_ga + 0x3C);
    if (e_lfanew < 0x40u || e_lfanew > 0x1000u) return 0;
    u64 nth = s_mod_ga + e_lfanew;
    if (f_r4(nth) != 0x00004550u) return 0;
    u16 opt_magic = 0;
    if (!f_r(nth + 0x18, &opt_magic, 2) || opt_magic != 0x20Bu) return 0;
    u32 exp_rva = f_r4(nth + 0x18 + 0x70);
    if (!exp_rva) return 0;
    u64 exp = s_mod_ga + exp_rva;
    u32 n_names = f_r4(exp + 0x18);
    u32 f_rva   = f_r4(exp + 0x1C);
    u32 n_rva   = f_r4(exp + 0x20);
    u32 o_rva   = f_r4(exp + 0x24);
    if (!n_names || n_names > 32768u || !f_rva || !n_rva || !o_rva) return 0;
    u32 lo = 0, hi = n_names;
    while (lo < hi) {
        u32 mid = lo + ((hi - lo) >> 1);
        u32 nrva = f_r4(s_mod_ga + n_rva + (u64)mid * 4);
        char nm[64];
        if (!f_read_ascii(s_mod_ga + nrva, nm, sizeof(nm))) return 0;
        int cmp = 0;
        for (int i = 0;; i++) {
            unsigned char ca = (unsigned char)nm[i];
            unsigned char cb = (unsigned char)want_name[i];
            if (ca != cb) { cmp = (ca < cb) ? -1 : 1; break; }
            if (ca == 0) break;
        }
        if (cmp == 0) {
            u16 ord = 0;
            if (!f_r(s_mod_ga + o_rva + (u64)mid * 2, &ord, 2)) return 0;
            return f_r4(s_mod_ga + f_rva + (u64)ord * 4);
        }
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

static u64 s_il2cpp_ga_cached;
static u64 s_models_image;
static u64 s_type_def_table;

static void f_init_il2cpp_tables(void) {
    if (s_il2cpp_ga_cached == s_mod_ga && f_ok(s_models_image) && f_ok(s_type_def_table))
        return;
    s_il2cpp_ga_cached = s_mod_ga;
    s_models_image = 0;
    s_type_def_table = 0;
    if (!f_ok(s_mod_ga)) return;

    /* 1. Locate s_Assemblies via il2cpp_domain_get_assemblies -> call GetAssemblies -> lea rax, [rip+disp] */
    u32 dga = f_ga_export_rva("il2cpp_domain_get_assemblies");
    if (dga) {
        u8 buf[32];
        if (f_r(s_mod_ga + dga, buf, sizeof(buf))) {
            u64 ga_list_fn = 0;
            for (int i = 0; i <= 20; i++) {
                if (buf[i] == 0xE8) {
                    int disp = *(const int*)(buf + i + 1);
                    ga_list_fn = s_mod_ga + dga + (u64)(i + 5) + (long long)disp;
                    break;
                }
            }
            if (f_ok(ga_list_fn) && f_r(ga_list_fn, buf, 16) &&
                buf[0] == 0x48 && buf[1] == 0x8D && buf[2] == 0x05) {
                int disp = *(const int*)(buf + 3);
                u64 asms = ga_list_fn + 7 + (long long)disp;
                u64 begin = f_r8(asms);
                u64 end   = f_r8(asms + 8);
                if (f_ok(begin) && f_ok(end) && end >= begin && ((end - begin) / 8) <= 512) {
                    u64 n = (end - begin) / 8;
                    for (u64 i = 0; i < n; i++) {
                        u64 asm_ptr = f_r8(begin + i * 8);
                        u64 img = f_ok(asm_ptr) ? f_r8(asm_ptr) : 0;
                        char inm[64];
                        if (f_ok(img) && f_read_ascii(f_r8(img), inm, sizeof(inm)) &&
                            f_strstr_i(inm, "Models.dll")) {
                            s_models_image = img;
                            break;
                        }
                    }
                }
            }
        }
    }

    /* 2. Locate s_TypeInfoDefinitionTable via il2cpp_image_get_class thunk chain */
    u32 igc = f_ga_export_rva("il2cpp_image_get_class");
    if (igc) {
        u8 b[192];
        u64 fn = s_mod_ga + igc;
        for (int hop = 0; hop < 3 && f_ok(fn); hop++) {
            if (!f_r(fn, b, 32)) { fn = 0; break; }
            u64 next = 0;
            for (int i = 0; i <= 24; i++) {
                if (b[i] == 0xE9) {
                    int disp = *(const int*)(b + i + 1);
                    next = fn + (u64)(i + 5) + (long long)disp;
                    break;
                }
            }
            if (!next) break;
            fn = next;
        }
        if (f_ok(fn) && f_r(fn, b, sizeof(b))) {
            for (int i = 0; i <= (int)sizeof(b) - 12; i++) {
                if (b[i] == 0x48 && b[i + 1] == 0x8B && b[i + 2] == 0x05 &&
                    b[i + 7] == 0x48 && b[i + 8] == 0x8B && b[i + 9] == 0x04 &&
                    b[i + 10] == 0xC8 && b[i + 11] == 0xC3) {
                    int disp = *(const int*)(b + i + 3);
                    u64 table_slot = fn + (u64)(i + 7) + (long long)disp;
                    u64 tbl = f_r8(table_slot);
                    if (f_ok(tbl)) s_type_def_table = tbl;
                    break;
                }
            }
        }
    }
}

static u64 f_find_models_class(const char* ns, const char* name) {
    f_init_il2cpp_tables();
    if (!f_ok(s_models_image) || !f_ok(s_type_def_table)) return 0;
    u64 meta = f_r8(s_models_image + 0x28);
    u32 type_start = f_ok(meta) ? f_r4(meta) : 0;
    u32 type_count = f_r4(s_models_image + 0x18);
    if (!type_count || type_count > 32768u) return 0;
    for (u32 i = 0; i < type_count; i++) {
        u64 k = f_r8(s_type_def_table + (u64)(type_start + i) * 8);
        if (!f_ok(k)) continue;
        char kn[64], kns[64];
        if (!f_read_ascii(f_r8(k + 0x10), kn, sizeof(kn)) || !f_streq(kn, name)) continue;
        if (!ns || !ns[0]) return k;
        if (f_read_ascii(f_r8(k + 0x18), kns, sizeof(kns)) && f_streq(kns, ns))
            return k;
    }
    return 0;
}

static int f_check_item_matches_kind(u64 item_desc, int want_armor, int* out_can_move) {
    if (out_can_move) *out_can_move = 1;
    if (!f_ok(item_desc) || !f_cls_is(item_desc, "InventoryItemDescription")) return 0;

    /* Prefer exact UsableItemDescription (<UsableItemFunc> at +0x38 -> <TypeFunc> at +0x20) */
    u64 ufunc = f_r8(item_desc + 0x38);
    u64 udesc = f_ok(ufunc) ? f_unwrap_display_class(ufunc, 0x10) : 0;
    if (f_ok(udesc) && f_cls_is(udesc, "UsableItemDescription")) {
        if (out_can_move) *out_can_move = f_rb(udesc + 0x40) ? 1 : 0;
        u64 tfunc = f_r8(udesc + 0x20);
        u64 tdesc = f_ok(tfunc) ? f_unwrap_display_class(tfunc, 0x10) : 0;
        char tid[48];
        if (f_ok(tdesc) && f_read_il2cpp_str(f_r8(tdesc + 0x10), tid, sizeof(tid))) {
            int is_arm = f_strstr_i(tid, "armor") || f_strstr_i(tid, "plate");
            int is_heal = f_strstr_i(tid, "afak") || f_strstr_i(tid, "syringe") ||
                          f_strstr_i(tid, "painkiller") || f_strstr_i(tid, "med") ||
                          f_strstr_i(tid, "heal") || f_strstr_i(tid, "band");
            return want_armor ? is_arm : is_heal;
        }
    }

    char iid[64];
    if (!f_read_il2cpp_str(f_r8(item_desc + 0x10), iid, sizeof(iid))) return 0;
    if (want_armor) {
        return (f_strstr_i(iid, "armor") && (f_strstr_i(iid, "plate") || f_strstr_i(iid, "repair"))) ||
               f_strstr_i(iid, "plate_");
    }
    return f_strstr_i(iid, "afak") || f_strstr_i(iid, "syringe") ||
           f_strstr_i(iid, "painkiller") || f_strstr_i(iid, "medkit") ||
           f_strstr_i(iid, "first_aid") || f_strstr_i(iid, "bandage");
}

static int f_healing_blocked(u64 character, u64 priv_mod, long long now) {
    u64 proc = f_r8(character + 0x188);
    if (f_ok(proc)) {
        u64 cast_cell = f_r8(proc + 0x18);
        if (f_ok(cast_cell) && f_rb(cast_cell + 0x18) != 0) return 1;
        u64 end_cell = f_r8(proc + 0x20);
        if (now > 0 && f_ok(end_cell) && f_r64s(end_cell + 0x18) > now) return 1;
    }
    u64 qs_prog = f_r8(character + 0x168);
    if (now > 0 && f_ok(qs_prog)) {
        u64 ts_cell = f_r8(qs_prog + 0x10);
        if (f_ok(ts_cell) && f_r64s(ts_cell + 0x18) > now) return 1;
    }
    u64 ctx_use = f_r8(priv_mod + 0x1A0);
    if (f_ok(ctx_use)) {
        u64 act_cell = f_r8(ctx_use + 0x10);
        if (f_ok(act_cell) && f_ok(f_r8(act_cell + 0x18))) return 1;
    }
    u64 inv_use = f_r8(priv_mod + 0x260);
    if (f_ok(inv_use)) {
        u64 end_cell = f_r8(inv_use + 0x10);
        if (now > 0 && f_ok(end_cell) && f_r64s(end_cell + 0x18) > now) return 1;
        u64 act_cell = f_r8(inv_use + 0x18);
        if (f_ok(act_cell) && f_ok(f_r8(act_cell + 0x18))) return 1;
    }
    static const unsigned req_offs[3] = { 0xA0, 0xC0, 0xC8 };
    for (int i = 0; i < 3; i++) {
        u64 req = f_r8(priv_mod + req_offs[i]);
        if (f_ok(req) && f_rb(req + 0x10) != 0) return 1;
    }
    return 0;
}

static void f_try_auto_heal_or_armor(u64 battle_input, u32 now_ms) {
    if ((!g_ui.auto_heal_enabled && !g_ui.auto_armor_enabled) ||
        f_local_actor_idx < 0 || !f_ok(battle_input) || (now_ms - s_last_heal_ms) < 650u)
        return;

    const f_actor* loc = &f_actors[f_local_actor_idx];
    u64 ch = f_ok(loc->srv_addr) && f_is_klass_or_name(loc->srv_addr, RR_K_BATTLE_CHAR_MODEL, "BattleCharacterModel")
        ? loc->srv_addr
        : (f_ok(loc->sim_addr) && f_is_klass_or_name(loc->sim_addr, RR_K_BATTLE_CHAR_MODEL, "BattleCharacterModel") ? loc->sim_addr : 0);
    u64 priv = f_ok(ch) ? f_r8(ch + 0x10) : 0;
    if (!f_ok(priv) || !f_cls_is(priv, "BattleCharacterPrivateModel")) return;

    u64 health = f_r8(priv + 0x1B0);
    u64 hdata  = f_ok(health) ? f_r8(health + 0x10) : 0;
    int hp     = f_ok(hdata)  ? f_r32(hdata + 0x18) : 0;
    int maxhp  = f_ok(health) ? f_r32(health + 0x20) : 0;
    if (hp <= 0 || maxhp <= 0) return;

    float hp_pct = ((float)hp * 100.0f) / (float)maxhp;
    float heal_thr = rr_clampf(g_ui.auto_heal_threshold, 1.0f, 99.0f);
    int want_heal = g_ui.auto_heal_enabled && hp < maxhp && hp_pct <= heal_thr;

    u64 armor = f_r8(priv + 0x178);
    int want_armor = 0;
    u64 vest_slot = f_ok(armor) ? f_r8(armor + 0x10) : 0;
    if (!want_heal && g_ui.auto_armor_enabled && f_ok(armor)) {
        u64 amt_m = f_r8(armor + 0x20);
        u64 amt_d = f_ok(amt_m) ? f_r8(amt_m + 0x10) : 0;
        int cur_arm = f_ok(amt_d) ? f_r32(amt_d + 0x18) : -1;
        int max_arm = 0;
        u64 body_sm = f_r8(armor + 0x18);
        u64 body_im = f_ok(body_sm) ? f_r8(body_sm + 0x18) : 0;
        u64 body_d  = f_ok(body_im) ? f_r8(body_im + 0x10) : 0;
        u64 body_id = f_ok(body_d)  ? f_r8(body_d + 0x18) : 0;
        if (f_ok(body_id)) {
            u64 adesc = f_unwrap_display_class(f_r8(body_id + 0x48), 0x10);
            if (f_ok(adesc)) max_arm = f_r32(adesc + 0x20);
        }
        float arm_thr = rr_clampf(g_ui.auto_armor_threshold, 1.0f, 99.0f);
        if (cur_arm >= 0 && max_arm > 0) {
            float arm_pct = ((float)cur_arm * 100.0f) / (float)max_arm;
            want_armor = (cur_arm < max_arm && arm_pct <= arm_thr);
        } else if (!loc->has_armor && f_ok(body_id)) {
            want_armor = 1;
        }
    }
    if (!want_heal && !want_armor) return;

    u64 time_m = f_ok(s_battle_model) ? f_r8(s_battle_model + 0x38) : 0;
    u64 pnow   = f_ok(time_m) ? f_r8(time_m + 0x68) : 0;
    long long now = f_ok(pnow) ? f_r64s(pnow + 0x10) : 0;
    if (f_healing_blocked(ch, priv, now)) return;

    static u64 s_use_action = 0;
    static u64 s_start_use_input = 0;
    if (!f_ok(s_use_action)) {
        u64 cls = f_find_models_class("Models.References.Inventory", "ItemActionTypeDescription");
        u64 sf  = f_ok(cls) ? f_r8(cls + 0xB8) : 0;
        if (f_ok(sf)) s_use_action = f_r8(sf + 0x08);
    }
    if (!f_ok(s_start_use_input)) {
        u64 cls = f_find_models_class("Models.References.Input", "InventoryItemInputDescription");
        u64 sf  = f_ok(cls) ? f_r8(cls + 0xB8) : 0;
        if (f_ok(sf)) s_start_use_input = f_r8(sf + 0x08);
    }
    if (!f_ok(s_use_action)) return;

    /* Resolve QuickSlotDescription statics from SelectedQuickSlotModel (+0x190) or IL2CPP class */
    u64 sel_qs = f_r8(priv + 0x190);
    u64 qs_data = f_ok(sel_qs) ? f_r8(sel_qs + 0x10) : 0;
    u64 cur_qs = f_ok(qs_data) ? f_r8(qs_data + 0x18) : 0;
    u64 qs_cls = f_ok(cur_qs) ? (f_r8(cur_qs) & ~7ull) : f_find_models_class("Models.References.Inventory", "QuickSlotDescription");
    u64 qs_sf  = f_ok(qs_cls) ? f_r8(qs_cls + 0xB8) : 0;
    if (!f_ok(qs_sf)) return;

    u64 in_veh = f_r8(ch + 0x1D0);
    u64 veh_eid = f_ok(in_veh) ? f_r8(in_veh + 0x10) : 0;
    int in_vehicle = (f_ok(veh_eid) && f_r32(veh_eid + 0x18) >= 0);
    u64 hide_m = f_r8(priv + 0x270);
    u64 hide_c = f_ok(hide_m) ? f_r8(hide_m + 0x10) : 0;
    int is_hidden = (f_ok(hide_c) && f_r32(hide_c + 0x18) >= 0);
    u64 rm = f_r8(ch + 0x210);
    u64 rc = f_ok(rm) ? f_r8(rm + 0x10) : 0;
    u64 role_desc = f_ok(rc) ? f_r8(rc + 0x18) : 0;
    u8 can_hands = f_ok(role_desc) ? f_rb(role_desc + 0x24) : 1;
    int use_inv_path = in_vehicle || is_hidden || (want_armor && !can_hands);

    u64 move_inp = f_r8(ch + 0xA8);
    int is_moving = (f_ok(move_inp) && f_rb(move_inp + 0x18) != 0);

    int chosen_pocket = -1;
    u64 chosen_slot_desc = 0;

    /* 1. Scan PocketSlotsModel (_models dict at +0x10) */
    u64 pockets = f_r8(priv + 0x170);
    u64 pslots  = f_ok(pockets) ? f_r8(pockets + 0x20) : 0;
    u64 pdict   = f_ok(pslots)  ? f_r8(pslots + 0x10)  : 0;
    u64 pentries = f_ok(pdict)  ? f_r8(pdict + 0x18)   : 0;
    int pcount   = f_ok(pdict)  ? f_r32(pdict + 0x20)  : 0;
    if (f_ok(pentries) && pcount > 0 && pcount <= 16) {
        for (int i = 0; i < pcount; i++) {
            u64 el = pentries + 0x20 + (u64)i * 24;
            if (f_r32(el) < 0) continue;
            u64 pslot = f_r8(el + 0x10);
            if (!f_ok(pslot)) continue;
            u64 pdesc = f_r8(pslot + 0x10);
            u64 imod  = f_r8(pslot + 0x18);
            u64 idata = f_ok(imod) ? f_r8(imod + 0x10) : 0;
            u64 idesc = f_ok(idata) ? f_r8(idata + 0x18) : 0;
            int can_move = 1;
            if (!f_ok(pdesc) || !f_check_item_matches_kind(idesc, want_armor, &can_move)) continue;
            if (!use_inv_path && is_moving && !can_move) continue;
            int pidx = f_r32(pdesc + 0x18);
            if (pidx >= 0 && pidx < 4) {
                chosen_pocket = pidx;
                chosen_slot_desc = pdesc;
                break;
            }
        }
    }

    /* 2. Scan InventorySlotsModel (_models dict at +0x10) if not found in pockets */
    if (!f_ok(chosen_slot_desc)) {
        u64 inv = f_r8(priv + 0x150);
        u64 islots = f_ok(inv) ? f_r8(inv + 0x18) : 0;
        u64 idict  = f_ok(islots) ? f_r8(islots + 0x10) : 0;
        u64 ientries = f_ok(idict) ? f_r8(idict + 0x18) : 0;
        int icount   = f_ok(idict) ? f_r32(idict + 0x20) : 0;
        if (f_ok(ientries) && icount > 0 && icount <= 128) {
            for (int i = 0; i < icount; i++) {
                u64 el = ientries + 0x20 + (u64)i * 24;
                if (f_r32(el) < 0) continue;
                u64 islot = f_r8(el + 0x10);
                if (!f_ok(islot)) continue;
                u64 sdesc = f_r8(islot + 0x10);
                u64 imod  = f_r8(islot + 0x18);
                u64 idata = f_ok(imod) ? f_r8(imod + 0x10) : 0;
                u64 idesc = f_ok(idata) ? f_r8(idata + 0x18) : 0;
                int can_move = 1;
                if (!f_ok(sdesc) || !f_check_item_matches_kind(idesc, want_armor, &can_move)) continue;
                if (!use_inv_path && is_moving && !can_move) continue;
                chosen_slot_desc = sdesc;
                break;
            }
        }
    }
    if (!f_ok(chosen_slot_desc)) return;

    if (!use_inv_path) {
        u64 qs_target = 0;
        u64 inv_target = 0;
        if (chosen_pocket >= 0 && chosen_pocket < 4) {
            u64 pqs = f_r8(qs_sf + 0x18 + (u64)chosen_pocket * 8);
            if (!f_ok(pqs)) return;
            qs_target = (cur_qs == pqs) ? 0 : pqs;
        } else {
            qs_target = f_r8(qs_sf + 0x38);
            if (!f_ok(qs_target)) return;
            inv_target = chosen_slot_desc;
        }
        f_w8(battle_input + 0x78, qs_target);
        f_w8(battle_input + 0x80, inv_target);
        f_w8(battle_input + 0x70, s_use_action);
        s_last_heal_ms = now_ms;
    } else if (f_ok(s_start_use_input)) {
        u64 src_inv = (chosen_pocket < 0) ? chosen_slot_desc : 0;
        u64 src_pkt = (chosen_pocket >= 0) ? chosen_slot_desc : 0;
        f_w8(battle_input + 0xA8, src_inv);
        f_w8(battle_input + 0xB0, src_pkt);
        f_w8(battle_input + 0xB8, 0);
        f_w8(battle_input + 0xC0, want_armor ? vest_slot : 0);
        f_w8(battle_input + 0xA0, s_use_action);
        f_w8(battle_input + 0x98, s_start_use_input);
        s_last_heal_ms = now_ms;
    }
}

static void f_apply_utility_automation(void) {
    if (!f_ok(s_battle_model)) return;
    u32 now_ms = SDL_GetTicks();
    u64 battle_input = f_bm_find_field(0x50u, 0x180u, RR_K_BATTLE_INPUT, "BattleInputModel", &s_bm_binp_off);

    /* A. Auto / Manual Pickup Nearby Loot */
    if ((g_ui.loot_vacuum_auto || g_ui.pickup_nearest_now) && f_local_actor_idx >= 0) {
        const f_actor* loc = &f_actors[f_local_actor_idx];
        float max_r = g_ui.loot_vacuum_radius < 1.0f ? 2.5f : g_ui.loot_vacuum_radius;
        int best_loot = -1;
        float best_d2 = max_r * max_r;
        for (int i = 0; i < f_loot_count; i++) {
            const f_loot_item* it = &f_lootbuf[i];
            if (it->kind != F_LKIND_LOOSE && it->kind != F_LKIND_DROPPED && it->kind != F_LKIND_CARGO)
                continue;
            float dx = it->pos.x - loc->pos.x;
            float dy = it->pos.y - loc->pos.y;
            float dz = it->pos.z - loc->pos.z;
            float d2 = dx*dx + dy*dy + dz*dz;
            if (d2 <= best_d2) {
                best_d2 = d2;
                best_loot = i;
            }
        }
        if (best_loot >= 0 && (g_ui.pickup_nearest_now || (now_ms - s_last_pickup_ms) >= 180u)) {
            s_last_pickup_ms = now_ms;
            if (f_ok(battle_input)) {
                /* Trigger interaction intention in BattleInputModel (+0x60 / +0x64) */
                f_wb(battle_input + 0x60, 1);
                if (f_lootbuf[best_loot].entity_id > 0)
                    f_w32(battle_input + 0x64, f_lootbuf[best_loot].entity_id);
            }
            if (g_ui.pickup_nearest_now) {
                char pmsg[96];
                f_snprintf(pmsg, sizeof(pmsg), "Picked up: %s", f_lootbuf[best_loot].name);
                rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, pmsg);
            }
        }
        g_ui.pickup_nearest_now = 0;
    }

    /* B. Auto Heal & Auto Armor when local HP / Armor drops below threshold */
    f_try_auto_heal_or_armor(battle_input, now_ms);

    /* C. Auto Join PD Reinforcements (from native_actions.cpp: SyncAutoJoinPd) */
    if (g_ui.auto_join_pd != s_last_pd_join && f_ok(s_global_model) && f_cls_is(s_global_model, "GlobalModel")) {
        u64 setting = f_r8(s_global_model + 0x128);
        if (f_ok(setting) && f_cls_is(setting, "GameSetting")) {
            u64 gsm  = f_r8(setting + 0x20);
            u64 cbuf = f_ok(gsm) ? f_r8(gsm + 0x220) : 0;
            u64 ser  = f_r8(setting + 0x28);
            u64 aap  = f_ok(ser) ? f_r8(ser + 0x290) : 0;
            u64 data = f_ok(aap) ? f_r8(aap + 0x10)  : 0;
            u64 soc  = f_r8(s_global_model + 0x2C0);
            u8  en   = g_ui.auto_join_pd ? 1u : 0u;
            if (f_ok(data) && f_wb(data + 0x18, en)) {
                if (f_ok(cbuf)) f_wb(cbuf + 0x20, en);
                if (f_ok(soc))  f_wb(soc + 0x1A, en);
                s_last_pd_join = g_ui.auto_join_pd;
            }
        }
    }
}

/* 9. Skin Changer / Character Customization Data & Version Sync (from cosmetics.cpp) */
static u64 s_orig_skin_desc[2][RR_SKIN_CAT_COUNT];
static int s_orig_skin_cap[2][RR_SKIN_CAT_COUNT];
static u8  s_orig_mask_vis[2];
static int s_orig_mask_cap[2];
static u64 s_last_skin_model[2];

static void f_apply_cosmetics(void) {
    if (f_local_actor_idx < 0) return;
    const f_actor* loc = &f_actors[f_local_actor_idx];
    u64 models[2] = { loc->srv_addr, loc->sim_addr };

    static const u16 k_male_off[RR_SKIN_CAT_COUNT] = {
        0, 0x30, 0x28, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68,
        0x70, 0x78, 0x80, 0x88, 0x90, 0x98, 0xA0, 0, 0, 0
    };
    static const u16 k_fem_off[RR_SKIN_CAT_COUNT] = {
        0, 0xB0, 0, 0xB8, 0xC0, 0xC8, 0xD0, 0xD8, 0, 0,
        0xE0, 0xE8, 0xF0, 0xF8, 0x118, 0x120, 0x128, 0x100, 0x108, 0x110
    };

    for (int slot = 0; slot < 2; slot++) {
        u64 m = models[slot];
        if (!f_ok(m) || (slot == 1 && m == models[0])) continue;
        if (s_last_skin_model[slot] != m) {
            for (int c = 0; c < RR_SKIN_CAT_COUNT; c++) {
                s_orig_skin_desc[slot][c] = 0;
                s_orig_skin_cap[slot][c]  = 0;
            }
            s_orig_mask_cap[slot]  = 0;
            s_last_skin_model[slot] = m;
        }

        u64 cust_mod  = f_r8(m + 0x238);
        u64 cust_data = f_ok(cust_mod) ? f_r8(cust_mod + 0x10) : 0;
        if (!f_ok(cust_data)) continue;

        u64 sex_cell = f_r8(cust_data + 0x20);
        u64 sex_desc = f_ok(sex_cell) ? f_r8(sex_cell + 0x18) : 0;
        int is_fem   = (f_ok(sex_desc) && f_r32(sex_desc + 0x18) == 1) ? 1 : 0;

        int any_changed = 0;
        for (int cat = 1; cat < RR_SKIN_CAT_COUNT; cat++) {
            u16 off = is_fem ? k_fem_off[cat] : k_male_off[cat];
            if (!off) continue;
            u64 cell = f_r8(cust_data + off);
            if (!f_ok(cell)) continue;
            u64 cur_desc = f_r8(cell + 0x18);
            if (!s_orig_skin_cap[slot][cat] && f_ok(cur_desc)) {
                s_orig_skin_desc[slot][cat] = cur_desc;
                s_orig_skin_cap[slot][cat]  = 1;
            }
            if (!g_ui.skin_cat_enabled[cat] && s_orig_skin_cap[slot][cat]) {
                if (f_ok(s_orig_skin_desc[slot][cat]) && cur_desc != s_orig_skin_desc[slot][cat]) {
                    f_w8(cell + 0x18, s_orig_skin_desc[slot][cat]);
                    any_changed = 1;
                }
            }
        }

        u64 mask_cell = f_r8(cust_data + 0x138);
        if (f_ok(mask_cell)) {
            u8 cur_mv = f_rb(mask_cell + 0x18);
            if (!s_orig_mask_cap[slot]) {
                s_orig_mask_vis[slot] = cur_mv;
                s_orig_mask_cap[slot] = 1;
            }
            u8 want_mv = g_ui.skin_cat_enabled[12] ? 1u : s_orig_mask_vis[slot];
            if (cur_mv != want_mv) {
                f_wb(mask_cell + 0x18, want_mv);
                any_changed = 1;
            }
        }

        if (any_changed) {
            u64 ver_mod  = f_r8(m + 0x240);
            u64 ver_data = f_ok(ver_mod) ? f_r8(ver_mod + 0x10) : 0;
            if (f_ok(ver_data)) {
                int ver = f_r32(ver_data + 0x18);
                f_w32(ver_data + 0x18, (ver + 1) & 3);
            }
        }
    }
}

static void f_reset_match_state(void) {
    s_cam = 0;
    mem_set(s_vp, 0, sizeof(s_vp));
    s_vp_ok = 0;
    s_battle_model = 0;
    s_battle_ent = 0;
    s_world_ent = 0;
    s_global_model = 0;
    s_battle_updater = 0;
    s_battle_ent_updater = 0;
    s_local_id = 0;
    s_local_srv_model = 0;
    s_local_sim_model = 0;
    s_last_updater_scan_tick = 0;
    s_raw_char_count = 0;
    s_char_view_count = 0;
    s_locked_aim_id = 0;
    s_bm_scan_bm = 0;
    s_bm_rot_off = 0;
    s_bm_binp_off = 0;
    s_bm_bcm_off = 0;
    f_actor_count = 0;
    f_loot_count = 0;
    f_vehicle_count = 0;
    f_station_count = 0;
    f_base_count = 0;
    f_roulette_present = 0;
    s_resolve_fail = 0;
}

void feat_target_reset(void) {
    g_esp_ready = 0;
    f_cache_ready = 0;
    engine_cache_init(&f_cache);

    s_target_peb = 0;
    s_mod_up = 0;
    s_mod_ga = 0;
    s_cam = 0;
    mem_set(s_vp, 0, sizeof(s_vp));
    s_vp_ok = 0;
    s_cam_pos = (fvec3){0, 0, 0};
    s_cam_fwd = (fvec3){0, 0, 1};
    s_cam_right = (fvec3){1, 0, 0};
    s_cam_up = (fvec3){0, 1, 0};
    s_cam_tan_half_fov = 0.57735f;

    s_gom = 0;
    s_ue_go = 0;
    s_ue = 0;
    s_ue_klass = 0;
    s_ue_klass_misses = 0;
    s_chain_alive_miss = 0;
    s_meta_table_va = 0;
    mem_set(s_meta_klasses, 0, sizeof(s_meta_klasses));
    s_il2cpp_ga_cached = 0;
    s_models_image = 0;
    s_type_def_table = 0;
    s_game_obj = 0;
    s_game_model = 0;
    s_battle_model = 0;
    s_battle_ent = 0;
    s_world_ent = 0;
    s_global_model = 0;
    s_battle_updater = 0;
    s_battle_ent_updater = 0;
    s_local_id = 0;
    s_local_srv_model = 0;
    s_local_sim_model = 0;
    s_resolve_fail = 0;
    s_frame_counter = 0;
    s_last_updater_scan_tick = 0;

    f_vehicle_count = 0;
    f_actor_count = 0;
    f_local_actor_idx = -1;
    f_loot_count = 0;
    f_station_count = 0;
    f_base_count = 0;
    f_roulette_present = 0;
    f_roulette_number = 0;
    f_roulette_phase[0] = 0;
    s_raw_char_count = 0;
    s_char_view_count = 0;
    s_friend_ref_count = 0;

    mem_set(s_kcache, 0, sizeof(s_kcache));
    mem_set(s_ncache, 0, sizeof(s_ncache));
    mem_set(s_rig_cache, 0, sizeof(s_rig_cache));
    mem_set(s_rig_parents, 0, sizeof(s_rig_parents));
    mem_set(s_rig_slots, 0, sizeof(s_rig_slots));

    s_was_fov_applied = 0;
    s_sky_ctrl = 0;
    s_sky_settings = 0;
    s_sky_world = 0;
    s_sky_search_tick = 0;
    mem_set(s_orig_sky, 0, sizeof(s_orig_sky));

    s_freecam_active = 0;
    s_freecam_pos = (fvec3){0, 0, 0};
    s_freecam_yaw = 0;
    s_freecam_pitch = 0;
    s_freecam_lock_yaw = 0;
    s_freecam_lock_pitch = 0;
    s_freecam_last_ms = 0;
    s_freecam_last_bm = 0;

    s_locked_aim_id = 0;
    s_bezier_init_err = 0;
    s_bezier_arc_sign = 1.0f;
    s_bezier_last_ms = 0;
    s_aim_last_ms = 0;
    s_trig_next_ms = 0;
    s_last_pickup_ms = 0;
    s_last_heal_ms = 0;
    s_last_pd_join = -1;
    s_il2cpp_ga_cached = 0;
    s_models_image = 0;
    s_type_def_table = 0;

    mem_set(s_orig_skin_desc, 0, sizeof(s_orig_skin_desc));
    mem_set(s_orig_skin_cap, 0, sizeof(s_orig_skin_cap));
    mem_set(s_orig_mask_vis, 0, sizeof(s_orig_mask_vis));
    mem_set(s_orig_mask_cap, 0, sizeof(s_orig_mask_cap));
    mem_set(s_last_skin_model, 0, sizeof(s_last_skin_model));

    g_ui.diag_camera_valid = 0;
    g_ui.diag_actor_count = 0;
    g_ui.diag_loot_count = 0;
    g_ui.diag_vehicle_count = 0;
    g_ui.diag_station_count = 0;
    g_ui.diag_base_count = 0;
    g_ui.diag_chain_stage = 0;
    f_strcpy(g_ui.diag_chain_status, "Waiting for ROB RUN process");
    g_ui.live_actor_count = 0;
    g_ui.pickup_nearest_now = 0;
    g_ui.rw_read_count = 0;
    g_ui.rw_write_count = 0;
    g_ui.rw_read_fail = 0;
    g_ui.rw_write_fail = 0;
    g_ui.rw_last_read_va = 0;
    g_ui.rw_last_write_va = 0;
    g_ui.rw_test_requested = 1;
    g_ui.rw_test_status = 0;
    g_ui.rw_test_summary[0] = 0;

    if (g_prm) {
        g_prm->out_dbg[48] = 0;
        g_prm->out_dbg[49] = 0;
        for (int i = 50; i < 62; i++) g_prm->out_dbg[i] = 0;
    }
}

void feat_refresh_camera(void) {
    if (!g_esp_ready || !f_ok(s_cam)) return;
    f_camera_matrices(s_cam);
}

/* Persist the diagnostic record so a remote operator pulls a file with the
   relay's !download instead of trying to reproduce the customer's machine. */
static u32 s_diag_tick;
static void f_diag_pump(void) {
    s_diag_tick++;
    if ((s_diag_tick & 255u) != 0) return;   /* ~every 256 frames */
    fdiag_set_context(g_prm ? g_prm->out_self_cr3 : 0, g_tgt_cr3,
                      g_prm ? g_prm->target_pid : 0,
                      g_ctx.phys_upper, g_ctx.identity_va, g_ctx.identity_size);
    fdiag_set_chain_stage((u32)g_ui.diag_chain_stage);
    fdiag_set_resolved(g_gom_diag.ue_go, g_gom_diag.ue_comp, s_cam);
    (void)fdiag_write();
}

void feat_tick(void) {
    if (!g_tgt_cr3) return;
    g_esp_ready = 1;
    f_diag_pump();
    if (!f_cache_ready) {
        engine_cache_init(&f_cache);
        f_cache.cr3 = g_tgt_cr3;
        f_cache.generation = g_ctx.generation;
        f_cache_ready = 1;
    }
    s_frame_counter++;
    /* Refresh target PML4 cache every 32 ticks via f_cache.pml4 so newly allocated
       Unity/IL2CPP virtual memory regions (>512 GiB PML4 slots) are immediately visible */
    if ((s_frame_counter & 31u) == 0 && g_tgt_cr3) {
        g_ctx.pml4_base2 = g_tgt_cr3 & ROBRUN_PAGE_MASK;
        engine_cache_init(&f_cache);
        f_cache.cr3 = g_tgt_cr3;
        f_cache.generation = g_ctx.generation;
    }
    s_vp_ok = 0;

    f_run_live_rw_self_test();

    if (!f_resolve_chain()) {
        if (g_prm) {
            g_prm->out_dbg[48] = (u8)g_ui.diag_chain_stage;
            g_prm->out_dbg[50] = (u8)(s_mod_up ? 1 : 0);
            g_prm->out_dbg[51] = (u8)(s_mod_ga ? 1 : 0);
            g_prm->out_dbg[52] = (u8)(f_ok(s_gom) ? 1 : 0);
            g_prm->out_dbg[53] = (u8)(f_ok(s_ue) ? 1 : 0);
            g_prm->out_dbg[54] = 0;
            g_prm->out_dbg[55] = 0;
            u32 rc = g_ui.rw_read_count;
            u32 wc = g_ui.rw_write_count;
            mem_copy((void*)(g_prm->out_dbg + 56), &rc, 3);
            mem_copy((void*)(g_prm->out_dbg + 59), &wc, 3);
        }
        f_actor_count   = 0;
        f_loot_count    = 0;
        f_vehicle_count = 0;
        f_station_count = 0;
        f_base_count    = 0;
        g_ui.diag_camera_valid  = 0;
        g_ui.diag_actor_count   = 0;
        g_ui.diag_loot_count    = 0;
        g_ui.diag_vehicle_count = 0;
        g_ui.diag_station_count = 0;
        g_ui.diag_base_count    = 0;
        return;
    }

    if (!f_ok(s_cam) || !f_camera_matrices(s_cam)) {
        u64 nc = f_find_main_camera_native(s_gom);
        if (f_ok(nc) && f_camera_matrices(nc)) {
            s_cam = nc;
        } else {
            u64 cgo = f_find_go(s_gom, "Main Camera");
            if (cgo) {
                u64 arr = f_r8(cgo + 0x20);
                nc = f_ok(arr) ? f_r8(arr + 0x18) : 0;
                if (f_ok(nc) && f_camera_matrices(nc)) s_cam = nc;
            }
        }
    }

    /* Vehicles & Actors every tick for real-time tracking;
       Loot, Stations, Bases, and Roulette throttled to keep render FPS ultra-high */
    f_collect_vehicles();
    f_collect_actors();
    if (s_frame_counter <= 2 || (s_frame_counter & 7u) == 0)
        f_collect_loot();
    if (s_frame_counter <= 2 || (s_frame_counter & 15u) == 0) {
        f_collect_stations();
        f_collect_bases();
    }
    if (s_frame_counter <= 2 || (s_frame_counter & 3u) == 0)
        f_collect_roulette();

    f_apply_no_recoil_and_spread();
    if ((s_frame_counter & 1u) == 0)
        f_apply_fast_reveal();
    f_apply_custom_fov();
    if ((s_frame_counter & 3u) == 0)
        f_apply_world_atmosphere();
    f_apply_utility_automation();
    if ((s_frame_counter & 3u) == 0)
        f_apply_cosmetics();

    g_ui.diag_camera_valid  = s_vp_ok;
    g_ui.diag_actor_count   = f_actor_count;
    g_ui.diag_loot_count    = f_loot_count;
    g_ui.diag_vehicle_count = f_vehicle_count;
    g_ui.diag_station_count = f_station_count;
    g_ui.diag_base_count    = f_base_count;
    if (g_prm) {
        g_prm->out_dbg[48] = (u8)g_ui.diag_chain_stage;
        g_prm->out_dbg[50] = (u8)(s_mod_up ? 1 : 0);
        g_prm->out_dbg[51] = (u8)(s_mod_ga ? 1 : 0);
        g_prm->out_dbg[52] = (u8)(f_ok(s_gom) ? 1 : 0);
        g_prm->out_dbg[53] = (u8)(f_ok(s_ue) ? 1 : 0);
        g_prm->out_dbg[54] = (u8)(s_vp_ok ? 1 : 0);
        g_prm->out_dbg[55] = (u8)(f_actor_count & 0xFF);
        u32 rc = g_ui.rw_read_count;
        u32 wc = g_ui.rw_write_count;
        mem_copy((void*)(g_prm->out_dbg + 56), &rc, 3);
        mem_copy((void*)(g_prm->out_dbg + 59), &wc, 3);
    }
}

void f_draw_overlay(int width, int height) {
    if (!g_tgt_cr3 || !g_esp_ready) return;
    float sw = (float)width, sh = (float)height;
    float scx = sw * 0.5f, scy = sh * 0.5f;

    int locked_idx = -1;
    float lock_sx = 0.0f, lock_sy = 0.0f;
    if (g_esp_ready && s_vp_ok)
        f_apply_combat_aim_and_trigger(sw, sh, &locked_idx, &lock_sx, &lock_sy);

    if (g_ui.aim_draw_fov && (g_ui.memory_aim_enabled || g_ui.silent_aim_enabled)) {
        float r = g_ui.aim_fov_px < 15.0f ? 15.0f : g_ui.aim_fov_px;
        if (g_ui.aim_fov_fill)
            rdr_circle(scx, scy, r, col_alpha(C_PRIMARY, 0.06f), 48);
        rdr_circle_outline(scx, scy, r, 64, 1.3f, col_alpha(C_PRIMARY, 0.42f));
    }
    if (locked_idx >= 0 && (g_ui.memory_aim_enabled || g_ui.silent_aim_enabled)) {
        if ((g_ui.aim_bezier_enabled || g_ui.aim_noise_enabled) && g_ui.aim_bezier_draw_path) {
            float dx = lock_sx - scx, dy = lock_sy - scy;
            float dist = f_sqrtf(dx*dx + dy*dy);
            if (dist > 4.0f) {
                float ux = dx / dist, uy = dy / dist;
                float px = -uy * s_bezier_arc_sign, py = ux * s_bezier_arc_sign;
                float t_sec = (float)(SDL_GetTicks() % 600000u) * 0.001f;
                float prev_x = scx, prev_y = scy;
                for (int s = 1; s <= 18; s++) {
                    float t = (float)s / 18.0f;
                    float bf = t, bp = 0.0f;
                    rr_ui_eval_bezier(&g_ui, t, t_sec, 1, &bf, &bp);
                    float cx = scx + ux * (bf * dist) + px * (bp * dist * 0.45f);
                    float cy = scy + uy * (bf * dist) + py * (bp * dist * 0.45f);
                    rdr_line(prev_x, prev_y, cx, cy, 1.5f, col_alpha(C_PRIMARY_GLOW, 0.85f));
                    prev_x = cx; prev_y = cy;
                }
            }
        } else {
            rdr_line(scx, scy, lock_sx, lock_sy, 1.5f, col_alpha(C_PRIMARY_GLOW, 0.85f));
        }
        rdr_circle(lock_sx, lock_sy, 3.5f, C_PRIMARY_GLOW, 10);
    }

    f_draw_crosshair(scx, scy);
    /* Corner watermark removed */

    if (!s_vp_ok) return;

    /* 1. World Stations */
    for (int i = 0; i < f_station_count; i++) {
        const f_station* st = &f_stations[i];
        float dx = st->pos.x - s_cam_pos.x, dy = st->pos.y - s_cam_pos.y, dz = st->pos.z - s_cam_pos.z;
        float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
        if (dist > 350.0f) continue;
        float sx, sy;
        if (!f_w2s(st->pos, sw, sh, &sx, &sy)) continue;
        rr_color col = (st->kind == 3 || st->kind == 4) ? F_COL_GOLD : F_COL_CYAN;
        rdr_circle(sx, sy, 3.5f, col, 10);
        char lbl[64];
        f_snprintf(lbl, sizeof(lbl), "%s [%dm]", st->label, (int)dist);
        float tw = rr_ui_measure_text(lbl, 0.78f);
        rdr_text(sx - tw * 0.5f, sy + 5.0f, lbl, col, 0.78f, 1);
    }

    /* 2. Base Plots */
    if (g_ui.base_enabled) {
        for (int i = 0; i < f_base_count; i++) {
            const f_base_plot* bp = &f_bases[i];
            float dx = bp->pos.x - s_cam_pos.x, dy = bp->pos.y - s_cam_pos.y, dz = bp->pos.z - s_cam_pos.z;
            float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
            if (dist > g_ui.base_max_distance) continue;
            float sx, sy;
            if (!f_w2s(bp->pos, sw, sh, &sx, &sy)) continue;
            char hdr[96];
            if (bp->clan_tag[0])
                f_snprintf(hdr, sizeof(hdr), "[%s] %s Base (%dm)", bp->clan_tag, bp->owner, (int)dist);
            else
                f_snprintf(hdr, sizeof(hdr), "%s Base (%dm)", bp->owner, (int)dist);
            float tw = rr_ui_measure_text(hdr, 0.80f);
            int show_cash = g_ui.base_show_house_totals && (bp->dirty_cash > 0 || bp->clean_cash > 0);
            f_rounded_rect(sx - tw * 0.5f - 6.0f, sy - 10.0f, tw + 12.0f,
                           show_cash ? 34.0f : 20.0f,
                           4.0f, f_rgba(0.04f, 0.06f, 0.11f, 0.84f));
            rdr_text(sx - tw * 0.5f, sy - 8.0f, hdr, F_COL_GOLD, 0.80f, 1);
            if (show_cash) {
                char cstr[64];
                f_snprintf(cstr, sizeof(cstr), "Dirty: $%d  Clean: $%d", bp->dirty_cash, bp->clean_cash);
                float cw = rr_ui_measure_text(cstr, 0.74f);
                rdr_text(sx - cw * 0.5f, sy + 7.0f, cstr, F_COL_GREEN, 0.74f, 1);
            }
        }
    }

    /* 3. Vehicles & 3D Vehicle Chams */
    if (g_ui.vehicle_enabled) {
        for (int i = 0; i < f_vehicle_count; i++) {
            const f_vehicle* v = &f_vehicles[i];
            float dx = v->pos.x - s_cam_pos.x, dy = v->pos.y - s_cam_pos.y, dz = v->pos.z - s_cam_pos.z;
            float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
            if (dist > 350.0f) continue;

            rr_color vcol = (v->kind == 2) ? F_COL_GOLD : F_COL_CYAN;
            if (g_ui.vehicle_chams) {
                f_draw_3d_box(v->box_center, v->right, v->up, v->forward,
                              v->hx, v->hy, v->hz, sw, sh,
                              col_alpha(vcol, 0.85f),
                              col_alpha(vcol, 0.18f));
            }
            float sx, sy;
            if (!f_w2s(v->pos, sw, sh, &sx, &sy)) continue;
            char vlbl[80];
            if (g_ui.vehicle_occupants && v->occ_count > 0)
                f_snprintf(vlbl, sizeof(vlbl), "%s [%d occ] %dm", v->name, v->occ_count, (int)dist);
            else
                f_snprintf(vlbl, sizeof(vlbl), "%s [%dm]", v->name, (int)dist);
            float tw = rr_ui_measure_text(vlbl, 0.80f);
            rdr_text(sx - tw * 0.5f, sy - 8.0f, vlbl, vcol, 0.80f, 1);
        }
    }

    /* 4. Loot & World Objects */
    if (g_ui.loot_enabled || g_ui.object_enabled) {
        for (int i = 0; i < f_loot_count; i++) {
            const f_loot_item* it = &f_lootbuf[i];
            float dx = it->pos.x - s_cam_pos.x, dy = it->pos.y - s_cam_pos.y, dz = it->pos.z - s_cam_pos.z;
            float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
            if (dist > g_ui.loot_max_distance) continue;
            float sx, sy;
            if (!f_w2s(it->pos, sw, sh, &sx, &sy)) continue;

            rr_color col = f_rarity_color(it->rarity);
            if (it->kind == F_LKIND_CAMERA)
                col = (it->state == 1) ? F_COL_RED : (it->state == 2 ? C_TEXT_DIS : F_COL_ORANGE);
            else if (it->kind == F_LKIND_PANEL)
                col = (it->state == 3) ? F_COL_GREEN : F_COL_GOLD;

            rdr_circle(sx, sy, 2.8f, col, 8);
            char lbl[96];
            if (g_ui.loot_show_prices && it->price > 0 && g_ui.loot_show_counts && it->count > 1)
                f_snprintf(lbl, sizeof(lbl), "%s x%d ($%d) [%dm]", it->name, it->count, it->price, (int)dist);
            else if (g_ui.loot_show_prices && it->price > 0)
                f_snprintf(lbl, sizeof(lbl), "%s ($%d) [%dm]", it->name, it->price, (int)dist);
            else if (g_ui.loot_show_counts && it->count > 1)
                f_snprintf(lbl, sizeof(lbl), "%s x%d [%dm]", it->name, it->count, (int)dist);
            else
                f_snprintf(lbl, sizeof(lbl), "%s [%dm]", it->name, (int)dist);
            float tw = rr_ui_measure_text(lbl, 0.76f);
            rdr_text(sx - tw * 0.5f, sy + 4.0f, lbl, col, 0.76f, 1);
        }
    }

    /* 5. Players & Bots ESP + Threat Intelligence */
    int aiming_at_you_count = 0;
    const f_actor* aiming_at_you_actor = 0;

    if (g_ui.esp_enabled) {
        float cam_yaw = rr_atan2f(s_cam_fwd.x, s_cam_fwd.z);

        for (int i = 0; i < f_actor_count; i++) {
            const f_actor* a = &f_actors[i];
            if (!a->valid) continue;
            if (a->is_local) {
                if (g_ui.local_chams || g_ui.local_skeleton || g_ui.local_box) {
                    float fx, fy, hx, hy;
                    if (f_w2s(a->pos, sw, sh, &fx, &fy) && f_w2s(a->head, sw, sh, &hx, &hy)) {
                        float h = fy - hy; if (h < 10.0f) h = 10.0f;
                        float w = h * 0.52f;
                        float bx = hx - w * 0.5f, by = hy;
                        if (g_ui.local_chams)
                            f_draw_actor_chams(a, bx, by, w, h, sw, sh, C_PRIMARY_GLOW);
                        if (g_ui.local_box)
                            f_draw_corner_box(bx, by, w, h, 1.4f, C_PRIMARY_GLOW);
                        if (g_ui.local_skeleton)
                            f_draw_actor_skeleton(a, sw, sh, col_alpha(C_PRIMARY_GLOW, 0.90f));
                    }
                }
                continue;
            }
            if (!g_ui.show_clan && a->is_clan_mate) continue;
            if (!g_ui.show_police && a->is_police_coworker) continue;
            if (g_ui.only_robbers && a->role != F_ROLE_ROBBER) continue;

            const rr_role_esp_cfg* rcfg = f_actor_role_cfg(a);
            if (!rcfg->enabled) continue;

            float dx = a->pos.x - s_cam_pos.x;
            float dy = a->pos.y - s_cam_pos.y;
            float dz = a->pos.z - s_cam_pos.z;
            float dist = f_sqrtf(dx*dx + dy*dy + dz*dz);
            if (dist < 0.4f || dist > g_ui.max_distance) continue;

            rr_color col = f_actor_color(a);

            int is_aiming_me = 0;
            if (g_ui.aiming_at_you_enabled && !a->is_knocked && dist <= g_ui.aiming_at_you_max_dist) {
                float to_me_x = -dx / dist, to_me_y = -dy / dist, to_me_z = -dz / dist;
                float dot = a->look_dir.x * to_me_x + a->look_dir.y * to_me_y + a->look_dir.z * to_me_z;
                float ang_rad = rr_clampf(g_ui.aiming_at_you_angle_deg, 1.0f, 35.0f) * 0.01745329f;
                float cos_thr = rr_cosf(ang_rad);
                if (dot >= cos_thr) {
                    is_aiming_me = 1;
                    aiming_at_you_count++;
                    if (!aiming_at_you_actor) aiming_at_you_actor = a;
                }
            }

            float fx, fy, hx, hy;
            int on_f = f_w2s(a->pos,  sw, sh, &fx, &fy);
            int on_h = f_w2s(a->head, sw, sh, &hx, &hy);

            if (!on_f || !on_h || fx < 0.0f || fx > sw || fy < 0.0f || fy > sh) {
                if ((g_ui.oof_arrows && rcfg->oof_arrow) || (is_aiming_me && g_ui.aiming_at_you_arrows)) {
                    float e_yaw = rr_atan2f(dx, dz);
                    float rel = rr_wrap_pi(e_yaw - cam_yaw);
                    float ang = rel - 1.5707963f;
                    f_draw_oof_arrow(scx, scy, ang, g_ui.oof_radius, is_aiming_me ? F_COL_RED : col);
                }
                continue;
            }

            float h = fy - hy;
            if (h < 10.0f) h = 10.0f;
            float w = h * 0.52f;
            float bx = hx - w * 0.5f;
            float by = hy;

            if (g_ui.player_chams && rcfg->chams)
                f_draw_actor_chams(a, bx, by, w, h, sw, sh, col);

            if (g_ui.draw_boxes && rcfg->box) {
                float bt = rr_clampf(g_ui.box_thickness, 1.0f, 3.5f);
                if (g_ui.draw_box_fill)
                    rdr_rect(bx + 1.0f, by + 1.0f, w - 2.0f, h - 2.0f, col_alpha(col, 0.12f));
                if (g_ui.corner_boxes)
                    f_draw_corner_box(bx, by, w, h, bt, col);
                else {
                    rdr_rect_outline(bx - 1.0f, by - 1.0f, w + 2.0f, h + 2.0f, 1.0f, f_rgba(0,0,0,0.75f));
                    rdr_rect_outline(bx, by, w, h, bt, col);
                }
            }

            if (g_ui.draw_skeleton && rcfg->skeleton && dist <= g_ui.skeleton_max_distance)
                f_draw_actor_skeleton(a, sw, sh, col_alpha(F_COL_WHITE, 0.92f));

            if (g_ui.draw_head_marker && rcfg->head_marker)
                rdr_circle(hx, hy + h * 0.07f, rr_clampf(w * 0.11f, 2.2f, 5.5f), col, 12);

            if ((g_ui.draw_view_fov && rcfg->view_fov) || (is_aiming_me && g_ui.aiming_at_you_sightline)) {
                float len = is_aiming_me ? 12.0f : 3.2f;
                fvec3 tip = {
                    a->head.x + a->look_dir.x * len,
                    a->head.y + a->look_dir.y * len,
                    a->head.z + a->look_dir.z * len
                };
                float tx, ty;
                if (f_w2s(tip, sw, sh, &tx, &ty))
                    rdr_line(hx, hy + h * 0.07f, tx, ty, is_aiming_me ? 2.0f : 1.3f,
                             is_aiming_me ? F_COL_RED : col_alpha(col, 0.78f));
            }

            if (g_ui.draw_snaplines && rcfg->snapline)
                rdr_line(scx, sh - 4.0f, fx, fy, 1.1f, col_alpha(col, 0.50f));

            if (g_ui.draw_health && rcfg->health) {
                int hp = a->has_hp ? a->hp : 100;
                int mhp = (a->maxhp > 0) ? a->maxhp : 100;
                float pct = rr_clampf((float)hp / (float)mhp, 0.0f, 1.0f);
                float hbx = bx - 5.0f;
                rdr_rect(hbx - 1.0f, by - 1.0f, 4.0f, h + 2.0f, f_rgba(0, 0, 0, 0.80f));
                rr_color hcol = f_rgba(1.0f - pct, pct, 0.18f, 0.96f);
                float fh = h * pct;
                rdr_rect(hbx, by + (h - fh), 2.0f, fh, hcol);
            }

            /* Top Stack: Sleek Pill Tags for Player Name, Role Badge, Hiding, Vehicle */
            float top_y = by - 16.0f;
            if (g_ui.draw_names && rcfg->name) {
                char tbuf[96];
                if (a->clan_name[0])
                    f_snprintf(tbuf, sizeof(tbuf), "[%s] %s", a->clan_name, a->nickname);
                else
                    f_strcpy(tbuf, a->nickname);
                if (tbuf[0]) {
                    float tw = rr_ui_measure_text(tbuf, 0.82f);
                    float pw = tw + 11.0f;
                    float px = hx - pw * 0.5f;
                    rdr_rect(px, top_y, pw, 15.0f, f_rgba(0.03f, 0.045f, 0.085f, 0.80f));
                    rdr_rect(px, top_y, 2.5f, 15.0f, col);
                    rdr_text(px + 5.5f, top_y + 1.5f, tbuf, f_rgba(0.97f, 0.98f, 1.0f, 1.0f), 0.82f, 1);
                    top_y -= 16.0f;
                }
            }
            if (g_ui.draw_roles && rcfg->role_badge) {
                const char* rlbl = f_actor_badge_label(a);
                float badge_w = rr_ui_measure_text(rlbl, 0.72f) + 10.0f;
                float badge_h = 13.5f;
                float rbx = hx - badge_w * 0.5f;
                rr_color c1 = f_rgba(col.r, col.g, col.b, 0.88f);
                rr_color c2 = f_rgba(col.r * 0.72f, col.g * 0.72f, col.b * 0.72f, 0.88f);
                rdr_gradient_rect(rbx, top_y, badge_w, badge_h, c1, c2, 0);
                rdr_text(rbx + 5.0f, top_y + 1.2f, rlbl, f_rgba(0.98f, 0.99f, 1.0f, 1.0f), 0.72f, 1);
                top_y -= 15.0f;
            }
            if (a->hide_state != 0) {
                const char* hlbl = (a->hide_state == 2) ? "POSSIBLY HIDING" : "HIDING";
                float pw = rr_ui_measure_text(hlbl, 0.74f) + 8.0f;
                float px = hx - pw * 0.5f;
                rdr_rect(px, top_y, pw, 13.0f, f_rgba(0.12f, 0.04f, 0.18f, 0.85f));
                rdr_rect_outline(px, top_y, pw, 13.0f, 1.0f, f_rgba(col.r, col.g, col.b, 0.85f));
                rdr_text(px + 4.0f, top_y + 1.0f, hlbl, col, 0.74f, 1);
                top_y -= 15.0f;
            }
            if (a->is_in_vehicle) {
                char vbuf[48];
                if (a->vehicle_name[0])
                    f_snprintf(vbuf, sizeof(vbuf), "IN %s", a->vehicle_name);
                else
                    f_strcpy(vbuf, "IN VEHICLE");
                float pw = rr_ui_measure_text(vbuf, 0.74f) + 8.0f;
                float px = hx - pw * 0.5f;
                rdr_rect(px, top_y, pw, 13.0f, f_rgba(0.05f, 0.06f, 0.10f, 0.85f));
                rdr_text(px + 4.0f, top_y + 1.0f, vbuf, f_rgba(1.0f, 0.84f, 0.43f, 1.0f), 0.74f, 1);
            }

            /* Bottom Stack: Distance Pill, Weapon Pill (with optional Rarity), HP, Crouch */
            float bot_y = fy + 4.0f;
            if (g_ui.draw_distance && rcfg->distance) {
                char dbuf[24];
                f_snprintf(dbuf, sizeof(dbuf), "%dm", (int)(dist + 0.5f));
                float pw = rr_ui_measure_text(dbuf, 0.76f) + 10.0f;
                float px = hx - pw * 0.5f;
                rdr_rect(px, bot_y, pw, 15.0f, f_rgba(0.03f, 0.045f, 0.085f, 0.82f));
                rdr_rect(px, bot_y, 2.0f, 15.0f, f_rgba(col.r, col.g, col.b, 0.95f));
                rdr_text(px + 5.0f, bot_y + 1.5f, dbuf, f_rgba(0.86f, 0.90f, 0.96f, 0.98f), 0.76f, 1);
                bot_y += 16.0f;
            }
            if (g_ui.draw_weapons && rcfg->weapon && a->weapon_name[0] && !f_streq(a->weapon_name, "UNARMED")) {
                static const char* rar_names[6] = { "Common", "Uncommon", "Rare", "Epic", "Legendary", "Exotic" };
                char wbuf[64];
                if (g_ui.show_weapon_rarity && a->weapon_rarity >= 0 && a->weapon_rarity < 6)
                    f_snprintf(wbuf, sizeof(wbuf), "%s [%s]", a->weapon_name, rar_names[a->weapon_rarity]);
                else
                    f_strcpy(wbuf, a->weapon_name);
                rr_color wacc = f_rgba(1.0f, 0.84f, 0.38f, 0.95f);
                rr_color wtxt = f_rgba(1.0f, 0.95f, 0.82f, 0.98f);
                if (g_ui.show_weapon_rarity && a->weapon_rarity >= 0) {
                    wacc = f_rarity_color(a->weapon_rarity);
                    wtxt = wacc;
                }
                float pw = rr_ui_measure_text(wbuf, 0.76f) + 10.0f;
                float px = hx - pw * 0.5f;
                rdr_rect(px, bot_y, pw, 15.0f, f_rgba(0.03f, 0.045f, 0.085f, 0.82f));
                rdr_rect(px, bot_y, 2.0f, 15.0f, wacc);
                rdr_text(px + 5.0f, bot_y + 1.5f, wbuf, wtxt, 0.76f, 1);
                bot_y += 16.0f;

                int wicon = f_classify_weapon_icon(a->weapon_name);
                if (wicon != F_WICON_UNARMED) {
                    float pw_icon = 26.0f;
                    float px_icon = hx - pw_icon * 0.5f;
                    rdr_rect(px_icon, bot_y, pw_icon, 17.0f, f_rgba(0.03f, 0.045f, 0.085f, 0.82f));
                    rdr_rect(px_icon, bot_y, 2.0f, 17.0f, wacc);
                    f_draw_weapon_icon(wicon, px_icon + 4.5f, bot_y + 2.2f, f_rgba(wacc.r, wacc.g, wacc.b, 0.98f));
                    bot_y += 17.0f;
                }
            }
            if (g_ui.draw_health && rcfg->health && a->has_hp && a->hp < a->maxhp) {
                char hpbuf[24];
                f_snprintf(hpbuf, sizeof(hpbuf), "%d HP", a->hp);
                float tw = rr_ui_measure_text(hpbuf, 0.74f);
                rdr_text(hx - tw * 0.5f, bot_y, hpbuf, f_rgba(0.45f, 1.0f, 0.55f, 0.96f), 0.74f, 1);
                bot_y += 13.0f;
            }
            if (g_ui.draw_crouch && rcfg->crouch && a->is_crouching) {
                float tw = rr_ui_measure_text("CROUCHING", 0.74f);
                rdr_text(hx - tw * 0.5f, bot_y, "CROUCHING", f_rgba(0.65f, 0.85f, 1.0f, 0.95f), 0.74f, 1);
            }

            /* Right-side Armor pill badge */
            if (g_ui.draw_armor && rcfg->armor && a->has_armor) {
                float ax = bx + w + 4.0f;
                float ay = by;
                float aw = rr_ui_measure_text("ARMOR", 0.70f) + 6.0f;
                rdr_rect(ax, ay, aw, 12.0f, f_rgba(0.04f, 0.12f, 0.22f, 0.85f));
                rdr_rect_outline(ax, ay, aw, 12.0f, 1.0f, f_rgba(0.20f, 0.78f, 1.0f, 0.80f));
                rdr_text(ax + 3.0f, ay + 1.0f, "ARMOR", f_rgba(0.45f, 0.88f, 1.0f, 1.0f), 0.70f, 1);
            }

            /* Center DOWNED pill when knocked out */
            if (a->is_knocked) {
                float tw = rr_ui_measure_text("DOWNED", 0.80f);
                float pw = tw + 10.0f;
                float dymid = by + h * 0.5f - 7.0f;
                rdr_rect(hx - pw * 0.5f, dymid, pw, 15.0f, f_rgba(0.18f, 0.08f, 0.02f, 0.88f));
                rdr_rect_outline(hx - pw * 0.5f, dymid, pw, 15.0f, 1.0f, f_rgba(1.0f, 0.75f, 0.20f, 0.95f));
                rdr_text(hx - tw * 0.5f, dymid + 1.5f, "DOWNED", f_rgba(1.0f, 0.85f, 0.25f, 1.0f), 0.80f, 1);
            }
        }
    }

    if (g_ui.aiming_at_you_banner && aiming_at_you_count > 0 && aiming_at_you_actor) {
        char alert[96];
        f_snprintf(alert, sizeof(alert), "WARNING: %s IS AIMING AT YOU!", aiming_at_you_actor->nickname);
        float tw = rr_ui_measure_text(alert, 0.90f);
        float bw = tw + 24.0f;
        float bx = (sw - bw) * 0.5f;
        float by = 108.0f;
        f_rounded_rect(bx, by, bw, 28.0f, 6.0f, f_rgba(0.24f, 0.03f, 0.06f, 0.92f));
        f_rounded_rect_outline(bx, by, bw, 28.0f, 6.0f, 1.5f, F_COL_RED);
        rdr_text(bx + 12.0f, by + 6.0f, alert, F_COL_WHITE, 0.90f, 1);
    }

    f_draw_roulette_hud(sw);
    f_draw_radar(sw, sh);
}




