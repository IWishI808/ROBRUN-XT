/*
 * features_diag.c — see features_diag.h.
 *
 * No CRT: only kernel32 (CreateFileW / WriteFile / CloseHandle) and the
 * payload's own mem_copy/mem_set, which are declared here as externs when
 * linking into the payload. The host test build defines FDIAG_HOST_TEST and
 * links a tiny shim instead.
 */
#include "features_diag.h"

#if defined(FDIAG_HOST_TEST)
#include <string.h>
#include <stdio.h>
static void* fdiag_memset(void* d, int c, unsigned long long n)
{ memset(d, c, (size_t)n); return d; }
static void* fdiag_memcpy(void* d, const void* s, unsigned long long n)
{ memcpy(d, s, (size_t)n); return d; }
#else
#include <windows.h>
/* payload_main.c keeps its mem_set/mem_copy static; keep this translation unit
   self-contained instead of widening their linkage. */
static void* fdiag_memset(void* dst, int value, unsigned long long size)
{
    unsigned char* p = (unsigned char*)dst;
    for (unsigned long long i = 0; i < size; i++) p[i] = (unsigned char)value;
    return dst;
}
static void* fdiag_memcpy(void* dst, const void* src, unsigned long long size)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (unsigned long long i = 0; i < size; i++) d[i] = s[i];
    return dst;
}
#endif

static fdiag_record_t g_rec;
static char           g_path[FDIAG_PATH_LEN];

/* ---- helpers ---- */

uint32_t fdiag_fnv1a(const void* data, uint32_t len)
{
    const unsigned char* p = (const unsigned char*)data;
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

int fdiag_name_plausible(const char* s)
{
    int n = 0;
    if (!s) return 0;
    for (; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (n >= 47) return 0;
        if (c < 0x20 || c > 0x7E) return 0;
    }
    return n > 0;
}

uint32_t fdiag_checksum(const fdiag_record_t* rec)
{
    /* Copy is avoided: the checksum is defined over the record with the
       checksum field treated as zero. */
    fdiag_record_t tmp;
    fdiag_memcpy(&tmp, rec, sizeof(tmp));
    tmp.checksum = 0u;
    return fdiag_fnv1a(&tmp, (uint32_t)sizeof(tmp));
}

static uint32_t fdiag_strlen(const char* s)
{
    uint32_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

/* ---- payload side ---- */

void fdiag_reset(void)
{
    fdiag_memset(&g_rec, 0, sizeof(g_rec));
    g_rec.magic   = FDIAG_MAGIC;
    g_rec.version = FDIAG_VERSION;
    g_rec.size    = (uint32_t)sizeof(g_rec);
}

void fdiag_note_read_ok(void)
{
    g_rec.read_total++;
}

void fdiag_note_read_fail(uint64_t va, uint32_t stage, uint32_t err, uint64_t cr3)
{
    g_rec.fail_total++;

    /* Collapse repeats of the same VA: a failed name pointer is retried on every
       resolver pass and would otherwise flush the ring in a few seconds. */
    for (uint32_t i = 0; i < g_rec.fail_count; i++) {
        if (g_rec.fails[i].va == va) {
            g_rec.fails[i].count++;
            g_rec.fails[i].stage = stage;
            g_rec.fails[i].err   = err;
            return;
        }
    }
    if (g_rec.fail_count >= FDIAG_FAIL_SLOTS) return;

    fdiag_fail_t* slot = &g_rec.fails[g_rec.fail_count++];
    slot->va      = va;
    slot->cr3     = cr3;
    slot->stage   = stage;
    slot->err     = err;
    slot->count   = 1;
    slot->reserved = 0;
}

void fdiag_chain_begin(void)
{
    /* A verdict from a previous pass (or a previous game session) must not
       survive: a stale NO_MODULES next to live module bases misled the audit. */
    g_rec.verdict = FDIAG_VERDICT_UNKNOWN;
    g_rec.list_nodes[0] = g_rec.list_nodes[1] = g_rec.list_nodes[2] = 0;
    g_rec.list_names[0] = g_rec.list_names[1] = g_rec.list_names[2] = 0;
    g_rec.list_ue_match = 0;
    g_rec.list_br_match = 0;
    g_rec.name_count    = 0;
}

void fdiag_set_context(uint64_t self_cr3, uint64_t target_cr3, uint32_t target_pid,
                       uint64_t phys_upper, uint64_t identity_va,
                       uint64_t identity_size)
{
    g_rec.self_cr3     = self_cr3;
    g_rec.target_cr3   = target_cr3;
    g_rec.target_pid   = target_pid;
    g_rec.phys_upper   = phys_upper;
    g_rec.identity_va  = identity_va;
    g_rec.identity_size = identity_size;
}

void fdiag_set_modules(uint64_t mod_up, uint64_t mod_ga, uint64_t gom)
{
    g_rec.mod_up = mod_up;
    g_rec.mod_ga = mod_ga;
    g_rec.gom    = gom;
}

void fdiag_set_mm_runs(uint32_t runs)
{
    g_rec.mm_runs = runs;
}

void fdiag_set_chain_stage(uint32_t stage)
{
    g_rec.chain_stage = stage;
}

void fdiag_set_list(int index, uint64_t head, uint32_t nodes, uint32_t names,
                    uint32_t ue_match, uint32_t br_match)
{
    (void)head;
    if (index < 0 || index > 2) return;
    g_rec.list_nodes[index] = nodes;
    g_rec.list_names[index] = names;
    if (index == 0) {
        g_rec.list_ue_match = ue_match;
        g_rec.list_br_match = br_match;
    }
}

void fdiag_note_name(uint64_t go, const char* name)
{
    if (g_rec.name_count >= FDIAG_NAME_SLOTS || !name || !name[0]) return;
    fdiag_name_t* slot = &g_rec.names[g_rec.name_count];
    uint32_t len = fdiag_strlen(name);
    if (len >= FDIAG_NAME_LEN) len = FDIAG_NAME_LEN - 1;
    slot->go = go;
    slot->len = len;
    for (uint32_t i = 0; i < len; i++) slot->name[i] = name[i];
    slot->name[len] = 0;
    slot->name_hash = fdiag_fnv1a(slot->name, len);
    g_rec.name_count++;
}

void fdiag_set_resolved(uint64_t ue_go, uint64_t ue_comp, uint64_t cam)
{
    g_rec.ue_go   = ue_go;
    g_rec.ue_comp = ue_comp;
    g_rec.cam     = cam;
}

void fdiag_set_verdict(uint32_t verdict)
{
    g_rec.verdict = verdict;
}

void fdiag_note_truncated(int list_index)
{
    if (list_index >= 0 && list_index < 3)
        g_rec.diag_flags |= FDIAG_FLAG_TRUNCATED(list_index);
}

void fdiag_set_flag(uint32_t flag)
{
    g_rec.diag_flags |= flag;
}

void fdiag_set_ue_klass(uint64_t klass, uint64_t gameassembly_base)
{
    g_rec.ue_klass = klass;
    /* RVA is what stays valid across launches: module bases move with ASLR,
       class structs do not move relative to their image. */
    g_rec.ue_klass_rva = (klass && gameassembly_base && klass > gameassembly_base)
        ? (klass - gameassembly_base) : 0;
}

void fdiag_probe_reset(uint64_t game_obj)
{
    g_rec.game_obj = game_obj;
    g_rec.probe_count = 0;
}

void fdiag_probe_add(uint32_t off, uint64_t ptr, const char* cls)
{
    if (g_rec.probe_count >= FDIAG_PROBE_SLOTS) return;
    /* one row per offset, updated in place, so repeated scans don't duplicate */
    for (uint32_t i = 0; i < g_rec.probe_count; i++) {
        if (g_rec.probe[i].off == off) {
            g_rec.probe[i].ptr = ptr;
            g_rec.probe[i].klass = (cls && cls[0]) ? fdiag_fnv1a(cls, fdiag_strlen(cls)) : 0;
            for (uint32_t k = 0; k < 39; k++) {
                g_rec.probe[i].name[k] = (cls && cls[k]) ? cls[k] : 0;
                if (!g_rec.probe[i].name[k]) break;
            }
            g_rec.probe[i].name[39] = 0;
            return;
        }
    }
    g_rec.probe[g_rec.probe_count].off   = off;
    g_rec.probe[g_rec.probe_count].ptr   = ptr;
    g_rec.probe[g_rec.probe_count].klass = (cls && cls[0]) ? fdiag_fnv1a(cls, fdiag_strlen(cls)) : 0;
    for (uint32_t k = 0; k < 39; k++) {
        g_rec.probe[g_rec.probe_count].name[k] = (cls && cls[k]) ? cls[k] : 0;
        if (!g_rec.probe[g_rec.probe_count].name[k]) break;
    }
    g_rec.probe[g_rec.probe_count].name[39] = 0;
    g_rec.probe_count++;
}

void fdiag_probe_detail(uint32_t off, uint64_t klass_ptr, uint64_t name_ptr)
{
    for (uint32_t i = 0; i < g_rec.probe_count; i++) {
        if (g_rec.probe[i].off == off) {
            g_rec.probe[i].klass_ptr = klass_ptr;
            g_rec.probe[i].name_ptr  = name_ptr;
            return;
        }
    }
}

const char* fdiag_last_path(void)
{
    return g_path[0] ? g_path : "";
}

#if defined(FDIAG_HOST_TEST)
uint32_t g_rec_fail_count(void) { return g_rec.fail_count; }
uint32_t g_rec_fail_total(void) { return g_rec.fail_total; }
const fdiag_fail_t* g_rec_fail(uint32_t index)
{
    return index < g_rec.fail_count ? &g_rec.fails[index] : 0;
}
uint32_t g_rec_name_count(void) { return g_rec.name_count; }
const fdiag_name_t* g_rec_name(uint32_t index)
{
    return index < g_rec.name_count ? &g_rec.names[index] : 0;
}
uint32_t g_rec_verdict(void) { return g_rec.verdict; }
#endif

int fdiag_write(void)
{
#if defined(FDIAG_HOST_TEST)
    FILE* f = fopen("robrun_diag.bin", "wb");
    if (!f) return 1;
    g_rec.magic    = FDIAG_MAGIC;
    g_rec.version  = FDIAG_VERSION;
    g_rec.size     = (uint32_t)sizeof(g_rec);
    g_rec.checksum = fdiag_checksum(&g_rec);
    size_t wrote = fwrite(&g_rec, 1, sizeof(g_rec), f);
    fclose(f);
    return wrote == sizeof(g_rec) ? 0 : 1;
#else
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n + 16 >= MAX_PATH) return 1;

    static const WCHAR name[] = L"robrun_diag.bin";
    const DWORD name_len = (DWORD)((sizeof(name) / sizeof(name[0])) - 1u); /* 15 */
    if (n + name_len + 1u >= MAX_PATH) return 1;
    for (DWORD i = 0; i <= name_len; i++) tmp[n + i] = name[i]; /* incl. NUL */

    HANDLE f = CreateFileW(tmp, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 1;

    g_rec.magic    = FDIAG_MAGIC;
    g_rec.version  = FDIAG_VERSION;
    g_rec.size     = (uint32_t)sizeof(g_rec);
    g_rec.checksum = fdiag_checksum(&g_rec);

    DWORD wrote = 0;
    BOOL ok = WriteFile(f, &g_rec, (DWORD)sizeof(g_rec), &wrote, NULL);
    CloseHandle(f);

    if (!ok || wrote != (DWORD)sizeof(g_rec)) return 1;

    for (DWORD i = 0; tmp[i] && i < FDIAG_PATH_LEN - 1; i++) g_path[i] = (char)tmp[i];
    g_path[(FDIAG_PATH_LEN - 1)] = 0;
    return 0;
#endif
}
