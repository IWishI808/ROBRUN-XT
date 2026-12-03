/*
 * il2cpp_meta.c — Offline IL2CPP v39 global-metadata.dat parser and
 * GameAssembly.dll s_TypeInfoDefinitionTable RVA resolver.
 */
#include "../common/il2cpp_meta.h"
#include <string.h>

typedef struct rr_klass_spec {
    const char* ns;
    const char* name;
} rr_klass_spec;

static const rr_klass_spec k_specs[RR_KLASS_COUNT] = {
    { "Start",                             "UnityEntry"               },
    { "Game",                              "Game"                     },
    { "Game",                              "GameModel"                },
    { "Game.Battle",                       "BattleModel"              },
    { "Game.Battle",                       "BattleEntitiesModel"      },
    { "Models.Models.WorldEntities",       "WorldEntitiesModel"       },
    { "Game.Battle",                       "BattleUpdater"            },
    { "Game.Battle",                       "BattleEntitiesUpdater"    },
    { "Game.Battle.EntityModel.Player",    "PlayerRotationInputModel" },
    { "Models.Prediction.BattleInput",     "BattleInputModel"         },
    { "Game.Battle.Entities.Player.Camera","BattleCameraModel"        },
    { "Game.Battle.EntityModel.Player",    "PlayerEntityModel"        },
    { "Models.Models.BattleCharacter",     "BattleCharacterModel"     },
    { "Models.Models.Health",              "HealthModel"              },
};

static uint16_t rd_u16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_u32(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int32_t rd_i32(const uint8_t* p) {
    return (int32_t)rd_u32(p);
}

static int cstr_eq_bounded(const uint8_t* base, size_t max_len,
                           size_t off, const char* want) {
    if (off >= max_len || !want) return 0;
    size_t i = 0;
    while (off + i < max_len) {
        char c = (char)base[off + i];
        if (c != want[i]) return 0;
        if (c == '\0') return 1;
        i++;
    }
    return 0;
}

int rr_il2cpp_parse_metadata_buf(const uint8_t* buf, size_t len,
                                 uint32_t* out_version,
                                 int32_t out_idx[RR_KLASS_COUNT]) {
    if (out_version) *out_version = 0;
    if (out_idx) {
        for (int i = 0; i < RR_KLASS_COUNT; i++) out_idx[i] = -1;
    }
    if (!buf || len < 0x100 || !out_idx) return -1;

    uint32_t sanity = rd_u32(buf + 0x00);
    uint32_t version = rd_u32(buf + 0x04);
    if (sanity != 0xFAB11BAFu) return -1;
    if (out_version) *out_version = version;

    /* IL2CPP v39 uses (offset, size, count) triples:
     *   +0x20: string table (NUL-terminated UTF-8 identifiers)
     *   +0xEC: typeDefinitions table (stride = size / count, 82 bytes in v39)
     */
    if (version != 39u) return -1;

    uint32_t str_off = rd_u32(buf + 0x20);
    uint32_t str_sz  = rd_u32(buf + 0x24);
    uint32_t td_off  = rd_u32(buf + 0xEC);
    uint32_t td_sz   = rd_u32(buf + 0xF0);
    uint32_t td_cnt  = rd_u32(buf + 0xF4);

    if (td_cnt == 0 || td_sz < td_cnt * 8u) return -1;
    if ((uint64_t)str_off + str_sz > len) return -1;
    if ((uint64_t)td_off + td_sz > len) return -1;

    uint32_t stride = td_sz / td_cnt;
    if (stride < 8u || stride * td_cnt != td_sz) return -1;

    const uint8_t* str_base = buf + str_off;
    int found = 0;
    for (uint32_t i = 0; i < td_cnt && found < RR_KLASS_COUNT; i++) {
        const uint8_t* ent = buf + td_off + (size_t)i * stride;
        uint32_t name_idx = rd_u32(ent + 0x00);
        uint32_t ns_idx   = rd_u32(ent + 0x04);

        for (int k = 0; k < RR_KLASS_COUNT; k++) {
            if (out_idx[k] >= 0) continue;
            if (!cstr_eq_bounded(str_base, str_sz, name_idx, k_specs[k].name))
                continue;
            if (k_specs[k].ns &&
                !cstr_eq_bounded(str_base, str_sz, ns_idx, k_specs[k].ns))
                continue;
            out_idx[k] = (int32_t)i;
            found++;
            break;
        }
    }
    return found;
}

/* ---------- PE32+ export + RIP-relative s_TypeInfoDefinitionTable RVA ---------- */

typedef struct pe_sec {
    uint32_t va;
    uint32_t span;
    uint32_t raw;
} pe_sec;

static int pe_rva_to_off(const pe_sec* secs, uint16_t nsec,
                         uint32_t rva, size_t file_len, size_t* out_off) {
    for (uint16_t i = 0; i < nsec; i++) {
        if (rva >= secs[i].va && rva < secs[i].va + secs[i].span) {
            size_t off = (size_t)secs[i].raw + (rva - secs[i].va);
            if (off < file_len) {
                *out_off = off;
                return 1;
            }
        }
    }
    return 0;
}

static uint32_t pe_find_export_rva(const uint8_t* pe, size_t len,
                                   const pe_sec* secs, uint16_t nsec,
                                   uint32_t exp_rva, const char* want) {
    size_t exp_off = 0;
    if (!pe_rva_to_off(secs, nsec, exp_rva, len, &exp_off) || exp_off + 40 > len)
        return 0;

    uint32_t num_names = rd_u32(pe + exp_off + 24);
    uint32_t addr_rva  = rd_u32(pe + exp_off + 28);
    uint32_t names_rva = rd_u32(pe + exp_off + 32);
    uint32_t ord_rva   = rd_u32(pe + exp_off + 36);

    size_t addr_off = 0, names_off = 0, ord_off = 0;
    if (!pe_rva_to_off(secs, nsec, addr_rva, len, &addr_off) ||
        !pe_rva_to_off(secs, nsec, names_rva, len, &names_off) ||
        !pe_rva_to_off(secs, nsec, ord_rva, len, &ord_off))
        return 0;

    for (uint32_t i = 0; i < num_names; i++) {
        if (names_off + (size_t)i * 4 + 4 > len || ord_off + (size_t)i * 2 + 2 > len)
            break;
        uint32_t nrva = rd_u32(pe + names_off + (size_t)i * 4);
        size_t noff = 0;
        if (!pe_rva_to_off(secs, nsec, nrva, len, &noff)) continue;
        if (cstr_eq_bounded(pe, len, noff, want)) {
            uint16_t ord = rd_u16(pe + ord_off + (size_t)i * 2);
            if (addr_off + (size_t)ord * 4 + 4 > len) return 0;
            return rd_u32(pe + addr_off + (size_t)ord * 4);
        }
    }
    return 0;
}

/*
 * Walk from il2cpp_image_get_class through jmp/tail-call thunks into the
 * MetadataCache helper that indexes s_TypeInfoDefinitionTable:
 *   48 8B 05 <disp32>   mov rax, [rip + disp32]  ; s_TypeInfoDefinitionTable
 *   48 8B 04 C8         mov rax, [rax + rcx*8]
 */
uint32_t rr_il2cpp_find_type_info_table_rva_buf(const uint8_t* pe, size_t len) {
    if (!pe || len < 0x200 || pe[0] != 'M' || pe[1] != 'Z') return 0;
    uint32_t lfanew = rd_u32(pe + 0x3C);
    if ((size_t)lfanew + 0x108 > len) return 0;
    if (rd_u32(pe + lfanew) != 0x00004550u) return 0; /* "PE\0\0" */

    uint16_t nsec = rd_u16(pe + lfanew + 6);
    uint16_t opt_sz = rd_u16(pe + lfanew + 20);
    if (nsec == 0 || nsec > 64 || opt_sz < 120) return 0;
    if (rd_u16(pe + lfanew + 24) != 0x020Bu) return 0; /* PE32+ */

    size_t sec_off = (size_t)lfanew + 24 + opt_sz;
    if (sec_off + (size_t)nsec * 40 > len) return 0;

    pe_sec secs[64];
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t* s = pe + sec_off + (size_t)i * 40;
        uint32_t vsz = rd_u32(s + 8);
        uint32_t va  = rd_u32(s + 12);
        uint32_t rsz = rd_u32(s + 16);
        uint32_t ra  = rd_u32(s + 20);
        secs[i].va   = va;
        secs[i].span = (vsz > rsz) ? vsz : rsz;
        secs[i].raw  = ra;
    }

    uint32_t exp_rva = rd_u32(pe + lfanew + 24 + 112);
    if (!exp_rva) return 0;

    uint32_t cur_rva = pe_find_export_rva(pe, len, secs, nsec, exp_rva,
                                          "il2cpp_image_get_class");
    if (!cur_rva) return 0;

    /* Follow up to 4 jmp/tail-call hops to reach the MetadataCache cluster. */
    for (int hop = 0; hop < 6; hop++) {
        size_t off = 0;
        if (!pe_rva_to_off(secs, nsec, cur_rva, len, &off) || off + 0x100 > len)
            return 0;
        const uint8_t* b = pe + off;

        /* Scan this function cluster (256 bytes) for:
         *   48 8B 05 <disp32>  48 8B 04 C8
         */
        for (size_t i = 0; i + 11 <= 0x100; i++) {
            if (b[i] == 0x48 && b[i + 1] == 0x8B && b[i + 2] == 0x05 &&
                b[i + 7] == 0x48 && b[i + 8] == 0x8B &&
                b[i + 9] == 0x04 && b[i + 10] == 0xC8) {
                int32_t disp = rd_i32(b + i + 3);
                return (uint32_t)((int64_t)cur_rva + (int64_t)i + 7 + (int64_t)disp);
            }
        }

        /* Otherwise follow the first tail jmp (E9 rel32) within the first 32 bytes. */
        int jumped = 0;
        for (size_t i = 0; i + 5 <= 32; i++) {
            if (b[i] == 0xE9) {
                int32_t rel = rd_i32(b + i + 1);
                cur_rva = (uint32_t)((int64_t)cur_rva + (int64_t)i + 5 + (int64_t)rel);
                jumped = 1;
                break;
            }
        }
        if (!jumped) break;
    }
    return 0;
}

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static uint8_t* read_entire_file_w(const wchar_t* path, size_t* out_len) {
    if (out_len) *out_len = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (256LL << 20)) {
        CloseHandle(h);
        return NULL;
    }
    size_t len = (size_t)sz.QuadPart;
    uint8_t* buf = (uint8_t*)malloc(len);
    if (!buf) { CloseHandle(h); return NULL; }
    size_t got = 0;
    while (got < len) {
        DWORD chunk = (len - got > 0x1000000u) ? 0x1000000u : (DWORD)(len - got);
        DWORD rd = 0;
        if (!ReadFile(h, buf + got, chunk, &rd, NULL) || rd == 0) {
            free(buf);
            CloseHandle(h);
            return NULL;
        }
        got += rd;
    }
    CloseHandle(h);
    if (out_len) *out_len = len;
    return buf;
}

int rr_il2cpp_resolve_from_pid(uint32_t target_pid,
                               uint32_t* out_version,
                               uint32_t* out_table_rva,
                               int32_t out_idx[RR_KLASS_COUNT]) {
    if (out_version) *out_version = 0;
    if (out_table_rva) *out_table_rva = 0;
    if (out_idx) {
        for (int i = 0; i < RR_KLASS_COUNT; i++) out_idx[i] = -1;
    }
    if (!target_pid || !out_idx) return -1;

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target_pid);
    if (!hp) return -1;
    wchar_t exe_path[MAX_PATH];
    DWORD cap = MAX_PATH;
    BOOL ok = QueryFullProcessImageNameW(hp, 0, exe_path, &cap);
    CloseHandle(hp);
    if (!ok) return -1;

    wchar_t* slash = wcsrchr(exe_path, L'\\');
    if (!slash) return -1;
    *slash = L'\0';

    wchar_t meta_path[MAX_PATH];
    wchar_t ga_path[MAX_PATH];
    _snwprintf_s(meta_path, MAX_PATH, _TRUNCATE,
                 L"%ls\\ROB RUN_Data\\il2cpp_data\\Metadata\\global-metadata.dat", exe_path);
    _snwprintf_s(ga_path, MAX_PATH, _TRUNCATE,
                 L"%ls\\GameAssembly.dll", exe_path);

    size_t meta_len = 0;
    uint8_t* meta_buf = read_entire_file_w(meta_path, &meta_len);
    int found = -1;
    if (meta_buf) {
        found = rr_il2cpp_parse_metadata_buf(meta_buf, meta_len, out_version, out_idx);
        free(meta_buf);
    }

    size_t ga_len = 0;
    uint8_t* ga_buf = read_entire_file_w(ga_path, &ga_len);
    if (ga_buf) {
        uint32_t rva = rr_il2cpp_find_type_info_table_rva_buf(ga_buf, ga_len);
        if (out_table_rva) *out_table_rva = rva;
        free(ga_buf);
    }

    return found;
}
#endif /* _WIN32 */
