#ifndef ROBRUN_FEATURES_DIAG_H
#define ROBRUN_FEATURES_DIAG_H
/*
 * features_diag.h — on-disk diagnostic record for the RR-EXT payload.
 *
 * Why this exists: the only physical-memory reader on a customer machine is the
 * payload itself (AsIO2 map IOCTL + 1 GiB identity window inside the host
 * process). ReadProcessMemory from any other process cannot see the identity
 * window (it has no VAD entry), and \\.\Asusgio2 is not openable by admin or
 * SYSTEM. So every field needed to diagnose a failure must be produced BY the
 * payload and persisted to a file the relay can pull.
 *
 * The record is a fixed-layout POD with a magic + version + size + checksum so a
 * mismatched payload build is detected instead of silently misread. Every field
 * is written by the payload; the host-side reader must never guess an offset.
 *
 * Rules this record enforces:
 *   - a read failure is recorded with the VA, the failing walk stage, the
 *     engine error and the CR3 it was walked with (previously the "last_fail_va"
 *     field actually held the last SUCCESSFUL read VA);
 *   - the GameObjectManager census stores node count, readable-name count and
 *     the first N names, so "UnityEntry is absent" and "UnityEntry was skipped
 *     because its name page was unreadable" are distinguishable;
 *   - the verdict field states which of those cases the resolver concluded.
 */
#include <stdint.h>

#define FDIAG_MAGIC        0x3147494452425246ull /* bytes: "FRBRDIG1" */
#define FDIAG_VERSION      1u
#define FDIAG_FAIL_SLOTS   64
#define FDIAG_NAME_SLOTS   96
#define FDIAG_NAME_LEN     48
#define FDIAG_PATH_LEN     260
#define FDIAG_PROBE_SLOTS  48

/* engine_ctx walk stages reported by engine_last_walk_stage */
#define FDIAG_STAGE_NONE   0u
#define FDIAG_STAGE_PML4   1u
#define FDIAG_STAGE_PDPT   2u
#define FDIAG_STAGE_PD     3u
#define FDIAG_STAGE_PT     4u
#define FDIAG_STAGE_PHYS   9u  /* table entry present, physical read failed */

/* resolver verdict */
#define FDIAG_VERDICT_UNKNOWN       0u
#define FDIAG_VERDICT_OK            1u
#define FDIAG_VERDICT_NO_MODULES    2u
#define FDIAG_VERDICT_NO_GOM        3u
#define FDIAG_VERDICT_ENTRY_ABSENT  4u  /* list walked, no name matched */
#define FDIAG_VERDICT_LIST_UNSTABLE 5u  /* >5% of node names unreadable */
#define FDIAG_VERDICT_NO_COMPONENT  6u

/* diag_flags: a walk that hit an unreadable link stops there, so the node count
   below it is a lower bound, not the list length. */
#define FDIAG_FLAG_TRUNCATED(n)     (1u << (n))       /* list n truncated */
#define FDIAG_FLAG_UE_BY_CLASS      (1u << 8)         /* resolved via class scan */
#define FDIAG_FLAG_UE_BY_NAME       (1u << 9)         /* resolved via name match */
#define FDIAG_FLAG_GM_BY_STRUCTURE  (1u << 10)        /* GameModel accepted via BattleModel */
#define FDIAG_FLAG_BM_BY_STRUCTURE  (1u << 11)        /* BattleModel accepted via children */
#define FDIAG_FLAG_UE_BY_KLASS      (1u << 12)        /* resolved via Il2CppClass pointer */

typedef struct
{
    uint64_t va;
    uint64_t cr3;
    uint32_t stage;
    uint32_t err;
    uint32_t count;      /* how many times this VA failed */
    uint32_t reserved;
} fdiag_fail_t;

typedef struct
{
    uint64_t go;
    uint32_t name_hash;  /* FNV-1a of the name, for cheap host-side search */
    uint32_t len;
    char     name[FDIAG_NAME_LEN];
} fdiag_name_t;

typedef struct
{
    uint64_t magic;
    uint32_t version;
    uint32_t size;             /* sizeof(fdiag_record_t) at write time */
    uint32_t checksum;         /* FNV-1a over the record with checksum == 0 */
    uint32_t verdict;

    uint32_t target_pid;
    uint32_t chain_stage;
    uint32_t mm_runs;          /* MmPhysicalMemoryBlock run count the payload used */

    uint64_t self_cr3;
    uint64_t target_cr3;
    uint64_t mod_up;
    uint64_t mod_ga;
    uint64_t gom;
    uint64_t cam;
    uint64_t ue_go;
    uint64_t ue_comp;
    uint64_t phys_upper;
    uint64_t identity_va;
    uint64_t identity_size;

    uint32_t list_nodes[3];    /* nodes visited per GameObjectManager list */
    uint32_t list_names[3];    /* nodes whose name page resolved */
    uint32_t list_ue_match;    /* nodes whose name contained "UnityEntry" */
    uint32_t list_br_match;    /* nodes whose name contained "[Entry]" */
    uint32_t name_count;       /* entries valid in names[] */
    uint32_t fail_count;       /* entries valid in fails[] */
    uint32_t fail_total;       /* total failed reads since reset */
    uint32_t read_total;
    uint32_t write_total;
    uint32_t diag_flags;   /* FDIAG_FLAG_* */

    fdiag_fail_t fails[FDIAG_FAIL_SLOTS];
    fdiag_name_t names[FDIAG_NAME_SLOTS];

    /* Chain probe: what the Game object actually holds. Populated only while
       the resolver is stuck waiting for GameModel, so the operator can tell
       "not in a match" apart from "offset moved". */
    /* Il2CppClass identity learned at runtime. klass_rva is keyed by the
       GameAssembly build, so a future build can be seeded without a name walk. */
    uint64_t ue_klass;
    uint64_t ue_klass_rva;
    uint64_t game_obj;
    uint32_t probe_count;
    uint32_t probe_reserved;
    struct {
        uint32_t off;      /* offset inside game_obj */
        uint32_t klass;    /* FNV-1a of the class name, 0 = unreadable */
        uint64_t ptr;
        uint64_t klass_ptr;/* *(ptr) & ~7  — where the class name is looked up */
        uint64_t name_ptr; /* *(klass_ptr + 0x10) */
        char     name[40];
    } probe[FDIAG_PROBE_SLOTS];
} fdiag_record_t;

/* ---- payload side ---- */
void fdiag_reset(void);
void fdiag_note_read_ok(void);
void fdiag_note_read_fail(uint64_t va, uint32_t stage, uint32_t err, uint64_t cr3);
void fdiag_chain_begin(void);
/* mm_runs is owned by fdiag_set_mm_runs(): the run count is discovered once at
   bootstrap, while the context is refreshed on every target (re)bind. */
void fdiag_set_context(uint64_t self_cr3, uint64_t target_cr3, uint32_t target_pid,
                       uint64_t phys_upper, uint64_t identity_va,
                       uint64_t identity_size);
void fdiag_set_modules(uint64_t mod_up, uint64_t mod_ga, uint64_t gom);
void fdiag_set_mm_runs(uint32_t runs);
void fdiag_set_chain_stage(uint32_t stage);
void fdiag_set_list(int index, uint64_t head, uint32_t nodes, uint32_t names,
                    uint32_t ue_match, uint32_t br_match);
void fdiag_note_name(uint64_t go, const char* name);
void fdiag_set_resolved(uint64_t ue_go, uint64_t ue_comp, uint64_t cam);
void fdiag_set_verdict(uint32_t verdict);
void fdiag_note_truncated(int list_index);
void fdiag_set_flag(uint32_t flag);
void fdiag_set_ue_klass(uint64_t klass, uint64_t gameassembly_base);
void fdiag_probe_reset(uint64_t game_obj);
void fdiag_probe_add(uint32_t off, uint64_t ptr, const char* cls);
void fdiag_probe_detail(uint32_t off, uint64_t klass_ptr, uint64_t name_ptr);
/* 0 on success; writes <dir>\robrun_diag.bin */
int  fdiag_write(void);
const char* fdiag_last_path(void);

/* ---- shared helpers (host tests use them too) ---- */
uint32_t fdiag_fnv1a(const void* data, uint32_t len);
/* 1 when `s` looks like an IL2CPP class name (printable ASCII, 1..47 chars).
   Used to reject reads that landed on garbage so they are never cached. */
int fdiag_name_plausible(const char* s);
uint32_t fdiag_checksum(const fdiag_record_t* rec);

#if defined(FDIAG_HOST_TEST)
/* Read-only accessors so the host test never reaches into the payload's static
   record; the payload build does not link these. */
uint32_t            g_rec_fail_count(void);
uint32_t            g_rec_fail_total(void);
const fdiag_fail_t* g_rec_fail(uint32_t index);
uint32_t            g_rec_name_count(void);
const fdiag_name_t* g_rec_name(uint32_t index);
uint32_t            g_rec_verdict(void);
#endif

#endif /* ROBRUN_FEATURES_DIAG_H */
