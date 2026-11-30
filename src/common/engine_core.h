#ifndef ROBRUN_ENGINE_CORE_H
#define ROBRUN_ENGINE_CORE_H
/*
 * engine_core.h — portable replica of the ARTIC/ROB RUN payload memory engine.
 *
 * Reimplements the routines identified in the recovered payload
 * (base 0x180000000, dump mpnotify-3608-payload.i64):
 *
 *   sub_180055070  4-level page-table walk from a target CR3 (physical reads,
 *                  1 GiB + 2 MiB large pages, mask 0xFFFFFFFFFF000, 0 = fail)
 *   sub_180053D18  physical copy: identity window when ctx+0x18 != 0,
 *                  otherwise temporary AsIO2 map -> copy -> unmap (40-byte req)
 *   sub_180053A80  copy through a physical view (write=0 read, 1=write)
 *   sub_1800593E0  high-level wrapper: split at 4 KiB, translate via cache,
 *                  range checks against ctx upper bound + mapped-range vector
 *   init (0x1800551E8-family)  identity-map setup: randomized free PML4 slot
 *                  and starting PDPT index, PML4E 0x17 (PDPT at physical 0)
 *
 * Context layout mirrors the recovered offsets:
 *   +0x10 section handle   +0x18 identity view VA     +0x20 PML4 base (walker)
 *   +0x28 second PML4 base +0x48 physical upper bound +0x58 device handle
 *   +0x68..0x78 mapped-range vector  +0x80 cached PML4Es
 *   +0x1080 lock                     +0x1088 generation counter
 *
 * Platform independence: driver map/unmap and view dereference are injected
 * through engine_ops, so the same code runs inside the payload (AsIO2 IOCTLs +
 * direct derefs) and in host-side synthetic tests (array-backed memory).
 */

#include <stdint.h>
#include "asio2_protocol.h"

#define ENGINE_CACHE_SLOTS  64
#define ENGINE_CACHE_INV    (~0ull)
#define ENGINE_MAX_RANGES   8

/* Result codes */
#define ENGINE_OK            0
#define ENGINE_ERR_MAP      -1  /* map/unmap primitive failed */
#define ENGINE_ERR_NOTPRES  -2  /* not-present entry during walk */
#define ENGINE_ERR_RANGE    -3  /* access out of bounds / bad argument */
#define ENGINE_ERR_VIEW     -4  /* copy through view failed */
#define ENGINE_ERR_LOCK     -5

typedef struct engine_ops {
    void* user;
    /* Map `bytes` at physical address `phys` (AsIO2 0xA040A480 replica).
       On success returns ENGINE_OK and fills handle/view/object exactly like
       the 40-byte driver response (view low 12 bits == phys low 12 bits). */
    int (*map)(void* user, uint64_t bytes, uint64_t phys,
               uint64_t* out_handle, uint64_t* out_view, uint64_t* out_object);
    /* Unmap a previous mapping (AsIO2 0xA0402450 replica). */
    int (*unmap)(void* user, uint64_t handle, uint64_t view, uint64_t object);
    /* Copy through a dereferenceable view VA. write == 0: read len bytes from
       (view_va + view_offset) into buf; write == 1: write buf into the view. */
    int (*view_copy)(void* user, uint64_t view_va, uint64_t view_offset,
                     void* buf, uint64_t len, int write);
} engine_ops;

/* Memory context — mirrors the recovered payload context offsets. */
typedef struct engine_ctx {
    uint64_t handle;            /* +0x10 last section handle */
    uint64_t identity_va;       /* +0x18 1:1 physical window base (0 = none) */
    uint64_t identity_handle;   /* bootstrap section handle (0 for page map) */
    uint64_t identity_object;   /* bootstrap section object (0 for page map) */
    uint64_t pml4_base;         /* +0x20 walker CR3 (default request CR3) */
    uint64_t pml4_base2;        /* +0x28 CR3 owning cached_pml4 (current target) */
    uint64_t phys_upper;        /* +0x48 physical memory upper bound */
    uint64_t device;            /* +0x58 \\.\Asusgio2 handle (-1 sentinel) */
    struct {                    /* +0x68 mapped (base,size) physical ranges */
        uint64_t base, size;
    } ranges[ENGINE_MAX_RANGES];
    unsigned range_count;
    uint64_t cached_pml4[512];  /* +0x80 cached PML4 entries */
    uint32_t lock;              /* +0x1080 */
    uint32_t generation;        /* +0x1088 */
    uint64_t identity_size;     /* actual byte count mapped at identity_va */
} engine_ctx;

/* Translation cache selector — the payload caches page-table pages keyed by
   (CR3, generation); PAs are recomputed from the cached pages each access. */
typedef struct engine_cache {
    uint64_t cr3;               /* CR3 the cache is keyed on (0 = unused) */
    uint32_t generation;        /* must match ctx->generation */
    unsigned have_pml4, have_pdpt, have_pd, have_pt;
    uint64_t pml4[512], pdpt[512], pd[512], pt[512];
    uint64_t pdpt_key, pd_key, pt_key;   /* parent table phys each page belongs to */
} engine_cache;

extern int engine_last_walk_stage;   /* last cached-walk failure point */
extern unsigned long long engine_last_pml4e; /* foreign PML4E the walk saw */
extern uint64_t* engine_last_pml4_page; /* the loaded foreign PML4 page */
extern unsigned long long engine_last_cr3;   /* CR3 of the loaded PML4 */

void engine_ctx_init(engine_ctx* ctx);
void engine_cache_init(engine_cache* cache);

/* sub_180055070 replica: walk PML4/PDPT/PD/PT from `cr3` for `va`.
   Every entry is an 8-byte physical read (identity window when installed,
   otherwise a temporary map/copy/unmap cycle).
   Handles 1 GiB and 2 MiB large pages. Returns ENGINE_OK and *pa_out,
   or ENGINE_ERR_*. (The original returns 0 on failure; PA 0 is ambiguous
   there — a documented quirk we do not replicate as a success value.) */
int engine_walk(engine_ctx* ctx, engine_ops* ops, uint64_t cr3, uint64_t va,
                uint64_t* pa_out);

/* Cached-translation walk (sub_180058F58/sub_180059138 replica): page-table
   pages cached per (CR3, generation); 2 MiB supported, 1 GiB rejected,
   PML4E must satisfy (entry & 0x61) == 0x61 when cr3 != ctx->pml4_base2. */
int engine_walk_cached(engine_ctx* ctx, engine_ops* ops, engine_cache* cache,
                       uint64_t cr3, uint64_t va, uint64_t* pa_out);

/* sub_180053D18 replica: copy `len` bytes at physical `phys` through the
   identity window when the full copy fits, otherwise a temporary map/copy/unmap. */
int engine_phys_copy(engine_ctx* ctx, engine_ops* ops, uint64_t phys,
                     void* buf, uint64_t len, int write);

/* sub_1800593E0 replica: split at 4 KiB boundaries, translate each page,
   copy through the physical path. A non-NULL cache is initialized and
   invalidated by the cached walk on CR3/generation changes; NULL uses fresh walks. */
int engine_mem_access(engine_ctx* ctx, engine_ops* ops, engine_cache* cache,
                      uint64_t cr3, uint64_t va,
                      void* buf, uint64_t len, int write);

/* Identity-map setup (init replica): read the PML4 at `own_pml4_phys`,
   pick a randomized free slot and starting PDPT index, write PML4E 0x17,
   then map contiguous 1 GiB pages from physical 0. */
#define ENGINE_IDENTITY_PDPT_PHYS 0x0ull
#define ENGINE_IDENTITY_PML4E     0x17ull /* PDPT at physical 0 | P|RW|US|A */
#define ENGINE_IDENTITY_PDPTE_FLAGS 0x87ull
#define ENGINE_IDENTITY_GIB_COUNT 256ull
int engine_setup_identity_map(engine_ctx* ctx, engine_ops* ops,
                              uint64_t own_pml4_phys, uint64_t bytes);
/* Replace the bootstrap view with ARTIC's VAD-free 1 GiB-page mapping. */
int engine_install_identity_page_map(engine_ctx* ctx, engine_ops* ops,
                                     uint64_t own_pml4_phys);

/* Simple spinlock replica for the ctx lock at +0x1080 (single-thread tests
   always succeed; the Windows payload uses InterlockedCompareExchange). */
int engine_lock(engine_ctx* ctx);
void engine_unlock(engine_ctx* ctx);

#endif /* ROBRUN_ENGINE_CORE_H */
