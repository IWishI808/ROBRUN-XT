#ifndef ROBRUN_TEST_UTIL_H
#define ROBRUN_TEST_UTIL_H
/*
 * test_util.h — minimal test framework + synthetic physical-memory model
 * used to exercise the portable engine core without the real driver.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../../src/common/engine_core.h"

static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            g_failures++;                                                  \
        }                                                                  \
    } while (0)

#define TEST_RESULT()                                                      \
    do {                                                                   \
        if (g_failures == 0) printf("ALL TESTS PASSED\n");                 \
        else printf("%d FAILURE(S)\n", g_failures);                        \
        return g_failures != 0;                                            \
    } while (0)

/* Synthetic physical memory: 8 GiB backing store (heap-allocated, lazily zeroed). */
#define PHYS_SIZE 0x200000000ull
#define SYNTH_TABLES_SPAN 0x200000 /* region cleared by synth_reset */

typedef struct synth_mem {
    uint8_t* mem;           /* PHYS_SIZE bytes, calloc'd by synth_init */
    /* operation counters for behavioral assertions */
    unsigned map_calls;
    unsigned unmap_calls;
    unsigned pte_reads;     /* 8-byte reads issued by the page walker */
    unsigned view_copies;
    /* registered live views */
    struct {
        uint64_t view_base;
        uint64_t phys;
        uint64_t bytes;
        int      live;
    } views[8];
    unsigned next_view_slot;
} synth_mem;

static void synth_init(synth_mem* m) {
    m->mem = (uint8_t*)calloc(1, PHYS_SIZE);
    if (!m->mem) abort();
    m->map_calls = 0;
    m->unmap_calls = 0;
    m->pte_reads = 0;
    m->view_copies = 0;
    memset(m->views, 0, sizeof(m->views));
    m->next_view_slot = 0;
}

static void synth_reset(synth_mem* m) {
    memset(m->mem, 0, SYNTH_TABLES_SPAN);
    memset(m->views, 0, sizeof(m->views));
    m->map_calls = 0;
    m->unmap_calls = 0;
    m->pte_reads = 0;
    m->view_copies = 0;
    m->next_view_slot = 0;
}

/* Write a value into synthetic physical memory. */
static void phys_put64(synth_mem* m, uint64_t phys, uint64_t value) {
    memcpy(m->mem + phys, &value, 8);
}
static uint64_t phys_get64(synth_mem* m, uint64_t phys) {
    uint64_t v; memcpy(&v, m->mem + phys, 8); return v;
}
static void phys_put_bytes(synth_mem* m, uint64_t phys, const void* p, uint64_t n) {
    memcpy(m->mem + phys, p, n);
}

static int synth_map(void* user, uint64_t bytes, uint64_t phys,
                     uint64_t* out_handle, uint64_t* out_view, uint64_t* out_object) {
    synth_mem* m = (synth_mem*)user;
    if (phys + bytes > PHYS_SIZE &&
        !(phys == 0 && bytes == (ENGINE_IDENTITY_GIB_COUNT << 30)))
        return -1;   /* the persistent identity view may exceed the model */
    /* first free slot; live persistent views are never evicted */
    unsigned slot = 8;
    for (unsigned i = 0; i < 8; i++) {
        if (!m->views[i].live) { slot = i; break; }
    }
    if (slot == 8) return -1; /* view table exhausted */
    /* emulate Windows handle semantics: never return 0 */
    uint64_t view_base = 0x200000000000ull + (uint64_t)(slot + 1) * 0x100000ull
                         + (phys & 0xFFF); /* low 12 bits preserved, as observed */
    m->views[slot].view_base = view_base;
    m->views[slot].phys      = phys;
    m->views[slot].bytes     = bytes;
    m->views[slot].live      = 1;
    m->next_view_slot++;
    m->map_calls++;
    *out_handle = 0x500 + slot;
    *out_view   = view_base;
    *out_object = 0xFFFF000000000000ull + slot;
    return ENGINE_OK;
}

static int synth_unmap(void* user, uint64_t handle, uint64_t view, uint64_t object) {
    synth_mem* m = (synth_mem*)user;
    (void)object;
    unsigned slot = (unsigned)(handle - 0x500);
    if (slot < 8 && m->views[slot].live) {
        m->views[slot].live = 0;
        m->unmap_calls++;
        return ENGINE_OK;
    }
    return -1;
}

static int synth_view_copy(void* user, uint64_t view_base, uint64_t view_offset,
                           void* buf, uint64_t len, int write) {
    synth_mem* m = (synth_mem*)user;
    m->view_copies++;
    for (unsigned i = 0; i < 8; i++) {
        if (m->views[i].live && m->views[i].view_base == view_base) {
            uint64_t start = m->views[i].phys + view_offset;
            if (start + len > PHYS_SIZE) return -1;
            if (start + len > m->views[i].phys + m->views[i].bytes) return -1;
            if (write) memcpy(m->mem + start, buf, len);
            else       memcpy(buf, m->mem + start, len);
            return ENGINE_OK;
        }
    }
    return -1; /* view not live: stale reference */
}

static engine_ops synth_ops(synth_mem* m) {
    engine_ops ops;
    ops.user      = m;
    ops.map       = synth_map;
    ops.unmap     = synth_unmap;
    ops.view_copy = synth_view_copy;
    return ops;
}

/* Identity-window base used in tests (VA of the 1:1 physical window). */
#define IDENTITY_VA ((uint64_t)1 << 39)

/* Seed the synthetic model with a live 1:1 physical window at IDENTITY_VA,
   mirroring the payload's self-installed identity map (PA 0 .. PHYS_SIZE). */
static void synth_seed_identity(synth_mem* m, engine_ctx* ctx) {
    m->views[0].view_base = IDENTITY_VA;
    m->views[0].phys      = 0;
    m->views[0].bytes     = PHYS_SIZE;
    m->views[0].live      = 1;
    ctx->identity_va      = IDENTITY_VA;
    ctx->identity_size    = PHYS_SIZE;
    ctx->phys_upper       = PHYS_SIZE;
    ctx->ranges[0].base   = 0;
    ctx->ranges[0].size   = ENGINE_IDENTITY_GIB_COUNT << 30;
    ctx->range_count      = 1;
}

/* Standard test page-table layout inside synthetic physical memory. */
#define PML4_PHYS 0x100000ull
#define PDPT_PHYS 0x101000ull
#define PD_PHYS   0x102000ull
#define PT_PHYS   0x103000ull
#define FRAME_A   0x200000ull   /* 4K-mapped data frame */
#define FRAME_B   0x210000ull   /* second 4K-mapped data frame */
#define LP2M_PHYS 0x300000ull   /* 2 MiB large page backing */
#define LP1G_PHYS 0x400000ull   /* 1 GiB large page backing */
#define PML42_PHYS 0x110000ull  /* second address space */
#define PDPT2_PHYS 0x111000ull
#define PD2_PHYS   0x112000ull
#define PT2_PHYS   0x113000ull
#define FRAME_C   0x220000ull

/* ---- Test VA construction: index fields must not overlap ----
 *   VA_4K(pml4, pdpt, pd, pt, off) — 9-bit indexes, off < 0x1000
 *   VA_2M(pml4, pdpt, pd, off)     — off < 0x200000
 *   VA_1G(pml4, pdpt, off)         — off < 0x40000000
 */
#define VA_4K(pml4, pdpt, pd, pt, off) \
    (((uint64_t)(pml4) << 39) | ((uint64_t)(pdpt) << 30) | ((uint64_t)(pd) << 21) | \
     ((uint64_t)(pt) << 12) | ((uint64_t)(off) & 0xFFF))
#define VA_2M(pml4, pdpt, pd, off) \
    (((uint64_t)(pml4) << 39) | ((uint64_t)(pdpt) << 30) | ((uint64_t)(pd) << 21) | \
     ((uint64_t)(off) & 0x1FFFFF))
#define VA_1G(pml4, pdpt, off) \
    (((uint64_t)(pml4) << 39) | ((uint64_t)(pdpt) << 30) | ((uint64_t)(off) & 0x3FFFFFFFull))

/* Address space A (cr3_a): 4K pages at PT 0x155/0x156, 2M page at PD 0x0B,
 * 1G page at PDPT 0x46. All indexes disjoint. */
#define A_PML4    0x123
#define A_PDPT    0x45
#define A_PDPT_1G 0x46
#define A_PD_4K   0x0A
#define A_PD_2M   0x0B
#define A_PT_BASE 0x155
#define VA_A_4K(page_delta, off) VA_4K(A_PML4, A_PDPT, A_PD_4K, A_PT_BASE + (page_delta), off)
#define VA_A_2M(off)             VA_2M(A_PML4, A_PDPT, A_PD_2M, off)
#define VA_A_1G(off)             VA_1G(A_PML4, A_PDPT_1G, off)
/* Address space B (cr3_b): one 4K page at PT 0x1A1. All indexes <= 0x1FF. */
#define B_PML4 0x121
#define B_PDPT 0x54
#define B_PD   0x09
#define B_PT   0x1A1
#define VA_B(off) VA_4K(B_PML4, B_PDPT, B_PD, B_PT, off)

/* Build the standard synthetic page tables. Returns the CR3 (with PCID bits
   set in the low 12 to verify the walker masks them off). */
static uint64_t synth_build_tables(synth_mem* m) {
    memset(m->mem, 0, SYNTH_TABLES_SPAN);
    /* address space A */
    phys_put64(m, PML4_PHYS + 8 * A_PML4,    PDPT_PHYS | 1);
    phys_put64(m, PDPT_PHYS + 8 * A_PDPT,    PD_PHYS   | 1);
    phys_put64(m, PD_PHYS   + 8 * A_PD_4K,   PT_PHYS   | 1);
    phys_put64(m, PT_PHYS   + 8 * A_PT_BASE,     FRAME_A | 1);
    phys_put64(m, PT_PHYS   + 8 * (A_PT_BASE+1), FRAME_B | 1);
    phys_put64(m, PD_PHYS   + 8 * A_PD_2M,   LP2M_PHYS | 1 | 0x80);   /* 2 MiB */
    phys_put64(m, PDPT_PHYS + 8 * A_PDPT_1G, LP1G_PHYS | 1 | 0x80);   /* 1 GiB */
    /* address space B */
    phys_put64(m, PML42_PHYS + 8 * B_PML4, PDPT2_PHYS | 1);
    phys_put64(m, PDPT2_PHYS + 8 * B_PDPT, PD2_PHYS   | 1);
    phys_put64(m, PD2_PHYS   + 8 * B_PD,   PT2_PHYS   | 1);
    phys_put64(m, PT2_PHYS   + 8 * B_PT,   FRAME_C    | 1);
    return PML4_PHYS | 0x1; /* CR3 with PCID bits — walker must mask */
}

static uint64_t synth_cr3_a_masked(void) { return PML4_PHYS; }
static uint64_t synth_cr3_b(void) { return PML42_PHYS; }

#endif /* ROBRUN_TEST_UTIL_H */
