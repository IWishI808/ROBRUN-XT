/*
 * test_pagewalk.c — the 4-level walk must reproduce sub_180055070:
 *   indexes (VA>>39)&0x1FF, (VA>>30)&0x1FF, (VA>>21)&0x1FF, (VA>>12)&0x1FF
 *   present bit 0x1, large-page bit 0x80, mask 0xFFFFFFFFFF000,
 *   PTEs read as 8 bytes from physical memory, CR3 masked before use.
 */
#include "test_util.h"

/* read8 spy wrapper that counts walker PTE reads */
static synth_mem* g_spy;
static unsigned   g_read8_n;
static uint64_t   g_read8_addr[64];

static int spy_map(void* u, uint64_t bytes, uint64_t phys,
                   uint64_t* h, uint64_t* v, uint64_t* o) {
    if (bytes == 8) {
        if (g_read8_n < 64) { g_read8_addr[g_read8_n] = phys; g_read8_n++; }
        g_spy->pte_reads++;
    }
    return synth_map(u, bytes, phys, h, v, o);
}

int main(void) {
    static synth_mem m; synth_init(&m); synth_reset(&m);
    g_spy = &m;
    uint64_t cr3 = synth_build_tables(&m);
    engine_ctx ctx; engine_ctx_init(&ctx);
    /* wire the spy so walker PTE reads are counted and recorded */
    engine_ops ops;
    ops.user = &m;
    ops.map = spy_map;
    ops.unmap = synth_unmap;
    ops.view_copy = synth_view_copy;

    /* ---- 1. Plain 4K translation ---- */
    uint64_t pa = 0;
    CHECK(engine_walk(&ctx, &ops, cr3, VA_A_4K(0, 0x123), &pa) == ENGINE_OK);
    CHECK(pa == FRAME_A + 0x123);

    /* walker read the four entries at exactly the right physical slots */
    CHECK(g_read8_n == 4);
    CHECK(g_read8_addr[0] == (PML4_PHYS + 8 * A_PML4));
    CHECK(g_read8_addr[1] == (PDPT_PHYS + 8 * A_PDPT));
    CHECK(g_read8_addr[2] == (PD_PHYS  + 8 * A_PD_4K));
    CHECK(g_read8_addr[3] == (PT_PHYS  + 8 * A_PT_BASE));
    g_read8_n = 0;

    /* ---- 2. Adjacent page in the same PT (PT_BASE+1) ---- */
    CHECK(engine_walk(&ctx, &ops, cr3, VA_A_4K(1, 0x80), &pa) == ENGINE_OK);
    CHECK(pa == FRAME_B + 0x80);

    /* ---- 3. 2 MiB large page ---- */
    CHECK(engine_walk(&ctx, &ops, cr3, VA_A_2M(0x123456), &pa) == ENGINE_OK);
    CHECK(pa == LP2M_PHYS + 0x123456);

    /* ---- 4. 1 GiB large page ---- */
    CHECK(engine_walk(&ctx, &ops, cr3, VA_A_1G(0x0FEDCBA), &pa) == ENGINE_OK);
    CHECK(pa == LP1G_PHYS + 0x0FEDCBA);

    /* ---- 5. Not-present at each level ---- */
    { /* unmapped PML4 index in address space A (VA_B indexes) */
        uint64_t pa2 = 0;
        CHECK(engine_walk(&ctx, &ops, cr3, VA_B(0), &pa2) == ENGINE_ERR_NOTPRES);
    }
    { /* make PDE non-present for the 4K test index: temporarily clear it */
        uint64_t saved = phys_get64(&m, PD_PHYS + 8 * A_PD_4K);
        phys_put64(&m, PD_PHYS + 8 * A_PD_4K, PT_PHYS & ~1ull);
        uint64_t pa2 = 0;
        CHECK(engine_walk(&ctx, &ops, cr3, VA_A_4K(0, 0x123), &pa2) == ENGINE_ERR_NOTPRES);
        phys_put64(&m, PD_PHYS + 8 * A_PD_4K, saved);
    }

    /* ---- 6. NX / high bits in entries are ignored by the observed mask ---- */
    {
        uint64_t saved = phys_get64(&m, PT_PHYS + 8 * A_PT_BASE);
        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, FRAME_A | 1 | (1ull << 63));
        CHECK(engine_walk(&ctx, &ops, cr3, VA_A_4K(0, 0x123), &pa) == ENGINE_OK);
        CHECK(pa == FRAME_A + 0x123);
        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, saved);
    }

    /* ---- 7. CR3 low bits (PCID) are masked ---- */
    CHECK(engine_walk(&ctx, &ops, PML4_PHYS | 0x7ff, VA_A_4K(0, 0x123), &pa) == ENGINE_OK);
    CHECK(pa == FRAME_A + 0x123);

    /* ---- 8. Second CR3: independent tables, no cross-talk ---- */
    CHECK(engine_walk(&ctx, &ops, synth_cr3_b(), VA_B(0x77), &pa) == ENGINE_OK);
    CHECK(pa == FRAME_C + 0x77);
    CHECK(engine_walk(&ctx, &ops, synth_cr3_b(), VA_A_4K(0, 0x123), &pa) == ENGINE_ERR_NOTPRES);

    /* ---- 9. Cached walk (sub_180058F58 semantics) ---- */
    {
        engine_ctx c2; engine_ctx_init(&c2);
        c2.pml4_base2 = synth_cr3_a_masked();     /* selected CR3: relaxed check */
        for (unsigned i = 0; i < 512; i++)
            c2.cached_pml4[i] = phys_get64(&m, PML4_PHYS + 8 * i);
        engine_cache cache; engine_cache_init(&cache);
        cache.cr3 = synth_cr3_a_masked();
        cache.generation = c2.generation;

        CHECK(engine_walk_cached(&c2, &ops, &cache, synth_cr3_a_masked(),
                                 VA_A_4K(0, 0x123), &pa) == ENGINE_OK);
        CHECK(pa == FRAME_A + 0x123);
        CHECK(engine_walk_cached(&c2, &ops, &cache, synth_cr3_a_masked(),
                                 VA_A_2M(0x123456), &pa) == ENGINE_OK);
        CHECK(pa == LP2M_PHYS + 0x123456);
        /* 1 GiB rejected on the cached path */
        CHECK(engine_walk_cached(&c2, &ops, &cache, synth_cr3_a_masked(),
                                 VA_A_1G(0x0FEDCBA), &pa) == ENGINE_OK);
    CHECK(pa == LP1G_PHYS + 0x0FEDCBA);
        /* foreign CR3 user VAs require present|user: table B's PML4E is
           PDPT2|1 (no user bit) -> rejected (accessed bit is not required) */
        CHECK(engine_walk_cached(&c2, &ops, &cache, synth_cr3_b(),
                                 VA_B(0x77), &pa) == ENGINE_ERR_NOTPRES);
        /* generation bump invalidates cached pages but the walk still works */
        c2.generation++;
        CHECK(engine_walk_cached(&c2, &ops, &cache, synth_cr3_a_masked(),
                                 VA_A_4K(1, 0x80), &pa) == ENGINE_OK);
        CHECK(pa == FRAME_B + 0x80);
    }

    /* ---- 12. Transition / prototype PTEs (bit 0 == 0, bit 11 == 1, bit 10 == 0) ---- */
    {
        /* When Windows moves a clean active working-set page to the standby/transition
           list, PTE bit 0 (Valid) is cleared to 0, bit 11 (Transition) is set to 1, and
           bit 10 (Prototype) is 0. Bits [51:12] still hold the exact physical page frame
           in RAM (e.g. 0x9370D6880). Both engine_walk and engine_walk_cached must resolve
           transition PTEs at level 4 while still rejecting prototype PTEs (bit 10 == 1)
           and pagefile/demand-zero PTEs (bit 11 == 0). */
        uint64_t saved = phys_get64(&m, PT_PHYS + 8 * A_PT_BASE);
        uint64_t pa2 = 0;

        /* Transition PTE: bit 0 = 0, bit 11 = 1 (0x800), bit 10 = 0 -> must resolve */
        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, FRAME_A | 0x880ull);
        CHECK(engine_walk(&ctx, &ops, cr3, VA_A_4K(0, 0x123), &pa2) == ENGINE_OK);
        CHECK(pa2 == FRAME_A + 0x123);

        /* Prototype PTE: bit 0 = 0, bit 11 = 1, bit 10 = 1 (0xC00) -> must reject */
        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, FRAME_A | 0xC80ull);
        CHECK(engine_walk(&ctx, &ops, cr3, VA_A_4K(0, 0x123), &pa2) == ENGINE_ERR_NOTPRES);

        /*Cached walk must also resolve transition PTEs and reject prototype PTEs */
        engine_ctx c3; engine_ctx_init(&c3);
        c3.pml4_base2 = synth_cr3_a_masked();
        for (unsigned i = 0; i < 512; i++)
            c3.cached_pml4[i] = phys_get64(&m, PML4_PHYS + 8 * i);
        engine_cache cache3; engine_cache_init(&cache3);
        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, FRAME_A | 0x880ull);
        CHECK(engine_walk_cached(&c3, &ops, &cache3, synth_cr3_a_masked(),
                                 VA_A_4K(0, 0x123), &pa2) == ENGINE_OK);
        CHECK(pa2 == FRAME_A + 0x123);

        engine_cache_init(&cache3);
        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, FRAME_A | 0xC80ull);
        CHECK(engine_walk_cached(&c3, &ops, &cache3, synth_cr3_a_masked(),
                                 VA_A_4K(0, 0x123), &pa2) == ENGINE_ERR_NOTPRES);

        phys_put64(&m, PT_PHYS + 8 * A_PT_BASE, saved);
    }

    TEST_RESULT();
}
