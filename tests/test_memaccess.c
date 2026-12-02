/*
 * test_memaccess.c — the high-level access wrapper must reproduce
 * sub_1800593E0 + sub_180053D18 + sub_180053A80:
 *   - 4 KiB boundary splitting,
 *   - read (write=0) from view into caller buffer / write (write=1) into view,
 *   - pre-identity: cached page-table-page walk (4096-byte temp reads)
 *     + temporary map -> copy -> unmap cycle (40-byte protocol),
 *   - identity-window fast path (ctx+0x18) -> zero IOCTLs once installed,
 *   - copies outside the identity window fall back to temporary mappings,
 *   - CR3 changes invalidate the cached walk's page-table pages,
 *   - identity-map setup (init replica) writes PML4E 0x17 + 256 PDPTEs.
 */
#include "test_util.h"

int main(void) {
    static synth_mem m; synth_init(&m); synth_reset(&m);
    uint64_t cr3 = synth_build_tables(&m);
    engine_ops ops = synth_ops(&m);
    engine_ctx ctx; engine_ctx_init(&ctx);
    ctx.pml4_base2 = synth_cr3_a_masked();
    for (unsigned i = 0; i < 512; i++)
        ctx.cached_pml4[i] = phys_get64(&m, PML4_PHYS + 8 * i);
    engine_cache cache; engine_cache_init(&cache);
    cache.cr3 = synth_cr3_a_masked();
    cache.generation = ctx.generation;

    /* seed known data */
    uint8_t scratch[64];
    for (int i = 0; i < 64; i++) scratch[i] = (uint8_t)(0xA0 + i);
    phys_put_bytes(&m, FRAME_A + 0x123, scratch, 64);
    phys_put_bytes(&m, FRAME_B + 0x80,  scratch, 64);

    unsigned base_maps = m.map_calls, base_unmaps = m.unmap_calls;

    /* ---- 1. 8-byte read: cached pages (3 x 4096 temp reads) + data copy ---- */
    uint64_t val = 0;
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_4K(0, 0x123), &val, 8, 0) == ENGINE_OK);
    CHECK(val == phys_get64(&m, FRAME_A + 0x123));
    CHECK(m.map_calls   == base_maps + 4);
    CHECK(m.unmap_calls == base_unmaps + 4); /* every map is closed: pairs */

    /* ---- 2. 8-byte write, then read back (pages now cached: 1 map each) ---- */
    uint64_t wval = 0x4142434445464748ull;
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_4K(0, 0x130), &wval, 8, 1) == ENGINE_OK);
    CHECK(phys_get64(&m, FRAME_A + 0x130) == wval);
    val = 0;
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_4K(0, 0x130), &val, 8, 0) == ENGINE_OK);
    CHECK(val == wval);
    CHECK(m.map_calls == base_maps + 6);

    /* ---- 3. Bulk read within one page ---- */
    uint8_t out[64]; memset(out, 0, sizeof(out));
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_4K(0, 0x140), out, 64, 0) == ENGINE_OK);
    CHECK(memcmp(out, m.mem + FRAME_A + 0x140, 64) == 0);
    CHECK(m.map_calls == base_maps + 7);

    /* ---- 4. Read crossing a 4 KiB boundary splits into two chunks ---- */
    unsigned maps_before = m.map_calls;
    memset(out, 0, sizeof(out));
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_4K(0, 0xFF0), out, 24, 0) == ENGINE_OK);
    CHECK(memcmp(out, m.mem + FRAME_A + 0xFF0, 16) == 0);          /* page A tail */
    CHECK(memcmp(out + 16, m.mem + FRAME_B + 0x10, 8) == 0);       /* page B head */
    CHECK(m.map_calls == maps_before + 2);  /* two chunks, pages already cached */

    /* ---- 5. Cached pages persist across accesses ---- */
    maps_before = m.map_calls;
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_4K(0, 0x124), &val, 8, 0) == ENGINE_OK);
    CHECK(val == phys_get64(&m, FRAME_A + 0x124));
    CHECK(m.map_calls == maps_before + 1);     /* only the data copy maps */

    /* different CR3 switches the cached walk (four table pages + copy) */
    phys_put64(&m, PML42_PHYS + 8 * B_PML4, PDPT2_PHYS | 5);
    phys_put_bytes(&m, FRAME_C + 0x124, scratch, 8);
    CHECK(engine_mem_access(&ctx, &ops, &cache, synth_cr3_b(), VA_B(0x124),
                            &val, 8, 0) == ENGINE_OK);
    CHECK(val == phys_get64(&m, FRAME_C + 0x124));
    CHECK(m.map_calls == maps_before + 6);

    /* ---- 6. Switching back reloads A's PDPT/PD for a 2 MiB access ---- */
    phys_put_bytes(&m, LP2M_PHYS + 0x1FF0, scratch, 8);
    memset(out, 0, sizeof(out));
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_2M(0x1FF0), out, 8, 0) == ENGINE_OK);
    CHECK(memcmp(out, m.mem + LP2M_PHYS + 0x1FF0, 8) == 0);
    CHECK(m.map_calls == maps_before + 9);

    /* ---- 7. Identity-map setup: one persistent 256 GiB view @ PA 0 ---- */
    maps_before = m.map_calls;
    unsigned unmaps_before7 = m.unmap_calls;
    {
        engine_ctx sctx; engine_ctx_init(&sctx);
        CHECK(engine_setup_identity_map(&sctx, &ops, PML4_PHYS, 0) == ENGINE_OK);  /* 0 = default 256 GiB */
        CHECK(sctx.identity_va ==
              (0x200000000000ull + 0x100000ull));   /* model slot-0 base @ PA 0 */
        CHECK(m.map_calls == maps_before + 1);    /* exactly one map, no unmap */
        CHECK(m.unmap_calls == unmaps_before7);
        /* the window covers PA 0.. and the cached PML4 was refreshed
           through it */
        CHECK(sctx.cached_pml4[A_PML4] == (PDPT_PHYS | 1));
        /* a read through the window matches the model memory */
        uint64_t w = 0;
        CHECK(engine_phys_copy(&sctx, &ops, FRAME_A, &w, 8, 0) == ENGINE_OK);
        CHECK(w == phys_get64(&m, FRAME_A));
    }

    /* ---- 8. Identity window: zero IOCTLs after setup ---- */
    {
        engine_ctx ictx; engine_ctx_init(&ictx);
        synth_seed_identity(&m, &ictx);
        for (unsigned i = 0; i < 512; i++)
            ictx.cached_pml4[i] = phys_get64(&m, PML4_PHYS + 8 * i);
        ictx.pml4_base2 = synth_cr3_a_masked();
        ictx.generation = 1;
        engine_cache icache; engine_cache_init(&icache);
        icache.cr3 = synth_cr3_a_masked();
        icache.generation = ictx.generation;

        maps_before = m.map_calls;
        unsigned unmaps_before = m.unmap_calls;
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_a_masked(),
                                VA_A_4K(0, 0x123), &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_A + 0x123));
        CHECK(m.map_calls   == maps_before);   /* zero new maps */
        CHECK(m.unmap_calls == unmaps_before); /* zero unmaps */

        /* write through the identity window */
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_a_masked(),
                                VA_A_4K(0, 0x158), &wval, 8, 1) == ENGINE_OK);
        CHECK(phys_get64(&m, FRAME_A + 0x158) == wval);
        CHECK(m.map_calls == maps_before && m.unmap_calls == unmaps_before);

        /* bulk read crossing pages — still zero IOCTLs */
        memset(out, 0, sizeof(out));
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_a_masked(),
                                VA_A_4K(0, 0xFF0), out, 24, 0) == ENGINE_OK);
        CHECK(memcmp(out, m.mem + FRAME_A + 0xFF0, 16) == 0);
        CHECK(memcmp(out + 16, m.mem + FRAME_B + 0x10, 8) == 0);
        CHECK(m.map_calls == maps_before && m.unmap_calls == unmaps_before);

        /* CR3 switch through the cached walk — still zero IOCTLs */
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_b(),
                                VA_B(0x124), &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_C + 0x124));
        CHECK(m.map_calls == maps_before && m.unmap_calls == unmaps_before);

        /* 1 GiB VA resolved on the cached path (same as the fresh walk) */
        uint64_t junk = 0;
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_a_masked(),
                                VA_A_1G(0), &junk, 8, 0) == ENGINE_OK);
        CHECK(junk == phys_get64(&m, LP1G_PHYS));
    }

    /* ---- 9. Full RAM ranges must not enlarge a capped identity window ---- */
    {
        const uint64_t view_bytes = 0x200000;
        engine_ctx cctx; engine_ctx_init(&cctx);
        CHECK(engine_setup_identity_map(&cctx, &ops, 0, view_bytes) == ENGINE_OK);
        CHECK(cctx.identity_size == view_bytes);

        cctx.phys_upper = PHYS_SIZE;
        cctx.ranges[0].base = 0;
        cctx.ranges[0].size = PHYS_SIZE;
        cctx.range_count = 1;

        phys_put_bytes(&m, FRAME_C + 0x300, scratch, 64);
        phys_put_bytes(&m, view_bytes - 4, scratch, 8);
        maps_before = m.map_calls;
        unsigned unmaps_before = m.unmap_calls;

        memset(out, 0, sizeof(out));
        CHECK(engine_phys_copy(&cctx, &ops, FRAME_C + 0x300, out, 64, 0) == ENGINE_OK);
        CHECK(memcmp(out, scratch, 64) == 0);

        CHECK(engine_phys_copy(&cctx, &ops, FRAME_C + 0x340, &wval, 8, 1) == ENGINE_OK);
        CHECK(phys_get64(&m, FRAME_C + 0x340) == wval);

        val = 0;
        CHECK(engine_phys_copy(&cctx, &ops, view_bytes - 4, &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, view_bytes - 4));

        CHECK(m.map_calls == maps_before + 3);
        CHECK(m.unmap_calls == unmaps_before + 3);
    }

    /* ---- 10. A fresh cache self-initializes and persists across accesses ---- */
    {
        engine_cache fresh; engine_cache_init(&fresh);
        maps_before = m.map_calls;
        CHECK(engine_mem_access(&ctx, &ops, &fresh, cr3,
                                VA_A_4K(0, 0x124), &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_A + 0x124));
        CHECK(fresh.cr3 == synth_cr3_a_masked());
        CHECK(fresh.generation == ctx.generation);
        CHECK(fresh.have_pdpt && fresh.have_pd && fresh.have_pt);
        CHECK(m.map_calls == maps_before + 4); /* PDPT, PD, PT, data */

        maps_before = m.map_calls;
        CHECK(engine_mem_access(&ctx, &ops, &fresh, cr3,
                                VA_A_4K(0, 0x124), &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_A + 0x124));
        CHECK(m.map_calls == maps_before + 1); /* cached tables: data only */
    }

    /* ---- 11. ARTIC page-table identity map needs no persistent section ---- */
    {
        engine_ctx dctx; engine_ctx_init(&dctx);
        dctx.phys_upper = PHYS_SIZE;
        maps_before = m.map_calls;
        unsigned unmaps_before = m.unmap_calls;
        CHECK(engine_install_identity_page_map(&dctx, &ops, PML4_PHYS) == ENGINE_OK);
        uint64_t slot = dctx.identity_va >> 39;
        uint64_t first = (dctx.identity_va & ((1ull << 39) - 1)) >> 30;
        uint64_t count = dctx.identity_size >> 30;
        CHECK(slot >= 10 && slot <= 109);
        CHECK(first >= 110 && first <= 239);
        CHECK(first + count == 256);
        CHECK(dctx.identity_va == ((slot << 39) + (first << 30)));
        CHECK(dctx.identity_size >= PHYS_SIZE);
        CHECK(dctx.identity_handle == 0 && dctx.identity_object == 0);
        CHECK(phys_get64(&m, PML4_PHYS + 8 * slot) == ENGINE_IDENTITY_PML4E);
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * (first - 1)) == 0);
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * first) ==
              ENGINE_IDENTITY_PDPTE_FLAGS);
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * (first + count - 1)) ==
              (((count - 1) << 30) | ENGINE_IDENTITY_PDPTE_FLAGS));
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * (first + count)) == 0);
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 511 * 8) == 0);
        CHECK(m.map_calls == maps_before + 2);
        CHECK(m.unmap_calls == unmaps_before + 2);

        m.views[0].view_base = dctx.identity_va;
        m.views[0].phys = 0;
        m.views[0].bytes = dctx.identity_size;
        m.views[0].live = 1;
        CHECK(engine_phys_copy(&dctx, &ops, FRAME_A + 0x124, &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_A + 0x124));
        CHECK(m.map_calls == maps_before + 2);
    }

    /* ---- 12. Re-attaching after identity page map installation must preserve single 1:1 window ---- */
    {
        /* On machines with MMIO/PCIe holes (e.g. 64 GB RAM with top physical RAM at 68 GB),
           get_true_mm_runs() populates ctx.ranges with multiple discontinuous Mm runs.
           Once engine_install_identity_page_map() installs the contiguous 1 GiB-page window
           covering [0 .. identity_size), every physical access inside identity_size must hit
           the zero-IOCTL fast path (even if an address is not inside one of the earlier
           bootstrap ranges), and target rebind / PML4 cache refresh must never clobber
           ctx.range_count = 1 or ctx.ranges[0].size = ctx.identity_size. */
        engine_ctx rctx; engine_ctx_init(&rctx);
        rctx.phys_upper = PHYS_SIZE;
        rctx.range_count = 2;
        rctx.ranges[0].base = 0;
        rctx.ranges[0].size = 0x100000;
        rctx.ranges[1].base = 0x300000;
        rctx.ranges[1].size = 0x100000;

        CHECK(engine_install_identity_page_map(&rctx, &ops, PML4_PHYS) == ENGINE_OK);
        CHECK(rctx.range_count == 1);
        CHECK(rctx.ranges[0].base == 0);
        CHECK(rctx.ranges[0].size == rctx.identity_size);

        m.views[0].view_base = rctx.identity_va;
        m.views[0].phys = 0;
        m.views[0].bytes = rctx.identity_size;
        m.views[0].live = 1;

        /* FRAME_A (0x200000) was outside the old 2-range table, but inside identity_size */
        maps_before = m.map_calls;
        CHECK(engine_phys_copy(&rctx, &ops, FRAME_A + 0x124, &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_A + 0x124));
        CHECK(m.map_calls == maps_before); /* 0 IOCTLs */
    }

    TEST_RESULT();
}
