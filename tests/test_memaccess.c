/*
 * test_memaccess.c — the high-level access wrapper must reproduce
 * sub_1800593E0 + sub_180053D18 + sub_180053A80:
 *   - 4 KiB boundary splitting,
 *   - read (write=0) from view into caller buffer / write (write=1) into view,
 *   - pre-identity: cached page-table-page walk (4096-byte temp reads)
 *     + temporary map -> copy -> unmap cycle (40-byte protocol),
 *   - identity-window fast path (ctx+0x18) -> zero IOCTLs once installed,
 *   - foreign CR3 falls back to the fresh 8-byte-entry walk,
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

    /* different CR3 falls back to the fresh walk (4 x 8-byte reads + copy) */
    phys_put_bytes(&m, FRAME_C + 0x124, scratch, 8);
    CHECK(engine_mem_access(&ctx, &ops, &cache, synth_cr3_b(), VA_B(0x124),
                            &val, 8, 0) == ENGINE_OK);
    CHECK(val == phys_get64(&m, FRAME_C + 0x124));
    CHECK(m.map_calls == maps_before + 6);

    /* ---- 6. 2 MiB large-page access (PD page already cached) ---- */
    phys_put_bytes(&m, LP2M_PHYS + 0x1FF0, scratch, 8);
    memset(out, 0, sizeof(out));
    CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, VA_A_2M(0x1FF0), out, 8, 0) == ENGINE_OK);
    CHECK(memcmp(out, m.mem + LP2M_PHYS + 0x1FF0, 8) == 0);
    CHECK(m.map_calls == maps_before + 7);

    /* ---- 7. Identity-map setup (init replica) ---- */
    maps_before = m.map_calls;
    {
        engine_ctx sctx; engine_ctx_init(&sctx);
        /* occupy PML4 slot 0 so the first free slot is 1 (like a live host) */
        phys_put64(&m, PML4_PHYS, 0x500001ull);
        /* pre-register the window the setup will create (slot 1 << 39) */
        m.views[0].view_base = (uint64_t)1 << 39;
        m.views[0].phys      = 0;
        m.views[0].bytes     = PHYS_SIZE;
        m.views[0].live      = 1;
        CHECK(engine_setup_identity_map(&sctx, &ops, PML4_PHYS) == ENGINE_OK);
        CHECK(sctx.identity_va == ((uint64_t)1 << 39));
        /* PML4E written: PFN 0x17 with flags 0x17 */
        CHECK(phys_get64(&m, PML4_PHYS + 8 * 1) == ENGINE_IDENTITY_PML4E);
        /* PDPTEs written at physical 0x17000 */
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * 0) ==
              (0ull | ENGINE_IDENTITY_PDPTE_FLAGS));
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * 1) ==
              ((1ull << 30) | ENGINE_IDENTITY_PDPTE_FLAGS));
        CHECK(phys_get64(&m, ENGINE_IDENTITY_PDPT_PHYS + 8 * 255) ==
              ((255ull << 30) | ENGINE_IDENTITY_PDPTE_FLAGS));
        /* 1 PML4 page read + 1 PML4E write + 256 PDPTE writes, all temp;
           the cached-PML4 refresh goes through the fresh identity window */
        CHECK(m.map_calls == maps_before + 1 + 1 + 256);
        CHECK(m.unmap_calls == m.map_calls);
        /* cached PML4 was refreshed from the (modified) table */
        CHECK(sctx.cached_pml4[1] == ENGINE_IDENTITY_PML4E);
        CHECK(sctx.cached_pml4[A_PML4] == (PDPT_PHYS | 1));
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

        /* foreign CR3 through the fresh walk — still zero IOCTLs */
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_b(),
                                VA_B(0x124), &val, 8, 0) == ENGINE_OK);
        CHECK(val == phys_get64(&m, FRAME_C + 0x124));
        CHECK(m.map_calls == maps_before && m.unmap_calls == unmaps_before);

        /* 1 GiB VA rejected on the cached path */
        uint64_t junk = 0;
        CHECK(engine_mem_access(&ictx, &ops, &icache, synth_cr3_a_masked(),
                                VA_A_1G(0), &junk, 8, 0) == ENGINE_ERR_NOTPRES);
    }

    TEST_RESULT();
}
