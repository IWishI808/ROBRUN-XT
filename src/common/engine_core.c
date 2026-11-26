/*
 * engine_core.c — portable replica of the ARTIC/ROB RUN payload memory engine.
 * See engine_core.h for the mapping to the recovered sub_* routines.
 */
#include "engine_core.h"

void engine_ctx_init(engine_ctx* ctx) {
    ctx->handle = 0;
    ctx->identity_va = 0;
    ctx->pml4_base = 0;
    ctx->pml4_base2 = 0;
    ctx->phys_upper = 0;
    ctx->device = (uint64_t)-1;      /* -1 sentinel, like the payload */
    for (unsigned i = 0; i < ENGINE_MAX_RANGES; i++) {
        ctx->ranges[i].base = 0;
        ctx->ranges[i].size = 0;
    }
    ctx->range_count = 0;
    for (unsigned i = 0; i < 512; i++) ctx->cached_pml4[i] = 0;
    ctx->lock = 0;
    ctx->generation = 0;
}

void engine_cache_init(engine_cache* cache) {
    cache->cr3 = 0;
    cache->generation = (uint32_t)-1;
    cache->have_pdpt = 0;
    cache->have_pd = 0;
    cache->have_pt = 0;
}

/* ---- simple lock replica (ctx +0x1080) ---- */

int engine_lock(engine_ctx* ctx) {
    ctx->lock = 1;
    return ENGINE_OK;
}

void engine_unlock(engine_ctx* ctx) {
    ctx->lock = 0;
}

/* ---- physical copy (cf. sub_180053D18 + sub_180053A80) ---- */

int engine_phys_copy(engine_ctx* ctx, engine_ops* ops, uint64_t phys,
                     void* buf, uint64_t len, int write) {
    if (len == 0)
        return ENGINE_OK;

    if (ctx->identity_va != 0) {
        /* Fast path: 1:1 physical window installed in our own page tables.
           Direct dereference at identity_va + phys — no IOCTL (sub_180053A80
           semantics: view_base + physical address). The window base maps
           PA 0, so the physical address is the view offset. */
        if (ctx->phys_upper != 0 && phys + len > ctx->phys_upper)
            return ENGINE_ERR_RANGE;
        int in_range = 0;
        for (unsigned i = 0; i < ctx->range_count; i++) {
            if (phys >= ctx->ranges[i].base &&
                phys < ctx->ranges[i].base + ctx->ranges[i].size) {
                in_range = 1;
                break;
            }
        }
        if (ctx->range_count != 0 && !in_range)
            return ENGINE_ERR_RANGE;
        if (ops->view_copy(ops->user, ctx->identity_va, phys,
                           buf, len, write) != ENGINE_OK)
            return ENGINE_ERR_VIEW;
        return ENGINE_OK;
    }

    /* Temporary AsIO2 cycle: map -> copy -> unmap (observed 1:1 pairs). */
    asio2_map_req req;
    uint64_t status;

    req.bytes  = len;
    req.phys   = phys;
    req.handle = 0;
    req.view   = 0;
    req.object = 0;

    status = ops->map(ops->user, req.bytes, req.phys,
                      &req.handle, &req.view, &req.object);
    if (status != ENGINE_OK)
        return ENGINE_ERR_MAP;

    status = ops->view_copy(ops->user, req.view, 0, buf, len, write);
    if (status != ENGINE_OK)
        status = ENGINE_ERR_VIEW;

    /* Always release the temporary mapping. */
    if (ops->unmap(ops->user, req.handle, req.view, req.object) != ENGINE_OK &&
        status == ENGINE_OK)
        status = ENGINE_ERR_MAP;

    return (int)status;
}

/* ---- 4-level page walk (cf. sub_180055070) ---- */

static int walk_read8(engine_ctx* ctx, engine_ops* ops, uint64_t entry_phys,
                      uint64_t* out) {
    return engine_phys_copy(ctx, ops, entry_phys, out, 8, 0);
}

int engine_walk(engine_ctx* ctx, engine_ops* ops, uint64_t cr3, uint64_t va,
                uint64_t* pa_out) {
    uint64_t table = cr3 & ROBRUN_PAGE_MASK;
    uint64_t entry;

    /* PML4 */
    if (walk_read8(ctx, ops, table + 8 * ((va >> 39) & 0x1FF), &entry) != ENGINE_OK)
        return ENGINE_ERR_MAP;
    if ((entry & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    table = entry & ROBRUN_PAGE_MASK;

    /* PDPT — 1 GiB large page support */
    if (walk_read8(ctx, ops, table + 8 * ((va >> 30) & 0x1FF), &entry) != ENGINE_OK)
        return ENGINE_ERR_MAP;
    if ((entry & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    if (entry & 0x80) {
        *pa_out = (entry & ROBRUN_PAGE_MASK) + (va & 0x3FFFFFFFull);
        return ENGINE_OK;
    }
    table = entry & ROBRUN_PAGE_MASK;

    /* PD — 2 MiB large page support */
    if (walk_read8(ctx, ops, table + 8 * ((va >> 21) & 0x1FF), &entry) != ENGINE_OK)
        return ENGINE_ERR_MAP;
    if ((entry & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    if (entry & 0x80) {
        *pa_out = (entry & ROBRUN_PAGE_MASK) + (va & 0x1FFFFFull);
        return ENGINE_OK;
    }
    table = entry & ROBRUN_PAGE_MASK;

    /* PT */
    if (walk_read8(ctx, ops, table + 8 * ((va >> 12) & 0x1FF), &entry) != ENGINE_OK)
        return ENGINE_ERR_MAP;
    if ((entry & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    *pa_out = (entry & ROBRUN_PAGE_MASK) + (va & 0xFFFull);
    return ENGINE_OK;
}

/* ---- cached page-table-page walk (cf. sub_180058F58 / sub_180059138) ---- */

static int cache_load_page(engine_ctx* ctx, engine_ops* ops, uint64_t phys,
                           uint64_t* page) {
    return engine_phys_copy(ctx, ops, phys, page, 0x1000, 0);
}

int engine_walk_cached(engine_ctx* ctx, engine_ops* ops, engine_cache* cache,
                       uint64_t cr3, uint64_t va, uint64_t* pa_out) {
    uint64_t cr3m = cr3 & ROBRUN_PAGE_MASK;
    if (cache->cr3 != cr3m ||
        cache->generation != ctx->generation) {
        /* (CR3, generation) mismatch: drop cached pages, reload lazily. */
        cache->cr3 = cr3m;
        cache->generation = ctx->generation;
        cache->have_pdpt = 0;
        cache->have_pd = 0;
        cache->have_pt = 0;
    }

    /* PML4 page is kept in ctx->cached_pml4 (ctx +0x80) */
    uint64_t pml4e = ctx->cached_pml4[(va >> 39) & 0x1FF];
    if (cr3m != ctx->pml4_base2) {
        /* sub_180058F58 requires (entry & 0x61) == 0x61 for foreign CR3s:
           present(1) | user(4) | accessed(0x20) */
        if ((pml4e & 0x61) != 0x61)
            return ENGINE_ERR_NOTPRES;
    } else if ((pml4e & 0x1) == 0) {
        return ENGINE_ERR_NOTPRES;
    }
    uint64_t pdpt_phys = pml4e & ROBRUN_PAGE_MASK;

    if (!cache->have_pdpt) {
        if (cache_load_page(ctx, ops, pdpt_phys, cache->pdpt) != ENGINE_OK)
            return ENGINE_ERR_MAP;
        cache->have_pdpt = 1;
    }
    uint64_t pdpte = cache->pdpt[(va >> 30) & 0x1FF];
    if ((pdpte & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    if (pdpte & 0x80)           /* 1 GiB rejected on the cached path */
        return ENGINE_ERR_NOTPRES;

    if (!cache->have_pd) {
        if (cache_load_page(ctx, ops, pdpte & ROBRUN_PAGE_MASK, cache->pd)
            != ENGINE_OK)
            return ENGINE_ERR_MAP;
        cache->have_pd = 1;
    }
    uint64_t pde = cache->pd[(va >> 21) & 0x1FF];
    if ((pde & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    if (pde & 0x80) {           /* 2 MiB supported */
        *pa_out = (pde & ROBRUN_PAGE_MASK) + (va & 0x1FFFFFull);
        return ENGINE_OK;
    }

    if (!cache->have_pt) {
        if (cache_load_page(ctx, ops, pde & ROBRUN_PAGE_MASK, cache->pt)
            != ENGINE_OK)
            return ENGINE_ERR_MAP;
        cache->have_pt = 1;
    }
    uint64_t pte = cache->pt[(va >> 12) & 0x1FF];
    if ((pte & 0x1) == 0)
        return ENGINE_ERR_NOTPRES;
    *pa_out = (pte & ROBRUN_PAGE_MASK) + (va & 0xFFFull);
    return ENGINE_OK;
}

/* ---- identity-map setup (init replica) ---- */

int engine_setup_identity_map(engine_ctx* ctx, engine_ops* ops,
                              uint64_t own_pml4_phys) {
    uint64_t pml4[512];
    if (engine_phys_copy(ctx, ops, own_pml4_phys & ROBRUN_PAGE_MASK,
                         pml4, 0x1000, 0) != ENGINE_OK)
        return ENGINE_ERR_MAP;

    /* first free PML4 slot */
    unsigned slot = 512;
    for (unsigned i = 0; i < 512; i++) {
        if (pml4[i] == 0) { slot = i; break; }
    }
    if (slot == 512)
        return ENGINE_ERR_RANGE;

    /* PML4E: PFN 0x17 | present|write|user|accessed (0x17 as observed) */
    if (engine_phys_copy(ctx, ops,
                         (own_pml4_phys & ROBRUN_PAGE_MASK) + 8 * slot,
                         (void*)&(uint64_t){ENGINE_IDENTITY_PML4E},
                         8, 1) != ENGINE_OK)
        return ENGINE_ERR_MAP;

    /* 256 PDPTEs at physical 0x17000: (j << 30) | 0x87 */
    for (uint64_t j = 0; j < ENGINE_IDENTITY_GIB_COUNT; j++) {
        uint64_t pdpte = (j << 30) | ENGINE_IDENTITY_PDPTE_FLAGS;
        if (engine_phys_copy(ctx, ops,
                             ENGINE_IDENTITY_PDPT_PHYS + 8 * j,
                             &pdpte, 8, 1) != ENGINE_OK)
            return ENGINE_ERR_MAP;
    }

    ctx->identity_va = (uint64_t)slot << 39;
    ctx->generation++;

    /* refresh the cached PML4 page (ctx +0x80) — now via the identity window */
    if (engine_phys_copy(ctx, ops, own_pml4_phys & ROBRUN_PAGE_MASK,
                         ctx->cached_pml4, 0x1000, 0) != ENGINE_OK)
        return ENGINE_ERR_MAP;

    /* record the covered physical range: 256 GiB identity window */
    if (ctx->range_count < ENGINE_MAX_RANGES) {
        ctx->ranges[ctx->range_count].base = 0;
        ctx->ranges[ctx->range_count].size = ENGINE_IDENTITY_GIB_COUNT << 30;
        ctx->range_count++;
    }
    return ENGINE_OK;
}

/* ---- high-level access wrapper (cf. sub_1800593E0) ---- */

int engine_mem_access(engine_ctx* ctx, engine_ops* ops, engine_cache* cache,
                      uint64_t cr3, uint64_t va,
                      void* buf, uint64_t len, int write) {
    if (len == 0)
        return ENGINE_OK;
    if (buf == 0)
        return ENGINE_ERR_RANGE;
    if ((len - 1) > 0xFFFFFFFFull)          /* size <= 0x100000000 */
        return ENGINE_ERR_RANGE;
    if (va < 0x1000)                        /* mirror wrapper validation */
        return ENGINE_ERR_RANGE;

    if (engine_lock(ctx) != ENGINE_OK)
        return ENGINE_ERR_LOCK;

    uint8_t* p = (uint8_t*)buf;
    int rc = ENGINE_OK;
    while (len > 0) {
        uint64_t in_page = va & (ROBRUN_PAGE_SIZE - 1);
        uint64_t chunk = ROBRUN_PAGE_SIZE - in_page;
        if (chunk > len) chunk = len;

        /* translate the page containing va */
        uint64_t page = va & ~0xFFFull;
        uint64_t page_phys = 0;
        if (cache != 0 && (cache->cr3 == (cr3 & ROBRUN_PAGE_MASK))) {
            rc = engine_walk_cached(ctx, ops, cache, cr3, page, &page_phys);
        } else {
            rc = engine_walk(ctx, ops, cr3, page, &page_phys);
        }
        if (rc != ENGINE_OK)
            break;
        if (page_phys == 0) {               /* wrapper treats PA 0 as failure */
            rc = ENGINE_ERR_NOTPRES;
            break;
        }
        if (ctx->phys_upper != 0 && page_phys >= ctx->phys_upper) {
            rc = ENGINE_ERR_RANGE;
            break;
        }
        uint64_t phys = page_phys + in_page;

        rc = engine_phys_copy(ctx, ops, phys, p, chunk, write);
        if (rc != ENGINE_OK)
            break;

        p += chunk;
        va += chunk;
        len -= chunk;
    }

    engine_unlock(ctx);
    return rc;
}
