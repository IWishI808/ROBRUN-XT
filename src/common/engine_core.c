/*
 * engine_core.c — portable replica of the ARTIC/ROB RUN payload memory engine.
 * See engine_core.h for the mapping to the recovered sub_* routines.
 */
#include "engine_core.h"
#if defined(_M_X64) || defined(__x86_64__)
#include <immintrin.h>
#endif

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
    ctx->identity_size = 0;
}

void engine_cache_init(engine_cache* cache) {
    cache->cr3 = 0;
    cache->generation = (uint32_t)-1;
    cache->have_pml4 = 0;
    cache->have_pdpt = 0;
    cache->have_pd = 0;
    cache->have_pt = 0;
    cache->pdpt_key = 0;
    cache->pd_key = 0;
    cache->pt_key = 0;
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
        /* Fast path: one identity window mapped at physical 0 —
           identity_va + phys addresses the byte directly, no
           IOCTL (sub_180053A80 semantics). Reads copy directly. Writes through
           a bootstrap PAGE_NOCACHE section view flush WB-cached aliases; the
           later page-table window is WB and needs no cache maintenance. */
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
        if (ctx->range_count != 0 && in_range &&
            phys <= ctx->identity_size &&
            len <= ctx->identity_size - phys) {
            if (ops->view_copy(ops->user, ctx->identity_va, phys,
                               buf, len, write) != ENGINE_OK)
                return ENGINE_ERR_VIEW;
#if defined(_M_X64) || defined(__x86_64__)
            if (write && ctx->identity_handle != 0) {
                char* v = (char*)(ctx->identity_va + phys);
                for (uint64_t i = 0; i < len; i += 64)
                    _mm_clflush(v + i);
                _mm_clflush(v + len - 1);
            }
#endif
            return ENGINE_OK;
        }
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
#if defined(_M_X64) || defined(__x86_64__)
    if (write && status == ENGINE_OK) {
        /* AsIO2 maps views PAGE_NOCACHE (0x204): a UC store lands in RAM
           while the CPU's WB-dirty alias (page tables!) still holds the
           old value — clflush the lines so paging walks see the write */
        char* v = (char*)req.view;
        for (uint64_t i = 0; i < len; i += 64)
            _mm_clflush(v + i);
        _mm_clflush(v + len - 1);
    }
#endif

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

int engine_last_walk_stage = 0;   /* where the last cached walk failed */
uint64_t engine_last_pml4e = 0;   /* the foreign PML4E the walk saw */
uint64_t* engine_last_pml4_page = 0; /* the loaded foreign PML4 page */
uint64_t engine_last_cr3 = 0;     /* CR3 whose PML4 page was loaded */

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
        cache->have_pml4 = 0;
        cache->have_pdpt = 0;
        cache->have_pd = 0;
        cache->have_pt = 0;
    }

    /* PML4 page: the context-level cache (ctx +0x80) is valid ONLY for the
       selected target CR3 (ARTIC: the global record's current CR3). Any other
       CR3 must load its own PML4 page. */
    uint64_t pml4e;
    if (cr3m == ctx->pml4_base2) {
        pml4e = ctx->cached_pml4[(va >> 39) & 0x1FF];
        if ((pml4e & 0x1) == 0) { engine_last_walk_stage = 1; return ENGINE_ERR_NOTPRES; }
    } else {
        if (!cache->have_pml4) {
            if (cache_load_page(ctx, ops, cr3m, cache->pml4) != ENGINE_OK)
                return ENGINE_ERR_MAP;
            cache->have_pml4 = 1;
            engine_last_pml4_page = cache->pml4;
            engine_last_cr3 = cr3m;
        }
        pml4e = cache->pml4[(va >> 39) & 0x1FF];
        /* ARTIC's fresh walker required present|user|accessed, but the
           accessed bit is NOT set for pages the kernel touched through
           system-VA aliases (WriteProcessMemory) — require present, plus
           user for user-space VAs */
        uint64_t want = (va >> 63) ? 0x1u : 0x5u;
        engine_last_pml4e = pml4e;
        if ((pml4e & want) != want) { engine_last_walk_stage = 1; return ENGINE_ERR_NOTPRES; }
    }
    uint64_t pdpt_phys = pml4e & ROBRUN_PAGE_MASK;

    if (!cache->have_pdpt || cache->pdpt_key != pdpt_phys) {
        if (cache_load_page(ctx, ops, pdpt_phys, cache->pdpt) != ENGINE_OK)
            return ENGINE_ERR_MAP;
        cache->have_pdpt = 1;
        cache->pdpt_key = pdpt_phys;
    }
    uint64_t pdpte = cache->pdpt[(va >> 30) & 0x1FF];
    if ((pdpte & 0x1) == 0) { engine_last_walk_stage = 2; return ENGINE_ERR_NOTPRES; }
    if (pdpte & 0x80) {         /* 1 GiB large page: resolve directly */
        *pa_out = (pdpte & ROBRUN_PAGE_MASK) + (va & 0x3FFFFFFFull);
        return ENGINE_OK;
    }

    if (!cache->have_pd || cache->pd_key != (pdpte & ROBRUN_PAGE_MASK)) {
        if (cache_load_page(ctx, ops, pdpte & ROBRUN_PAGE_MASK, cache->pd)
            != ENGINE_OK)
            return ENGINE_ERR_MAP;
        cache->have_pd = 1;
        cache->pd_key = pdpte & ROBRUN_PAGE_MASK;
    }
    uint64_t pde = cache->pd[(va >> 21) & 0x1FF];
    if ((pde & 0x1) == 0) { engine_last_walk_stage = 3; return ENGINE_ERR_NOTPRES; }
    if (pde & 0x80) {           /* 2 MiB supported */
        *pa_out = (pde & ROBRUN_PAGE_MASK) + (va & 0x1FFFFFull);
        return ENGINE_OK;
    }

    if (!cache->have_pt || cache->pt_key != (pde & ROBRUN_PAGE_MASK)) {
        if (cache_load_page(ctx, ops, pde & ROBRUN_PAGE_MASK, cache->pt)
            != ENGINE_OK)
            return ENGINE_ERR_MAP;
        cache->have_pt = 1;
        cache->pt_key = pde & ROBRUN_PAGE_MASK;
    }
    uint64_t pte = cache->pt[(va >> 12) & 0x1FF];
    if ((pte & 0x1) == 0) { engine_last_walk_stage = 4; return ENGINE_ERR_NOTPRES; }
    *pa_out = (pte & ROBRUN_PAGE_MASK) + (va & 0xFFFull);
    return ENGINE_OK;
}

/* ---- identity-map setup (init replica) ---- */

int engine_setup_identity_map(engine_ctx* ctx, engine_ops* ops,
                              uint64_t own_pml4_phys, uint64_t bytes) {
    (void)own_pml4_phys;
    /* One persistent view of the physical space at PA 0. The AsIO2 map
       handler translates the bus address and maps \Device\PhysicalMemory
       with ZwMapViewOfSection, returning handle/view/object — retained until
       the page-table window replaces it. No page-table surgery here: the OS manages the
       TLB for this mapping. NOTE: the section's size is bounded by the
       machine's physical address space, so the window must not exceed the
       installed RAM (256 GiB requests fail with NO_IDENTITY). */
    if (bytes == 0)
        bytes = ENGINE_IDENTITY_GIB_COUNT << 30;
    uint64_t view = 0, object = 0, hnd = 0;
    /* the section's mappable size varies per machine: descend until the map
       succeeds; anything outside the window falls back to temp maps */
    uint64_t sizes[16];
    int tries = 0;
    uint64_t sz = bytes;
    while (sz >= 0x100000 && tries < 16) {
        sizes[tries++] = sz;
        sz /= 2;
    }
    if (tries == 0) sizes[tries++] = 0x100000;
    int mapped = 0;
    for (int i = 0; i < tries; i++) {
        if (ops->map(ops->user, sizes[i], 0, &hnd, &view, &object) == ENGINE_OK &&
            view != 0) {
            bytes = sizes[i];
            mapped = 1;
            break;
        }
    }
    if (!mapped)
        return ENGINE_ERR_MAP;
    ctx->identity_handle = hnd;
    ctx->identity_object = object;
    ctx->identity_va = view;
    ctx->identity_size = bytes;
    ctx->generation++;

    /* record the covered physical range BEFORE any access: without it the
       identity path treats the window as absent and falls back to temp maps */
    if (ctx->range_count < ENGINE_MAX_RANGES) {
        ctx->ranges[ctx->range_count].base = 0;
        ctx->ranges[ctx->range_count].size = bytes;
        ctx->range_count++;
    }

    /* refresh the cached PML4 page (ctx +0x80) — via the identity window;
       skipped when the own CR3 isn't known yet (early setup) */
    if (own_pml4_phys != 0 &&
        engine_phys_copy(ctx, ops, own_pml4_phys & ROBRUN_PAGE_MASK,
                         ctx->cached_pml4, 0x1000, 0) != ENGINE_OK)
        return ENGINE_ERR_MAP;
    return ENGINE_OK;
}

static uint64_t engine_random_next(uint64_t* state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1Dull;
}

int engine_install_identity_page_map(engine_ctx* ctx, engine_ops* ops,
                                     uint64_t own_pml4_phys) {
    uint64_t pml4[512];
    uint64_t pdpt[512];
    uint64_t cr3 = own_pml4_phys & ROBRUN_PAGE_MASK;
    uint64_t ph = 0, pv = 0, po = 0, dh = 0, dv = 0, dob = 0;
    int rc = ENGINE_OK;
    uint64_t rng = (uint64_t)&ctx ^ cr3;
#if defined(_M_X64) || defined(__x86_64__)
    rng ^= __rdtsc();
#endif
    if (rng == 0) rng = 0x9E3779B97F4A7C15ull;
    if (cr3 == 0 || ctx->phys_upper > ((256ull - 110) << 30))
        return ENGINE_ERR_MAP;

    /* Keep both installation views live while selecting the slot. Otherwise a
       later temporary view can be allocated in the slot being claimed. */
    if (ops->map(ops->user, 0x1000, cr3, &ph, &pv, &po) != ENGINE_OK || pv == 0)
        return ENGINE_ERR_MAP;
    if (ops->map(ops->user, 0x1000, ENGINE_IDENTITY_PDPT_PHYS,
                 &dh, &dv, &dob) != ENGINE_OK || dv == 0) {
        rc = ENGINE_ERR_MAP;
        goto out;
    }
    if (ops->view_copy(ops->user, pv, 0, pml4, sizeof(pml4), 0) != ENGINE_OK) {
        rc = ENGINE_ERR_VIEW;
        goto out;
    }

    unsigned slot = 256;
    unsigned slot_start = 10 + (unsigned)(engine_random_next(&rng) % 100);
    for (unsigned n = 0; n < 100; n++) {
        unsigned i = 10 + (slot_start - 10 + n) % 100;
        if (pml4[i] == 0) { slot = i; break; }
    }
    if (slot == 256) {
        rc = ENGINE_ERR_MAP;
        goto out;
    }

    unsigned first;
    do {
        first = 110 + (unsigned)(engine_random_next(&rng) % 130);
    } while (ctx->phys_upper && ((256ull - first) << 30) < ctx->phys_upper);
    unsigned count = 256 - first;
    for (unsigned i = 0; i < 512; i++)
        pdpt[i] = 0;
    for (unsigned i = 0; i < count; i++)
        pdpt[first + i] = ((uint64_t)i << 30) | ENGINE_IDENTITY_PDPTE_FLAGS;
    if (ops->view_copy(ops->user, dv, 0, pdpt, sizeof(pdpt), 1) != ENGINE_OK) {
        rc = ENGINE_ERR_VIEW;
        goto out;
    }
    uint64_t entry = ENGINE_IDENTITY_PML4E;
    if (ops->view_copy(ops->user, pv, 8 * slot, &entry, 8, 1) != ENGINE_OK) {
        rc = ENGINE_ERR_VIEW;
        goto out;
    }

#if defined(_M_X64) || defined(__x86_64__)
    for (uint64_t i = 0; i < sizeof(pdpt); i += 64)
        _mm_clflush((char*)dv + i);
    _mm_clflush((char*)pv + 8 * slot);
    /* Drain UC stores before the hardware page walker sees the new PML4E. */
    _mm_mfence();
#endif

out:
    if (dv && ops->unmap(ops->user, dh, dv, dob) != ENGINE_OK && rc == ENGINE_OK)
        rc = ENGINE_ERR_MAP;
    if (pv && ops->unmap(ops->user, ph, pv, po) != ENGINE_OK && rc == ENGINE_OK)
        rc = ENGINE_ERR_MAP;
    if (rc != ENGINE_OK)
        return rc;

    ctx->identity_handle = 0;
    ctx->identity_object = 0;
    ctx->identity_va = ((uint64_t)slot << 39) + ((uint64_t)first << 30);
    ctx->identity_size = (uint64_t)count << 30;
    ctx->ranges[0].base = 0;
    ctx->ranges[0].size = ctx->identity_size;
    ctx->range_count = 1;
    ctx->generation++;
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
        if (cache != 0) {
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
