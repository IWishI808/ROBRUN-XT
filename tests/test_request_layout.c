/*
 * test_request_layout.c — the 40-byte AsIO2 wire format must match the
 * captured ARTIC buffers exactly.
 *
 * Captured evidence (asus-target-20261125-02, findings section 5):
 *   seq 3679: map 8 bytes at physical 0x1AEBB8
 *   seq 3681: unmap with handle 0x564, view 0x20B1802EBB8, object 0xFFFF9481542EF5F0
 *   seq  11 : map 4 bytes at physical 0x11C032C22  -> view 0x1923CAA2C22
 *   seq   1 : map 65536 bytes at physical 0x0      -> view 0x1923CAA0000
 */
#include "test_util.h"
#include "../src/common/params.h"

int main(void) {
    /* 1. Size and field offsets (also enforced by _Static_assert in the header) */
    CHECK(sizeof(asio2_map_req) == 40);
    CHECK(offsetof(asio2_map_req, bytes)  == 0x00);
    CHECK(offsetof(asio2_map_req, phys)   == 0x08);
    CHECK(offsetof(asio2_map_req, handle) == 0x10);
    CHECK(offsetof(asio2_map_req, view)   == 0x18);
    CHECK(offsetof(asio2_map_req, object) == 0x20);
    CHECK(offsetof(robrun_params, reserved2) == 20);
    CHECK(offsetof(robrun_params, marker_va) == 24);
    CHECK(offsetof(robrun_params, out_reattach_count) == 0x550 + 60 * 2);
    CHECK(offsetof(robrun_params, out_target_active) == offsetof(robrun_params, out_reattach_count) + 4);
    CHECK(offsetof(robrun_params, il2cpp_meta_version) == offsetof(robrun_params, out_target_active) + 4);
    CHECK(offsetof(robrun_params, il2cpp_type_info_table_rva) == offsetof(robrun_params, il2cpp_meta_version) + 4);
    CHECK(offsetof(robrun_params, il2cpp_type_def_idx) == offsetof(robrun_params, il2cpp_type_info_table_rva) + 4);
    CHECK(sizeof(robrun_params) == 0x610);

    /* 2. Serialize the captured seq 3679 map request */
    asio2_map_req r;
    memset(&r, 0, sizeof(r));
    r.bytes = 8;
    r.phys  = 0x1AEBB8;
    uint8_t bytes[40];
    memcpy(bytes, &r, sizeof(r));
    static const uint8_t expect[] = {
        0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* +0x00 count = 8 */
        0xB8,0xEB,0x1A,0x00,0x00,0x00,0x00,0x00,   /* +0x08 phys      */
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* +0x10 handle    */
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* +0x18 view      */
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,   /* +0x20 object    */
    };
    CHECK(memcmp(bytes, expect, sizeof(expect)) == 0);

    /* 3. IOCTL constants */
    CHECK(ASIO2_IOCTL_MAP   == 0xA040A480ull);
    CHECK(ASIO2_IOCTL_UNMAP == 0xA0402450ull);

    /* 4. Page-mask constant used by the walker */
    CHECK(ROBRUN_PAGE_MASK == 0xFFFFFFFFFF000ull);

    /* 5. Observed view-VA property: low 12 bits of the returned view equal
       the low 12 bits of the requested physical address (seq 11: ...2C22).
       The synthetic model reproduces it; the real driver must be validated
       against this property at runtime. */
    static synth_mem m; synth_init(&m); synth_reset(&m);
    uint64_t h = 0, v = 0, o = 0;
    engine_ops ops = synth_ops(&m);
    CHECK(ops.map(ops.user, 4, 0x11C032C22, &h, &v, &o) == ENGINE_OK);
    CHECK((v & 0xFFF) == (0x11C032C22 & 0xFFF));

    TEST_RESULT();
}
