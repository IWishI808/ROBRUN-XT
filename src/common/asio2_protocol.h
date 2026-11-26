#ifndef ROBRUN_ASIO2_PROTOCOL_H
#define ROBRUN_ASIO2_PROTOCOL_H
/*
 * asio2_protocol.h — exact wire protocol of AsIO2.sys (\Driver\Asusgio2),
 * as recovered from the ARTIC/ROB RUN analysis (20261126 findings, section 5)
 * and the IDA analysis of the driver dispatch sub_140001940.
 *
 * Native x64 request: five 64-bit fields, 40 bytes total.
 *   +0x00  bytes to map/access            (input)
 *   +0x08  physical address               (input)
 *   +0x10  section handle                 (output)
 *   +0x18  mapped view VA in requestor    (output)
 *   +0x20  section object                 (output)
 *
 * IOCTL 0xA040A480: opens \Device\PhysicalMemory, ZwMapViewOfSection into the
 *                   requesting process, returns the last three fields.
 * IOCTL 0xA0402450: consumes handle/view/object, ZwUnmapViewOfSection +
 *                   ObfDereferenceObject + ZwClose.
 */

#include <stdint.h>
#include <stddef.h>

#define ASIO2_IOCTL_MAP    0xA040A480ull
#define ASIO2_IOCTL_UNMAP  0xA0402450ull

#define ROBRUN_PAGE_SIZE   0x1000ull
#define ROBRUN_PAGE_MASK   0xFFFFFFFFFF000ull  /* observed physical address mask */

typedef struct asio2_map_req {
    uint64_t bytes;   /* +0x00 requested byte count */
    uint64_t phys;    /* +0x08 physical address */
    uint64_t handle;  /* +0x10 returned section handle */
    uint64_t view;    /* +0x18 returned virtual address in requestor */
    uint64_t object;  /* +0x20 returned section object */
} asio2_map_req;

/* Verify the observed wire layout (40 bytes, fields at 0/8/16/24/32).
   typedef-array form works on both MSVC legacy C and C11 compilers. */
typedef char asio2_req_size_check[(sizeof(asio2_map_req) == 40) ? 1 : -1];
typedef char asio2_req_off0[(offsetof(asio2_map_req, bytes)  == 0x00) ? 1 : -1];
typedef char asio2_req_off1[(offsetof(asio2_map_req, phys)   == 0x08) ? 1 : -1];
typedef char asio2_req_off2[(offsetof(asio2_map_req, handle) == 0x10) ? 1 : -1];
typedef char asio2_req_off3[(offsetof(asio2_map_req, view)   == 0x18) ? 1 : -1];
typedef char asio2_req_off4[(offsetof(asio2_map_req, object) == 0x20) ? 1 : -1];

#endif /* ROBRUN_ASIO2_PROTOCOL_H */
