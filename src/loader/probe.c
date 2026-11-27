/*
 * probe.c — direct AsIO2 map/unmap exerciser (loader --probe mode).
 * Requires the loader's own ASUSCERT resource (added at build time).
 * Tests the 40-byte map protocol at several sizes/addresses and prints
 * every status, so mapping failures are visible without the payload.
 */
#include <windows.h>
#include <stdio.h>
#include "../common/asio2_protocol.h"

static HANDLE g_dev;

static int probe_once(uint64_t bytes, uint64_t phys) {
    uint64_t req[5];
    req[0] = bytes; req[1] = phys; req[2] = 0; req[3] = 0; req[4] = 0;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(g_dev, ASIO2_IOCTL_MAP, req, 40, req, 40, &ret, NULL);
    if (!ok) {
        printf("map  %6llu bytes @ 0x%04llX -> DeviceIoControl FAIL err=%lu\n",
               (unsigned long long)bytes, (unsigned long long)phys, GetLastError());
        return -1;
    }
    printf("map  %6llu bytes @ 0x%04llX -> h=%llX view=%llX obj=%llX\n",
           (unsigned long long)bytes, (unsigned long long)phys,
           (unsigned long long)req[2], (unsigned long long)req[3],
           (unsigned long long)req[4]);
    if (req[2] && req[3]) {
        DWORD ret2 = 0;
        BOOL ok2 = DeviceIoControl(g_dev, ASIO2_IOCTL_UNMAP, req, 40, req, 40, &ret2, NULL);
        printf("unmap -> %s (ret=%lu)\n", ok2 ? "ok" : "FAIL", ret2);
        volatile unsigned char* v = (volatile unsigned char*)req[3];
        unsigned char first = *v;
        printf("view first byte = 0x%02X\n", first);
        return 0;
    }
    return -2;
}

int run_probe(void) {
    g_dev = CreateFileW(L"\\\\.\\Asusgio2", GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_dev == INVALID_HANDLE_VALUE) {
        printf("probe: open failed err=%lu\n", GetLastError());
        return 1;
    }
    printf("probe: device opened\n");
    static const struct { uint64_t bytes; uint64_t phys; } cases[] = {
        { 8, 0x100000 }, { 8, 0x110000 }, { 0x1000, 0x100000 },
        { 0x10000, 0x100000 }, { 0x100000, 0x100000 },
        { 0x400000, 0x100000 }, { 0x1000000, 0x100000 },
        { 8, 0x10000000 }, { 0x100000, 0x10000000 },
        { 0x100000, 0x0 }, { 0x1000, 0x7FFE0000 },
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++)
        probe_once(cases[i].bytes, cases[i].phys);
    CloseHandle(g_dev);
    return 0;
}
