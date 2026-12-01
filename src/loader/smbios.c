/*
 * smbios.c — firmware RAM ranges from SMBIOS type 19/20 structures.
 * These are the ground-truth RAM ranges (the Windows registry resource map
 * is empty on 25H2 and heuristics keep crossing GPU apertures).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "smbios.h"

int robrun_read_smbios_ranges(uint64_t* bases, uint64_t* sizes, int max_count) {
    DWORD size = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    if (size == 0 || size > 0x100000) {
        printf("[smbios] no RSMB table (err=%lu)\n", GetLastError());
        return -1;
    }
    BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
    if (!buf) return -1;
    DWORD got = GetSystemFirmwareTable('RSMB', 0, buf, size);
    if (got != size) {
        HeapFree(GetProcessHeap(), 0, buf);
        return -1;
    }
    /* header: 'RSMB' + size(4) */
    BYTE* p = buf + 8;
    BYTE* end = buf + size;
    int found = 0;
    while (p + 4 <= end) {
        BYTE type = p[0];
        BYTE len = p[1];
        if (len < 4 || p + len > end)
            break;
        uint64_t start = 0, stop = 0;
        int have = 0;
        if (type == 19 && len >= 0x1F) {
            DWORD s32 = *(DWORD*)(p + 0x04);
            DWORD e32 = *(DWORD*)(p + 0x08);
            if (s32 == 0xFFFFFFFFu) {
                start = *(uint64_t*)(p + 0x0F);
                stop = *(uint64_t*)(p + 0x17);
                have = 1;
            } else {
                start = (uint64_t)s32 * 1024ull;
                stop = ((uint64_t)e32 + 1ull) * 1024ull - 1ull;
                have = 1;
            }
        } else if (type == 20 && len >= 0x23) {
            DWORD s32 = *(DWORD*)(p + 0x04);
            DWORD e32 = *(DWORD*)(p + 0x08);
            if (s32 == 0xFFFFFFFFu) {
                start = *(uint64_t*)(p + 0x13);
                stop = *(uint64_t*)(p + 0x1B);
                have = 1;
            } else {
                start = (uint64_t)s32 * 1024ull;
                stop = ((uint64_t)e32 + 1ull) * 1024ull - 1ull;
                have = 1;
            }
        }
        if (type == 19 || type == 20)
            printf("[smbios] type %u len 0x%X at +0x%X start=0x%llX stop=0x%llX\n",
                   type, len, (unsigned)(p - buf),
                   (unsigned long long)start, (unsigned long long)stop);
        if (have && stop > start && found < max_count &&
            !(start == 0xFFFFFFFFull) && !(stop == 0xFFFFFFFFull)) {
            if (stop == 0xFFFFFFFFull) stop = start + 1;
            bases[found] = start;
            sizes[found] = stop - start + 1;
            found++;
        }
        /* skip strings: to the double NUL after the structure */
        BYTE* q = p + len;
        if (q >= end) break;
        if (*q == 0 && q + 1 < end && *(q + 1) == 0) {
            p = q + 2;
        } else {
            while (q + 1 < end && !(*q == 0 && *(q + 1) == 0)) q++;
            p = (q + 1 < end) ? q + 2 : end;
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    printf("[smbios] %d RAM ranges from firmware map\n", found);
    return found > 0 ? found : -1;
}
