/*
 * rammap.c — read the physical memory map (RAM ranges) from the registry's
 * translated resource map. Scanning \Device\PhysicalMemory across firmware
 * holes (MMIO, ACPI, PCIe apertures) can hang; the payload scans only the
 * valid ranges we hand it.
 *
 * The value is a CM_RESOURCE_LIST:
 *   Count(4) | InterfaceType(4) | BusNumber(4) | List[Count] of
 *   CM_FULL_RESOURCE_DESCRIPTOR { InterfaceType, BusNumber, PartialListSize,
 *     PartialList { Count, PartialDescriptors[Count] of
 *       CM_PARTIAL_RESOURCE_DESCRIPTOR { Type(1), ShareDisposition(1),
 *         Flags(2), u.PhysicalStart/Length or MemoryStart/Length } } }
 * Physical descriptors: Type 3 (CmResourceTypeMemory) with
 * flag CM_RESOURCE_MEMORY_LARGE (0x0001) -> 8-byte Start/Length fields.
 */
#include <windows.h>
#include <stdio.h>
#include "rammap.h"

#define RESMAP_KEY L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory"

int robrun_read_ram_ranges(uint64_t* bases, uint64_t* sizes, int max_count) {
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, RESMAP_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        printf("[rammap] cannot open physical memory resource key (err=%lu)\n",
               GetLastError());
        return -1;
    }

    /* Try the value directly on the key first, then the first subkey. */
    HKEY sub = NULL;
    DWORD idx = 0;
    while (!sub) {
        wchar_t subname[128];
        DWORD sublen = 128;
        FILETIME ft;
        if (RegEnumKeyExW(key, idx, subname, &sublen, NULL, NULL, NULL, &ft)
            != ERROR_SUCCESS)
            break;
        if (RegOpenKeyExW(key, subname, 0, KEY_READ, &sub) != ERROR_SUCCESS)
            sub = NULL;
        idx++;
    }

    DWORD type = 0, size = 0;
    LSTATUS qs = RegQueryValueExW(key, L".Translated", NULL, &type, NULL, &size);
    HKEY src = key;
    /* The resource map is stored as REG_FULL_RESOURCE_DESCRIPTOR (9) or
       REG_RESOURCE_LIST (8) — both carry the same CM_RESOURCE_LIST layout. */
    if (qs != ERROR_SUCCESS ||
        (type != REG_BINARY && type != 9 && type != 8) || size < 16) {
        qs = ERROR_FILE_NOT_FOUND;
        size = 0;
        if (sub)
            qs = RegQueryValueExW(sub, L".Translated", NULL, &type, NULL, &size);
        if (qs == ERROR_SUCCESS) src = sub;
    }
    if (qs != ERROR_SUCCESS ||
        (type != REG_BINARY && type != 9 && type != 8) || size < 16) {
        if (sub) RegCloseKey(sub);
        RegCloseKey(key);
        printf("[rammap] no .Translated value (err=%lu, sub=%d)\n",
               (unsigned long)qs, sub != NULL);
        return -1;
    }
    BYTE* data = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
    if (!data || RegQueryValueExW(src, L".Translated", NULL, &type, data, &size) != ERROR_SUCCESS) {
        if (data) HeapFree(GetProcessHeap(), 0, data);
        if (sub) RegCloseKey(sub);
        RegCloseKey(key);
        return -1;
    }
    if (sub) RegCloseKey(sub);
    RegCloseKey(key);

    int found = 0;
    BYTE* p = data;
    BYTE* end = data + size;
    if ((size_t)(end - p) < 12) { HeapFree(GetProcessHeap(), 0, data); return -1; }
    DWORD list_count = *(DWORD*)p; p += 12;   /* Count + InterfaceType + BusNumber */
    for (DWORD i = 0; i < list_count && p + 16 <= end; i++) {
        /* CM_FULL_RESOURCE_DESCRIPTOR */
        p += 8;                               /* InterfaceType + BusNumber + pad */
        WORD partial_size = *(WORD*)p; p += 2;
        p += 2;                               /* padding */
        BYTE* partial_end = p + partial_size;
        if (partial_end > end) break;
        if ((size_t)(partial_end - p) < 4) { p = partial_end; continue; }
        DWORD desc_count = *(DWORD*)p; p += 4;
        for (DWORD d = 0; d < desc_count && p + 16 <= partial_end; d++) {
            BYTE rtype = p[0];
            WORD flags = *(WORD*)(p + 2);
            p += 4;                           /* Type + ShareDisposition + Flags */
            if (rtype == 3 /* CmResourceTypeMemory */ && (flags & 1) && p + 16 <= partial_end) {
                uint64_t start = *(uint64_t*)p;
                uint64_t len = *(uint64_t*)(p + 8);
                p += 16;
                if (start && len && found < max_count) {
                    bases[found] = start;
                    sizes[found] = len;
                    found++;
                }
            } else if (rtype == 3 && p + 8 <= partial_end) {
                p += 8;                       /* small form: ULONG start/len */
            } else {
                p += 16;                      /* other resource types */
            }
        }
        p = partial_end;
    }
    HeapFree(GetProcessHeap(), 0, data);
    printf("[rammap] %d RAM ranges\n", found);
    return found;
}
