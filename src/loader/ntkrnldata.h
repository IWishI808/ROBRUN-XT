#ifndef ROBRUN_NTKRNLDATA_H
#define ROBRUN_NTKRNLDATA_H
#include <stdint.h>

typedef struct robrun_ntdata {
    uint64_t kernel_base;      /* ntoskrnl.exe base in kernel VA space */
    uint32_t psi_rva;          /* RVA of PsInitialSystemProcess in the image */
    uint32_t kernel_size;
} robrun_ntdata;

/* Resolve the running kernel's base (EnumDeviceDrivers) and the RVA of
   PsInitialSystemProcess by parsing C:\Windows\System32\ntoskrnl.exe's
   export table from disk. Returns 0 on success. */
int robrun_resolve_ntdata(robrun_ntdata* out);

#endif
