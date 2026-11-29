#ifndef ROBRUN_SMBIOS_H
#define ROBRUN_SMBIOS_H
#include <stdint.h>

/* Read the firmware RAM map from SMBIOS (GetSystemFirmwareTable "RSMB"):
   Memory Array Mapped Address (type 19) and Memory Device Mapped Address
   (type 20) structures carry the physical start/end of RAM, excluding
   MMIO apertures. Returns the number of ranges, or -1. */
int robrun_read_smbios_ranges(uint64_t* bases, uint64_t* sizes, int max_count);

#endif
