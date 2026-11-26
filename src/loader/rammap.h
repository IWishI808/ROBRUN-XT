#ifndef ROBRUN_RAMMAP_H
#define ROBRUN_RAMMAP_H
#include <stdint.h>

/* Parse the firmware-provided physical memory ranges from
   HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated
   into {base,size} pairs. Returns the count, or -1 on failure. */
int robrun_read_ram_ranges(uint64_t* bases, uint64_t* sizes, int max_count);

#endif
