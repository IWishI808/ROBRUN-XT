#ifndef ROBRUN_MAPPER_H
#define ROBRUN_MAPPER_H
#include <windows.h>
#include <stdint.h>
#include "../common/params.h"

typedef struct robrun_mapped_image {
    uint8_t* image;          /* local copy of the PE file */
    size_t   image_size;
    uint64_t remote_base;    /* base in the host process */
    uint32_t entry_rva;
    uint32_t params_rva;     /* RVA of the ".params" section (0 if absent) */
} robrun_mapped_image;

/* Map a PE image from an in-memory buffer into `host` at the preferred base
   (0x180000000 for our payload), pathless: no file path association, no PEB
   registration. Makes a local copy for relocations, resolves the static
   SDL/CRT payload's Win32 import table, and decommits the remote PE header
   pages. Returns 0 on success. */
int robrun_manual_map_memory(HANDLE host, const uint8_t* image_bytes,
                             size_t image_size, robrun_mapped_image* out);

/* Map a PE image from a file on disk into `host` (reads the file and forwards
   to robrun_manual_map_memory). Returns 0 on success. */
int robrun_manual_map(HANDLE host, const wchar_t* image_path,
                      robrun_mapped_image* out);

/* Write the params block into the mapped image's ".params" section. */
int robrun_write_params(HANDLE host, const robrun_mapped_image* img,
                        const robrun_params* prm);

/* Free the local image copy. */
void robrun_unload_local(robrun_mapped_image* img);

#endif
