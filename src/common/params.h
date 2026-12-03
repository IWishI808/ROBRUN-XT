#ifndef ROBRUN_PARAMS_H
#define ROBRUN_PARAMS_H
/*
 * params.h — loader <-> payload contract.
 * The loader writes this block into the ".params" section of the manually
 * mapped payload image before starting the payload thread; the payload
 * fills the out_* fields, which the loader reads back via ReadProcessMemory.
 */
#include <stdint.h>

typedef unsigned long long u64;
typedef unsigned int u32;

#define ROBRUN_PARAMS_MAGIC 0x31584252u /* 'RBX1' */
#define ROBRUN_PARAMS_VERSION 1u

#define ROBRUN_FLAG_WRITE_DEMO 1u

#define ROBRUN_STATUS_INIT        0u
#define ROBRUN_STATUS_OK          1u
#define ROBRUN_STATUS_NO_MUTEX    2u
#define ROBRUN_STATUS_NO_DEVICE   3u
#define ROBRUN_STATUS_NO_SELF     4u
#define ROBRUN_STATUS_NO_TARGET   5u
#define ROBRUN_STATUS_NO_IDENTITY 6u
#define ROBRUN_STATUS_READ_FAIL   7u
#define ROBRUN_STATUS_WRITE_FAIL  8u
#define ROBRUN_STATUS_MISMATCH    9u

#pragma pack(push, 1)
typedef struct robrun_params {
    uint32_t magic;
    uint32_t api_version;
    uint32_t flags;
    uint32_t host_pid;           /* pid of OUR mpnotify host (self match) */
    uint32_t target_pid;         /* pid of the target process (was reserved0) */
    uint32_t reserved2;
    uint64_t marker_va;          /* target VA of the planted pattern */
    uint32_t marker_size;        /* pattern size in bytes */
    uint32_t reserved1;
    uint64_t write_tick;         /* 8-byte pattern written by the demo */
    uint64_t ram_upper;          /* physical memory upper bound (bytes) */
    uint64_t host_peb;           /* host PEB address (from ProcessBasicInformation) */
    uint64_t nt_base;            /* filled by payload via SystemModuleInformation */
    uint32_t psi_rva;            /* filled by payload from ntoskrnl exports */
    uint32_t reserved4;
    uint32_t ram_range_count;    /* valid physical RAM ranges (from firmware map) */
    uint32_t reserved3;
    struct { uint64_t base; uint64_t size; } ram_ranges[64];
#ifdef _WIN32
    wchar_t  target_name[60];    /* target process image name */
#else
    uint16_t target_name[60];    /* UTF-16LE (matches Windows wchar_t) */
#endif
    /* output area (filled by the payload) */
    uint32_t out_status;
    uint32_t out_read_crc;       /* CRC32 of the data read from the target */
    uint64_t out_self_cr3;       /* host (mpnotify.exe) DTB */
    uint64_t out_target_cr3;     /* target DTB */
    uint64_t out_target_eproc;   /* target EPROCESS */
    uint64_t out_target_base;    /* target image base */
    uint64_t out_identity_va;    /* installed identity window VA */
    uint32_t out_ioctl_pairs;    /* driver map/unmap pairs used */
    uint32_t out_done;           /* 1 = init finished */
    uint8_t  out_pattern[64];    /* data read back from the target */
    uint8_t  out_written[64];    /* data written to the target */
    uint8_t  out_dbg[64];        /* scratch diagnostics (same lo/hi offsets) */
    uint32_t out_reattach_count;
    uint32_t out_target_active;
    /* IL2CPP v39 metadata (filled by loader from global-metadata.dat + GameAssembly.dll) */
    uint32_t il2cpp_meta_version;
    uint32_t il2cpp_type_info_table_rva;
    int32_t  il2cpp_type_def_idx[14]; /* indexed by rr_klass_id; -1 if unresolved */
} robrun_params;
#pragma pack(pop)

#endif /* ROBRUN_PARAMS_H */
