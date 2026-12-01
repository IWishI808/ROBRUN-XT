#ifndef ROBRUN_BOOTSTRAPPER_POLICY_H
#define ROBRUN_BOOTSTRAPPER_POLICY_H
/*
 * bootstrapper_policy.h — Pure-logic CLI parsing, framed stdin payload
 * ingestion, and status-line formatting for the universal zero-disk
 * bootstrapper (loader.exe).
 *
 * Compatible with host-side unit tests (macOS/Linux/Windows) and MSVC builds.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum payload size accepted over stdin pipe (64 MiB). */
#define ROBRUN_MAX_STDIN_PAYLOAD_SIZE (64u * 1024u * 1024u)
/* Minimum valid PE payload size (1 KiB). */
#define ROBRUN_MIN_STDIN_PAYLOAD_SIZE 1024u

/* Status outcome codes matching ringx-loader's inject::completion::attempt_outcome */
#define ROBRUN_BOOT_OUTCOME_FAILED   0u
#define ROBRUN_BOOT_OUTCOME_STARTED  1u
#define ROBRUN_BOOT_OUTCOME_RETURNED 2u

/* Failure codes matching ringx-loader's inject::completion::failure_kind */
#define ROBRUN_BOOT_FAILURE_NONE               0u
#define ROBRUN_BOOT_FAILURE_PROCESS_NOT_FOUND  1u
#define ROBRUN_BOOT_FAILURE_TARGET_DIED        2u
#define ROBRUN_BOOT_FAILURE_ENTRY_NOT_OBSERVED 3u
#define ROBRUN_BOOT_FAILURE_PIPELINE           4u

typedef struct robrun_cli_options {
    const wchar_t* target_name;
    const wchar_t* payload_path;
    uint32_t       target_pid;
    int            use_stdin;
    int            do_write;
    int            allow_marker;
    int            keep;
    int            cleanup_only;
    int            probe_only;
} robrun_cli_options;

static int robrun_parse_u32_wide(const wchar_t* s, uint32_t* out) {
    if (!s || !s[0]) return -1;
    uint64_t val = 0;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] < L'0' || s[i] > L'9') return -1;
        val = val * 10u + (uint64_t)(s[i] - L'0');
        if (val > 0xFFFFFFFFull) return -1;
    }
    *out = (uint32_t)val;
    return 0;
}

static int robrun_wstr_eq_ci(const wchar_t* a, const wchar_t* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        wchar_t ca = *a++;
        wchar_t cb = *b++;
        if (ca >= L'A' && ca <= L'Z') ca = (wchar_t)(ca + (L'a' - L'A'));
        if (cb >= L'A' && cb <= L'Z') cb = (wchar_t)(cb + (L'a' - L'A'));
        if (ca != cb) return 0;
    }
    return *a == 0 && *b == 0;
}

/*
 * Parse command-line arguments.
 * Supports:
 *   1. Zero-disk stdin mode (called by ringx-loader):
 *      loader.exe --stdin <target_name> [target_pid]
 *   2. Positional file mode:
 *      loader.exe <payload_path> <target_name> [target_pid]
 *   3. Legacy flag mode:
 *      loader.exe [--target <name>] [--payload <path>] [--pid <pid>]
 *                 [--stdin] [--marker] [--no-write] [--keep] [--cleanup] [--probe]
 */
static inline int robrun_parse_cli(int argc, const wchar_t* const* argv,
                                   robrun_cli_options* out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->target_name  = L"ROB RUN.exe";
    out->payload_path = L"RR-EXT.exe";

    const wchar_t* positional[4] = { NULL, NULL, NULL, NULL };
    int pos_count = 0;
    int has_explicit_payload = 0;
    int has_explicit_target  = 0;

    for (int i = 1; i < argc; i++) {
        const wchar_t* arg = argv[i];
        if (!arg) continue;
        if (robrun_wstr_eq_ci(arg, L"--target") && i + 1 < argc) {
            out->target_name = argv[++i];
            has_explicit_target = 1;
        } else if (robrun_wstr_eq_ci(arg, L"--payload") && i + 1 < argc) {
            out->payload_path = argv[++i];
            has_explicit_payload = 1;
        } else if (robrun_wstr_eq_ci(arg, L"--pid") && i + 1 < argc) {
            uint32_t pid = 0;
            if (robrun_parse_u32_wide(argv[++i], &pid) == 0)
                out->target_pid = pid;
        } else if (robrun_wstr_eq_ci(arg, L"--stdin")) {
            out->use_stdin = 1;
            out->payload_path = NULL;
        } else if (robrun_wstr_eq_ci(arg, L"--marker")) {
            out->allow_marker = 1;
            out->do_write = 1;
        } else if (robrun_wstr_eq_ci(arg, L"--no-write")) {
            out->do_write = 0;
        } else if (robrun_wstr_eq_ci(arg, L"--no-marker")) {
            out->allow_marker = 0;
            out->do_write = 0;
        } else if (robrun_wstr_eq_ci(arg, L"--keep")) {
            out->keep = 1;
        } else if (robrun_wstr_eq_ci(arg, L"--cleanup")) {
            out->cleanup_only = 1;
        } else if (robrun_wstr_eq_ci(arg, L"--probe")) {
            out->probe_only = 1;
        } else if (arg[0] != L'-' && pos_count < 4) {
            positional[pos_count++] = arg;
        }
    }

    if (out->use_stdin) {
        /* --stdin <target_name> [target_pid] */
        if (!has_explicit_target && pos_count >= 1)
            out->target_name = positional[0];
        if (out->target_pid == 0 && pos_count >= 2) {
            uint32_t pid = 0;
            if (robrun_parse_u32_wide(positional[1], &pid) == 0)
                out->target_pid = pid;
        }
    } else if (!has_explicit_payload && !has_explicit_target && pos_count >= 2) {
        /* <payload_path> <target_name> [target_pid] */
        out->payload_path = positional[0];
        out->target_name  = positional[1];
        if (out->target_pid == 0 && pos_count >= 3) {
            uint32_t pid = 0;
            if (robrun_parse_u32_wide(positional[2], &pid) == 0)
                out->target_pid = pid;
        }
    }

    return 0;
}

/* Callback signature for reading chunks from an input stream (e.g. Win32 ReadFile on stdin). */
typedef int (*robrun_stream_read_fn)(void* user, uint8_t* dst, size_t want, size_t* got);

static int robrun_read_exact(robrun_stream_read_fn read_fn, void* user,
                             uint8_t* dst, size_t total) {
    size_t off = 0;
    while (off < total) {
        size_t got = 0;
        if (read_fn(user, dst + off, total - off, &got) != 0 || got == 0)
            return -1;
        off += got;
    }
    return 0;
}

/*
 * Read a length-prefixed PE image from a stream:
 *   [uint32_t little-endian byte_length][raw PE bytes...]
 * Validates bounds and 'MZ' signature before returning heap buffer.
 */
static inline int robrun_read_framed_payload(robrun_stream_read_fn read_fn,
                                             void* user,
                                             uint8_t** out_buf,
                                             size_t* out_size) {
    if (!read_fn || !out_buf || !out_size) return -1;
    *out_buf = NULL;
    *out_size = 0;

    uint8_t hdr[4] = { 0, 0, 0, 0 };
    if (robrun_read_exact(read_fn, user, hdr, 4) != 0)
        return -1;

    uint32_t payload_len = (uint32_t)hdr[0] |
                           ((uint32_t)hdr[1] << 8) |
                           ((uint32_t)hdr[2] << 16) |
                           ((uint32_t)hdr[3] << 24);
    if (payload_len < ROBRUN_MIN_STDIN_PAYLOAD_SIZE ||
        payload_len > ROBRUN_MAX_STDIN_PAYLOAD_SIZE)
        return -1;

    uint8_t* buf = (uint8_t*)malloc(payload_len);
    if (!buf) return -1;

    if (robrun_read_exact(read_fn, user, buf, payload_len) != 0 ||
        buf[0] != 'M' || buf[1] != 'Z') {
        memset(buf, 0, payload_len);
        free(buf);
        return -1;
    }

    *out_buf  = buf;
    *out_size = (size_t)payload_len;
    return 0;
}

/*
 * Validate that a cloud-downloaded binary buffer looks like a non-trivial
 * MZ PE image before staging it as mpnotify.exe or AsIO2.sys.
 */
static inline int robrun_is_valid_pe_download(const uint8_t* data, size_t size) {
    if (!data || size < 512u || size > ROBRUN_MAX_STDIN_PAYLOAD_SIZE)
        return 0;
    return (data[0] == 'M' && data[1] == 'Z') ? 1 : 0;
}

/*
 * Format the single-line status report consumed by ringx-loader's
 * backend::direct_entry::parse_bootstrapper_output().
 */
static inline int robrun_format_status_line(char* dst, size_t dst_cap,
                                            unsigned outcome,
                                            unsigned failure,
                                            unsigned progress,
                                            const char* last_failure) {
    if (!dst || dst_cap == 0) return -1;
    const char* msg = last_failure ? last_failure : "";
    int n = snprintf(dst, dst_cap,
                     "OUTCOME=%u FAILURE=%u PROGRESS=%u LAST_FAILURE=%s\n",
                     outcome, failure, progress, msg);
    return (n > 0 && (size_t)n < dst_cap) ? 0 : -1;
}

#ifdef __cplusplus
}
#endif

#endif /* ROBRUN_BOOTSTRAPPER_POLICY_H */
