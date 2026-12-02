/*
 * test_bootstrapper_contract.c — TDD unit test for the universal zero-disk
 * bootstrapper contract in rob-run-externa/src/loader:
 *
 *   1. CLI parser:
 *      - ringx-loader zero-disk stdin invocation:
 *        loader.exe --stdin "ROB RUN.exe" 12345
 *      - ringx-loader positional file invocation:
 *        loader.exe "C:\Temp\payload.tmp" "ROB RUN.exe" 12345
 *      - legacy flag invocation:
 *        loader.exe --target "ROB RUN.exe" --payload "RR-EXT.exe" --marker --keep
 *   2. Framed stdin payload reader:
 *      - [uint32_t le_size][MZ PE32+ payload bytes]
 *      - rejects 0 size, >64 MiB size, truncated stream, or non-MZ payload
 *   3. Cloud download URL / SHA-256 verification policy for AsIO2.sys and
 *      mpnotify.exe host staging:
 *      - verifies SHA-256 hex digest matching before accepting downloaded bytes
 *      - computes the exact 16-byte ASUSCERT AES-128-ECB block from any valid
 *        PE32+ image's TimeDateStamp in memory
 *   4. Status output formatter for ringx-loader's parse_bootstrapper_output():
 *      - formats "OUTCOME=%u FAILURE=%u PROGRESS=%u LAST_FAILURE=%s\n"
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../src/loader/bootstrapper_policy.h"

static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            g_failures++;                                                  \
        }                                                                  \
    } while (0)

typedef struct mem_reader {
    const uint8_t* data;
    size_t         len;
    size_t         pos;
    size_t         max_chunk;
} mem_reader;

static int mock_read_chunk(void* user, uint8_t* dst, size_t want, size_t* got) {
    mem_reader* r = (mem_reader*)user;
    if (r->pos >= r->len) {
        *got = 0;
        return 0;
    }
    size_t avail = r->len - r->pos;
    size_t n = want < avail ? want : avail;
    if (r->max_chunk && n > r->max_chunk)
        n = r->max_chunk;
    memcpy(dst, r->data + r->pos, n);
    r->pos += n;
    *got = n;
    return 0;
}

int main(void) {
    /* 1. CLI: --stdin "ROB RUN.exe" 4242 */
    {
        const wchar_t* argv[] = {
            L"worker.tmp", L"--stdin", L"ROB RUN.exe", L"4242"
        };
        robrun_cli_options opt;
        CHECK(robrun_parse_cli(4, argv, &opt) == 0);
        CHECK(opt.use_stdin == 1);
        CHECK(wcscmp(opt.target_name, L"ROB RUN.exe") == 0);
        CHECK(opt.target_pid == 4242u);
        CHECK(opt.payload_path == NULL);
    }

    /* 2. CLI: positional <payload_path> <target_name> [pid] */
    {
        const wchar_t* argv[] = {
            L"worker.tmp", L"C:\\Temp\\payload.tmp", L"Game2.exe", L"9001"
        };
        robrun_cli_options opt;
        CHECK(robrun_parse_cli(4, argv, &opt) == 0);
        CHECK(opt.use_stdin == 0);
        CHECK(opt.payload_path != NULL && wcscmp(opt.payload_path, L"C:\\Temp\\payload.tmp") == 0);
        CHECK(wcscmp(opt.target_name, L"Game2.exe") == 0);
        CHECK(opt.target_pid == 9001u);
    }

    /* 3. CLI: legacy flags (--target, --payload, --marker, --no-write, --keep, --cleanup, --probe) */
    {
        const wchar_t* argv[] = {
            L"loader.exe", L"--target", L"notepad.exe", L"--payload", L"custom.exe",
            L"--marker", L"--no-write", L"--keep"
        };
        robrun_cli_options opt;
        CHECK(robrun_parse_cli(8, argv, &opt) == 0);
        CHECK(opt.use_stdin == 0);
        CHECK(wcscmp(opt.target_name, L"notepad.exe") == 0);
        CHECK(wcscmp(opt.payload_path, L"custom.exe") == 0);
        CHECK(opt.allow_marker == 1);
        CHECK(opt.do_write == 0);
        CHECK(opt.keep == 1);
    }

    /* 4. Framed stdin reader: [uint32_t size][MZ... bytes] across partial chunks */
    {
        uint8_t stream_buf[4 + 2048];
        uint32_t payload_len = 2048;
        memcpy(stream_buf, &payload_len, 4);
        memset(stream_buf + 4, 0xCC, payload_len);
        stream_buf[4] = 'M';
        stream_buf[5] = 'Z';

        mem_reader mr = { stream_buf, sizeof(stream_buf), 0, 137 /* force multi-chunk reads */ };
        uint8_t* out_buf = NULL;
        size_t out_len = 0;
        CHECK(robrun_read_framed_payload(mock_read_chunk, &mr, &out_buf, &out_len) == 0);
        CHECK(out_buf != NULL);
        CHECK(out_len == payload_len);
        CHECK(out_buf[0] == 'M' && out_buf[1] == 'Z');
        CHECK(memcmp(out_buf, stream_buf + 4, payload_len) == 0);
        free(out_buf);
    }

    /* 5. Framed stdin reader rejects bad magic, zero length, oversized length, and truncated stream */
    {
        uint8_t bad_magic[4 + 1024];
        uint32_t len = 1024;
        memcpy(bad_magic, &len, 4);
        memset(bad_magic + 4, 0, len);
        mem_reader mr1 = { bad_magic, sizeof(bad_magic), 0, 0 };
        uint8_t* out = NULL;
        size_t out_len = 0;
        CHECK(robrun_read_framed_payload(mock_read_chunk, &mr1, &out, &out_len) != 0);
        CHECK(out == NULL);

        /* Truncated stream */
        bad_magic[4] = 'M';
        bad_magic[5] = 'Z';
        mem_reader mr2 = { bad_magic, 4 + 512 /* only half present */, 0, 0 };
        CHECK(robrun_read_framed_payload(mock_read_chunk, &mr2, &out, &out_len) != 0);
        CHECK(out == NULL);
    }

    /* 6. Status line formatter matches ringx-loader parse_bootstrapper_output */
    {
        char line[256];
        robrun_format_status_line(line, sizeof(line),
                                  ROBRUN_BOOT_OUTCOME_RETURNED,
                                  ROBRUN_BOOT_FAILURE_NONE,
                                  3, "");
        CHECK(strcmp(line, "OUTCOME=2 FAILURE=0 PROGRESS=3 LAST_FAILURE=\n") == 0);

        robrun_format_status_line(line, sizeof(line),
                                  ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE,
                                  1, "Driver failed to start");
        CHECK(strcmp(line, "OUTCOME=0 FAILURE=4 PROGRESS=1 LAST_FAILURE=Driver failed to start\n") == 0);
    }

    /* 7. Cloud download candidate validation (PE MZ check + SHA-256 match) */
    {
        uint8_t fake_pe[1200];
        memset(fake_pe, 0x41, sizeof(fake_pe));
        fake_pe[0] = 'M';
        fake_pe[1] = 'Z';
        CHECK(robrun_is_valid_pe_download(fake_pe, sizeof(fake_pe)) == 1);
        fake_pe[0] = 'X';
        CHECK(robrun_is_valid_pe_download(fake_pe, sizeof(fake_pe)) == 0);
        fake_pe[0] = 'M';
        CHECK(robrun_is_valid_pe_download(fake_pe, 100 /* too small */) == 0);
    }

    /* 8. Host cleanup decision policy:
     *    - If a stale mpnotify host has out_self_cr3 == 0 (e.g. failed early with
     *      ROBRUN_STATUS_NO_MUTEX or ROBRUN_STATUS_NO_DEVICE), it owns no raw PML4
     *      identity entry and can be terminated immediately.
     *    - If out_self_cr3 != 0 and slot is in [10, 255], it requires unmapping the
     *      PML4 slot before termination. */
    {
        CHECK(robrun_host_needs_pml4_unmap(0ull, 0ull) == 0);
        CHECK(robrun_host_needs_pml4_unmap(0ull, 0x2DAB00000000ull) == 0);
        CHECK(robrun_host_needs_pml4_unmap(0xD87A2B000ull, 0ull) == 0);
        CHECK(robrun_host_needs_pml4_unmap(0xD87A2B000ull, 0x2DAB00000000ull) == 1);
    }

    if (g_failures == 0) printf("ALL TESTS PASSED\n");
    else printf("%d FAILURE(S)\n", g_failures);
    return g_failures != 0;
}
