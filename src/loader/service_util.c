/*
 * service_util.c — deploy + load the signed ASUS AsIO2.sys driver.
 *
 * - Drops the embedded, SHA-256-verified AsIO2.sys to the standard vendor
 *   path C:\Windows\System32\drivers\AsIO2.sys when absent (or wrong bytes).
 *   (A ringxdownloads.com download fallback slots in here later.)
 * - Creates the manual-start kernel service "Asusgio2" if missing and
 *   starts it — the same service identity ARTIC's host relied on.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "service_util.h"
#include "../common/sha256.h"
#include "asio2_blob.h"
#include "cloud_fetch.h"

#define ASIO2_SYS_PATH L"C:\\Windows\\System32\\drivers\\AsIO2.sys"
/* analyzed driver: SHA-256 a7860e110f7a292d621006b7208a634504fb5be417fd71e219060381b9a891e6 */
static const char* ASIO2_SHA256 =
    "a7860e110f7a292d621006b7208a634504fb5be417fd71e219060381b9a891e6";

static void sha256_buffer_hex(const uint8_t* data, size_t len, char out[65]) {
    uint8_t digest[32];
    sha256(data, len, digest);
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i*2] = hexd[digest[i] >> 4];
        out[i*2+1] = hexd[digest[i] & 15];
    }
    out[64] = 0;
}

static int file_sha256_hex(const wchar_t* path, char out[65]) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    DWORD size = GetFileSize(h, NULL);
    if (size == INVALID_FILE_SIZE || size != asio2_blob_len) {
        CloseHandle(h);
        return -1;
    }
    DWORD got = 0;
    static uint8_t filebuf[1 << 20];
    if (!ReadFile(h, filebuf, size, &got, NULL) || got != size) {
        CloseHandle(h);
        return -1;
    }
    CloseHandle(h);
    sha256_buffer_hex(filebuf, got, out);
    return 0;
}

static int write_driver_bytes(const uint8_t* bytes, size_t len) {
    HANDLE h = CreateFileW(ASIO2_SYS_PATH, GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    DWORD written = 0;
    BOOL ok = WriteFile(h, bytes, (DWORD)len, &written, NULL);
    CloseHandle(h);
    return (ok && written == (DWORD)len) ? 0 : -1;
}

static int write_driver_file(void) {
    uint8_t* cloud_buf = NULL;
    size_t cloud_len = 0;
    if (robrun_cloud_download_pe(L"/tools/AsIO2.sys", &cloud_buf, &cloud_len) == 0 &&
        cloud_buf != NULL) {
        char cloud_sha[65];
        sha256_buffer_hex(cloud_buf, cloud_len, cloud_sha);
        if (cloud_len == asio2_blob_len && _stricmp(cloud_sha, ASIO2_SHA256) == 0) {
            int rc = write_driver_bytes(cloud_buf, cloud_len);
            HeapFree(GetProcessHeap(), 0, cloud_buf);
            if (rc == 0)
                return 0;
        } else {
            printf("[driver] cloud AsIO2.sys hash/size mismatch (%s, %zu bytes), using embedded fallback\n",
                   cloud_sha, cloud_len);
            HeapFree(GetProcessHeap(), 0, cloud_buf);
        }
    }
    return write_driver_bytes(asio2_blob, asio2_blob_len);
}

static int service_control_code(const wchar_t* name, DWORD* state_out) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return -1;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); *state_out = 0xFFFFFFFF; return 0; }
    SERVICE_STATUS st;
    int rc = QueryServiceStatus(svc, &st) ? 0 : -1;
    if (rc == 0) *state_out = st.dwCurrentState;
    else *state_out = 0xFFFFFFFE;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return rc;
}

int robrun_ensure_asio2(void) {
    /* 1. file present with the exact analyzed bytes? */
    char sha[65];
    int have = 0;
    if (GetFileAttributesW(ASIO2_SYS_PATH) != INVALID_FILE_ATTRIBUTES) {
        if (file_sha256_hex(ASIO2_SYS_PATH, sha) == 0 &&
            _stricmp(sha, ASIO2_SHA256) == 0)
            have = 1;
        else
            printf("[driver] existing AsIO2.sys hash mismatch (%s)\n", sha);
    }
    if (!have) {
        if (write_driver_file() != 0) {
            printf("[driver] FAILED to write %ls (err=%lu)\n",
                   ASIO2_SYS_PATH, GetLastError());
            return 1;
        }
        if (file_sha256_hex(ASIO2_SYS_PATH, sha) != 0 ||
            _stricmp(sha, ASIO2_SHA256) != 0) {
            printf("[driver] written file hash mismatch (%s)\n", sha);
            return 1;
        }
        printf("[driver] AsIO2.sys deployed (%u bytes, sha256 ok)\n",
               (unsigned)asio2_blob_len);
    } else {
        printf("[driver] AsIO2.sys already present (sha256 ok)\n");
    }

    /* 2. service created and running? */
    DWORD state = 0;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        printf("[driver] OpenSCManager failed (err=%lu)\n", GetLastError());
        return 1;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"Asusgio2", SERVICE_ALL_ACCESS);
    if (!svc) {
        svc = CreateServiceW(scm, L"Asusgio2", L"Asusgio2", SERVICE_ALL_ACCESS,
                             SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                             SERVICE_ERROR_NORMAL,
                             L"\\??\\C:\\Windows\\System32\\drivers\\AsIO2.sys",
                             NULL, NULL, NULL, NULL, NULL);
        if (!svc) {
            printf("[driver] CreateService Asusgio2 failed (err=%lu)\n",
                   GetLastError());
            CloseServiceHandle(scm);
            return 1;
        }
        printf("[driver] service Asusgio2 created (demand start)\n");
    }
    if (service_control_code(L"Asusgio2", &state) == 0 && state != 0xFFFFFFFF) {
        if (state == SERVICE_RUNNING) {
            printf("[driver] service Asusgio2 already RUNNING\n");
        } else {
            if (!StartServiceW(svc, 0, NULL)) {
                if (GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
                    printf("[driver] StartService Asusgio2 failed (err=%lu)\n",
                           GetLastError());
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return 1;
                }
            }
            /* wait briefly for RUNNING */
            for (int i = 0; i < 50; i++) {
                if (service_control_code(L"Asusgio2", &state) == 0 &&
                    state == SERVICE_RUNNING)
                    break;
                Sleep(100);
            }
            if (state == SERVICE_RUNNING)
                printf("[driver] service Asusgio2 STARTED\n");
            else {
                printf("[driver] service Asusgio2 did not reach RUNNING\n");
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return 1;
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}
