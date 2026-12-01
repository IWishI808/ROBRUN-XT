/*
 * cloud_fetch.c — Proxy-aware WinHTTP download helper for loader.exe.
 *
 * Tries each cloud host first with WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
 * (respects local Clash/v2rayN/Shadowsocks system proxy) and then falls back
 * to WINHTTP_ACCESS_TYPE_NO_PROXY (survives a dead local proxy entry left in
 * Windows Internet Settings).
 */
#pragma comment(lib, "winhttp.lib")
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>
#include "cloud_fetch.h"
#include "bootstrapper_policy.h"

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

static const wchar_t* const CLOUD_HOSTS[] = {
    L"ringxdownloads.com",
    L"loaderhub.cc",
    L"api.ringxdownloads.com"
};

static int build_cloud_auth_headers(wchar_t* out_hdr, size_t out_cap) {
    if (!out_hdr || out_cap == 0)
        return -1;
    out_hdr[0] = 0;

    wchar_t token[2048];
    wchar_t hwid[128];
    wchar_t ver[64];
    token[0] = 0;
    hwid[0]  = 0;
    ver[0]   = 0;

    DWORD t_len = GetEnvironmentVariableW(L"RINGX_AUTH_TOKEN", token, 2048);
    DWORD h_len = GetEnvironmentVariableW(L"RINGX_AUTH_HWID", hwid, 128);
    DWORD v_len = GetEnvironmentVariableW(L"RINGX_LOADER_VERSION", ver, 64);

    if (t_len == 0 || t_len >= 2048 || h_len == 0 || h_len >= 128) {
        SecureZeroMemory(token, sizeof(token));
        SecureZeroMemory(hwid, sizeof(hwid));
        return -1;
    }
    const wchar_t* version_str = (v_len > 0 && v_len < 64) ? ver : L"1.1.0.123";
    int n = _snwprintf(out_hdr, out_cap,
                       L"Authorization: Bearer %ls\r\n"
                       L"X-HWID: %ls\r\n"
                       L"X-Loader-Version: %ls\r\n",
                       token, hwid, version_str);
    SecureZeroMemory(token, sizeof(token));
    SecureZeroMemory(hwid, sizeof(hwid));
    if (n <= 0 || (size_t)n >= out_cap) {
        out_hdr[0] = 0;
        return -1;
    }
    out_hdr[out_cap - 1] = 0;
    return 0;
}

static int fetch_from_host(const wchar_t* host,
                           const wchar_t* url_path,
                           DWORD access_type,
                           const wchar_t* auth_headers,
                           uint8_t** out_buf,
                           size_t* out_size) {
    HINTERNET session = WinHttpOpen(L"cpp-httplib/0.14.1",
                                    access_type,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS,
                                    0);
    if (!session)
        return -1;

    WinHttpSetTimeouts(session, 5000, 7000, 10000, 20000);

    HINTERNET connect = WinHttpConnect(session, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!connect) {
        WinHttpCloseHandle(session);
        return -1;
    }

    HINTERNET request = WinHttpOpenRequest(connect,
                                           L"GET",
                                           url_path,
                                           NULL,
                                           WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           WINHTTP_FLAG_SECURE);
    if (!request) {
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return -1;
    }

    int rc = -1;
    uint8_t* buf = NULL;
    size_t cap = 0;
    size_t len = 0;

    const wchar_t* extra_hdr = (auth_headers && auth_headers[0])
        ? auth_headers
        : WINHTTP_NO_ADDITIONAL_HEADERS;
    DWORD extra_len = (auth_headers && auth_headers[0]) ? (DWORD)-1L : 0;

    if (WinHttpSendRequest(request,
                           extra_hdr, extra_len,
                           WINHTTP_NO_REQUEST_DATA, 0,
                           0, 0) &&
        WinHttpReceiveResponse(request, NULL)) {
        DWORD status_code = 0;
        DWORD status_len = sizeof(status_code);
        if (WinHttpQueryHeaders(request,
                                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX,
                                &status_code,
                                &status_len,
                                WINHTTP_NO_HEADER_INDEX) &&
            status_code == 200) {
            cap = 65536;
            buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, cap);
            if (buf) {
                int read_ok = 1;
                for (;;) {
                    DWORD avail = 0;
                    if (!WinHttpQueryDataAvailable(request, &avail)) {
                        read_ok = 0;
                        break;
                    }
                    if (avail == 0)
                        break;
                    if (len + avail > ROBRUN_MAX_STDIN_PAYLOAD_SIZE) {
                        read_ok = 0;
                        break;
                    }
                    if (len + avail > cap) {
                        size_t new_cap = cap * 2;
                        if (new_cap < len + avail)
                            new_cap = len + avail + 65536;
                        uint8_t* next = (uint8_t*)HeapReAlloc(GetProcessHeap(), 0, buf, new_cap);
                        if (!next) {
                            read_ok = 0;
                            break;
                        }
                        buf = next;
                        cap = new_cap;
                    }
                    DWORD got = 0;
                    if (!WinHttpReadData(request, buf + len, avail, &got) || got == 0) {
                        read_ok = 0;
                        break;
                    }
                    len += got;
                }
                if (read_ok && robrun_is_valid_pe_download(buf, len)) {
                    *out_buf  = buf;
                    *out_size = len;
                    buf = NULL;
                    rc = 0;
                }
            }
        }
    }

    if (buf)
        HeapFree(GetProcessHeap(), 0, buf);
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return rc;
}

int robrun_cloud_download_pe(const wchar_t* url_path,
                             uint8_t** out_buf,
                             size_t* out_size) {
    if (!url_path || !out_buf || !out_size)
        return -1;
    *out_buf = NULL;
    *out_size = 0;

    wchar_t auth_headers[2560];
    auth_headers[0] = 0;
    (void)build_cloud_auth_headers(auth_headers, 2560);

    static const DWORD ACCESS_MODES[2] = {
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_ACCESS_TYPE_NO_PROXY
    };
    const size_t host_count = sizeof(CLOUD_HOSTS) / sizeof(CLOUD_HOSTS[0]);
    for (size_t m = 0; m < 2; m++) {
        for (size_t h = 0; h < host_count; h++) {
            if (fetch_from_host(CLOUD_HOSTS[h], url_path, ACCESS_MODES[m],
                                auth_headers, out_buf, out_size) == 0) {
                SecureZeroMemory(auth_headers, sizeof(auth_headers));
                printf("[cloud] downloaded %ls from %ls (%zu bytes)\n",
                       url_path, CLOUD_HOSTS[h], *out_size);
                return 0;
            }
        }
    }
    SecureZeroMemory(auth_headers, sizeof(auth_headers));
    return -1;
}
