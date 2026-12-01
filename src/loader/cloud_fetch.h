#ifndef ROBRUN_CLOUD_FETCH_H
#define ROBRUN_CLOUD_FETCH_H
/*
 * cloud_fetch.h — Proxy-aware HTTPS download helper for loader.exe.
 *
 * Uses WinHTTP with WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY so that users running
 * local proxies (Clash, v2rayN, Shadowsocks, NekoRay, WPAD/PAC, etc.) work
 * transparently, with automatic fallback to WINHTTP_ACCESS_TYPE_NO_PROXY.
 */
#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

/* Download a binary artifact over HTTPS from the RingX cloud hosts
   (ringxdownloads.com -> loaderhub.cc -> api.ringxdownloads.com).
   `url_path` must start with L'/' (e.g. L"/tools/mpnotify.exe" or
   L"/tools/AsIO2.sys").
   On success (HTTP 200 and valid MZ PE header), allocates a heap buffer
   via HeapAlloc(GetProcessHeap(), 0, ...) and returns 0.
   Caller frees `*out_buf` with HeapFree(GetProcessHeap(), 0, *out_buf). */
int robrun_cloud_download_pe(const wchar_t* url_path,
                             uint8_t** out_buf,
                             size_t* out_size);

#endif /* ROBRUN_CLOUD_FETCH_H */
