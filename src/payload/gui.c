/*
 * gui.c — RR-EXT cheat menu (owner-drawn, plain GDI text).
 *
 * Loaded inside the host (mpnotify.exe) as part of the manually mapped
 * RR-EXT.exe image. user32 is resolved through the host PEB (or LdrLoadDll),
 * every API by FNV-1a name hash — same pattern as the rest of the payload.
 *
 * The menu shows the target and its CR3, live-reads the planted marker
 * through the physical ASUS engine, and offers READ TEST / WRITE TICK.
 */
#include <stdint.h>
#include <intrin.h>
#include "../../src/common/engine_core.h"
#include "../../src/common/params.h"

typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef long NTSTATUS;

extern int rr_read(u64 cr3, u64 va, void* buf, u64 len);
extern int rr_write(u64 cr3, u64 va, const void* buf, u64 len);
extern u64 g_tgt_cr3;
extern u64 g_marker_va;
extern u32 g_marker_size;
extern u64 g_write_tick;
extern robrun_params* g_params;
extern u32 g_ioctl_pairs;

typedef struct {
    LE64 a, b, c;
    u64  DllBase;
    u64  EntryPoint;
    u32  SizeOfImage;
    u32  pad0;
    u16  FullLen; u16 FullMax; u32 pad1; u64 FullBuffer;
    u16  BaseLen; u16 BaseMax;  u32 pad2; u64 BaseBuffer;
} LDR_ENTRY_MIN_G;

typedef struct { u16 len; u16 max; u32 pad; u64 buffer; } UNS64;

static u64 find_module(const char* lowername) {
    u64 peb = __readgsqword(0x60);
    u64 ldr = *(u64*)(peb + 0x18);
    LE64* head = (LE64*)(ldr + 0x10);
    LE64* cur = (LE64*)head->Flink;
    u64 nlen = 0;
    while (lowername[nlen]) nlen++;
    for (int i = 0; i < 128 && cur != head; i++) {
        LDR_ENTRY_MIN_G* e = (LDR_ENTRY_MIN_G*)cur;
        const u16* nm = (const u16*)e->BaseBuffer;
        u64 len = e->BaseLen / 2;
        if (nm && len == nlen) {
            int ok = 1;
            for (u64 k = 0; k <= len; k++) {
                char got = (k < len) ? (char)(nm[k] | 0x20) : 0;
                char want = (k < len) ? lowername[k] : 0;
                if (got != want) { ok = 0; break; }
            }
            if (ok) return e->DllBase;
        }
        cur = (LE64*)cur->Flink;
    }
    return 0;
}

typedef u64 (*fn_export)(u64 base, u64 hash);
static fn_export g_pe_export_by_hash;
static u64 (*g_fnv)(const char*);

static u64 resolve(u64 base, const char* name) {
    return g_pe_export_by_hash(base, g_fnv(name));
}

/* user32 api set */
static void* (__stdcall *p_RegisterClassW)(const void*);
static u64    (__stdcall *p_CreateWindowExW)(u32, const u16*, const u16*, u32, int, int, int, int, u64, u64, u64, u64);
static u64    (__stdcall *p_DefWindowProcW)(u64, u32, u64, u64);
static int    (__stdcall *p_ShowWindow)(u64, int);
static int    (__stdcall *p_GetMessageW)(void*, u64, u32, u32);
static int    (__stdcall *p_TranslateMessage)(const void*);
static u64    (__stdcall *p_DispatchMessageW)(const void*);
static void   (__stdcall *p_PostQuitMessage)(int);
static u64    (__stdcall *p_BeginPaint)(u64, void*);
static int    (__stdcall *p_EndPaint)(u64, const void*);
static int    (__stdcall *p_FillRect)(u64, const void*, u64);
static int    (__stdcall *p_DrawTextW)(u64, const u16*, int, void*, u32);
static int    (__stdcall *p_InvalidateRect)(u64, const void*, int);
static u64    (__stdcall *p_SetTimer)(u64, u64, u32, u64);
static int    (__stdcall *p_SetWindowPos)(u64, u64, int, int, int, int, u32);
static u64    (__stdcall *p_CreateSolidBrush)(u32);

static void* p_powr = 0; /* user32 base */

static char g_status[160] = "init";
static u8   g_live[64];
static u32  g_live_crc;
static int  g_live_ok;

static void set_status(const char* s) {
    u32 i = 0;
    while (s[i] && i < 159) { g_status[i] = s[i]; i++; }
    g_status[i] = 0;
}

static void to_w(const char* src, u16* dst, u32 max) {
    u32 i = 0;
    while (src[i] && i + 1 < max) { dst[i] = (u16)(u8)src[i]; i++; }
    dst[i] = 0;
}

static u32 crc32_buf2(const u8* p, u32 n) {
    u32 c = 0xFFFFFFFFu;
    for (u32 i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return c ^ 0xFFFFFFFFu;
}

extern int g_esp_on, g_loot_on;   /* features.c */

#define CLS_NAME L"RR_EXT_WND"

static u64 __stdcall wndproc(u64 hwnd, u32 msg, u64 wp, u64 lp) {
    (void)wp;
    switch (msg) {
    case 0x000F: { /* WM_PAINT */
        static u64 bg, btn;
        struct { u64 hdc; u64 fErase; long r[4]; u32 restore; u32 inc; u8 pad[16]; } ps;
        u64 hdc = p_BeginPaint(hwnd, &ps);
        if (!bg) bg = p_CreateSolidBrush(0x00181010);
        if (!btn) btn = p_CreateSolidBrush(0x00304060);
        long rc[4] = { 0, 0, 330, 250 };
        p_FillRect(hdc, rc, bg);
        u16 buf[192];
        int y = 10;
        to_w("RR-EXT  |  EXTERNAL", buf, 192);
        p_DrawTextW(hdc, buf, -1, &(long[4]){ 10, y, 300, y + 18 }, 0);
        y += 24;
        {
            char line[120];
            u32 i = 0;
            const char* t = g_params ? "target: " : "";
            while (t[i]) { line[i] = t[i]; i++; }
            if (g_params) {
                u32 k = 0;
                while (g_params->target_name[k] && i < 100) { line[i++] = (char)g_params->target_name[k++]; }
            }
            line[i] = 0;
            to_w(line, buf, 192);
            p_DrawTextW(hdc, buf, -1, &(long[4]){ 10, y, 300, y + 16 }, 0);
        }
        y += 20;
        {
            char line[96];
            const char* pre = "cr3: 0x";
            u32 i = 0;
            while (pre[i]) { line[i] = pre[i]; i++; }
            u64 v = g_tgt_cr3;
            for (int sh = 60; sh >= 0; sh -= 4) {
                u32 nib = (u32)((v >> sh) & 0xF);
                line[i++] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
            }
            line[i] = 0;
            to_w(line, buf, 192);
            p_DrawTextW(hdc, buf, -1, &(long[4]){ 10, y, 300, y + 16 }, 0);
        }
        y += 22;
        to_w("marker (live):", buf, 192);
        p_DrawTextW(hdc, buf, -1, &(long[4]){ 10, y, 300, y + 16 }, 0);
        y += 18;
        if (g_live_ok) {
            char shown[17];
            for (u32 i = 0; i < 16; i++) {
                u8 c = g_live[i];
                shown[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '.';
            }
            shown[16] = 0;
            to_w(shown, buf, 192);
        } else {
            to_w("(read failed)", buf, 192);
        }
        p_DrawTextW(hdc, buf, -1, &(long[4]){ 10, y, 300, y + 16 }, 0);
        y += 26;
        /* buttons */
        long b1[4] = { 10, y, 120, y + 26 };
        long b2[4] = { 130, y, 240, y + 26 };
        p_FillRect(hdc, b1, btn);
        p_FillRect(hdc, b2, btn);
        to_w("READ TEST", buf, 192);
        p_DrawTextW(hdc, buf, -1, &(long[4]){ 22, y + 5, 118, y + 21 }, 0);
        to_w("WRITE TICK", buf, 192);
        p_DrawTextW(hdc, buf, -1, &(long[4]){ 142, y + 5, 238, y + 21 }, 0);
        y += 34;
        {
            long b3[4] = { 10, y, 120, y + 24 };
            long b4[4] = { 130, y, 240, y + 24 };
            p_FillRect(hdc, b3, btn);
            p_FillRect(hdc, b4, btn);
            to_w(g_esp_on ? "ESP: ON" : "ESP: OFF", buf, 192);
            p_DrawTextW(hdc, buf, -1, &(long[4]){ 22, y + 4, 118, y + 20 }, 0);
            to_w(g_loot_on ? "LOOT: ON" : "LOOT: OFF", buf, 192);
            p_DrawTextW(hdc, buf, -1, &(long[4]){ 142, y + 4, 238, y + 20 }, 0);
        }
        y += 32;
        {
            u16 sbuf[192];
            to_w(g_status, sbuf, 192);
            p_DrawTextW(hdc, sbuf, -1, &(long[4]){ 10, y, 310, y + 16 }, 0);
        }
        p_EndPaint(hwnd, &ps);
        return 0;
    }
    case 0x0201: { /* WM_LBUTTONDOWN */
        int x = (int)(short)(lp & 0xFFFF);
        int y = (int)(short)((lp >> 16) & 0xFFFF);
        (void)x;
        if (y >= 152 && y <= 178) {
            if (x <= 120) {
                int rc = rr_read(g_tgt_cr3, g_marker_va, g_live, 64);
                if (rc == 0) {
                    g_live_ok = 1;
                    g_live_crc = crc32_buf2(g_live, g_marker_size < 64 ? g_marker_size : 64);
                    char s[64];
                    const char* pre = "read ok crc=0x";
                    u32 i = 0;
                    while (pre[i]) { s[i] = pre[i]; i++; }
                    for (int sh = 28; sh >= 0; sh -= 4) {
                        u32 nib = (g_live_crc >> sh) & 0xF;
                        s[i++] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
                    }
                    s[i] = 0;
                    set_status(s);
                } else {
                    g_live_ok = 0;
                    set_status("read FAILED");
                }
            } else if (x >= 130 && x <= 240) {
                u8 tick[64];
                for (u32 i = 0; i < 64; i += 8) {
                    u64 v = g_write_tick;
                    for (u32 k = 0; k < 8; k++) tick[i + k] = (u8)(v >> (8 * k));
                }
                int rc = rr_write(g_tgt_cr3, g_marker_va, tick,
                                  g_marker_size < 64 ? g_marker_size : 64);
                if (rc == 0) {
                    u8 back[8];
                    if (rr_read(g_tgt_cr3, g_marker_va, back, 8) == 0) {
                        u64 v = 0;
                        for (u32 k = 0; k < 8; k++) v |= (u64)back[k] << (8 * k);
                        set_status(v == g_write_tick ? "write ok (verified)" : "write done, verify mismatch");
                    } else {
                        set_status("write ok, readback failed");
                    }
                } else {
                    set_status("write FAILED");
                }
            }
            p_InvalidateRect(hwnd, 0, 0);
        }
        if (y >= 186 && y <= 210) {
            if (x <= 120) g_esp_on = !g_esp_on;
            else if (x >= 130 && x <= 240) g_loot_on = !g_loot_on;
            p_InvalidateRect(hwnd, 0, 0);
        }
        return 0;
    }
    case 0x0113: { /* WM_TIMER */
        if (rr_read(g_tgt_cr3, g_marker_va, g_live, 64) == 0) {
            g_live_ok = 1;
            char s[64];
            const char* pre = "ioctl pairs: ";
            u32 i = 0;
            while (pre[i]) { s[i] = pre[i]; i++; }
            u32 v = g_ioctl_pairs;
            char tmp[12];
            int n = 0;
            if (v == 0) tmp[n++] = '0';
            while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
            while (n) s[i++] = tmp[--n];
            s[i] = 0;
            set_status(s);
        } else {
            g_live_ok = 0;
        }
        p_InvalidateRect(hwnd, 0, 0);
        return 0;
    }
    case 0x0002: /* WM_DESTROY */
        p_PostQuitMessage(0);
        return 0;
    }
    if (p_DefWindowProcW)
        return p_DefWindowProcW(hwnd, msg, wp, lp);
    return 0;
}

/* resolve from user32, then gdi32 (loaded on demand) — CreateSolidBrush and
   friends are gdi32-only exports */
static u64 load_module_by_name(const char* lowername) {
    u64 m = find_module(lowername);
    if (m) return m;
    typedef NTSTATUS (*fn_LdrLoadDll)(u16*, u32*, UNS64*, u64*);
    u64 ntdll = find_module("ntdll.dll");
    if (!ntdll) return 0;
    fn_LdrLoadDll ld = (fn_LdrLoadDll)resolve(ntdll, "LdrLoadDll");
    if (!ld) return 0;
    u16 wname[64];
    u64 n = 0;
    while (lowername[n] && n < 60) { wname[n] = (u16)(u8)lowername[n]; n++; }
    wname[n] = 0;
    UNS64 un;
    un.len = (u16)(n * 2);
    un.max = (u16)((n + 1) * 2);
    un.pad = 0;
    un.buffer = (u64)wname;
    u64 h = 0;
    if (ld(0, 0, &un, &h) != 0) return 0;
    return h;
}

static u64 resolve_gdi(u64 u32b, const char* name) {
    u64 r = resolve(u32b, name);
    if (r) return r;
    u64 g = load_module_by_name("gdi32.dll");
    return g ? resolve(g, name) : 0;
}

static void gui_stage(u8 v) {
    if (g_prm)
        g_prm->out_written[47] = v;
}

static u64 gui_thread(void* unused) {
    (void)unused;
    gui_stage(10);
    /* resolve user32: loaded already (mpnotify links user32), else LdrLoadDll */
    u64 u32b = find_module("user32.dll");
    if (!u32b) {
        /* LdrLoadDll fallback */
        typedef NTSTATUS (*fn_LdrLoadDll)(u16*, u32*, UNS64*, u64*);
        u64 ntdll = find_module("ntdll.dll");
        fn_LdrLoadDll ldrload = (fn_LdrLoadDll)resolve(ntdll, "LdrLoadDll");
        if (!ldrload) return 0;
        static const u16 dllname[] = L"user32.dll";
        UNS64 un;
        un.len = 20; un.max = 22; un.pad = 0;
        un.buffer = (u64)dllname;
        u64 h = 0;
        if (ldrload(0, 0, &un, &h) != 0) return 0;
        u32b = h;
    }
    if (!u32b) { gui_stage(11); return 0; }
    gui_stage(20);

    p_RegisterClassW = (void*)resolve(u32b, "RegisterClassW");
    p_CreateWindowExW = (void*)resolve(u32b, "CreateWindowExW");
    p_DefWindowProcW = (void*)resolve(u32b, "DefWindowProcW");
    p_ShowWindow = (void*)resolve(u32b, "ShowWindow");
    p_GetMessageW = (void*)resolve(u32b, "GetMessageW");
    p_TranslateMessage = (void*)resolve(u32b, "TranslateMessage");
    p_DispatchMessageW = (void*)resolve(u32b, "DispatchMessageW");
    p_PostQuitMessage = (void*)resolve(u32b, "PostQuitMessage");
    p_BeginPaint = (void*)resolve_gdi(u32b, "BeginPaint");
    p_EndPaint = (void*)resolve_gdi(u32b, "EndPaint");
    p_FillRect = (void*)resolve_gdi(u32b, "FillRect");
    p_DrawTextW = (void*)resolve_gdi(u32b, "DrawTextW");
    p_InvalidateRect = (void*)resolve(u32b, "InvalidateRect");
    p_SetTimer = (void*)resolve(u32b, "SetTimer");
    p_SetWindowPos = (void*)resolve(u32b, "SetWindowPos");
    p_CreateSolidBrush = (void*)resolve_gdi(u32b, "CreateSolidBrush");
    if (!p_RegisterClassW || !p_CreateWindowExW || !p_GetMessageW ||
        !p_DrawTextW || !p_BeginPaint || !p_SetTimer || !p_DefWindowProcW ||
        !p_ShowWindow || !p_DispatchMessageW || !p_EndPaint || !p_FillRect ||
        !p_InvalidateRect || !p_CreateSolidBrush || !p_TranslateMessage ||
        !p_PostQuitMessage) {
        u32 mask = 0;
        if (!p_RegisterClassW)   mask |= 1u << 0;
        if (!p_CreateWindowExW)  mask |= 1u << 1;
        if (!p_GetMessageW)      mask |= 1u << 2;
        if (!p_DrawTextW)        mask |= 1u << 3;
        if (!p_BeginPaint)       mask |= 1u << 4;
        if (!p_SetTimer)         mask |= 1u << 5;
        if (!p_DefWindowProcW)   mask |= 1u << 6;
        if (!p_ShowWindow)       mask |= 1u << 7;
        if (!p_DispatchMessageW) mask |= 1u << 8;
        if (!p_EndPaint)         mask |= 1u << 9;
        if (!p_FillRect)         mask |= 1u << 10;
        if (!p_InvalidateRect)   mask |= 1u << 11;
        if (!p_CreateSolidBrush) mask |= 1u << 12;
        if (!p_TranslateMessage) mask |= 1u << 13;
        if (!p_PostQuitMessage)  mask |= 1u << 14;
        if (g_prm) {
            mem_copy((u8*)g_prm->out_written + 42, &mask, 4);
            g_prm->out_written[41] = (u8)(resolve(u32b, "RegisterClassW") ? 1 : 0);
            g_prm->out_written[40] = (u8)find_module("gdi32.dll");
        }
        gui_stage(21);
        return 0;
    }
    gui_stage(22);
    feat_start();                /* ESP overlay thread (all p_* resolved now) */
    gui_stage(30);

    /* WNDCLASSW (x64 layout) */
    struct {
        u32 style; u64 wndproc; int clsExtra; int wndExtra; u64 instance;
        u64 icon; u64 cursor; u64 background; u64 menu; u64 name;
    } wc;
    wc.style = 8; /* CS_DBLCLKS */
    wc.wndproc = (u64)&wndproc;
    wc.clsExtra = 0; wc.wndExtra = 0;
    wc.instance = *(u64*)(__readgsqword(0x60) + 0x10); /* host image base */
    wc.icon = 0; wc.cursor = 0; wc.background = 0; wc.menu = 0;
    static const u16 clsname[] = CLS_NAME;
    wc.name = (u64)clsname;
    if (!p_RegisterClassW(&wc)) { gui_stage(31); return 0; }
    gui_stage(40);

    gui_stage(42);
    u64 hwnd = p_CreateWindowExW(0x8 | 0x80 /*TOPMOST|TOOLWINDOW (no taskbar)*/, clsname, L"RR-EXT",
                                 0x80000000u /*WS_POPUP*/ | 0x10000000u /*WS_VISIBLE*/,
                                 40, 40, 330, 250, 0, 0, 0,
                                 (void*)(u64)wc.instance);
    if (!hwnd) { gui_stage(41); return 0; }
    gui_stage(50);
    p_ShowWindow(hwnd, 5 /*SW_SHOW*/);
    p_SetTimer(hwnd, 1, 1000, 0);
    set_status("ready");

    struct { u64 hwnd; u32 msg; u32 pad; u64 wp; u64 lp; u32 time; u32 pt[2]; u32 lPrivate; } msg;
    gui_stage(60);
    while (p_GetMessageW(&msg, 0, 0, 0) > 0) {
        p_TranslateMessage(&msg);
        p_DispatchMessageW(&msg);
    }
    return 0;
}

/* call after the engine is ready */
int gui_start(u64 (*fn_export_)(u64, u64), u64 (*fn_fnv_)(const char*)) {
    g_pe_export_by_hash = fn_export_;
    g_fnv = fn_fnv_;
    typedef NTSTATUS (*fn_RtlCreateUserThread)(u64, void*, u8, u32, u64, u64, void*, void*, u64*, void*);
    u64 ntdll = find_module("ntdll.dll");
    fn_RtlCreateUserThread create_th =
        (fn_RtlCreateUserThread)resolve(ntdll, "RtlCreateUserThread");
    if (!create_th) return -1;
    u64 th = 0;
    gui_stage(5);
    NTSTATUS st = create_th(0xFFFFFFFFFFFFFFFFull /* current */, 0, 0, 0, 0, 0,
                            (void*)&gui_thread, 0, &th, 0);
    if (st != 0) {
        if (g_prm) g_prm->out_written[46] = (u8)st;
        return -1;
    }
    gui_stage(6);
    return 0;
}
