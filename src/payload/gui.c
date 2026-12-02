/*
 * gui.c — BlueLock SDL2 overlay & menu engine (part 1: renderer & widgets).
 *
 * Uses SDL_RenderGeometry + Poppins Medium / Font Awesome 6 atlas from
 * generated_font_c.h. Color-key safe (0x00101010 avoided on all non-clear
 * pixels). Includes overlay_tabs.c for the 6 tabs matching ROBRUN internal.
 */
#include <stdint.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif
#include "../../src/common/engine_core.h"
#include "../../src/common/params.h"
#include "../../third_party/SDL2-2.30.10/include/SDL.h"
#include "../../third_party/SDL2-2.30.10/include/SDL_syswm.h"
#include "overlay_ui.h"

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
extern int g_esp_on, g_loot_on;
extern volatile robrun_params* g_prm;
extern void payload_target_watch(u32 now_ms);

void feat_tick(void);
void feat_refresh_camera(void);
void f_draw_overlay(int width, int height);

rr_ui_state g_ui;

typedef struct {
    LE64 a, b, c;
    u64  DllBase;
    u64  EntryPoint;
    u32  SizeOfImage;
    u32  pad0;
    u16  FullLen; u16 FullMax; u32 pad1; u64 FullBuffer;
    u16  BaseLen; u16 BaseMax;  u32 pad2; u64 BaseBuffer;
} LDR_ENTRY_MIN_G;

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
                char want = (k < nlen) ? lowername[k] : 0;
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
    if (!base || !g_pe_export_by_hash || !g_fnv) return 0;
    return g_pe_export_by_hash(base, g_fnv(name));
}

static char g_status[160] = "init";
static u8   g_live[64];
static u32  g_live_crc;
static int  g_live_ok;

static void set_status(const char* s) {
    u32 i = 0;
    while (s[i] && i < 159) { g_status[i] = s[i]; i++; }
    g_status[i] = 0;
}

static SDL_Renderer* g_renderer;
static SDL_Texture*  g_font_tex;
static SDL_Window*   g_sdl_window;
static int           g_screen_x = 0;
static int           g_screen_y = 0;
static int           g_screen_w = 1920;
static int           g_screen_h = 1080;

#define RR_HOTKEY_INSERT  0x5252
#define RR_HOTKEY_MENU    0x5253
#define RR_HOTKEY_ESP     0x5254
#define RR_HOTKEY_FREECAM 0x5255

static u64 g_overlay_hwnd;
static u32 g_last_toggle_ms;
static long long (*g_get_exstyle)(u64, int);
static long long (*g_set_exstyle)(u64, int, long long);
static int (*g_set_window_pos)(u64, long long, int, int, int, int, u32);
static int (*g_set_window_display_affinity)(u64, u32);
static int (*g_register_hotkey)(u64, int, u32, u32);
static int (*g_unregister_hotkey)(u64, int);
static short (*g_get_async_key_state)(int);
static u64 (*g_find_window_a)(const char*, const char*);
static int (*g_get_window_rect)(u64, int*);
static int (*g_get_client_rect)(u64, int*);
static int (*g_client_to_screen)(u64, int*);
static int (*g_is_iconic)(u64);
static int g_streamer_applied = 0;
static int g_overlay_window_hidden = 0;

/* Find the primary monitor (whose virtual desktop origin is 0,0) and return
   its bounds so multi-monitor systems with portrait side monitors (e.g.
   DISPLAY1/2 at negative coords and DISPLAY3 primary at 0,0) always spawn
   on the primary monitor by default. */
static void overlay_pick_primary_bounds(int* out_x, int* out_y, int* out_w, int* out_h) {
    int num = SDL_GetNumVideoDisplays();
    SDL_Rect best = { 0, 0, 1920, 1080 };
    int have_best = 0;
    for (int i = 0; i < num; i++) {
        SDL_Rect b = { 0, 0, 0, 0 };
        if (SDL_GetDisplayBounds(i, &b) == 0 && b.w >= 640 && b.h >= 480) {
            if (b.x == 0 && b.y == 0) {
                best = b;
                have_best = 1;
                break;
            }
            if (!have_best) {
                best = b;
                have_best = 1;
            }
        }
    }
    if (!have_best) {
        SDL_DisplayMode dm;
        if (SDL_GetDesktopDisplayMode(0, &dm) == 0 && dm.w >= 640 && dm.h >= 480) {
            best.w = dm.w;
            best.h = dm.h;
        }
    }
    *out_x = best.x;
    *out_y = best.y;
    *out_w = best.w;
    *out_h = best.h;
}

/* Query the live ROB RUN game window (UnityWndClass) client area in virtual
   screen coordinates and resize/reposition our overlay if the game moved to
   another monitor or changed resolution. */
static void overlay_sync_target_bounds(void) {
    int want_x = g_screen_x, want_y = g_screen_y;
    int want_w = g_screen_w, want_h = g_screen_h;
    int got_game_rect = 0;

    if (g_find_window_a) {
        u64 game_hwnd = g_find_window_a("UnityWndClass", "ROB RUN");
        if (!game_hwnd) game_hwnd = g_find_window_a("UnityWndClass", 0);
        if (game_hwnd && (!g_is_iconic || !g_is_iconic(game_hwnd))) {
            int crect[4] = { 0, 0, 0, 0 };
            int pt[2] = { 0, 0 };
            if (g_get_client_rect && g_client_to_screen &&
                g_get_client_rect(game_hwnd, crect) &&
                g_client_to_screen(game_hwnd, pt)) {
                int cw = crect[2] - crect[0];
                int ch = crect[3] - crect[1];
                if (cw >= 640 && ch >= 480) {
                    want_x = pt[0];
                    want_y = pt[1];
                    want_w = cw;
                    want_h = ch;
                    got_game_rect = 1;
                }
            }
            if (!got_game_rect && g_get_window_rect) {
                int wrect[4] = { 0, 0, 0, 0 };
                if (g_get_window_rect(game_hwnd, wrect)) {
                    int ww = wrect[2] - wrect[0];
                    int wh = wrect[3] - wrect[1];
                    if (ww >= 640 && wh >= 480) {
                        want_x = wrect[0];
                        want_y = wrect[1];
                        want_w = ww;
                        want_h = wh;
                        got_game_rect = 1;
                    }
                }
            }
        }
    }

    if (!got_game_rect) {
        overlay_pick_primary_bounds(&want_x, &want_y, &want_w, &want_h);
    }

    if (want_x != g_screen_x || want_y != g_screen_y ||
        want_w != g_screen_w || want_h != g_screen_h) {
        int size_changed = (want_w != g_screen_w || want_h != g_screen_h);
        g_screen_x = want_x;
        g_screen_y = want_y;
        g_screen_w = want_w;
        g_screen_h = want_h;
        if (g_sdl_window) {
            if (size_changed)
                SDL_SetWindowSize(g_sdl_window, g_screen_w, g_screen_h);
            SDL_SetWindowPosition(g_sdl_window, g_screen_x, g_screen_y);
        }
    }
}

static void overlay_force_topmost(void) {
    if (!g_overlay_hwnd || !g_set_window_pos || !g_tgt_cr3) return;
    overlay_sync_target_bounds();
    /* HWND_TOPMOST = -1, SWP_NOACTIVATE|SWP_SHOWWINDOW = 0x0050 */
    g_set_window_pos(g_overlay_hwnd, -1ll, g_screen_x, g_screen_y,
                     g_screen_w, g_screen_h, 0x0050u);
    g_overlay_window_hidden = 0;
}

static void overlay_hide_window(void) {
    if (!g_overlay_hwnd || !g_set_window_pos) return;
    if (g_get_exstyle && g_set_exstyle) {
        long long style = g_get_exstyle(g_overlay_hwnd, -20);
        g_set_exstyle(g_overlay_hwnd, -20, style | 0x20ull); /* WS_EX_TRANSPARENT */
    }
    /* SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE|SWP_HIDEWINDOW = 0x0097 */
    g_set_window_pos(g_overlay_hwnd, 0ll, 0, 0, 0, 0, 0x0097u);
    g_overlay_window_hidden = 1;
}

static void overlay_set_menu_visible(int visible) {
    g_ui.menu_open = visible ? 1 : 0;
    if (!g_overlay_hwnd || !g_get_exstyle || !g_set_exstyle) return;
    long long style = g_get_exstyle(g_overlay_hwnd, -20);
    if (visible)
        style &= ~0x20ull; /* interactive */
    else
        style |= 0x20ull;  /* WS_EX_TRANSPARENT click-through */
    g_set_exstyle(g_overlay_hwnd, -20, style);
    overlay_force_topmost();
}

static void overlay_toggle_menu_debounced(void) {
    u32 now = SDL_GetTicks();
    if (now - g_last_toggle_ms < 220u) return;
    g_last_toggle_ms = now;
    overlay_set_menu_visible(!g_ui.menu_open);
}

static void overlay_sync_streamer_mode(void) {
    if (!g_overlay_hwnd || !g_set_window_display_affinity) return;
    if (g_ui.streamer_mode != g_streamer_applied) {
        /* WDA_EXCLUDEFROMCAPTURE = 0x11, WDA_NONE = 0x00 */
        g_set_window_display_affinity(g_overlay_hwnd, g_ui.streamer_mode ? 0x11u : 0x00u);
        g_streamer_applied = g_ui.streamer_mode;
    }
}

static void overlay_rebind_hotkeys(void) {
    if (!g_overlay_hwnd || !g_register_hotkey || !g_unregister_hotkey) return;
    g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_INSERT);
    g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_MENU);
    g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_ESP);
    g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_FREECAM);

    g_register_hotkey(g_overlay_hwnd, RR_HOTKEY_INSERT, 0x4000, 0x2D); /* VK_INSERT */
    if (g_ui.toggle_menu_key > 0 && g_ui.toggle_menu_key != 0x2D)
        g_register_hotkey(g_overlay_hwnd, RR_HOTKEY_MENU, 0x4000, (u32)g_ui.toggle_menu_key);
    if (g_ui.toggle_esp_key > 0)
        g_register_hotkey(g_overlay_hwnd, RR_HOTKEY_ESP, 0x4000, (u32)g_ui.toggle_esp_key);
    if (g_ui.freecam_key > 0)
        g_register_hotkey(g_overlay_hwnd, RR_HOTKEY_FREECAM, 0x4000, (u32)g_ui.freecam_key);
}

static void overlay_message_hook(void* userdata, void* hwnd, unsigned int message,
                                 u64 wparam, long long lparam) {
    (void)userdata; (void)hwnd; (void)lparam;
    if (message == 0x0312) {
        if (!g_tgt_cr3) return;
        if (wparam == RR_HOTKEY_INSERT || wparam == RR_HOTKEY_MENU) {
            overlay_toggle_menu_debounced();
        } else if (wparam == RR_HOTKEY_ESP) {
            g_ui.esp_enabled = !g_ui.esp_enabled;
            g_esp_on = g_ui.esp_enabled;
            rr_ui_toast_push(&g_ui, g_ui.esp_enabled ? RR_TOAST_SUCCESS : RR_TOAST_INFO,
                             g_ui.esp_enabled ? "ESP Enabled" : "ESP Disabled");
        } else if (wparam == RR_HOTKEY_FREECAM) {
            g_ui.freecam_enabled = !g_ui.freecam_enabled;
            rr_ui_toast_push(&g_ui, g_ui.freecam_enabled ? RR_TOAST_SUCCESS : RR_TOAST_INFO,
                             g_ui.freecam_enabled ? "Freecam Enabled (WASD/Space/Ctrl)" : "Freecam Disabled");
        }
    }
}

static int overlay_window_setup(SDL_Window* window) {
    SDL_SysWMinfo wm;
    SDL_VERSION(&wm.version);
    if (!SDL_GetWindowWMInfo(window, &wm) || wm.subsystem != SDL_SYSWM_WINDOWS)
        return 0;
    typedef long long (*fn_GetWindowLongPtrW)(u64, int);
    typedef long long (*fn_SetWindowLongPtrW)(u64, int, long long);
    typedef int (*fn_SetLayeredWindowAttributes)(u64, u32, u8, u32);
    typedef int (*fn_RegisterHotKey)(u64, int, u32, u32);
    typedef int (*fn_UnregisterHotKey)(u64, int);
    typedef int (*fn_SetWindowDisplayAffinity)(u64, u32);
    typedef int (*fn_SetWindowPos)(u64, long long, int, int, int, int, u32);
    typedef short (*fn_GetAsyncKeyState)(int);
    typedef u64 (*fn_FindWindowA)(const char*, const char*);
    typedef int (*fn_GetWindowRect)(u64, int*);
    typedef int (*fn_GetClientRect)(u64, int*);
    typedef int (*fn_ClientToScreen)(u64, int*);
    typedef int (*fn_IsIconic)(u64);

    u64 user32 = find_module("user32.dll");
    g_get_exstyle = (fn_GetWindowLongPtrW)resolve(user32, "GetWindowLongPtrW");
    g_set_exstyle = (fn_SetWindowLongPtrW)resolve(user32, "SetWindowLongPtrW");
    fn_SetLayeredWindowAttributes set_layered = (fn_SetLayeredWindowAttributes)
        resolve(user32, "SetLayeredWindowAttributes");
    g_set_window_pos = (fn_SetWindowPos)resolve(user32, "SetWindowPos");
    g_register_hotkey = (fn_RegisterHotKey)resolve(user32, "RegisterHotKey");
    g_unregister_hotkey = (fn_UnregisterHotKey)resolve(user32, "UnregisterHotKey");
    g_set_window_display_affinity = (fn_SetWindowDisplayAffinity)
        resolve(user32, "SetWindowDisplayAffinity");
    g_get_async_key_state = (fn_GetAsyncKeyState)resolve(user32, "GetAsyncKeyState");
    g_find_window_a = (fn_FindWindowA)resolve(user32, "FindWindowA");
    g_get_window_rect = (fn_GetWindowRect)resolve(user32, "GetWindowRect");
    g_get_client_rect = (fn_GetClientRect)resolve(user32, "GetClientRect");
    g_client_to_screen = (fn_ClientToScreen)resolve(user32, "ClientToScreen");
    g_is_iconic = (fn_IsIconic)resolve(user32, "IsIconic");

    g_overlay_hwnd = (u64)wm.info.win.window;
    if (!g_get_exstyle || !g_set_exstyle || !set_layered)
        return 0;
    long long style = g_get_exstyle(g_overlay_hwnd, -20);
    /* WS_EX_LAYERED (0x80000) | WS_EX_TOPMOST (0x08) | WS_EX_TOOLWINDOW (0x80) */
    g_set_exstyle(g_overlay_hwnd, -20, style | 0x00080088ull);
    if (!set_layered(g_overlay_hwnd, 0x00101010u, 0, 1))
        return 0;
    overlay_force_topmost();
    overlay_rebind_hotkeys();
    SDL_SetWindowsMessageHook(overlay_message_hook, 0);
    return 1;
}

/* ============================================================================
 * BlueLock Theme Colors (exact match with CustomMenu::Colors)
 * ============================================================================ */
static const rr_color C_PRIMARY       = { 0.05f, 0.65f, 0.91f, 1.0f };
static const rr_color C_PRIMARY_DARK  = { 0.04f, 0.47f, 0.68f, 1.0f };
static const rr_color C_PRIMARY_GLOW  = { 0.13f, 0.83f, 0.93f, 1.0f };
static const rr_color C_SECONDARY     = { 0.94f, 0.27f, 0.27f, 1.0f };
static const rr_color C_SUCCESS       = { 0.06f, 0.73f, 0.51f, 1.0f };
static const rr_color C_WARNING       = { 0.96f, 0.62f, 0.04f, 1.0f };
static const rr_color C_BG            = { 0.04f, 0.055f, 0.10f, 0.98f };
static const rr_color C_SURFACE       = { 0.07f, 0.09f, 0.15f, 1.0f };
static const rr_color C_SURFACE_HOVER = { 0.12f, 0.16f, 0.22f, 1.0f };
static const rr_color C_SURFACE_ACT   = { 0.17f, 0.22f, 0.31f, 1.0f };
static const rr_color C_SIDEBAR       = { 0.05f, 0.065f, 0.11f, 1.0f };
static const rr_color C_SIDEBAR_HOVER = { 0.08f, 0.11f, 0.18f, 1.0f };
static const rr_color C_TEXT          = { 0.97f, 0.98f, 0.99f, 1.0f };
static const rr_color C_TEXT_SEC      = { 0.58f, 0.64f, 0.72f, 1.0f };
static const rr_color C_TEXT_DIS      = { 0.28f, 0.33f, 0.42f, 1.0f };
static const rr_color C_BORDER        = { 0.12f, 0.16f, 0.22f, 1.0f };
static const rr_color C_BORDER_HOVER  = { 0.20f, 0.25f, 0.33f, 1.0f };

static rr_color col_alpha(rr_color c, float a) {
    rr_color out = { c.r, c.g, c.b, a };
    return out;
}

static SDL_Color to_sdl_col(float r, float g, float b, float a) {
    int ir = (int)(rr_clampf(r, 0.0f, 1.0f) * 255.0f + 0.5f);
    int ig = (int)(rr_clampf(g, 0.0f, 1.0f) * 255.0f + 0.5f);
    int ib = (int)(rr_clampf(b, 0.0f, 1.0f) * 255.0f + 0.5f);
    int ia = (int)(rr_clampf(a, 0.0f, 1.0f) * 255.0f + 0.5f);
    /* Avoid color-key (16, 16, 16) punching holes in dark UI surfaces */
    if (ir >= 14 && ir <= 18 && ig >= 14 && ig <= 18 && ib >= 14 && ib <= 18) {
        ib = 22;
    }
    SDL_Color sc = { (u8)ir, (u8)ig, (u8)ib, (u8)ia };
    return sc;
}

/* ============================================================================
 * Clip & Renderer Primitives (SDL_RenderGeometry + Poppins Font Atlas)
 * ============================================================================ */
static int   g_clip_on = 0;
static float g_clip_l = 0, g_clip_t = 0, g_clip_r = 99999, g_clip_b = 99999;

static void rdr_set_clip(float x, float y, float w, float h) {
    g_clip_on = 1;
    g_clip_l = x;
    g_clip_t = y;
    g_clip_r = x + w;
    g_clip_b = y + h;
    SDL_Rect rc = { (int)x, (int)y, (int)(w > 0 ? w : 0), (int)(h > 0 ? h : 0) };
    SDL_RenderSetClipRect(g_renderer, &rc);
}

static void rdr_clear_clip(void) {
    g_clip_on = 0;
    g_clip_l = 0; g_clip_t = 0; g_clip_r = 99999; g_clip_b = 99999;
    SDL_RenderSetClipRect(g_renderer, 0);
}

static int rdr_init_font_texture(void) {
    static u32 pixels[RR_FONT_ATLAS_WIDTH * RR_FONT_ATLAS_HEIGHT];
    for (int i = 0; i < RR_FONT_ATLAS_WIDTH * RR_FONT_ATLAS_HEIGHT; i++) {
        u32 a = rr_font_sharpen_alpha(g_rr_font_atlas[i]);
        pixels[i] = a ? ((a << 24) | 0x00FFFFFFu) : 0u; /* ARGB8888 white with sharpened alpha */
    }
    g_font_tex = SDL_CreateTexture(g_renderer, SDL_PIXELFORMAT_ARGB8888,
                                   SDL_TEXTUREACCESS_STATIC,
                                   RR_FONT_ATLAS_WIDTH, RR_FONT_ATLAS_HEIGHT);
    if (!g_font_tex) return 0;
    SDL_UpdateTexture(g_font_tex, 0, pixels, RR_FONT_ATLAS_WIDTH * 4);
    SDL_SetTextureBlendMode(g_font_tex, SDL_BLENDMODE_BLEND);
    SDL_SetTextureScaleMode(g_font_tex, SDL_ScaleModeLinear);
    return 1;
}

static void rdr_rect(float x, float y, float w, float h, rr_color c) {
    if (w <= 0.0f || h <= 0.0f || c.a <= 0.001f) return;
    SDL_Color sc = to_sdl_col(c.r, c.g, c.b, c.a);
    SDL_SetRenderDrawBlendMode(g_renderer, sc.a < 255 ? SDL_BLENDMODE_BLEND : SDL_BLENDMODE_NONE);
    SDL_SetRenderDrawColor(g_renderer, sc.r, sc.g, sc.b, sc.a);
    SDL_Rect r = { (int)(x + 0.5f), (int)(y + 0.5f), (int)(w + 0.5f), (int)(h + 0.5f) };
    SDL_RenderFillRect(g_renderer, &r);
}

static void rdr_gradient_rect(float x, float y, float w, float h,
                              rr_color c1, rr_color c2, int vertical) {
    if (w <= 0.0f || h <= 0.0f) return;
    SDL_Color sc1 = to_sdl_col(c1.r, c1.g, c1.b, c1.a);
    SDL_Color sc2 = to_sdl_col(c2.r, c2.g, c2.b, c2.a);
    SDL_Vertex v[4];
    v[0].position.x = x;     v[0].position.y = y;
    v[1].position.x = x + w; v[1].position.y = y;
    v[2].position.x = x + w; v[2].position.y = y + h;
    v[3].position.x = x;     v[3].position.y = y + h;
    for (int i = 0; i < 4; i++) { v[i].tex_coord.x = 0.0f; v[i].tex_coord.y = 0.0f; }
    if (vertical) {
        v[0].color = sc1; v[1].color = sc1;
        v[2].color = sc2; v[3].color = sc2;
    } else {
        v[0].color = sc1; v[3].color = sc1;
        v[1].color = sc2; v[2].color = sc2;
    }
    static const int idx[6] = { 0, 1, 2, 0, 2, 3 };
    SDL_RenderGeometry(g_renderer, 0, v, 4, idx, 6);
}

static void rdr_rect_outline(float x, float y, float w, float h, float thick, rr_color c) {
    if (w <= 0.0f || h <= 0.0f || c.a <= 0.001f) return;
    float t = thick < 1.0f ? 1.0f : thick;
    rdr_rect(x, y, w, t, c);
    rdr_rect(x, y + h - t, w, t, c);
    rdr_rect(x, y + t, t, h - t * 2.0f, c);
    rdr_rect(x + w - t, y + t, t, h - t * 2.0f, c);
}

static void rdr_quad(float x1, float y1, float x2, float y2,
                     float x3, float y3, float x4, float y4, rr_color c) {
    if (c.a <= 0.001f) return;
    SDL_Color sc = to_sdl_col(c.r, c.g, c.b, c.a);
    SDL_Vertex v[4];
    v[0].position.x = x1; v[0].position.y = y1; v[0].color = sc; v[0].tex_coord.x = 0; v[0].tex_coord.y = 0;
    v[1].position.x = x2; v[1].position.y = y2; v[1].color = sc; v[1].tex_coord.x = 0; v[1].tex_coord.y = 0;
    v[2].position.x = x3; v[2].position.y = y3; v[2].color = sc; v[2].tex_coord.x = 0; v[2].tex_coord.y = 0;
    v[3].position.x = x4; v[3].position.y = y4; v[3].color = sc; v[3].tex_coord.x = 0; v[3].tex_coord.y = 0;
    static const int idx[6] = { 0, 1, 2, 0, 2, 3 };
    SDL_RenderGeometry(g_renderer, 0, v, 4, idx, 6);
}

static void rdr_triangle(float x1, float y1, float x2, float y2, float x3, float y3, rr_color c) {
    if (c.a <= 0.001f) return;
    SDL_Color sc = to_sdl_col(c.r, c.g, c.b, c.a);
    SDL_Vertex v[3];
    v[0].position.x = x1; v[0].position.y = y1; v[0].color = sc; v[0].tex_coord.x = 0; v[0].tex_coord.y = 0;
    v[1].position.x = x2; v[1].position.y = y2; v[1].color = sc; v[1].tex_coord.x = 0; v[1].tex_coord.y = 0;
    v[2].position.x = x3; v[2].position.y = y3; v[2].color = sc; v[2].tex_coord.x = 0; v[2].tex_coord.y = 0;
    SDL_RenderGeometry(g_renderer, 0, v, 3, 0, 0);
}

static void rdr_line(float x1, float y1, float x2, float y2, float thick, rr_color c) {
    if (c.a <= 0.001f) return;
    float dx = x2 - x1;
    float dy = y2 - y1;
    float len = rr_sqrtf(dx * dx + dy * dy);
    if (len < 0.001f) return;
    float nx = (-dy / len) * (thick * 0.5f);
    float ny = ( dx / len) * (thick * 0.5f);
    SDL_Color sc = to_sdl_col(c.r, c.g, c.b, c.a);
    SDL_Vertex v[4];
    v[0].position.x = x1 + nx; v[0].position.y = y1 + ny; v[0].color = sc; v[0].tex_coord.x = 0; v[0].tex_coord.y = 0;
    v[1].position.x = x1 - nx; v[1].position.y = y1 - ny; v[1].color = sc; v[1].tex_coord.x = 0; v[1].tex_coord.y = 0;
    v[2].position.x = x2 - nx; v[2].position.y = y2 - ny; v[2].color = sc; v[2].tex_coord.x = 0; v[2].tex_coord.y = 0;
    v[3].position.x = x2 + nx; v[3].position.y = y2 + ny; v[3].color = sc; v[3].tex_coord.x = 0; v[3].tex_coord.y = 0;
    static const int idx[6] = { 0, 1, 2, 0, 2, 3 };
    SDL_RenderGeometry(g_renderer, 0, v, 4, idx, 6);
}

static void rdr_glow_line(float x1, float y1, float x2, float y2, float thick, rr_color c, float glow) {
    if (glow > 0.05f) {
        rdr_line(x1, y1, x2, y2, thick + 3.6f, col_alpha(c, c.a * 0.16f * glow));
        rdr_line(x1, y1, x2, y2, thick + 1.8f, col_alpha(c, c.a * 0.32f * glow));
    }
    rdr_line(x1, y1, x2, y2, thick, c);
}

static void rdr_circle(float cx, float cy, float radius, rr_color c, int segments) {
    if (radius <= 0.2f || c.a <= 0.001f) return;
    if (segments < 6) segments = 6;
    if (segments > 48) segments = 48;
    SDL_Color sc = to_sdl_col(c.r, c.g, c.b, c.a);
    SDL_Vertex v[50];
    int idx[48 * 3];
    v[0].position.x = cx; v[0].position.y = cy; v[0].color = sc; v[0].tex_coord.x = 0; v[0].tex_coord.y = 0;
    const float step = 6.2831853f / (float)segments;
    for (int i = 0; i <= segments; i++) {
        float a = (float)i * step;
        v[i + 1].position.x = cx + rr_cosf(a) * radius;
        v[i + 1].position.y = cy + rr_sinf(a) * radius;
        v[i + 1].color = sc;
        v[i + 1].tex_coord.x = 0;
        v[i + 1].tex_coord.y = 0;
    }
    for (int i = 0; i < segments; i++) {
        idx[i * 3 + 0] = 0;
        idx[i * 3 + 1] = i + 1;
        idx[i * 3 + 2] = i + 2;
    }
    SDL_RenderGeometry(g_renderer, 0, v, segments + 2, idx, segments * 3);
}

static void rdr_circle_outline(float cx, float cy, float radius, int segments, float thick, rr_color c) {
    if (radius <= 0.5f || c.a <= 0.001f) return;
    if (segments < 8) segments = 8;
    const float step = 6.2831853f / (float)segments;
    const float in_r  = radius - thick * 0.5f;
    const float out_r = radius + thick * 0.5f;
    float p_cos = 1.0f, p_sin = 0.0f;
    for (int i = 1; i <= segments; i++) {
        float c_cos = 1.0f, c_sin = 0.0f;
        if (i < segments) {
            float a = (float)i * step;
            c_cos = rr_cosf(a);
            c_sin = rr_sinf(a);
        }
        rdr_quad(cx + p_cos * out_r, cy + p_sin * out_r,
                 cx + c_cos * out_r, cy + c_sin * out_r,
                 cx + c_cos * in_r,  cy + c_sin * in_r,
                 cx + p_cos * in_r,  cy + p_sin * in_r, c);
        p_cos = c_cos;
        p_sin = c_sin;
    }
}

static void rdr_icon(float x, float y, int index, float size, rr_color c) {
    if (!g_font_tex || index < 0 || index >= RR_FONT_NUM_ICONS || c.a <= 0.001f) return;
    const rr_icon_glyph* ic = &g_rr_font_icons[index];
    float w = size * ic->aspect;
    float h = size;
    SDL_Color sc = to_sdl_col(c.r, c.g, c.b, c.a);
    SDL_SetTextureColorMod(g_font_tex, sc.r, sc.g, sc.b);
    SDL_SetTextureAlphaMod(g_font_tex, sc.a);
    SDL_Rect src;
    src.x = (int)(ic->u0 * (float)RR_FONT_ATLAS_WIDTH + 0.5f);
    src.y = (int)(ic->v0 * (float)RR_FONT_ATLAS_HEIGHT + 0.5f);
    src.w = (int)((ic->u1 - ic->u0) * (float)RR_FONT_ATLAS_WIDTH + 0.5f);
    src.h = (int)((ic->v1 - ic->v0) * (float)RR_FONT_ATLAS_HEIGHT + 0.5f);
    SDL_Rect dst;
    dst.x = (int)(x + 0.5f);
    dst.y = (int)(y + 0.5f);
    dst.w = (int)(w + 0.5f);
    dst.h = (int)(h + 0.5f);
    if (src.w > 0 && src.h > 0 && dst.w > 0 && dst.h > 0)
        SDL_RenderCopy(g_renderer, g_font_tex, &src, &dst);
}

static void rdr_text_pass(float x, float y, const char* text, SDL_Color sc, float scale) {
    if (!g_font_tex || !text || !*text) return;
    SDL_SetTextureColorMod(g_font_tex, sc.r, sc.g, sc.b);
    SDL_SetTextureAlphaMod(g_font_tex, sc.a);
    float cur_x = (float)(int)(x + 0.5f);
    int dst_y = (int)(y + 0.5f);
    int dst_h = (int)(RR_FONT_HEIGHT * scale + 0.5f);
    if (dst_h < 1) dst_h = 1;

    while (*text) {
        unsigned char ch = (unsigned char)*text++;
        if (ch < RR_FONT_FIRST_CHAR || ch >= RR_FONT_LAST_CHAR) {
            if (ch == ' ') cur_x += g_rr_font_glyphs[0].width * scale;
            continue;
        }
        const rr_font_glyph* gl = &g_rr_font_glyphs[ch - RR_FONT_FIRST_CHAR];
        float char_w = gl->width * scale;
        int x0 = (int)(cur_x + 0.5f);
        int x1 = (int)(cur_x + char_w + 0.5f);
        int dst_w = x1 - x0;
        if (dst_w < 1) dst_w = 1;

        SDL_Rect src;
        src.x = (int)(gl->u0 * (float)RR_FONT_ATLAS_WIDTH + 0.5f);
        src.y = (int)(gl->v0 * (float)RR_FONT_ATLAS_HEIGHT + 0.5f);
        src.w = (int)((gl->u1 - gl->u0) * (float)RR_FONT_ATLAS_WIDTH + 0.5f);
        src.h = (int)((gl->v1 - gl->v0) * (float)RR_FONT_ATLAS_HEIGHT + 0.5f);

        SDL_Rect dst = { x0, dst_y, dst_w, dst_h };
        if (src.w > 0 && src.h > 0)
            SDL_RenderCopy(g_renderer, g_font_tex, &src, &dst);
        cur_x += char_w;
    }
}

static void rdr_text(float x, float y, const char* text, rr_color c, float scale, int outline) {
    if (!text || !*text || c.a <= 0.001f) return;
    if (outline && (c.r + c.g + c.b) > 0.15f) {
        SDL_Color halo = { 3, 5, 10, (u8)(rr_clampf(c.a * 0.42f, 0.0f, 1.0f) * 255.0f) };
        SDL_Color sh   = { 3, 5, 10, (u8)(rr_clampf(c.a * 0.84f, 0.0f, 1.0f) * 255.0f) };
        rdr_text_pass(x - 1.0f, y,        text, halo, scale);
        rdr_text_pass(x + 1.0f, y,        text, halo, scale);
        rdr_text_pass(x,        y - 1.0f, text, halo, scale);
        rdr_text_pass(x,        y + 1.0f, text, halo, scale);
        rdr_text_pass(x + 1.0f, y + 1.0f, text, sh,   scale);
    }
    SDL_Color fg = to_sdl_col(c.r, c.g, c.b, c.a);
    rdr_text_pass(x, y, text, fg, scale);
}

/* Legacy compatibility entry points for features.c */
void menu_fill_rect(int x, int y, int w, int h, u32 color) {
    rr_color c = {
        (float)(color & 0xFF) / 255.0f,
        (float)((color >> 8) & 0xFF) / 255.0f,
        (float)((color >> 16) & 0xFF) / 255.0f,
        1.0f
    };
    rdr_rect((float)x, (float)y, (float)w, (float)h, c);
}

void menu_draw_text(int x, int y, const char* text, u32 color) {
    rr_color c = {
        (float)(color & 0xFF) / 255.0f,
        (float)((color >> 8) & 0xFF) / 255.0f,
        (float)((color >> 16) & 0xFF) / 255.0f,
        1.0f
    };
    rdr_text((float)x, (float)y, text, c, 0.85f, 1);
}

/* ============================================================================
 * BlueLock Immediate-Mode Menu Engine (C port of CustomMenu::Menu)
 * ============================================================================ */
#define UI_TITLE_H       46.0f
#define UI_SIDEBAR_W     172.0f
#define UI_TAB_H         42.0f
#define UI_WIDGET_H      32.0f
#define UI_WIDGET_GAP    7.0f
#define UI_SECTION_GAP   14.0f
#define UI_PADDING       16.0f
#define UI_ACCENT_W      3.0f
#define UI_TOGGLE_W      44.0f
#define UI_TOGGLE_H      22.0f
#define UI_SLIDER_H      5.0f
#define UI_KNOB_R        7.0f

typedef struct {
    float mx, my;
    int   mdown, mclicked, mreleased;
    float scroll;
    int   hit_clip_on;
    float hit_l, hit_t, hit_r, hit_b;

    int   dragging;
    float drag_ox, drag_oy;

    float content_x, content_y, content_w, content_h;
    float cursor_y;
    float clip_top, clip_bottom;

    int   row_cols, cur_col;
    float row_start_y, row_max_h, col_w;

    float sec_start_y;
    int   tab_count;
    float tab_y;

    u32   hot_id;
    u32   active_id;
    u32   focus_text_id;
    u8    key_latched[256];

    /* Deferred Combo / MultiCombo popup */
    u32          open_combo_id;
    float        combo_x, combo_y, combo_w;
    const char** combo_items;
    int          combo_count;
    int*         combo_val;
    u32*         combo_mask;
    const rr_color* combo_colors;
    int          combo_scroll;
    int          combo_changed;
    int          combo_click_saved;

    /* Deferred ColorPalette popup */
    u32          open_pal_id;
    float        pal_x, pal_y, pal_btn_w;
    float*       pal_val;
    int          pal_click_saved;
    int          pal_seen;

    /* Tooltip */
    char         tooltip[256];
    rr_color     tooltip_col;
    float        tooltip_x, tooltip_y;

    /* Child list saved state */
    int          child_active;
    float        child_x, child_y, child_w, child_h;
    float*       child_scroll;
    float        saved_cx, saved_cy, saved_cw, saved_ch, saved_cury;
    float        saved_ct, saved_cb;
    int          saved_cols, saved_cur_col;
    float        saved_rsy, saved_rmh, saved_colw;
} ui_ctx_t;

static ui_ctx_t g_m;

static u32 ui_hash(const char* s) {
    u32 h = 5381u;
    if (!s) return h;
    while (*s) { h = ((h << 5) + h) + (u8)(*s++); }
    return h;
}

static int ui_in_rect(float x, float y, float w, float h) {
    if (g_m.hit_clip_on &&
        !(g_m.mx >= g_m.hit_l && g_m.mx < g_m.hit_r &&
          g_m.my >= g_m.hit_t && g_m.my < g_m.hit_b))
        return 0;
    return g_m.mx >= x && g_m.mx < x + w && g_m.my >= y && g_m.my < y + h;
}

static int ui_vis(float y, float h) {
    return (y + h > g_m.clip_top && y < g_m.clip_bottom);
}

static float ui_cw(void) {
    return (g_m.row_cols > 1) ? g_m.col_w : g_m.content_w;
}

static float ui_th(float scale) {
    return RR_FONT_HEIGHT * scale * g_ui.text_scale;
}

static float ui_tw(const char* s, float scale) {
    return rr_ui_measure_text(s, scale * g_ui.text_scale);
}

static void ui_text(float x, float y, const char* s, rr_color c, float scale, int allow_outline) {
    rdr_text(x, y, s, c, scale * g_ui.text_scale, g_ui.text_outline && allow_outline);
}

static void ui_advance(float h) {
    g_m.cursor_y += h + UI_WIDGET_GAP;
}

static void ui_set_tooltip(const char* s, rr_color c) {
    if (!s || !s[0]) return;
    rr_strcopy(g_m.tooltip, sizeof(g_m.tooltip), s);
    g_m.tooltip_col = c;
    g_m.tooltip_x = g_m.mx;
    g_m.tooltip_y = g_m.my;
}

static float ui_eff_h(void) {
    float t = rr_clampf(g_ui.collapse_t, 0.0f, 1.0f);
    float eased = t * t * (3.0f - 2.0f * t);
    float body = g_ui.window_h - UI_TITLE_H;
    if (body < 0.0f) body = 0.0f;
    return UI_TITLE_H + body * (1.0f - eased);
}

static void ui_strip_hash(const char* src, char* out, int cap) {
    int i = 0;
    if (src) {
        while (src[i] && i < cap - 1) {
            if (src[i] == '#' && src[i + 1] == '#') break;
            out[i] = src[i];
            i++;
        }
    }
    out[i] = 0;
}

static void ui_format_float(char* buf, int cap, float val, const char* fmt) {
    int dec = 1;
    if (fmt && fmt[0] == '%' && fmt[1] == '.' && fmt[2] >= '0' && fmt[2] <= '4' && fmt[3] == 'f')
        dec = fmt[2] - '0';
    float scale = 1.0f;
    for (int d = 0; d < dec; d++) scale *= 10.0f;
    float r = (val >= 0.0f) ? ((float)(int)(val * scale + 0.5f) / scale)
                            : ((float)(int)(val * scale - 0.5f) / scale);
    int pos = 0;
    if (r < 0.0f) { if (pos < cap - 1) buf[pos++] = '-'; r = -r; }
    int ip = (int)r;
    char tmp[16]; int tl = 0;
    if (ip == 0) tmp[tl++] = '0';
    else { while (ip > 0 && tl < 15) { tmp[tl++] = (char)('0' + (ip % 10)); ip /= 10; } }
    for (int i = tl - 1; i >= 0 && pos < cap - 1; i--) buf[pos++] = tmp[i];
    if (dec > 0 && pos < cap - 1) {
        buf[pos++] = '.';
        float frac = r - (float)(int)r;
        for (int d = 0; d < dec && pos < cap - 1; d++) {
            frac *= 10.0f;
            int dg = (int)frac;
            buf[pos++] = (char)('0' + (dg % 10));
            frac -= (float)dg;
        }
    }
    if (fmt && fmt[0] == '%' && fmt[1] == '.' && fmt[2] >= '0' && fmt[2] <= '4' && fmt[3] == 'f') {
        const char* suf = fmt + 4;
        while (*suf && pos < cap - 1) {
            if (suf[0] == '%' && suf[1] == '%') { buf[pos++] = '%'; suf += 2; }
            else buf[pos++] = *suf++;
        }
    }
    buf[pos] = 0;
}

static void ui_begin_frame(float mx, float my, int mdown, float scroll, float dt) {
    g_m.mx = mx;
    g_m.my = my;
    g_m.mclicked  = (mdown && !g_m.mdown) ? 1 : 0;
    g_m.mreleased = (!mdown && g_m.mdown) ? 1 : 0;
    g_m.mdown     = mdown;
    g_m.scroll    = scroll;
    g_m.hit_clip_on = 0;
    g_m.hot_id = 0;
    g_m.tooltip[0] = 0;

    /* Collapse smooth transition */
    float target = g_ui.collapsed ? 1.0f : 0.0f;
    if (g_ui.collapse_t < target) {
        g_ui.collapse_t += dt / 0.15f;
        if (g_ui.collapse_t > target) g_ui.collapse_t = target;
    } else if (g_ui.collapse_t > target) {
        g_ui.collapse_t -= dt / 0.15f;
        if (g_ui.collapse_t < target) g_ui.collapse_t = target;
    }

    /* Route mouse wheel to content area when no popup is open */
    if (scroll != 0.0f && g_ui.menu_open && !g_ui.collapsed && g_m.open_combo_id == 0) {
        if (mx > g_ui.window_x + UI_SIDEBAR_W && mx < g_ui.window_x + g_ui.window_w &&
            my > g_ui.window_y + UI_TITLE_H && my < g_ui.window_y + ui_eff_h()) {
            g_ui.scroll_y -= scroll * 36.0f;
            if (g_ui.scroll_y < 0.0f) g_ui.scroll_y = 0.0f;
        }
    }

    g_m.combo_click_saved = 0;
    if (g_m.open_combo_id != 0 && g_m.mclicked) {
        g_m.combo_click_saved = 1;
        g_m.mclicked = 0;
    }
    g_m.pal_click_saved = 0;
    g_m.pal_seen = 0;
    if (g_m.open_pal_id != 0 && g_m.mclicked) {
        g_m.pal_click_saved = 1;
        g_m.mclicked = 0;
    }
}

static int ui_begin_window(const char* title) {
    if (!g_ui.menu_open) return 0;
    float wx = g_ui.window_x, wy = g_ui.window_y, ww = g_ui.window_w;
    float eff_h = ui_eff_h();
    if (eff_h < UI_TITLE_H) eff_h = UI_TITLE_H;

    float close_sz = 22.0f;
    float close_x = wx + ww - close_sz - 10.0f;
    float close_y = wy + (UI_TITLE_H - close_sz) * 0.5f + 1.0f;
    float coll_x  = close_x - close_sz - 6.0f;
    float coll_y  = close_y;

    int close_hov = ui_in_rect(close_x, close_y, close_sz, close_sz);
    int coll_hov  = ui_in_rect(coll_x, coll_y, close_sz, close_sz);

    if (ui_in_rect(wx, wy, ww, UI_TITLE_H) && !close_hov && !coll_hov && g_m.mclicked) {
        g_m.dragging = 1;
        g_m.drag_ox = g_m.mx - wx;
        g_m.drag_oy = g_m.my - wy;
    }
    if (g_m.dragging) {
        if (g_m.mdown) {
            g_ui.window_x = g_m.mx - g_m.drag_ox;
            g_ui.window_y = g_m.my - g_m.drag_oy;
            if (g_ui.window_x < -ww + 100.0f) g_ui.window_x = -ww + 100.0f;
            if (g_ui.window_y < 0.0f) g_ui.window_y = 0.0f;
            if (g_ui.window_x > (float)g_screen_w - 100.0f) g_ui.window_x = (float)g_screen_w - 100.0f;
            if (g_ui.window_y > (float)g_screen_h - UI_TITLE_H) g_ui.window_y = (float)g_screen_h - UI_TITLE_H;
            wx = g_ui.window_x; wy = g_ui.window_y;
        } else {
            g_m.dragging = 0;
        }
    }

    close_x = wx + ww - close_sz - 10.0f;
    close_y = wy + (UI_TITLE_H - close_sz) * 0.5f + 1.0f;
    coll_x  = close_x - close_sz - 6.0f;
    coll_y  = close_y;
    close_hov = ui_in_rect(close_x, close_y, close_sz, close_sz);
    coll_hov  = ui_in_rect(coll_x, coll_y, close_sz, close_sz);

    /* Outer shadow & electric blue glow frame */
    rr_color sh_out = { 0.0f, 0.0f, 0.0f, 0.45f };
    rr_color gl_out = { 0.05f, 0.65f, 0.91f, 0.28f };
    rdr_rect_outline(wx - 3.0f, wy - 3.0f, ww + 6.0f, eff_h + 6.0f, 2.0f, sh_out);
    rdr_rect_outline(wx - 1.0f, wy - 1.0f, ww + 2.0f, eff_h + 2.0f, 1.0f, gl_out);

    /* Deep Obsidian -> Navy Gradient Background */
    rr_color bg_top = { 0.045f, 0.062f, 0.110f, 0.97f };
    rr_color bg_bot = { 0.030f, 0.042f, 0.078f, 0.98f };
    rdr_gradient_rect(wx, wy, ww, eff_h, bg_top, bg_bot, 1);

    /* Sidebar Background */
    rr_color sb_top = { 0.055f, 0.075f, 0.130f, 0.99f };
    rr_color sb_bot = { 0.035f, 0.048f, 0.088f, 0.99f };
    rdr_gradient_rect(wx, wy, UI_SIDEBAR_W, eff_h, sb_top, sb_bot, 1);

    /* Title Bar */
    rr_color tb_top = { 0.065f, 0.090f, 0.155f, 1.0f };
    rr_color tb_bot = { 0.045f, 0.062f, 0.110f, 1.0f };
    rdr_gradient_rect(wx, wy, ww, UI_TITLE_H, tb_top, tb_bot, 1);

    /* Top gradient accent line (Electric Blue -> Cyan Glow) */
    rdr_gradient_rect(wx, wy, ww, 3.0f, C_PRIMARY, C_PRIMARY_GLOW, 0);

    /* Brand Logo & Active Section Title */
    ui_text(wx + 16.0f, wy + 14.0f, "ROB RUN", C_PRIMARY_GLOW, 1.22f, 1);
    ui_text(wx + UI_SIDEBAR_W + UI_PADDING, wy + UI_TITLE_H * 0.5f - 8.0f,
            (title && title[0]) ? title : "Control Panel", C_TEXT, 1.08f, 1);

    /* Keybind hint pill */
    const char* kh = g_ui.keybind_hint[0] ? g_ui.keybind_hint : "F5 / INS";
    float hw = ui_tw(kh, 0.75f) + 12.0f;
    float hx = coll_x - hw - 10.0f;
    float hy = wy + (UI_TITLE_H - 18.0f) * 0.5f + 1.0f;
    rdr_rect(hx, hy, hw, 18.0f, C_SURFACE);
    rdr_rect_outline(hx, hy, hw, 18.0f, 1.0f, C_BORDER);
    ui_text(hx + 6.0f, hy + (18.0f - ui_th(0.75f)) * 0.5f, kh, C_TEXT_SEC, 0.75f, 0);

    /* Collapse Button */
    if (coll_hov) rdr_rect(coll_x, coll_y, close_sz, close_sz, C_SURFACE_HOVER);
    int chev = rr_ui_find_icon(g_ui.collapsed ? "chevron-right" : "chevron-down");
    if (chev >= 0) {
        float isz = 10.0f;
        float iw = isz * rr_ui_icon_aspect(chev);
        rdr_icon(coll_x + (close_sz - iw) * 0.5f, coll_y + (close_sz - isz) * 0.5f,
                 chev, isz, coll_hov ? C_PRIMARY_GLOW : C_TEXT_SEC);
    }
    if (coll_hov && g_m.mclicked) {
        g_ui.collapsed = !g_ui.collapsed;
        g_m.open_combo_id = 0;
        g_m.open_pal_id = 0;
        g_m.active_id = 0;
    }

    /* Close Button */
    if (close_hov) rdr_rect(close_x, close_y, close_sz, close_sz, C_SECONDARY);
    int xic = rr_ui_find_icon("xmark");
    if (xic >= 0) {
        float isz = 14.0f;
        float iw = isz * rr_ui_icon_aspect(xic);
        rdr_icon(close_x + (close_sz - iw) * 0.5f, close_y + (close_sz - isz) * 0.5f,
                 xic, isz, close_hov ? C_TEXT : C_TEXT_SEC);
    }
    if (close_hov && g_m.mclicked) {
        overlay_set_menu_visible(0);
        return 0;
    }

    /* Separators & Sidebar Footer */
    rdr_rect(wx, wy + UI_TITLE_H, ww, 1.0f, C_BORDER);
    if (eff_h > UI_TITLE_H)
        rdr_rect(wx + UI_SIDEBAR_W, wy + UI_TITLE_H, 1.0f, eff_h - UI_TITLE_H, C_BORDER);

    if (eff_h > UI_TITLE_H + 38.0f) {
        float fy = wy + eff_h - 32.0f;
        rdr_rect(wx, fy, UI_SIDEBAR_W, 1.0f, C_BORDER);
        rdr_circle(wx + 18.0f, fy + 16.0f, 4.0f, g_ui.footer_active ? C_SUCCESS : C_WARNING, 12);
        ui_text(wx + 28.0f, fy + (32.0f - ui_th(0.80f)) * 0.5f,
                g_ui.footer_text[0] ? g_ui.footer_text : "READY  |  v2.0", C_TEXT_SEC, 0.80f, 0);
    }

    rdr_rect_outline(wx, wy, ww, eff_h, 1.0f, C_BORDER_HOVER);

    if (g_ui.collapsed && g_ui.collapse_t >= 1.0f)
        return 0;

    g_m.content_x = wx + UI_SIDEBAR_W + 1.0f + UI_PADDING;
    g_m.content_y = wy + UI_TITLE_H + 1.0f + UI_PADDING;
    g_m.content_w = ww - UI_SIDEBAR_W - 1.0f - UI_PADDING * 2.0f;
    g_m.content_h = g_ui.window_h - UI_TITLE_H - 1.0f - UI_PADDING * 2.0f;
    g_m.clip_top = g_m.content_y;
    g_m.clip_bottom = g_m.content_y + g_m.content_h;

    g_m.hit_clip_on = 1;
    g_m.hit_l = wx;
    g_m.hit_t = wy + UI_TITLE_H;
    g_m.hit_r = wx + ww - 14.0f;
    g_m.hit_b = wy + eff_h;

    g_m.cursor_y = g_m.content_y - g_ui.scroll_y;
    g_m.row_cols = 1;
    g_m.cur_col  = 0;
    return 1;
}

static void ui_end_window(void) {
    float total_h = g_m.cursor_y - (g_m.content_y - g_ui.scroll_y);
    float max_scroll = total_h - g_m.content_h;
    if (max_scroll < 0.0f) max_scroll = 0.0f;
    if (g_ui.scroll_y > max_scroll) g_ui.scroll_y = max_scroll;
    if (g_ui.scroll_y < 0.0f) g_ui.scroll_y = 0.0f;

    if (max_scroll > 0.0f) {
        u32 sbid = ui_hash("##win_scroll");
        float bw = 6.0f;
        float bx = g_ui.window_x + g_ui.window_w - bw - 4.0f;
        float ah = g_m.content_h;
        float bh = (g_m.content_h / total_h) * ah;
        if (bh < 24.0f) bh = 24.0f;
        if (bh > ah) bh = ah;

        int hov = (g_m.mx >= bx - 4.0f && g_m.mx <= bx + bw + 4.0f &&
                   g_m.my >= g_m.clip_top && g_m.my <= g_m.clip_top + ah);
        if (hov && g_m.mclicked) g_m.active_id = sbid;
        if (g_m.active_id == sbid) {
            if (g_m.mdown) {
                float denom = ah - bh;
                if (denom > 1.0f) {
                    float t = rr_clampf((g_m.my - g_m.clip_top - bh * 0.5f) / denom, 0.0f, 1.0f);
                    g_ui.scroll_y = t * max_scroll;
                }
            } else {
                g_m.active_id = 0;
            }
        }
        float by = g_m.clip_top + (g_ui.scroll_y / max_scroll) * (ah - bh);
        rr_color trk = { 0.03f, 0.045f, 0.08f, 0.65f };
        rdr_rect(bx, g_m.clip_top, bw, ah, trk);
        rdr_rect(bx, by, bw, bh, (hov || g_m.active_id == sbid) ? C_PRIMARY_GLOW : C_PRIMARY);
    }

    rdr_clear_clip();
    g_m.hit_clip_on = 0;
}

static void ui_begin_tabs(void) {
    g_m.tab_count = 0;
    g_m.tab_y = g_ui.window_y + UI_TITLE_H + 1.0f + 8.0f;
}

static int ui_tab(const char* label, int index, const char* icon_name) {
    float tx = g_ui.window_x;
    float ty = g_m.tab_y + (float)(g_m.tab_count++) * UI_TAB_H;
    int sel = (g_ui.selected_tab == index);
    int hov = ui_in_rect(tx, ty, UI_SIDEBAR_W, UI_TAB_H);

    if (sel) {
        rr_color c1 = { 0.05f, 0.65f, 0.91f, 0.24f };
        rr_color c2 = { 0.05f, 0.65f, 0.91f, 0.03f };
        rdr_gradient_rect(tx, ty, UI_SIDEBAR_W, UI_TAB_H, c1, c2, 0);
        rdr_gradient_rect(tx, ty + 3.0f, UI_ACCENT_W + 1.0f, UI_TAB_H - 6.0f, C_PRIMARY_GLOW, C_PRIMARY, 1);
    } else if (hov) {
        rdr_rect(tx, ty, UI_SIDEBAR_W, UI_TAB_H, C_SIDEBAR_HOVER);
    }

    rr_color tc = sel ? C_PRIMARY_GLOW : (hov ? C_TEXT : C_TEXT_SEC);
    float ic_left = tx + UI_ACCENT_W + 12.0f;
    float text_x  = ic_left;
    float text_y  = ty + (UI_TAB_H - ui_th(1.0f)) * 0.5f;

    int ic = rr_ui_find_icon(icon_name);
    if (ic >= 0) {
        float isz = 14.0f;
        float iw = isz * rr_ui_icon_aspect(ic);
        rdr_icon(ic_left, ty + (UI_TAB_H - isz) * 0.5f, ic, isz, tc);
        text_x = ic_left + iw + 8.0f;
    } else {
        text_x = tx + UI_ACCENT_W + 14.0f;
    }
    ui_text(text_x, text_y, label, tc, 1.0f, 0);

    if (hov && g_m.mclicked) {
        if (g_ui.selected_tab != index) {
            g_ui.scroll_y = 0.0f;
            g_m.open_combo_id = 0;
            g_m.open_pal_id = 0;
            g_m.active_id = 0;
        }
        g_ui.selected_tab = index;
        return 1;
    }
    return 0;
}

static void ui_end_tabs(void) {
    float eff_h = ui_eff_h();
    float cx = g_ui.window_x + UI_SIDEBAR_W + 1.0f;
    float cy = g_ui.window_y + UI_TITLE_H + 1.0f;
    float cw = g_ui.window_w - UI_SIDEBAR_W - 2.0f;
    float ch = eff_h - UI_TITLE_H - 2.0f;
    if (cw > 0.0f && ch > 0.0f)
        rdr_set_clip(cx, cy, cw, ch);
}

static int ui_begin_section(const char* title) {
    g_m.sec_start_y = g_m.cursor_y;
    float hh = 30.0f;
    if (ui_vis(g_m.cursor_y, hh + 6.0f)) {
        rr_color h1 = { 0.09f, 0.13f, 0.21f, 0.96f };
        rr_color h2 = { 0.06f, 0.085f, 0.145f, 0.96f };
        rdr_gradient_rect(g_m.content_x, g_m.cursor_y, g_m.content_w, hh, h1, h2, 0);
        rdr_gradient_rect(g_m.content_x, g_m.cursor_y, UI_ACCENT_W + 1.0f, hh, C_PRIMARY_GLOW, C_PRIMARY, 1);
        if (title && title[0]) {
            ui_text(g_m.content_x + UI_ACCENT_W + 11.0f,
                    g_m.cursor_y + (hh - ui_th(0.98f)) * 0.5f,
                    title, C_PRIMARY_GLOW, 0.98f, 0);
        }
        rdr_rect(g_m.content_x, g_m.cursor_y + hh, g_m.content_w, 1.0f, C_BORDER_HOVER);
    }
    g_m.cursor_y += hh + 10.0f;
    g_m.content_x += 14.0f;
    g_m.content_w -= 28.0f;
    return 1;
}

static void ui_end_section(void) {
    g_m.content_x -= 14.0f;
    g_m.content_w += 28.0f;
    float end_y = g_m.cursor_y + 6.0f;
    float sh = end_y - g_m.sec_start_y;
    if (sh > 4.0f && ui_vis(g_m.sec_start_y, sh))
        rdr_rect_outline(g_m.content_x, g_m.sec_start_y, g_m.content_w, sh, 1.0f, C_BORDER);
    g_m.cursor_y = end_y + UI_SECTION_GAP;
}

static void ui_begin_row(int cols) {
    if (cols < 1) cols = 1;
    g_m.row_cols = cols;
    g_m.cur_col = 0;
    g_m.row_start_y = g_m.cursor_y;
    g_m.row_max_h = 0.0f;
    g_m.col_w = (g_m.content_w - UI_PADDING * (float)(cols - 1)) / (float)cols;
}

static void ui_next_col(void) {
    g_m.cur_col++;
    if (g_m.cur_col < g_m.row_cols) {
        float used = g_m.cursor_y - g_m.row_start_y;
        if (used > g_m.row_max_h) g_m.row_max_h = used;
        g_m.cursor_y = g_m.row_start_y;
        g_m.content_x += g_m.col_w + UI_PADDING;
    }
}

static void ui_end_row(void) {
    int applied = (g_m.cur_col < g_m.row_cols) ? g_m.cur_col : (g_m.row_cols - 1);
    if (applied > 0)
        g_m.content_x -= (g_m.col_w + UI_PADDING) * (float)applied;
    float used = g_m.cursor_y - g_m.row_start_y;
    if (used > g_m.row_max_h) g_m.row_max_h = used;
    g_m.cursor_y = g_m.row_start_y + g_m.row_max_h;
    g_m.row_cols = 1;
    g_m.cur_col = 0;
    g_m.col_w = 0.0f;
}

static void ui_spacing(float px) { g_m.cursor_y += px; }

static void ui_separator(void) {
    g_m.cursor_y += 4.0f;
    if (ui_vis(g_m.cursor_y, 1.0f))
        rdr_rect(g_m.content_x, g_m.cursor_y, g_m.content_w, 1.0f, C_BORDER);
    g_m.cursor_y += 5.0f;
}

static void ui_label(const char* text, rr_color c) {
    float y = g_m.cursor_y;
    if (ui_vis(y, 18.0f))
        ui_text(g_m.content_x, y, text, c, 1.0f, 1);
    ui_advance(18.0f);
}

static void ui_label_value(const char* label, const char* value) {
    float y = g_m.cursor_y;
    if (ui_vis(y, 20.0f)) {
        ui_text(g_m.content_x, y, label, C_TEXT_SEC, 1.0f, 1);
        float lw = ui_tw(label, 1.0f);
        ui_text(g_m.content_x + lw + 10.0f, y, value, C_PRIMARY_GLOW, 1.0f, 1);
    }
    ui_advance(20.0f);
}

static int ui_toggle(const char* label, int* value, const char* tooltip, int risky) {
    if (!value) return 0;
    float y = g_m.cursor_y;
    float h = UI_WIDGET_H;
    if (!ui_vis(y, h)) { ui_advance(h); return 0; }

    u32 id = ui_hash(label);
    float cw = ui_cw();
    float tx = g_m.content_x + cw - UI_TOGGLE_W;
    int hov = ui_in_rect(g_m.content_x, y, cw, h);
    if (hov) g_m.hot_id = id;

    rr_color risk_col = { 1.0f, 0.24f, 0.24f, 1.0f };
    if (hov) {
        rdr_rect(g_m.content_x - 6.0f, y - 1.0f, cw + 12.0f, h + 2.0f,
                 risky ? col_alpha(risk_col, 0.16f) : C_SURFACE_HOVER);
    }

    char clean[128];
    ui_strip_hash(label, clean, sizeof(clean));
    float th = ui_th(1.0f);
    rr_color lc = risky ? risk_col : (*value ? (hov ? C_PRIMARY_GLOW : C_TEXT)
                                             : (hov ? C_TEXT : C_TEXT_SEC));
    if (risky) ui_text(g_m.content_x, y + (h - th) * 0.5f, "!", risk_col, 1.0f, 1);
    ui_text(g_m.content_x + (risky ? 12.0f : 0.0f), y + (h - th) * 0.5f, clean, lc, 1.0f, 1);

    /* Pill toggle track */
    float trk_y = y + (h - UI_TOGGLE_H) * 0.5f;
    float rad   = UI_TOGGLE_H * 0.5f;
    if (*value) {
        rdr_circle(tx + rad, trk_y + rad, rad, C_PRIMARY, 16);
        rdr_gradient_rect(tx + rad, trk_y, UI_TOGGLE_W - UI_TOGGLE_H, UI_TOGGLE_H, C_PRIMARY, C_PRIMARY_GLOW, 0);
        rdr_circle(tx + UI_TOGGLE_W - rad, trk_y + rad, rad, C_PRIMARY_GLOW, 16);
    } else {
        rr_color ring = hov ? C_PRIMARY : C_BORDER_HOVER;
        rdr_circle(tx + rad, trk_y + rad, rad, ring, 14);
        rdr_rect(tx + rad, trk_y, UI_TOGGLE_W - UI_TOGGLE_H, UI_TOGGLE_H, ring);
        rdr_circle(tx + UI_TOGGLE_W - rad, trk_y + rad, rad, ring, 14);

        rdr_circle(tx + rad, trk_y + rad, rad - 1.0f, C_SURFACE, 14);
        rdr_rect(tx + rad, trk_y + 1.0f, UI_TOGGLE_W - UI_TOGGLE_H, UI_TOGGLE_H - 2.0f, C_SURFACE);
        rdr_circle(tx + UI_TOGGLE_W - rad, trk_y + rad, rad - 1.0f, C_SURFACE, 14);
    }

    float krad = rad - 3.0f;
    float kcx  = *value ? (tx + UI_TOGGLE_W - rad) : (tx + rad);
    float kcy  = trk_y + rad;
    if (*value) {
        rr_color halo = { 1.0f, 1.0f, 1.0f, 0.25f };
        rdr_circle(kcx, kcy, krad + 2.0f, halo, 14);
        rdr_circle(kcx, kcy, krad, C_TEXT, 14);
    } else {
        rdr_circle(kcx, kcy, krad, hov ? C_TEXT : C_TEXT_SEC, 14);
    }

    int changed = 0;
    if (hov && g_m.mclicked) {
        *value = !*value;
        changed = 1;
    }
    if (hov && tooltip) ui_set_tooltip(tooltip, risky ? risk_col : C_TEXT);

    ui_advance(h);
    return changed;
}

static int ui_slider_float(const char* label, float* value, float min_v, float max_v,
                           const char* fmt, const char* tooltip) {
    if (!value) return 0;
    float y = g_m.cursor_y;
    float h = UI_WIDGET_H + 10.0f;
    if (!ui_vis(y, h)) { ui_advance(h); return 0; }

    u32 id = ui_hash(label);
    float cw = ui_cw();
    float sw = cw - 60.0f;
    float sx = g_m.content_x;
    float sy = y + 20.0f;

    int hov = ui_in_rect(sx, sy - 5.0f, sw, UI_SLIDER_H + 14.0f);
    if (hov) g_m.hot_id = id;

    char vstr[32];
    ui_format_float(vstr, sizeof(vstr), *value, fmt ? fmt : "%.1f");
    float vw = ui_tw(vstr, 0.90f);
    float bw = vw + 10.0f;
    float bx = g_m.content_x + cw - bw;

    char clean[128];
    ui_strip_hash(label, clean, sizeof(clean));
    ui_text(g_m.content_x, y, clean, C_TEXT_SEC, 1.0f, 1);

    rdr_rect(bx, y - 1.0f, bw, 18.0f, C_SURFACE);
    rdr_rect_outline(bx, y - 1.0f, bw, 18.0f, 1.0f, (hov || g_m.active_id == id) ? C_PRIMARY : C_BORDER);
    ui_text(bx + 5.0f, y + (18.0f - ui_th(0.90f)) * 0.5f - 1.0f, vstr, C_PRIMARY_GLOW, 0.90f, 0);

    rdr_rect(sx, sy, sw, UI_SLIDER_H, C_SURFACE);
    rdr_rect_outline(sx, sy, sw, UI_SLIDER_H, 1.0f, C_BORDER);

    float t = rr_clampf((*value - min_v) / (max_v - min_v), 0.0f, 1.0f);
    float fw = t * sw;
    if (fw > 0.5f)
        rdr_gradient_rect(sx, sy, fw, UI_SLIDER_H, C_PRIMARY, C_PRIMARY_GLOW, 0);

    float kcx = sx + fw;
    float kcy = sy + UI_SLIDER_H * 0.5f;
    if (hov || g_m.active_id == id) {
        rr_color halo = { 0.13f, 0.83f, 0.93f, 0.25f };
        rdr_circle(kcx, kcy, UI_KNOB_R + 3.5f, halo, 14);
    }
    rdr_circle(kcx, kcy, UI_KNOB_R, (hov || g_m.active_id == id) ? C_PRIMARY_GLOW : C_TEXT, 14);

    int changed = 0;
    if (g_m.active_id == id || (hov && g_m.mclicked)) {
        g_m.active_id = id;
        if (g_m.mdown) {
            float nt = rr_clampf((g_m.mx - sx) / sw, 0.0f, 1.0f);
            float nv = min_v + nt * (max_v - min_v);
            if (fmt && fmt[0] == '%' && fmt[1] == '.' && fmt[2] == '0' && fmt[3] == 'f')
                nv = (float)(int)(nv + (nv >= 0.0f ? 0.5f : -0.5f));
            if (nv != *value) { *value = nv; changed = 1; }
        } else {
            g_m.active_id = 0;
        }
    }
    if (hov && tooltip) ui_set_tooltip(tooltip, C_TEXT);

    ui_advance(h);
    return changed;
}

static int ui_slider_int(const char* label, int* value, int min_v, int max_v, const char* tooltip) {
    float fv = (float)(*value);
    int ch = ui_slider_float(label, &fv, (float)min_v, (float)max_v, "%.0f", tooltip);
    *value = (int)fv;
    return ch;
}

static int ui_button_colored(const char* label, rr_color col, float width, float height) {
    float y = g_m.cursor_y;
    float h = height > 0.0f ? height : 30.0f;
    if (!ui_vis(y, h)) { ui_advance(h); return 0; }

    u32 id = ui_hash(label);
    float w = width > 0.0f ? width : ui_cw();
    float x = g_m.content_x;
    int hov = ui_in_rect(x, y, w, h);
    if (hov) g_m.hot_id = id;

    rr_color top = col;
    rr_color bot = { col.r * 0.72f, col.g * 0.72f, col.b * 0.72f, col.a };
    if (g_m.mdown && hov) {
        top = col_alpha(col, 0.65f);
        bot = col_alpha(bot, 0.65f);
    } else if (hov) {
        top = col_alpha(C_PRIMARY_GLOW, 0.92f);
        bot = col_alpha(col, 0.92f);
    }
    rdr_gradient_rect(x, y, w, h, top, bot, 1);
    rdr_rect_outline(x, y, w, h, 1.0f, hov ? C_PRIMARY_GLOW : col_alpha(col, 0.55f));

    char clean[128];
    ui_strip_hash(label, clean, sizeof(clean));
    float tw = ui_tw(clean, 1.0f);
    float th = ui_th(1.0f);
    ui_text(x + (w - tw) * 0.5f, y + (h - th) * 0.5f, clean, C_TEXT, 1.0f, 0);

    ui_advance(h);
    return (hov && g_m.mclicked) ? 1 : 0;
}

static int ui_button(const char* label) {
    return ui_button_colored(label, C_PRIMARY, -1.0f, 30.0f);
}

static void ui_button_disabled(const char* label, const char* tooltip) {
    float y = g_m.cursor_y;
    float h = 30.0f;
    if (!ui_vis(y, h)) { ui_advance(h); return; }
    float w = ui_cw();
    float x = g_m.content_x;
    int hov = ui_in_rect(x, y, w, h);
    rdr_rect(x, y, w, h, C_SURFACE);
    rdr_rect_outline(x, y, w, h, 1.0f, C_BORDER);
    float tw = ui_tw(label, 1.0f);
    float th = ui_th(1.0f);
    ui_text(x + (w - tw) * 0.5f, y + (h - th) * 0.5f, label, C_TEXT_DIS, 1.0f, 0);
    if (hov && tooltip) ui_set_tooltip(tooltip, C_TEXT);
    ui_advance(h);
}

static int ui_segmented_internal(const char* id, int* sel_idx,
                                 const char* const* labels, int count, int is_subtab) {
    if (!sel_idx || !labels || count < 1) return 0;
    if (*sel_idx < 0 || *sel_idx >= count) *sel_idx = 0;

    float y = g_m.cursor_y;
    float h = UI_WIDGET_H;
    float w = ui_cw();
    float x = g_m.content_x;
    if (!ui_vis(y, h)) { ui_advance(h); return 0; }

    u32 wid = ui_hash(id);
    float seg_w = w / (float)count;
    int changed = 0;
    for (int i = 0; i < count; i++) {
        float sx = x + seg_w * (float)i;
        int hov = ui_in_rect(sx, y, seg_w, h);
        int sel = (*sel_idx == i);
        if (hov) g_m.hot_id = wid;
        if (sel) {
            rdr_gradient_rect(sx, y, seg_w, h, C_PRIMARY, C_PRIMARY_DARK, 1);
            rdr_rect(sx, y, seg_w, 2.0f, C_PRIMARY_GLOW);
        } else {
            rdr_rect(sx, y, seg_w, h, hov ? C_SURFACE_HOVER : C_SURFACE);
        }
        rdr_rect_outline(sx, y, seg_w, h, 1.0f, sel ? C_PRIMARY_GLOW : C_BORDER);
        float tw = ui_tw(labels[i], 1.0f);
        float th = ui_th(1.0f);
        ui_text(sx + (seg_w - tw) * 0.5f, y + (h - th) * 0.5f, labels[i],
                (sel || hov) ? C_TEXT : C_TEXT_SEC, 1.0f, 0);
        if (hov && g_m.mclicked && *sel_idx != i) {
            *sel_idx = i;
            changed = 1;
        }
    }
    if (changed && is_subtab) {
        g_ui.scroll_y = 0.0f;
        g_m.open_combo_id = 0;
        g_m.open_pal_id = 0;
        g_m.active_id = 0;
    }
    ui_advance(h);
    if (is_subtab) ui_spacing(4.0f);
    return changed;
}

static int ui_subtabs(const char* id, int* sel_idx, const char* const* labels, int count) {
    return ui_segmented_internal(id, sel_idx, labels, count, 1);
}

static int ui_segmented(const char* id, int* sel_idx, const char* const* labels, int count) {
    return ui_segmented_internal(id, sel_idx, labels, count, 0);
}

static int ui_combo_internal(const char* label, int* cur_idx, const char** items,
                             int count, u32* multi_mask, const rr_color* item_cols,
                             const char* tooltip) {
    if (!label || !items || count <= 0) return 0;
    u32 id = ui_hash(label);
    int changed = 0;
    if (g_m.combo_changed &&
        ((cur_idx && g_m.combo_val == cur_idx) ||
         (multi_mask && g_m.combo_mask == multi_mask))) {
        changed = 1;
        g_m.combo_changed = 0;
    }

    float y = g_m.cursor_y;
    float h = UI_WIDGET_H;
    if (!ui_vis(y, h)) { ui_advance(h); return changed; }

    float cw = ui_cw();
    float box_w = (g_m.row_cols > 1 && cw * 0.54f < 210.0f) ? (cw * 0.54f) : 210.0f;
    float box_x = g_m.content_x + cw - box_w;
    int hov = ui_in_rect(box_x, y, box_w, h);
    if (hov) g_m.hot_id = id;

    char clean[128];
    ui_strip_hash(label, clean, sizeof(clean));
    float th = ui_th(1.0f);
    ui_text(g_m.content_x, y + (h - th) * 0.5f, clean, C_TEXT_SEC, 1.0f, 1);

    int is_open = (g_m.open_combo_id == id);
    if (is_open) {
        g_m.combo_items = items;
        g_m.combo_count = count;
        g_m.combo_val   = cur_idx;
        g_m.combo_mask  = multi_mask;
        g_m.combo_colors = item_cols;
    }
    rdr_rect(box_x, y, box_w, h, (hov || is_open) ? C_SURFACE_HOVER : C_SURFACE);
    rdr_rect_outline(box_x, y, box_w, h, 1.0f, (hov || is_open) ? C_PRIMARY : C_BORDER);

    char sel_buf[48];
    const char* cur_text = "Select...";
    if (multi_mask) {
        int sc = 0;
        for (int i = 0; i < count; i++) if ((*multi_mask & (1u << i)) != 0) sc++;
        /* format "X / Y selected" */
        int p = 0;
        if (sc >= 10) sel_buf[p++] = (char)('0' + (sc / 10));
        sel_buf[p++] = (char)('0' + (sc % 10));
        const char* mid = " / ";
        while (*mid) sel_buf[p++] = *mid++;
        if (count >= 10) sel_buf[p++] = (char)('0' + (count / 10));
        sel_buf[p++] = (char)('0' + (count % 10));
        const char* suf = " selected";
        while (*suf) sel_buf[p++] = *suf++;
        sel_buf[p] = 0;
        cur_text = sel_buf;
    } else if (cur_idx && *cur_idx >= 0 && *cur_idx < count) {
        cur_text = items[*cur_idx];
    }
    ui_text(box_x + 10.0f, y + (h - th) * 0.5f, cur_text, C_TEXT, 1.0f, 0);

    float ax = box_x + box_w - 20.0f;
    float ay = y + h * 0.5f;
    rr_color acol = (hov || is_open) ? C_PRIMARY : C_TEXT_SEC;
    if (is_open)
        rdr_triangle(ax, ay + 3.0f, ax + 10.0f, ay + 3.0f, ax + 5.0f, ay - 3.0f, acol);
    else
        rdr_triangle(ax, ay - 3.0f, ax + 10.0f, ay - 3.0f, ax + 5.0f, ay + 3.0f, acol);

    if (hov && g_m.mclicked) {
        if (is_open) {
            g_m.open_combo_id = 0;
        } else {
            g_m.open_combo_id = id;
            g_m.combo_x = box_x;
            g_m.combo_y = y + h;
            g_m.combo_w = box_w;
            g_m.combo_items = items;
            g_m.combo_count = count;
            g_m.combo_val   = cur_idx;
            g_m.combo_mask  = multi_mask;
            g_m.combo_colors = item_cols;
            g_m.combo_scroll = 0;
            g_m.combo_changed = 0;
            g_m.open_pal_id = 0;
        }
    }
    if (tooltip && ui_in_rect(g_m.content_x, y, cw, h))
        ui_set_tooltip(tooltip, C_TEXT);

    ui_advance(h);
    return changed;
}

static int ui_combo(const char* label, int* cur_idx, const char** items, int count, const char* tooltip) {
    return ui_combo_internal(label, cur_idx, items, count, 0, 0, tooltip);
}

static int ui_multicombo(const char* label, const char** items, int count,
                         u32* mask, const rr_color* cols, const char* tooltip) {
    return ui_combo_internal(label, 0, items, count, mask, cols, tooltip);
}

static int ui_color_palette(const char* label, float* color3) {
    if (!label || !color3) return 0;
    u32 id = ui_hash(label);
    float y = g_m.cursor_y;
    float h = UI_WIDGET_H;
    if (!ui_vis(y, h)) { ui_advance(h); return 0; }
    g_m.pal_seen = 1;

    float cw = ui_cw();
    float bw = (g_m.row_cols > 1 && cw * 0.35f < 76.0f) ? (cw * 0.35f) : 76.0f;
    float bx = g_m.content_x + cw - bw;
    int hov = ui_in_rect(bx, y, bw, h);
    int is_open = (g_m.open_pal_id == id);
    if (hov) g_m.hot_id = id;
    if (is_open) g_m.pal_val = color3;

    ui_text(g_m.content_x, y + (h - ui_th(1.0f)) * 0.5f, label, C_TEXT_SEC, 1.0f, 1);
    rdr_rect(bx, y, bw, h, (hov || is_open) ? C_SURFACE_HOVER : C_SURFACE);
    rr_color cur = { color3[0], color3[1], color3[2], 1.0f };
    rdr_rect(bx + 4.0f, y + 4.0f, bw - 8.0f, h - 8.0f, cur);
    rdr_rect_outline(bx, y, bw, h, 1.0f, (hov || is_open) ? C_PRIMARY : C_BORDER);

    if (hov && g_m.mclicked) {
        if (is_open) {
            g_m.open_pal_id = 0;
        } else {
            g_m.open_pal_id = id;
            g_m.pal_x = bx + bw - 146.0f;
            g_m.pal_y = y + h;
            g_m.pal_btn_w = bw;
            g_m.pal_val = color3;
            g_m.open_combo_id = 0;
        }
    }
    ui_advance(h);
    return 0;
}

/* Skin Changer Pill Bar & Card Grid + Aimbot Bezier Canvas */
static int ui_skin_pill_bar(const char* id, int* sel_val,
                            const char* const* labels, const int* vals,
                            const int* dots, int count) {
    (void)id;
    float avail_w = ui_cw();
    float pill_h = 28.0f, gap_x = 6.0f, gap_y = 6.0f;
    float cur_x = g_m.content_x;
    float cur_y = g_m.cursor_y;
    int changed = 0;

    for (int i = 0; i < count; i++) {
        const char* lbl = labels[i] ? labels[i] : "?";
        int val = vals ? vals[i] : i;
        int has_dot = dots && dots[i];
        int sel = (*sel_val == val);
        float tw = ui_tw(lbl, 0.92f);
        float pw = tw + (has_dot ? 28.0f : 20.0f);
        if (pw < 54.0f) pw = 54.0f;

        if (cur_x > g_m.content_x && (cur_x + pw) > (g_m.content_x + avail_w)) {
            cur_x = g_m.content_x;
            cur_y += pill_h + gap_y;
        }
        if (ui_vis(cur_y, pill_h)) {
            int hov = ui_in_rect(cur_x, cur_y, pw, pill_h);
            if (sel) {
                rr_color c1 = { 0.08f, 0.24f, 0.36f, 0.98f };
                rr_color c2 = { 0.05f, 0.16f, 0.26f, 0.98f };
                rdr_gradient_rect(cur_x, cur_y, pw, pill_h, c1, c2, 1);
                rdr_rect_outline(cur_x, cur_y, pw, pill_h, 1.5f, C_PRIMARY_GLOW);
            } else {
                rdr_rect(cur_x, cur_y, pw, pill_h, hov ? C_SURFACE_HOVER : C_SURFACE);
                rdr_rect_outline(cur_x, cur_y, pw, pill_h, 1.0f, hov ? C_BORDER_HOVER : C_BORDER);
            }
            float tx = cur_x + (pw - tw - (has_dot ? 8.0f : 0.0f)) * 0.5f;
            float ty = cur_y + (pill_h - ui_th(0.92f)) * 0.5f;
            ui_text(tx, ty, lbl, sel ? C_PRIMARY_GLOW : (hov ? C_TEXT : C_TEXT_SEC), 0.92f, 0);
            if (has_dot)
                rdr_circle(tx + tw + 6.0f, cur_y + pill_h * 0.5f, 3.0f, C_SUCCESS, 10);
            if (hov && g_m.mclicked && *sel_val != val) {
                *sel_val = val;
                changed = 1;
            }
        }
        cur_x += pw + gap_x;
    }
    ui_advance((cur_y - g_m.cursor_y) + pill_h);
    return changed;
}

static int ui_aim_bezier_preview(float height) {
    float x = g_m.content_x;
    float y = g_m.cursor_y;
    float w = ui_cw();
    float h = height < 140.0f ? 140.0f : height;
    if (!ui_vis(y, h)) { ui_advance(h + 8.0f); return 0; }

    u32 wid = ui_hash("aim_bezier_preview");
    rr_color bg1 = { 0.045f, 0.062f, 0.110f, 0.98f };
    rr_color bg2 = { 0.032f, 0.045f, 0.082f, 0.98f };
    rdr_gradient_rect(x, y, w, h, bg1, bg2, 1);

    rr_color grid_col = { 0.12f, 0.17f, 0.25f, 0.38f };
    for (int c = 1; c < 8; c++) {
        float gx = x + (w * (float)c) / 8.0f;
        rdr_line(gx, y + 22.0f, gx, y + h - 20.0f, 1.0f, grid_col);
    }
    for (int r = 1; r < 4; r++) {
        float gy = y + 22.0f + ((h - 42.0f) * (float)r) / 4.0f;
        rdr_line(x + 8.0f, gy, x + w - 8.0f, gy, 1.0f, grid_col);
    }

    float start_x = x + 46.0f, start_y = y + h * 0.64f;
    float end_x   = x + w - 46.0f, end_y = y + h * 0.40f;
    float fwd_x   = end_x - start_x, fwd_y = end_y - start_y;
    float span    = rr_sqrtf(fwd_x * fwd_x + fwd_y * fwd_y);
    float ux      = span > 1.0f ? (fwd_x / span) : 1.0f;
    float uy      = span > 1.0f ? (fwd_y / span) : 0.0f;
    float px      = uy, py = -ux;
    float pscale  = (h - 46.0f) * 0.48f;

    float p1x = start_x + fwd_x * g_ui.aim_bezier_bias1 + px * (g_ui.aim_bezier_curve_arch * pscale);
    float p1y = start_y + fwd_y * g_ui.aim_bezier_bias1 + py * (g_ui.aim_bezier_curve_arch * pscale);
    float p2x = start_x + fwd_x * g_ui.aim_bezier_bias2 + px * (g_ui.aim_bezier_overshoot * pscale);
    float p2y = start_y + fwd_y * g_ui.aim_bezier_bias2 + py * (g_ui.aim_bezier_overshoot * pscale);

    static int s_drag_h = 0;
    int in_canvas = ui_in_rect(x, y, w, h);
    float d1 = (g_m.mx - p1x) * (g_m.mx - p1x) + (g_m.my - p1y) * (g_m.my - p1y);
    float d2 = (g_m.mx - p2x) * (g_m.mx - p2x) + (g_m.my - p2y) * (g_m.my - p2y);
    int hov1 = g_ui.aim_bezier_enabled && in_canvas && (d1 <= 156.0f);
    int hov2 = g_ui.aim_bezier_enabled && in_canvas && (d2 <= 156.0f) && (!hov1 || d2 < d1);

    if (g_m.mclicked && g_ui.aim_bezier_enabled && in_canvas) {
        if (hov1) { s_drag_h = 1; g_m.active_id = wid; }
        else if (hov2) { s_drag_h = 2; g_m.active_id = wid; }
    }
    if (g_m.active_id == wid) {
        if (g_m.mdown && s_drag_h != 0 && span > 10.0f && pscale > 10.0f) {
            float rx = g_m.mx - start_x, ry = g_m.my - start_y;
            float nb = rr_clampf((rx * ux + ry * uy) / span, 0.05f, 0.95f);
            float np = rr_clampf((rx * px + ry * py) / pscale, -1.0f, 1.0f);
            if (s_drag_h == 1) {
                g_ui.aim_bezier_bias1 = nb;
                g_ui.aim_bezier_curve_arch = np;
                p1x = start_x + fwd_x * nb + px * (np * pscale);
                p1y = start_y + fwd_y * nb + py * (np * pscale);
            } else {
                g_ui.aim_bezier_bias2 = nb;
                g_ui.aim_bezier_overshoot = np;
                p2x = start_x + fwd_x * nb + px * (np * pscale);
                p2y = start_y + fwd_y * nb + py * (np * pscale);
            }
        } else {
            s_drag_h = 0;
            g_m.active_id = 0;
        }
    }

    rr_color base_ln = { 0.35f, 0.42f, 0.53f, 0.42f };
    rdr_line(start_x, start_y, end_x, end_y, 1.1f, base_ln);

    if (g_ui.aim_bezier_enabled) {
        rdr_line(start_x, start_y, p1x, p1y, 1.2f, col_alpha(C_PRIMARY_GLOW, 0.48f));
        rdr_line(end_x, end_y, p2x, p2y, 1.2f, col_alpha(C_WARNING, 0.48f));
    }

    float time_sec = (float)(SDL_GetTicks() % 600000u) * 0.001f;

    /* Ghost curve without noise */
    if (g_ui.aim_bezier_enabled && g_ui.aim_noise_enabled && g_ui.aim_noise_amplitude > 0.05f) {
        float pbx = start_x, pby = start_y;
        for (int i = 1; i <= 40; i++) {
            float t = (float)i / 40.0f;
            float bf = t, bp = 0.0f;
            rr_ui_eval_bezier(&g_ui, t, time_sec, 0, &bf, &bp);
            float cbx = start_x + fwd_x * bf + px * (bp * pscale);
            float cby = start_y + fwd_y * bf + py * (bp * pscale);
            rdr_line(pbx, pby, cbx, cby, 1.2f, col_alpha(C_PRIMARY_GLOW, 0.28f));
            pbx = cbx; pby = cby;
        }
    }

    /* Live Bezier + Multi-Octave Noise trajectory curve */
    float prev_x = start_x, prev_y = start_y;
    rr_color curve_col = { 0.13f, 0.88f, 0.96f, 0.95f };
    for (int i = 1; i <= 44; i++) {
        float t = (float)i / 44.0f;
        float bf = t, bp = 0.0f;
        rr_ui_eval_bezier(&g_ui, t, time_sec, 1, &bf, &bp);
        float cur_x = (i == 44) ? end_x : (start_x + fwd_x * bf + px * (bp * pscale));
        float cur_y = (i == 44) ? end_y : (start_y + fwd_y * bf + py * (bp * pscale));
        rdr_glow_line(prev_x, prev_y, cur_x, cur_y, 2.0f, curve_col, 0.8f);
        prev_x = cur_x; prev_y = cur_y;
    }

    /* Animated simulated crosshair dot traveling along the curve */
    float cycle = 0.85f + (rr_clampf(g_ui.aim_smooth, 1.0f, 10.0f) - 1.0f) * 0.16f;
    float period = cycle + 0.32f;
    float phase = time_sec - (float)((int)(time_sec / period)) * period;
    float raw_t = (phase < cycle) ? (phase / cycle) : 1.0f;
    float sf = raw_t, sp = 0.0f;
    rr_ui_eval_bezier(&g_ui, raw_t, time_sec, 1, &sf, &sp);
    float sim_x = (raw_t >= 0.999f) ? end_x : (start_x + fwd_x * sf + px * (sp * pscale));
    float sim_y = (raw_t >= 0.999f) ? end_y : (start_y + fwd_y * sf + py * (sp * pscale));

    /* Anchors P0 & P3 */
    rdr_circle(start_x, start_y, 6.5f, col_alpha(C_PRIMARY, 0.25f), 14);
    rdr_circle(start_x, start_y, 4.0f, C_PRIMARY_GLOW, 12);
    ui_text(start_x - 18.0f, start_y + 9.0f, "START", C_TEXT_SEC, 0.76f, 0);

    rdr_circle(end_x, end_y, 8.0f, col_alpha(C_SECONDARY, 0.24f), 16);
    rdr_circle(end_x, end_y, 4.5f, C_SECONDARY, 14);
    ui_text(end_x - 20.0f, end_y + 10.0f, "TARGET", C_SECONDARY, 0.76f, 0);

    if (g_ui.aim_bezier_enabled) {
        int a1 = (s_drag_h == 1) || hov1;
        int a2 = (s_drag_h == 2) || hov2;
        rdr_circle(p1x, p1y, a1 ? 8.5f : 6.5f, col_alpha(C_PRIMARY_GLOW, a1 ? 0.36f : 0.20f), 14);
        rdr_circle(p1x, p1y, a1 ? 5.2f : 4.2f, C_PRIMARY_GLOW, 12);
        ui_text(p1x - 7.0f, p1y - 18.0f, "P1", C_PRIMARY_GLOW, 0.80f, 0);

        rdr_circle(p2x, p2y, a2 ? 8.5f : 6.5f, col_alpha(C_WARNING, a2 ? 0.36f : 0.20f), 14);
        rdr_circle(p2x, p2y, a2 ? 5.2f : 4.2f, C_WARNING, 12);
        ui_text(p2x - 7.0f, p2y - 18.0f, "P2", C_WARNING, 0.80f, 0);
    }

    rdr_circle(sim_x, sim_y, 6.0f, col_alpha(C_TEXT, 0.25f), 12);
    rdr_circle(sim_x, sim_y, 3.2f, C_TEXT, 12);

    ui_text(x + 10.0f, y + 5.0f,
            g_ui.aim_bezier_enabled
                ? "LIVE BEZIER + NOISE TRAJECTORY  (DRAG P1 & P2 HANDLES)"
                : "LIVE AIM TRAJECTORY PREVIEW  (LINEAR + NOISE)",
            C_PRIMARY_GLOW, 0.80f, 0);

    rdr_rect_outline(x, y, w, h, g_m.active_id == wid ? 1.6f : 1.0f,
                     g_m.active_id == wid ? C_PRIMARY_GLOW : (in_canvas ? C_BORDER_HOVER : C_BORDER));

    ui_advance(h + 8.0f);
    return 0;
}

static void ui_end_frame(void) {
    rdr_clear_clip();
    g_m.hit_clip_on = 0;

    if (g_m.combo_click_saved) g_m.mclicked = 1;
    if (g_m.pal_click_saved)   g_m.mclicked = 1;

    /* 1. Color Palette Popup */
    if (g_m.open_pal_id != 0) {
        if (!g_ui.menu_open || !g_m.pal_seen || !g_m.pal_val) {
            g_m.open_pal_id = 0;
        } else {
            static const rr_color choices[16] = {
                { 0.902f, 0.902f, 0.902f, 1.0f }, { 0.435f, 0.910f, 0.569f, 1.0f },
                { 0.412f, 0.698f, 1.000f, 1.0f }, { 0.827f, 0.608f, 1.000f, 1.0f },
                { 1.000f, 0.745f, 0.361f, 1.0f }, { 1.000f, 0.443f, 0.584f, 1.0f },
                { 0.950f, 0.220f, 0.220f, 1.0f }, { 1.000f, 0.500f, 0.120f, 1.0f },
                { 0.130f, 0.830f, 0.930f, 1.0f }, { 0.550f, 0.950f, 0.200f, 1.0f },
                { 1.000f, 0.900f, 0.200f, 1.0f }, { 0.200f, 0.850f, 0.650f, 1.0f },
                { 0.950f, 0.350f, 0.800f, 1.0f }, { 0.650f, 0.450f, 1.000f, 1.0f },
                { 0.550f, 0.590f, 0.670f, 1.0f }, { 0.180f, 0.220f, 0.300f, 1.0f }
            };
            float pw = 146.0f, sw = 26.0f, gap = 6.0f, pad = 8.0f;
            float dh = 4.0f * (sw + pad) + pad;
            float dx = g_m.pal_x, dy = g_m.pal_y;
            if (dy + dh > (float)g_screen_h - 10.0f) dy = g_m.pal_y - UI_WIDGET_H - dh;

            rdr_rect(dx, dy, pw, dh, C_SURFACE);
            rdr_rect_outline(dx, dy, pw, dh, 1.0f, C_PRIMARY);
            for (int i = 0; i < 16; i++) {
                float sx = dx + pad + (float)(i % 4) * (sw + gap);
                float sy = dy + pad + (float)(i / 4) * (sw + pad);
                int hov = ui_in_rect(sx, sy, sw, sw);
                if (hov) rdr_rect(sx - 2.0f, sy - 2.0f, sw + 4.0f, sw + 4.0f, C_SURFACE_HOVER);
                rdr_rect(sx, sy, sw, sw, choices[i]);
                rdr_rect_outline(sx, sy, sw, sw, 1.0f, hov ? C_PRIMARY_GLOW : C_BORDER);
                if (hov && g_m.mclicked) {
                    g_m.pal_val[0] = choices[i].r;
                    g_m.pal_val[1] = choices[i].g;
                    g_m.pal_val[2] = choices[i].b;
                    g_m.open_pal_id = 0;
                    g_m.mclicked = 0;
                }
            }
            if (g_m.mclicked && !ui_in_rect(dx, dy, pw, dh)) {
                g_m.open_pal_id = 0;
                g_m.mclicked = 0;
            }
        }
    }

    /* 2. Combo / MultiCombo Dropdown Popup */
    if (g_m.open_combo_id != 0 && g_m.combo_items && (g_m.combo_val || g_m.combo_mask) && g_ui.menu_open) {
        float h = UI_WIDGET_H;
        int vis_c = g_m.combo_count > 8 ? 8 : g_m.combo_count;
        float dh = h * (float)vis_c;
        float dx = g_m.combo_x, dy = g_m.combo_y, dw = g_m.combo_w;
        if (dy + dh > (float)g_screen_h - 10.0f) dy = g_m.combo_y - h - dh;

        rdr_rect(dx, dy, dw, dh, C_SURFACE);
        rdr_rect_outline(dx, dy, dw, dh, 1.0f, C_PRIMARY);

        for (int vi = 0; vi < vis_c; vi++) {
            int i = vi + g_m.combo_scroll;
            if (i < 0 || i >= g_m.combo_count) continue;
            float iy = dy + (float)vi * h;
            int hov = ui_in_rect(dx, iy, dw, h);
            int sel = g_m.combo_mask ? ((*g_m.combo_mask & (1u << i)) != 0)
                                     : (g_m.combo_val && *g_m.combo_val == i);
            rr_color ic = g_m.combo_colors ? g_m.combo_colors[i]
                                           : (sel ? C_PRIMARY_GLOW : C_TEXT);
            if (hov) rdr_rect(dx, iy, dw, h, C_SURFACE_HOVER);
            if (sel) {
                rdr_rect(dx, iy, dw, h, C_SURFACE_ACT);
                rdr_rect(dx, iy, UI_ACCENT_W, h, ic);
            }
            if (g_m.combo_items[i])
                ui_text(dx + 10.0f, iy + (h - ui_th(1.0f)) * 0.5f, g_m.combo_items[i], ic, 1.0f, 0);
            if (g_m.combo_mask) {
                float bx = dx + dw - 24.0f, by = iy + (h - 12.0f) * 0.5f;
                rdr_rect(bx, by, 12.0f, 12.0f, sel ? ic : C_SURFACE);
                rdr_rect_outline(bx, by, 12.0f, 12.0f, 1.0f, sel ? ic : C_BORDER_HOVER);
            }
            if (hov && g_m.mclicked) {
                if (g_m.combo_mask) {
                    *g_m.combo_mask ^= (1u << i);
                    g_m.combo_changed = 1;
                } else if (g_m.combo_val) {
                    *g_m.combo_val = i;
                    g_m.combo_changed = 1;
                    g_m.open_combo_id = 0;
                }
                g_m.mclicked = 0;
            }
        }
        if (g_m.mclicked && !ui_in_rect(dx, dy, dw, dh) && !ui_in_rect(dx, g_m.combo_y - h, dw, h)) {
            g_m.open_combo_id = 0;
            g_m.mclicked = 0;
        }
    }

    /* 3. Tooltip */
    if (g_m.tooltip[0] && g_ui.menu_open) {
        float pad = 8.0f;
        float tw = ui_tw(g_m.tooltip, 0.92f);
        float th = ui_th(0.92f);
        float tx = g_m.tooltip_x + 15.0f;
        float ty = g_m.tooltip_y + 15.0f;
        if (tx + tw + pad * 2.0f > (float)g_screen_w) tx = (float)g_screen_w - tw - pad * 2.0f - 5.0f;
        if (ty + th + pad * 2.0f > (float)g_screen_h) ty = (float)g_screen_h - th - pad * 2.0f - 5.0f;
        rdr_rect(tx, ty, tw + pad * 2.0f, th + pad * 2.0f, C_SURFACE);
        rdr_rect(tx, ty, tw + pad * 2.0f, 2.0f, C_PRIMARY);
        rdr_rect_outline(tx, ty, tw + pad * 2.0f, th + pad * 2.0f, 1.0f, C_BORDER);
        ui_text(tx + pad, ty + pad + 1.0f, g_m.tooltip, g_m.tooltip_col, 0.92f, 0);
    }

    if (g_m.mreleased && g_m.active_id != 0)
        g_m.active_id = 0;
}

static void ui_draw_toasts(float dt) {
    rr_ui_toast_tick(&g_ui, dt);
    int vis_idx = 0;
    for (int i = 0; i < RR_MAX_TOASTS; i++) {
        const rr_toast_entry* e = &g_ui.toasts[i];
        if (!e->active) continue;
        float alpha = 0.94f;
        if (e->elapsed < 0.3f) alpha = (e->elapsed / 0.3f) * 0.94f;
        else if (e->elapsed > 3.3f) alpha = 0.94f * (1.0f - (e->elapsed - 3.3f) / 1.0f);
        if (alpha < 0.02f) continue;

        rr_color ac = C_PRIMARY;
        if (e->type == RR_TOAST_WARNING) ac = C_WARNING;
        else if (e->type == RR_TOAST_ERROR) ac = C_SECONDARY;
        else if (e->type == RR_TOAST_SUCCESS) ac = C_SUCCESS;

        float tw = 320.0f, th = 44.0f, pad = 14.0f;
        float x = (float)g_screen_w - tw - pad;
        float y = (float)g_screen_h - pad - (th + 6.0f) * (float)(vis_idx + 1);
        vis_idx++;

        rdr_rect(x, y, tw, th, col_alpha(C_SURFACE, alpha));
        rdr_rect(x, y, 3.0f, th, col_alpha(ac, alpha));
        rdr_rect_outline(x, y, tw, th, 1.0f, col_alpha(C_BORDER, alpha * 0.8f));
        ui_text(x + 15.0f, y + (th - ui_th(0.95f)) * 0.5f, e->message, col_alpha(C_TEXT, alpha), 0.95f, 0);
    }
}

static void ui_draw_cursor(float mx, float my) {
    if (!g_ui.menu_open) return;
    rr_color sh = { 0.0f, 0.0f, 0.0f, 0.90f };
    rdr_triangle(mx, my, mx, my + 16.0f, mx + 11.0f, my + 11.0f, sh);
    rdr_triangle(mx + 1.0f, my + 2.0f, mx + 1.0f, my + 14.0f, mx + 9.5f, my + 10.5f, C_PRIMARY);
}

#include "overlay_tabs.c"
