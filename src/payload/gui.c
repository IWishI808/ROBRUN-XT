/*
 * gui.c — ARTIC-style fullscreen SDL menu and ESP overlay.
 */
#include <stdint.h>
#include <intrin.h>
#include "../../src/common/engine_core.h"
#include "../../src/common/params.h"
#include "../../third_party/SDL2-2.30.10/include/SDL.h"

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

void feat_tick(void);
void f_draw_overlay(int width, int height);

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

static u32 crc32_buf2(const u8* p, u32 n) {
    u32 c = 0xFFFFFFFFu;
    for (u32 i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return c ^ 0xFFFFFFFFu;
}

static SDL_Renderer* g_renderer;

static void menu_fill_rect(int x, int y, int w, int h, u32 color) {
    SDL_Rect r = { x, y, w, h };
    SDL_SetRenderDrawColor(g_renderer, color & 0xFF,
                           (color >> 8) & 0xFF, (color >> 16) & 0xFF, 255);
    SDL_RenderFillRect(g_renderer, &r);
}

static const u8 g_digits[10][5] = {
    {6,9,9,9,6},{2,6,2,2,7},{6,1,2,4,7},{6,1,2,1,6},{9,9,7,1,1},
    {7,4,6,1,6},{6,4,6,9,6},{7,1,2,4,4},{6,9,6,9,6},{6,9,7,1,6}
};
static const u8 g_letters[26][5] = {
    {2,5,7,5,5},{6,5,6,5,6},{3,4,4,4,3},{6,5,5,5,6},{7,4,6,4,7},
    {7,4,6,4,4},{3,4,5,5,3},{5,5,7,5,5},{7,2,2,2,7},{1,1,1,5,2},
    {5,6,4,6,5},{4,4,4,4,7},{5,7,7,5,5},{5,7,7,7,5},{2,5,5,5,2},
    {6,5,6,4,4},{2,5,5,6,3},{6,5,6,5,5},{3,4,2,1,6},{7,2,2,2,2},
    {5,5,5,5,7},{5,5,5,5,2},{5,5,7,7,5},{5,5,2,5,5},{5,5,2,2,2},
    {7,1,2,4,7}
};

static void glyph_rows(char c, u8 rows[5]) {
    if (c >= 'a' && c <= 'z') c = (char)(c - 32);
    if (c >= '0' && c <= '9') {
        for (int i = 0; i < 5; i++) rows[i] = g_digits[c - '0'][i];
        return;
    }
    if (c >= 'A' && c <= 'Z') {
        for (int i = 0; i < 5; i++) rows[i] = g_letters[c - 'A'][i];
        return;
    }
    u8 r[5] = {0,0,0,0,0};
    switch (c) {
    case '.': r[4] = 1; break;
    case '-': r[2] = 7; break;
    case '_': r[4] = 7; break;
    case ':': r[1] = r[3] = 1; break;
    case '/': r[0] = r[1] = 1; r[2] = 2; r[3] = r[4] = 4; break;
    case '%': r[0] = 5; r[1] = 1; r[2] = 2; r[3] = 4; r[4] = 5; break;
    case '+': r[1] = r[2] = r[3] = 2; r[2] = 7; break;
    case '(': r[0] = r[4] = 1; r[1] = r[2] = r[3] = 2; break;
    case ')': r[0] = r[4] = 4; r[1] = r[2] = r[3] = 2; break;
    case '[': r[0] = r[4] = 3; r[1] = r[2] = r[3] = 2; break;
    case ']': r[0] = r[4] = 6; r[1] = r[2] = r[3] = 2; break;
    case '<': r[0] = r[4] = 1; r[1] = r[3] = 2; r[2] = 4; break;
    case '>': r[0] = r[4] = 4; r[1] = r[3] = 2; r[2] = 1; break;
    case '=': r[1] = r[3] = 7; break;
    case '!': r[0] = r[1] = r[2] = r[4] = 2; break;
    case '?': r[0] = 6; r[1] = 1; r[2] = 2; r[4] = 2; break;
    case '\'': r[0] = r[1] = 2; break;
    case ',': r[3] = 2; r[4] = 4; break;
    case ';': r[1] = r[3] = 2; r[4] = 4; break;
    case '*': r[0] = 5; r[1] = 2; r[2] = 7; r[3] = 2; r[4] = 5; break;
    case '#': r[0] = r[2] = r[4] = 5; r[1] = r[3] = 7; break;
    case ' ': break;
    default: r[0] = r[4] = 7; r[1] = r[2] = r[3] = 5; break;
    }
    for (int i = 0; i < 5; i++) rows[i] = r[i];
}

static void menu_draw_text(int x, int y, const char* text, u32 color) {
    SDL_SetRenderDrawColor(g_renderer, color & 0xFF,
                           (color >> 8) & 0xFF, (color >> 16) & 0xFF, 255);
    for (int i = 0; text[i]; i++) {
        u8 rows[5];
        glyph_rows(text[i], rows);
        for (int gy = 0; gy < 5; gy++) {
            for (int gx = 0; gx < 3; gx++) {
                if (rows[gy] & (1u << gx)) {
                    SDL_Rect px = { x + i * 8 + gx * 2, y + gy * 2, 2, 2 };
                    SDL_RenderFillRect(g_renderer, &px);
                }
            }
        }
    }
}

static void gui_stage(u8 v) {
    if (g_prm) g_prm->out_written[47] = v;
}

static void menu_button(int x, int y, int w, int h, const char* text) {
    menu_fill_rect(x, y, w, h, 0x00604030u);
    menu_draw_text(x + 12, y + 6, text, 0x00FFFFFFu);
}

static void handle_menu_click(int x, int y) {
    if (y >= 152 && y <= 178) {
        if (x <= 120) {
            if (g_marker_va && g_marker_size &&
                rr_read(g_tgt_cr3, g_marker_va, g_live, 64) == 0) {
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
        } else if (x >= 130 && x <= 240 && g_marker_va && g_marker_size) {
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
    }
    if (y >= 186 && y <= 210) {
        if (x <= 120) g_esp_on = !g_esp_on;
        else if (x >= 130 && x <= 240) g_loot_on = !g_loot_on;
    }
}

static void draw_menu(void) {
    menu_fill_rect(0, 0, 330, 250, 0x00181810u);
    menu_draw_text(10, 10, "RR-EXT | EXTERNAL", 0x00FFFFFFu);
    char line[160];
    u32 i = 0;
    const char* target = g_params ? "target: " : "";
    while (target[i]) { line[i] = target[i]; i++; }
    if (g_params) {
        u32 k = 0;
        while (g_params->target_name[k] && i < 100)
            line[i++] = (char)g_params->target_name[k++];
    }
    line[i] = 0;
    menu_draw_text(10, 34, line, 0x00FFFFFFu);

    const char* pre = "cr3: 0x";
    i = 0;
    while (pre[i]) { line[i] = pre[i]; i++; }
    u64 v = g_tgt_cr3;
    for (int sh = 60; sh >= 0; sh -= 4) {
        u32 nib = (u32)((v >> sh) & 0xF);
        line[i++] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
    }
    line[i] = 0;
    menu_draw_text(10, 54, line, 0x00FFFFFFu);
    menu_draw_text(10, 76, "marker (live):", 0x00FFFFFFu);
    if (g_live_ok) {
        char shown[17];
        for (u32 k = 0; k < 16; k++) {
            u8 c = g_live[k];
            shown[k] = (c >= 0x20 && c < 0x7F) ? (char)c : '.';
        }
        shown[16] = 0;
        menu_draw_text(10, 94, shown, 0x00FFFFFFu);
    } else {
        menu_draw_text(10, 94, "(read failed)", 0x00FFFFFFu);
    }
    menu_button(10, 152, 110, 26, "READ TEST");
    menu_button(130, 152, 110, 26, "WRITE TICK");
    menu_button(10, 186, 110, 24, g_esp_on ? "ESP: ON" : "ESP: OFF");
    menu_button(130, 186, 110, 24, g_loot_on ? "LOOT: ON" : "LOOT: OFF");
    menu_draw_text(10, 222, g_status, 0x00FFFFFFu);
}

static u64 gui_thread(void* unused) {
    (void)unused;
    gui_stage(10);
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER | SDL_INIT_EVENTS) != 0) {
        gui_stage(11);
        return 0;
    }
    gui_stage(20);
    SDL_SetHint(SDL_HINT_RENDER_DRIVER, "software");
    SDL_Window* window = SDL_CreateWindow("Menu", SDL_WINDOWPOS_CENTERED,
                                          SDL_WINDOWPOS_CENTERED, 1920, 1080,
                                          SDL_WINDOW_FULLSCREEN);
    if (!window) {
        gui_stage(21);
        SDL_Quit();
        return 0;
    }
    gui_stage(30);
    g_renderer = SDL_CreateRenderer(window, -1, SDL_RENDERER_SOFTWARE);
    if (!g_renderer)
        g_renderer = SDL_CreateRenderer(window, -1, 0);
    if (!g_renderer) {
        gui_stage(31);
        SDL_DestroyWindow(window);
        SDL_Quit();
        return 0;
    }
    gui_stage(60);

    int running = 1;
    u32 frame = 0;
    while (running) {
        SDL_Event e;
        while (SDL_PollEvent(&e)) {
            if (e.type == SDL_QUIT) {
                running = 0;
            } else if (e.type == SDL_MOUSEBUTTONDOWN &&
                       e.button.button == SDL_BUTTON_LEFT) {
                handle_menu_click(e.button.x, e.button.y);
            } else if (e.type == SDL_KEYDOWN && e.key.keysym.sym == SDLK_ESCAPE) {
                running = 0;
            }
        }

        if ((frame & 3) == 0) feat_tick();
        if (g_marker_va && g_marker_size && frame % 60 == 0) {
            if (rr_read(g_tgt_cr3, g_marker_va, g_live, 64) == 0) {
                g_live_ok = 1;
                set_status("marker read ok");
            } else {
                g_live_ok = 0;
            }
        }

        SDL_SetRenderDrawColor(g_renderer, 16, 16, 16, 255);
        SDL_RenderClear(g_renderer);
        f_draw_overlay(1920, 1080);
        draw_menu();
        SDL_RenderPresent(g_renderer);
        frame++;
        SDL_Delay(16);
    }

    SDL_DestroyRenderer(g_renderer);
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 0;
}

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
    NTSTATUS st = create_th(0xFFFFFFFFFFFFFFFFull, 0, 0, 0, 0, 0,
                            (void*)&gui_thread, 0, &th, 0);
    if (st != 0) {
        if (g_prm) g_prm->out_written[46] = (u8)st;
        return -1;
    }
    gui_stage(6);
    return 0;
}
