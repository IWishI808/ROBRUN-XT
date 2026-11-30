#include "../third_party/SDL2-2.30.10/include/SDL.h"
#include <windows.h>

static void stage(char c) {
    HANDLE f = CreateFileA("D:\\Games\\rob-run-externa-build\\crt_stage.txt",
                           GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(f, &c, 1, &written, NULL);
        CloseHandle(f);
    }
}

extern int __isa_available_init(void);
extern char __vcrt_initialize(void);
extern char __acrt_initialize(void);

void PayloadEntry(void* unused) {
    stage('0');
    __isa_available_init();
    stage('1');
    __vcrt_initialize();
    stage('2');
    __acrt_initialize();
    stage('3');
    (void)unused;
    if (SDL_Init(SDL_INIT_VIDEO) != 0)
        return;
    stage('4');
    SDL_Window* window = SDL_CreateWindow("Menu", 100, 100, 640, 480, 0);
    if (!window) {
        SDL_Quit();
        return;
    }
    stage('5');
    SDL_Renderer* renderer = SDL_CreateRenderer(window, -1, SDL_RENDERER_SOFTWARE);
    if (renderer) {
        SDL_Rect box = { 40, 40, 120, 80 };
        SDL_SetRenderDrawColor(renderer, 16, 16, 16, 255);
        SDL_RenderClear(renderer);
        SDL_SetRenderDrawColor(renderer, 40, 200, 80, 255);
        SDL_RenderFillRect(renderer, &box);
        SDL_RenderPresent(renderer);
        SDL_Delay(500);
        SDL_DestroyRenderer(renderer);
    }
    SDL_DestroyWindow(window);
    SDL_Quit();
}
