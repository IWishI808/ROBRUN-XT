#include <windows.h>
#include <stdio.h>
#include "../src/loader/mapper.h"

typedef LONG (NTAPI *fn_NtCreateThreadEx)(PHANDLE, ACCESS_MASK, PVOID, HANDLE,
                                          PVOID, PVOID, ULONG, SIZE_T, SIZE_T,
                                          SIZE_T, PVOID);

int wmain(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    wchar_t host_path[MAX_PATH];
    GetSystemDirectoryW(host_path, MAX_PATH);
    wcscat_s(host_path, MAX_PATH, L"\\mpnotify.exe");
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(host_path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED,
                        NULL, NULL, &si, &pi)) {
        printf("SMOKE_HOST_FAIL=%lu\n", GetLastError());
        return 1;
    }
    robrun_mapped_image img;
    if (robrun_manual_map(pi.hProcess, L"out\\native-smoke.exe", &img) != 0) {
        printf("SMOKE_MAP_FAIL\n");
        TerminateProcess(pi.hProcess, 0);
        return 1;
    }
    fn_NtCreateThreadEx create_thread = (fn_NtCreateThreadEx)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtCreateThreadEx");
    HANDLE thread = NULL;
    LONG st = create_thread(&thread, THREAD_ALL_ACCESS, NULL, pi.hProcess,
                            (LPVOID)(img.remote_base + img.entry_rva),
                            NULL, 0, 0, 0, 0, NULL);
    if (st < 0) {
        printf("SMOKE_THREAD_FAIL=0x%lX\n", st);
        TerminateProcess(pi.hProcess, 0);
        return 1;
    }
    WaitForSingleObject(thread, 3000);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    printf("SMOKE_NATIVE_SDL_OK host_exit=0x%lX\n", exit_code);
    robrun_unload_local(&img);
    CloseHandle(thread);
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
