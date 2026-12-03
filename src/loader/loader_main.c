/*
 * loader_main.c — ARTIC/ROB RUN replica orchestration.
 *
 * Chain (mirrors the observed ARTIC behavior):
 *   1. Deploy + load the signed AsIO2.sys through the manual-start
 *      "Asusgio2" service (same driver identity, same service).
 *   2. Start the target process if needed. Discovery is physical-only by
 *      default; --marker enables the benign handle-based smoke test.
 *   3. Create the signed Microsoft host mpnotify.exe suspended with
 *      Explorer as reported parent (parent spoofing, best effort).
 *   4. Manually map the payload image into the host at 0x180000000:
 *      pathless, RWX, outside the PEB module list.
 *   5. Write the params block and start the payload thread (NtCreateThreadEx).
 *   6. Read the params block back, verify discovery and any marker results,
 *      print PASS/FAIL markers, and clean up.
 */
#pragma comment(lib, "dbghelp.lib")
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <dbghelp.h>
#include "mapper.h"
#include "service_util.h"
#include "mpnotify_patch.h"
#include "physmem_dacl.h"
#include "ntkrnldata.h"
#include "rammap.h"
#include "probe.h"
#include "smbios.h"
#include "bootstrapper_policy.h"
#include "../common/params.h"
#include "../common/il2cpp_meta.h"
#include "../common/asio2_protocol.h"
#if defined(_MSC_VER) && defined(_WIN64)
#include "../../third_party/themida/SecureEngineMacros.h"
#define RX_LOADER_VM_TIGER_START VM_TIGER_RED_START
#define RX_LOADER_VM_TIGER_END   VM_TIGER_RED_END
#else
#define RX_LOADER_VM_TIGER_START
#define RX_LOADER_VM_TIGER_END
#endif

static int win32_stdin_read_chunk(void* user, uint8_t* dst, size_t want, size_t* got) {
    HANDLE h = (HANDLE)user;
    *got = 0;
    if (!h || h == INVALID_HANDLE_VALUE)
        return -1;
    DWORD to_read = want > 0x100000u ? 0x100000u : (DWORD)want;
    DWORD bytes_read = 0;
    if (!ReadFile(h, dst, to_read, &bytes_read, NULL))
        return -1;
    *got = (size_t)bytes_read;
    return 0;
}

static void print_bootstrapper_status(unsigned outcome, unsigned failure,
                                      unsigned progress, const char* last_failure) {
    char line[512];
    if (robrun_format_status_line(line, sizeof(line), outcome, failure,
                                  progress, last_failure) == 0) {
        fputs(line, stdout);
        fflush(stdout);
    }
}

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *fn_NtCreateThreadEx)(PHANDLE, ACCESS_MASK, PVOID, HANDLE,
                                              PVOID, PVOID, ULONG, SIZE_T, SIZE_T,
                                              SIZE_T, PVOID);
typedef LONG (NTAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);

typedef struct {
    LONG     ExitStatus;
    PVOID    PebBaseAddress;
    PVOID    AffinityMask;
    PVOID    BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION_MIN;

static void write_host_dump(HANDLE host, DWORD pid) {
    HANDLE f = CreateFileW(L"robrun-host.dmp", GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        printf("[dump] cannot open dump file (err=%lu)\n", GetLastError());
        return;
    }
    BOOL ok = MiniDumpWriteDump(host, pid, f, MiniDumpWithFullMemory, NULL, NULL, NULL);
    if (ok) printf("[dump] robrun-host.dmp written\n");
    else    printf("[dump] MiniDumpWriteDump failed (err=%lu)\n", GetLastError());
    CloseHandle(f);
}

#define MARKER_SIZE 64

static int cleanup_injected_host(DWORD pid, uint64_t params_va) {
    HANDLE process = OpenProcess(PROCESS_TERMINATE | PROCESS_VM_READ |
                                 PROCESS_QUERY_LIMITED_INFORMATION |
                                 PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!process) return 0;
    robrun_params prm;
    SIZE_T got = 0;
    if (!params_va) {
        for (uint64_t rva = 0x400000; rva < 0x800000 && !params_va;
             rva += 0x1000) {
            uint32_t header[4];
            uint64_t candidate = 0x180000000ull + rva;
            if (ReadProcessMemory(process, (LPCVOID)candidate, header,
                                  sizeof(header), &got) && got == sizeof(header) &&
                header[0] == ROBRUN_PARAMS_MAGIC &&
                header[1] == ROBRUN_PARAMS_VERSION && header[3] == pid)
                params_va = candidate;
        }
    }
    got = 0;
    if (!params_va || !ReadProcessMemory(process, (LPCVOID)params_va,
                                         &prm, sizeof(prm), &got) ||
        got != sizeof(prm) || prm.magic != ROBRUN_PARAMS_MAGIC ||
        prm.api_version != ROBRUN_PARAMS_VERSION || prm.host_pid != pid) {
        CloseHandle(process);
        return 0;
    }

    typedef LONG (NTAPI *fn_ProcessState)(HANDLE);
    fn_ProcessState suspend_process = (fn_ProcessState)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess");
    fn_ProcessState resume_process = (fn_ProcessState)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtResumeProcess");
    if (!suspend_process || suspend_process(process) < 0) {
        CloseHandle(process);
        return 0;
    }

    int can_terminate = 1;
    uint64_t slot = prm.out_identity_va >> 39;
    uint64_t entry_value = ~0ull;
    if (robrun_host_needs_pml4_unmap(prm.out_self_cr3, prm.out_identity_va)) {
        can_terminate = 0;
        HANDLE device = CreateFileW(L"\\\\.\\Asusgio2", GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (device != INVALID_HANDLE_VALUE) {
            uint64_t req[5] = { 0x1000, prm.out_self_cr3 & ~0xFFFull, 0, 0, 0 };
            DWORD bytes = 0;
            if (DeviceIoControl(device, ASIO2_IOCTL_MAP, req, 40, req, 40,
                                &bytes, NULL) && req[3]) {
                volatile uint64_t* entry = (volatile uint64_t*)
                    (req[3] + slot * 8);
                uint64_t value = *entry;
                entry_value = value;
                if (value != 0) {
                    *entry = 0;
                    MemoryBarrier();
                }
                can_terminate = 1;
                DeviceIoControl(device, ASIO2_IOCTL_UNMAP, req, 40, req, 40,
                                &bytes, NULL);
            }
            CloseHandle(device);
        }
    }

    BOOL terminated = FALSE;
    if (can_terminate)
        terminated = TerminateProcess(process, 0);
    else if (resume_process)
        resume_process(process);
    printf("[cleanup] host pid=%lu pml4_slot=%llu entry=0x%llX restored=%d terminated=%d\n",
           pid, (unsigned long long)slot, entry_value,
           can_terminate, terminated ? 1 : 0);
    CloseHandle(process);
    return terminated ? 1 : 0;
}

static void cleanup_test_hosts(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"mpnotify.exe") == 0)
                cleanup_injected_host(pe.th32ProcessID, 0);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

static SIZE_T query_working_set(DWORD pid) {
    typedef struct {
        DWORD cb;
        DWORD PageFaultCount;
        SIZE_T PeakWorkingSetSize;
        SIZE_T WorkingSetSize;
        SIZE_T QuotaPeakPagedPoolUsage;
        SIZE_T QuotaPagedPoolUsage;
        SIZE_T QuotaPeakNonPagedPoolUsage;
        SIZE_T QuotaNonPagedPoolUsage;
        SIZE_T PagefileUsage;
        SIZE_T PeakPagefileUsage;
    } PMC_MIN;
    typedef BOOL (WINAPI *K32GetPMC_t)(HANDLE, PMC_MIN*, DWORD);
    static K32GetPMC_t pGetPMC = NULL;
    static int init = 0;
    if (!init) {
        init = 1;
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) pGetPMC = (K32GetPMC_t)GetProcAddress(k32, "K32GetProcessMemoryInfo");
    }
    if (!pGetPMC) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    PMC_MIN pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    SIZE_T ws = 0;
    if (pGetPMC(h, &pmc, sizeof(pmc))) ws = pmc.WorkingSetSize;
    CloseHandle(h);
    return ws;
}


/* A process that refuses PROCESS_QUERY_LIMITED_INFORMATION is almost always the
   anti-cheat-protected game, not a leftover stub. Returning 0 for "denied" made
   the old largest-working-set ranking prefer an unprotected 44 MB zombie over the
   real 1.5 GB game, so the payload bound to the wrong process and never found
   UnityPlayer/GameAssembly. Report denial separately. */
static int query_working_set2(DWORD pid, SIZE_T* out_ws) {
    if (out_ws) *out_ws = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;                      /* denied: likely protected */
    SIZE_T ws = query_working_set(pid);
    CloseHandle(h);
    if (out_ws) *out_ws = ws;
    return ws ? 1 : 0;
}

typedef struct { DWORD pid; int hit; } win_scan_t;
static BOOL CALLBACK win_scan_cb(HWND h, LPARAM lp) {
    win_scan_t* s = (win_scan_t*)lp;
    DWORD wp = 0;
    GetWindowThreadProcessId(h, &wp);
    if (wp == s->pid && IsWindowVisible(h)) {
        RECT r;
        if (GetWindowRect(h, &r) && (r.right - r.left) > 200 && (r.bottom - r.top) > 200)
            s->hit = 1;
    }
    return s->hit ? FALSE : TRUE;
}

/* The real game owns a large visible top-level window; a stale stub does not.
   This is the only discriminator that still works when the process is protected
   and every query about it is denied. */
static int process_has_visible_window(DWORD pid) {
    win_scan_t s;
    s.pid = pid;
    s.hit = 0;
    EnumWindows(win_scan_cb, (LPARAM)&s);
    return s.hit;
}

static DWORD find_pid_by_name(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    DWORD best_pid = 0;
    int   best_score = -1;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) != 0) continue;
            SIZE_T ws = 0;
            int known = query_working_set2(pe.th32ProcessID, &ws);
            int score = 0;
            if (process_has_visible_window(pe.th32ProcessID)) score += 8;
            if (ws >= (200ull << 20))      score += 4;
            else if (known && ws > 0)      score += 1;
            if (!known)                    score += 2;  /* denied => protected game */
            if (score > best_score) {
                best_score = score;
                best_pid = pe.th32ProcessID;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return best_pid;
}

/* duplicate a process token from the console session.  The elevated host
   uses winlogon's token: Explorer's filtered token hides kernel addresses
   from SystemModuleInformation on current Windows builds. */
static HANDLE session_process_token(DWORD sid, const wchar_t* image_name,
                                    DWORD* process_pid_out) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return NULL;
    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    HANDLE token = NULL;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, image_name) != 0) continue;
            DWORD ps = 0;
            if (!ProcessIdToSessionId(pe.th32ProcessID, &ps) || ps != sid) continue;
            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                      pe.th32ProcessID);
            if (!proc) continue;
            HANDLE tok = NULL;
            if (OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_QUERY, &tok)) {
                HANDLE primary = NULL;
                if (DuplicateTokenEx(tok, MAXIMUM_ALLOWED, NULL,
                                     SecurityImpersonation, TokenPrimary,
                                     &primary)) {
                    token = primary;
                    if (process_pid_out) *process_pid_out = pe.th32ProcessID;
                }
                CloseHandle(tok);
            }
            CloseHandle(proc);
            if (token) break;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return token;
}

/* create a process on the console session's visible desktop (the loader
   itself usually runs on the SSH/WMI service station in session 0) */
static BOOL start_console_process(const wchar_t* exe, const wchar_t* cmdline,
                                  DWORD* pid_out) {
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));

    DWORD console_sid = WTSGetActiveConsoleSessionId();
    DWORD self_sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &self_sid);
    if (console_sid != 0xFFFFFFFF && console_sid != self_sid) {
        HANDLE tok = session_process_token(console_sid, L"explorer.exe", NULL);
        if (tok) {
            si.lpDesktop = (LPWSTR)L"winsta0\\default";
            BOOL ok = CreateProcessAsUserW(tok, exe, (LPWSTR)cmdline,
                                           NULL, NULL, FALSE, 0, NULL, NULL,
                                           &si, &pi);
            CloseHandle(tok);
            if (ok) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                if (pid_out) *pid_out = pi.dwProcessId;
                printf("[target] started on session %lu desktop: %ls\n",
                       (unsigned long)console_sid, exe);
                return TRUE;
            }
        }
    }
    si.lpDesktop = NULL;
    BOOL ok = CreateProcessW(exe, (LPWSTR)cmdline, NULL, NULL, FALSE, 0,
                             NULL, NULL, &si, &pi);
    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (pid_out) *pid_out = pi.dwProcessId;
    }
    return ok;
}

static HANDLE open_host_with_explorer_parent(PROCESS_INFORMATION* pi,
                                             DWORD* host_pid_out) {
    wchar_t mpnotify[MAX_PATH];
    const wchar_t* prepared = robrun_get_mpnotify_host_path();
    if (prepared && prepared[0]) {
        wcscpy_s(mpnotify, MAX_PATH, prepared);
    } else {
        GetSystemDirectoryW(mpnotify, MAX_PATH);
        wcscat_s(mpnotify, MAX_PATH, L"\\mpnotify.exe");
    }

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(pi, 0, sizeof(*pi));

    /* parent spoofing: Explorer, like the observed ARTIC hosts.
       NOTE: when spoofing Explorer as parent via PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
       Windows inherits Explorer's medium-IL filtered token unless CreateProcessAsUserW
       explicitly supplies an elevated token! A medium-IL token cannot open AsIO2 or
       query real kernel addresses on Win11 24H2/25H2. Always pass our own elevated
       token (when already in the console session) or winlogon's SYSTEM token (when
       hopping from session 0) to CreateProcessAsUserW. */
    DWORD console_sid = WTSGetActiveConsoleSessionId();
    DWORD self_sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &self_sid);
    DWORD target_sid = (console_sid != 0xFFFFFFFF) ? console_sid : self_sid;

    HANDLE explorer = NULL;
    DWORD explorer_pid = 0;
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe;
            memset(&pe, 0, sizeof(pe));
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    DWORD ps = 0;
                    if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0 &&
                        ProcessIdToSessionId(pe.th32ProcessID, &ps) &&
                        ps == target_sid) {
                        explorer_pid = pe.th32ProcessID;
                        break;
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        if (!explorer_pid)
            explorer_pid = find_pid_by_name(L"explorer.exe");
    }
    if (explorer_pid) {
        explorer = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, explorer_pid);
    }
    DWORD flags = CREATE_SUSPENDED;
    STARTUPINFOEXW six;
    LPPROC_THREAD_ATTRIBUTE_LIST attr = NULL;
    memset(&six, 0, sizeof(six));
    six.StartupInfo.cb = sizeof(six);
    six.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
    six.StartupInfo.wShowWindow = SW_SHOWNORMAL;
    six.StartupInfo.lpDesktop = (LPWSTR)L"winsta0\\default";
    if (explorer) {
        SIZE_T attr_size = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
        attr = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attr_size);
        if (attr && InitializeProcThreadAttributeList(attr, 1, 0, &attr_size)) {
            if (UpdateProcThreadAttribute(attr, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                                          &explorer, sizeof(explorer), NULL, NULL)) {
                six.lpAttributeList = attr;
                flags |= EXTENDED_STARTUPINFO_PRESENT;
            }
        } else {
            HeapFree(GetProcessHeap(), 0, attr);
            attr = NULL;
        }
    }

    wchar_t cmdline[MAX_PATH + 4];
    wcscpy_s(cmdline, MAX_PATH + 4, L"\"");
    wcscat_s(cmdline, MAX_PATH + 4, mpnotify);
    wcscat_s(cmdline, MAX_PATH + 4, L"\"");

    {
        HANDLE tok = session_process_token(target_sid, L"winlogon.exe", NULL);
        if (tok) {
            BOOL ok2 = CreateProcessAsUserW(tok, mpnotify, cmdline,
                                            NULL, NULL, FALSE, flags,
                                            NULL, NULL, &six.StartupInfo, pi);
            CloseHandle(tok);
            if (ok2) {
                if (attr) {
                    DeleteProcThreadAttributeList(attr);
                    HeapFree(GetProcessHeap(), 0, attr);
                }
                if (explorer) CloseHandle(explorer);
                printf("[host] CreateProcessAsUser(mpnotify, session %lu,"
                       " desktop winsta0\\default) -> ok\n",
                       (unsigned long)target_sid);
                *host_pid_out = pi->dwProcessId;
                return pi->hProcess;
            }
            printf("[host] winlogon token spawn failed (err=%lu), falling back\n",
                   GetLastError());
        }
    }

    BOOL ok;
    if (attr && six.lpAttributeList) {
        ok = CreateProcessW(mpnotify, cmdline, NULL, NULL, FALSE, flags,
                            NULL, NULL, &six.StartupInfo, pi);
        printf("[host] CreateProcessW(mpnotify, parent=explorer) -> %s\n",
               ok ? "ok" : "failed");
    } else {
        ok = CreateProcessW(mpnotify, cmdline, NULL, NULL, FALSE, flags,
                            NULL, NULL, &six.StartupInfo, pi);
        printf("[host] CreateProcessW(mpnotify, parent=%s) -> %s\n",
               explorer ? "explorer" : "loader", ok ? "ok" : "failed");
    }
    if (attr) {
        DeleteProcThreadAttributeList(attr);
        HeapFree(GetProcessHeap(), 0, attr);
    }
    if (explorer) CloseHandle(explorer);
    if (!ok) {
        printf("[host] last error %lu\n", GetLastError());
        return NULL;
    }
    *host_pid_out = pi->dwProcessId;
    printf("[host] mpnotify.exe pid=%lu (suspended)\n", pi->dwProcessId);
    return pi->hProcess;
}

int wmain(int argc, wchar_t** argv) {
    RX_LOADER_VM_TIGER_START
    setvbuf(stdout, NULL, _IONBF, 0);
    robrun_cli_options opt;
    robrun_parse_cli(argc, (const wchar_t* const*)argv, &opt);

    const wchar_t* target_name = opt.target_name;
    const wchar_t* payload_path = opt.payload_path;
    int use_stdin = opt.use_stdin;
    int do_write = opt.do_write;
    int allow_marker = opt.allow_marker;
    int keep = opt.keep;
    int cleanup_only = opt.cleanup_only;

    if (opt.probe_only) {
        if (robrun_ensure_asio2() != 0) return 1;
        return run_probe();
    }

    /* If --stdin was specified by ringx-loader, ingest the framed PE image
       from STD_INPUT_HANDLE into RAM immediately so the payload never
       touches the filesystem. */
    uint8_t* stdin_payload_buf = NULL;
    size_t stdin_payload_len = 0;
    if (use_stdin) {
        HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
        if (robrun_read_framed_payload(win32_stdin_read_chunk, h_in,
                                       &stdin_payload_buf, &stdin_payload_len) != 0) {
            printf("ROBRUN_MAP_FAIL=1 (invalid stdin payload stream)\n");
            print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                      ROBRUN_BOOT_FAILURE_PIPELINE, 0,
                                      "Invalid in-memory payload stream");
            return 1;
        }
        printf("[stdin] received %zu-byte PE payload in memory (zero-disk)\n",
               stdin_payload_len);
    }

    printf("ROBRUN_LOADER_START target=%ls\n", target_name);
    if (cleanup_only) {
        cleanup_test_hosts();
        if (stdin_payload_buf) {
            SecureZeroMemory(stdin_payload_buf, stdin_payload_len);
            free(stdin_payload_buf);
        }
        return 0;
    }

    /* 1. driver + service */
    if (robrun_ensure_asio2() != 0) {
        printf("ROBRUN_DRIVER_FAIL=1\n");
        if (stdin_payload_buf) {
            SecureZeroMemory(stdin_payload_buf, stdin_payload_len);
            free(stdin_payload_buf);
        }
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 1,
                                  "Driver failed to start");
        return 1;
    }
    printf("ROBRUN_DRIVER_OK=1\n");

    (void)robrun_ensure_physmem_dacl();

    if (robrun_ensure_mpnotify_asuscert() != 0) {
        printf("ROBRUN_HOSTPATCH_FAIL=1\n");
        SetEnvironmentVariableW(L"RINGX_AUTH_TOKEN", NULL);
        SetEnvironmentVariableW(L"RINGX_AUTH_HWID", NULL);
        if (stdin_payload_buf) {
            SecureZeroMemory(stdin_payload_buf, stdin_payload_len);
            free(stdin_payload_buf);
        }
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 1,
                                  "Host preparation failed");
        return 1;
    }
    SetEnvironmentVariableW(L"RINGX_AUTH_TOKEN", NULL);
    SetEnvironmentVariableW(L"RINGX_AUTH_HWID", NULL);
    printf("ROBRUN_HOSTPATCH_OK=1\n");

    /* Safely unmap PML4 identity slot & terminate any stale mpnotify host
       so Local\IgniteRobRunPhysicalMap mutex never collides */
    cleanup_test_hosts();

    /* 2. target: reuse explicit PID from ringx-loader or find running process by name.
       In standalone test mode, try to start from System32/Steam if not running, or
       wait up to 120 seconds when launched via --stdin. */
    DWORD target_pid = opt.target_pid ? (DWORD)opt.target_pid : find_pid_by_name(target_name);
    int we_started_target = 0;
    if (!target_pid && use_stdin) {
        for (int wait_i = 0; wait_i < 1200 && !target_pid; wait_i++) {
            target_pid = find_pid_by_name(target_name);
            if (!target_pid) Sleep(100);
        }
    }
    if (!target_pid) {
        wchar_t path[MAX_PATH];
        GetSystemDirectoryW(path, MAX_PATH);
        wcscat_s(path, MAX_PATH, L"\\");
        wcscat_s(path, MAX_PATH, target_name);
        wchar_t cmdline[MAX_PATH + 4];
        wcscpy_s(cmdline, MAX_PATH + 4, L"\"");
        wcscat_s(cmdline, MAX_PATH + 4, path);
        wcscat_s(cmdline, MAX_PATH + 4, L"\"");
        DWORD new_pid = 0;
        BOOL started = start_console_process(path, cmdline, &new_pid);
        if (!started) {
            /* not a System32 app: try the Steam install of ROB RUN */
            wchar_t alt[MAX_PATH];
            wcscpy_s(alt, MAX_PATH, L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Rob Run\\");
            wcscat_s(alt, MAX_PATH, target_name);
            wcscpy_s(cmdline, MAX_PATH + 4, L"\"");
            wcscat_s(cmdline, MAX_PATH + 4, alt);
            wcscat_s(cmdline, MAX_PATH + 4, L"\"");
            started = start_console_process(alt, cmdline, &new_pid);
        }
        if (!started) {
            printf("ROBRUN_TARGET_FAIL=1 (cannot start %ls, err=%lu)\n",
                   target_name, GetLastError());
            if (stdin_payload_buf) {
                SecureZeroMemory(stdin_payload_buf, stdin_payload_len);
                free(stdin_payload_buf);
            }
            print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                      ROBRUN_BOOT_FAILURE_PROCESS_NOT_FOUND, 1,
                                      "Game process not found. Please start the game first.");
            return 1;
        }
        target_pid = new_pid;
        we_started_target = 1;
        printf("[target] started %ls pid=%lu\n", target_name, target_pid);
        Sleep(2500);
    } else {
        printf("[target] reusing running %ls pid=%lu\n", target_name, target_pid);
    }

    HANDLE target = NULL;
    uint64_t marker_va = 0;
    uint8_t pattern[MARKER_SIZE];
    for (int i = 0; i < MARKER_SIZE; i++) pattern[i] = (uint8_t)('A' + (i % 26));

    if (allow_marker) {
        for (int i = 0; i < 10 && !target; i++) {
            DWORD pid = find_pid_by_name(target_name);
            if (!pid) { Sleep(700); continue; }
            target_pid = pid;
            HANDLE t = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ |
                                   PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
                                   FALSE, pid);
            if (!t) { Sleep(500); continue; }
            Sleep(1200);
            DWORD cur = find_pid_by_name(target_name);
            if (cur == pid) {
                target = t;
                printf("[target] stable pid=%lu\n", (unsigned long)pid);
            } else {
                CloseHandle(t);
                if (cur)
                    printf("[target] relaunch %lu -> %lu\n",
                           (unsigned long)pid, (unsigned long)cur);
            }
        }
        if (target) {
            marker_va = (uint64_t)VirtualAllocEx(target, NULL, MARKER_SIZE,
                                                 MEM_COMMIT | MEM_RESERVE,
                                                 PAGE_READWRITE);
            if (marker_va) {
                SIZE_T w = 0;
                if (!WriteProcessMemory(target, (LPVOID)marker_va,
                                        pattern, MARKER_SIZE, &w) || w != MARKER_SIZE) {
                    printf("[target] marker write failed (err=%lu); using physical-only mode\n",
                           GetLastError());
                    VirtualFreeEx(target, (LPVOID)marker_va, 0, MEM_RELEASE);
                    marker_va = 0;
                }
            } else {
                printf("[target] VirtualAllocEx failed (err=%lu); using physical-only mode\n",
                       GetLastError());
            }
        }
    }
    if (!marker_va) {
        do_write = 0;
        printf("[target] physical-only discovery pid=%lu (no marker)\n",
               (unsigned long)target_pid);
    } else {
        printf("[target] marker planted at 0x%llX (%d bytes)\n",
               (unsigned long long)marker_va, MARKER_SIZE);
    }

    /* 3. host */
    PROCESS_INFORMATION host_pi;
    DWORD host_pid = 0;
    HANDLE host = open_host_with_explorer_parent(&host_pi, &host_pid);
    if (!host) {
        printf("ROBRUN_HOST_FAIL=1\n");
        if (stdin_payload_buf) {
            SecureZeroMemory(stdin_payload_buf, stdin_payload_len);
            free(stdin_payload_buf);
        }
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 1,
                                  "Host process creation failed");
        return 1;
    }

    /* 4. pathless manual map at 0x180000000 (from RAM when --stdin, else from file) */
    robrun_mapped_image img;
    int map_rc = use_stdin
        ? robrun_manual_map_memory(host, stdin_payload_buf, stdin_payload_len, &img)
        : robrun_manual_map(host, payload_path, &img);
    if (stdin_payload_buf) {
        SecureZeroMemory(stdin_payload_buf, stdin_payload_len);
        free(stdin_payload_buf);
        stdin_payload_buf = NULL;
    }
    if (map_rc != 0) {
        printf("ROBRUN_MAP_FAIL=1\n");
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 2,
                                  "Payload manual mapping failed");
        return 1;
    }

    /* 5. params + thread */
    robrun_params prm;
    memset(&prm, 0, sizeof(prm));
    prm.magic = ROBRUN_PARAMS_MAGIC;
    prm.api_version = ROBRUN_PARAMS_VERSION;
    prm.flags = do_write ? ROBRUN_FLAG_WRITE_DEMO : 0;
    prm.host_pid = host_pid;
    prm.target_pid = target_pid;   /* exact match, not just name */
    if (target) {
        PROCESS_BASIC_INFORMATION_MIN pbi;
        memset(&pbi, 0, sizeof(pbi));
        typedef LONG (NTAPI *fn_qip)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_qip qip = (fn_qip)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                            "NtQueryInformationProcess");
        ULONG rl = 0;
        if (qip && qip(target, 0 /* ProcessBasicInformation */,
                       &pbi, sizeof(pbi), &rl) == 0) {
            prm.reserved4 = (uint32_t)(uintptr_t)pbi.PebBaseAddress;         /* PEB low */
            prm.reserved3 = (uint32_t)((uint64_t)pbi.PebBaseAddress >> 32);  /* PEB high */
        }
    }
    prm.marker_va = marker_va;
    prm.marker_size = marker_va ? MARKER_SIZE : 0;
    {
        LARGE_INTEGER t;
        QueryPerformanceCounter(&t);
        prm.write_tick = (uint64_t)t.QuadPart;
    }
    {
        uint64_t kb = 0;
        if (GetPhysicallyInstalledSystemMemory(&kb))
            prm.ram_upper = kb * 1024ull;
    }
    {
        uint64_t bases[64], sizes[64];
        int n = robrun_read_smbios_ranges(bases, sizes, 64);
        if (n <= 0)
            n = robrun_read_ram_ranges(bases, sizes, 64);
        if (n > 0) {
            uint64_t top = 0;
            prm.ram_range_count = (uint32_t)n;
            for (int k = 0; k < n; k++) {
                prm.ram_ranges[k].base = bases[k];
                prm.ram_ranges[k].size = sizes[k];
                if (bases[k] + sizes[k] > top) top = bases[k] + sizes[k];
            }
            for (int k = 0; k < n; k++)
                printf("[smbios] range %d: 0x%llX +0x%llX\n", k,
                       (unsigned long long)bases[k],
                       (unsigned long long)sizes[k]);
            if (top > prm.ram_upper)
                prm.ram_upper = top;
            /* Always allow physical address space headroom above installed RAM
               for PCIe/MMIO holes (typical 64 GB Intel systems place top RAM
               up to ~68-72 GB physical). */
            if (prm.ram_upper < 0x1200000000ull)
                prm.ram_upper = 0x1200000000ull; /* 72 GiB physical ceiling */
            printf("[rammap] using %d firmware RAM ranges, top=0x%llX\n",
                   n, (unsigned long long)prm.ram_upper);
        }
    }
    {
        fn_NtQueryInformationProcess NtQueryInformationProcess =
            (fn_NtQueryInformationProcess)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
        PROCESS_BASIC_INFORMATION_MIN pbi;
        memset(&pbi, 0, sizeof(pbi));
        if (NtQueryInformationProcess &&
            NtQueryInformationProcess(host, 0 /* ProcessBasicInformation */,
                                      &pbi, sizeof(pbi), NULL) == 0) {
            prm.host_peb = (uint64_t)pbi.PebBaseAddress;
            printf("[host] PEB at 0x%llX\n", (unsigned long long)prm.host_peb);
        }
    }
    wcscpy_s(prm.target_name, 60, target_name);
    {
        robrun_ntdata ntd;
        if (robrun_resolve_ntdata(&ntd) == 0 && ntd.kernel_base && ntd.psi_rva) {
            prm.nt_base = ntd.kernel_base;
            prm.psi_rva = ntd.psi_rva;
        }
    }
    {
        for (int ki = 0; ki < RR_KLASS_COUNT; ki++) prm.il2cpp_type_def_idx[ki] = -1;
        int n_kl = rr_il2cpp_resolve_from_pid((uint32_t)target_pid,
                                              &prm.il2cpp_meta_version,
                                              &prm.il2cpp_type_info_table_rva,
                                              prm.il2cpp_type_def_idx);
        printf("[meta] v%u table_rva=0x%X resolved=%d/%d (ue=%d gm=%d bm=%d)\n",
               prm.il2cpp_meta_version, prm.il2cpp_type_info_table_rva,
               n_kl > 0 ? n_kl : 0, RR_KLASS_COUNT,
               prm.il2cpp_type_def_idx[RR_K_UNITY_ENTRY],
               prm.il2cpp_type_def_idx[RR_K_GAME_MODEL],
               prm.il2cpp_type_def_idx[RR_K_BATTLE_MODEL]);
    }

    if (robrun_write_params(host, &img, &prm) != 0) {
        printf("ROBRUN_MAP_FAIL=1\n");
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 2,
                                  "Failed to write payload parameters");
        return 1;
    }

    fn_NtCreateThreadEx NtCreateThreadEx = (fn_NtCreateThreadEx)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateThreadEx");
    if (!NtCreateThreadEx) {
        printf("ROBRUN_MAP_FAIL=1 (no NtCreateThreadEx)\n");
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 2,
                                  "NtCreateThreadEx unavailable");
        return 1;
    }
    HANDLE thread = NULL;
    NTSTATUS st = NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, host,
                                   (LPVOID)(img.remote_base + img.entry_rva),
                                   NULL, 0, 0, 0, 0, NULL);
    if (st < 0) {
        printf("ROBRUN_MAP_FAIL=1 (NtCreateThreadEx 0x%lX)\n", (unsigned long)st);
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 2,
                                  "Payload thread creation failed");
        return 1;
    }
    printf("[host] payload thread started\n");

    /* 6. poll params; trace stage transitions (fast window first) */
    robrun_params out;
    int done = 0;
    uint32_t last_stage = 0xFFFFFFFF;
    uint32_t last_pairs = 0;
    for (int i = 0; i < 60000; i++) { /* ~1 s fast poll + up to ~13 min at 50 ms */
        SIZE_T r = 0;
        BOOL ok = ReadProcessMemory(host, (LPCVOID)(img.remote_base + img.params_rva),
                                    &out, sizeof(out), &r) && r == sizeof(out);
        if (ok) {
            if (out.out_status != last_stage) {
                printf("ROBRUN_STAGE=%lu pairs=%lu crc=%lX peb=%llX ldr=%llX first=%llX f0=%llX pat=",
                       out.out_status, out.out_ioctl_pairs,
                       out.out_read_crc,
                       (unsigned long long)out.out_self_cr3,
                       (unsigned long long)out.out_target_cr3,
                       (unsigned long long)out.out_target_eproc,
                       (unsigned long long)out.out_target_base);
                for (int k = 0; k < 40; k++) printf("%02x", out.out_pattern[k]);
                printf(" (iter %d)\n", i);
                last_stage = out.out_status;
            } else if (out.out_ioctl_pairs != last_pairs) {
                printf("ROBRUN_PROGRESS stage=%lu pairs=%lu (iter %d)\n",
                       out.out_status, out.out_ioctl_pairs, i);
                last_pairs = out.out_ioctl_pairs;
            }
            if (out.out_done) { done = 1; break; }
        } else {
            if (last_stage != 0xFFFFFFFE) {
                DWORD ec = 0;
                GetExitCodeProcess(host, &ec);
                /* one last best-effort read: the VEH record may still be alive */
                for (int rtry = 0; rtry < 3; rtry++) {
                    if (ReadProcessMemory(host, (LPCVOID)(img.remote_base + img.params_rva),
                                          &out, sizeof(out), NULL))
                        break;
                    Sleep(2);
                }
                if (ReadProcessMemory(host, (LPCVOID)(img.remote_base + img.params_rva),
                                      &out, sizeof(out), NULL)) {
                    printf("ROBRUN_FINAL_STAGE=%lu pat=", out.out_status);
                    for (int k = 0; k < 32; k++) printf("%02x", out.out_pattern[k]);
                    printf("\n");
                }
                /* is the target still alive when the payload failed? */
                {
                    DWORD tec = 0;
                    if (target && GetExitCodeProcess(target, &tec))
                        printf("ROBRUN_TARGET_ALIVE=%lu exit=0x%08lX (pid=%lu)\n",
                               (unsigned long)(tec == STILL_ACTIVE), (unsigned long)tec,
                               (unsigned long)target_pid);
                }
                printf("ROBRUN_PARAMS_UNREADABLE=1 last_stage=%lu host_exit=0x%08lX (iter %d)\n",
                       last_stage == 0xFFFFFFFF ? 0 : last_stage,
                       (unsigned long)ec, i);
                last_stage = 0xFFFFFFFE;
            }
        }
        if (i < 40000) Sleep(0); else Sleep(50);
    }
    (void)last_pairs;
    if (!done) {
        SIZE_T r = 0;
        if (ReadProcessMemory(host, (LPCVOID)(img.remote_base + img.params_rva),
                              &out, sizeof(out), &r) && r == sizeof(out)) {
            printf("ROBRUN_LAST_STAGE=%lu\n", out.out_status);
            printf("ROBRUN_LAST_IOCTL_PAIRS=%lu\n", out.out_ioctl_pairs);
        }
        write_host_dump(host, host_pid);
        printf("ROBRUN_TIMEOUT=1\n");
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_ENTRY_NOT_OBSERVED, 2,
                                  "Payload bootstrap timed out");
        return 1;
    }
    printf("ROBRUN_STATUS=%lu\n", out.out_status);
    printf("ROBRUN_SELF_CR3=0x%llX\n", (unsigned long long)out.out_self_cr3);
    printf("ROBRUN_TARGET_CR3=0x%llX\n", (unsigned long long)out.out_target_cr3);
    printf("ROBRUN_TARGET_EPROC=0x%llX\n", (unsigned long long)out.out_target_eproc);
    printf("ROBRUN_TARGET_BASE=0x%llX\n", (unsigned long long)out.out_target_base);
    printf("ROBRUN_IDENTITY_VA=0x%llX\n", (unsigned long long)out.out_identity_va);
    printf("ROBRUN_IOCTL_PAIRS=%lu\n", out.out_ioctl_pairs);
    printf("ROBRUN_WRITTEN=");
    for (int k = 0; k < 48; k++) printf("%02x", out.out_written[k]);
    printf("\n");
    printf("ROBRUN_READ_CRC=0x%08lX\n", out.out_read_crc);

    /* Wait up to 3.0s for gui_thread + feat_tick() to initialize SDL,
       resolve ROB RUN modules (UnityPlayer.dll + GameAssembly.dll + GOM),
       and run the automatic physical R/W self-test. */
    for (int gw = 0; gw < 30; gw++) {
        Sleep(100);
        robrun_params fin;
        if (ReadProcessMemory(host, (LPCVOID)(img.remote_base + img.params_rva),
                              &fin, sizeof(fin), NULL)) {
            out = fin;
            if (out.out_dbg[63] >= 60 && out.out_dbg[49] != 0)
                break;
        }
    }
    printf("ROBRUN_FINAL_PAT=");
    for (int k = 0; k < 64; k++) printf("%02x", out.out_pattern[k]);
    printf("\n");
    u32 pcrc = 0xFFFFFFFFu;
    for (int i = 0; i < MARKER_SIZE; i++) {
        pcrc ^= pattern[i];
        for (int k = 0; k < 8; k++)
            pcrc = (pcrc >> 1) ^ (0xEDB88320u & (0u - (pcrc & 1)));
    }
    pcrc ^= 0xFFFFFFFFu;
    int read_ok = marker_va != 0 &&
                  (memcmp(out.out_pattern, pattern, MARKER_SIZE) == 0 ||
                   (out.out_read_crc == pcrc && out.out_status == ROBRUN_STATUS_OK));
    printf("ROBRUN_DBG=");
    for (int k = 0; k < 64; k++) printf("%02x", out.out_dbg[k]);
    printf("\n");
    {
        unsigned int r_ops = (unsigned int)out.out_dbg[56] |
                             ((unsigned int)out.out_dbg[57] << 8) |
                             ((unsigned int)out.out_dbg[58] << 16);
        unsigned int w_ops = (unsigned int)out.out_dbg[59] |
                             ((unsigned int)out.out_dbg[60] << 8) |
                             ((unsigned int)out.out_dbg[61] << 16);
        printf("ROBRUN_GUI_STAGE=%u\n", (unsigned)out.out_dbg[63]);
        printf("ROBRUN_RW_SELFTEST=0x%02X\n", (unsigned)out.out_dbg[49]);
        printf("ROBRUN_CHAIN_STAGE=%u\n", (unsigned)out.out_dbg[48]);
        printf("ROBRUN_UNITY_MODULES=up:%u ga:%u gom:%u ue:%u cam:%u actors:%u\n",
               (unsigned)out.out_dbg[50], (unsigned)out.out_dbg[51],
               (unsigned)out.out_dbg[52], (unsigned)out.out_dbg[53],
               (unsigned)out.out_dbg[54], (unsigned)out.out_dbg[55]);
        printf("ROBRUN_PHYS_RW_OPS=reads:%u writes:%u\n", r_ops, w_ops);
    }
    printf("ROBRUN_READ_VERIFIED=%d\n", read_ok ? 1 : 0);

    int write_ok = 0;
    if (do_write && out.out_status == ROBRUN_STATUS_OK) {
        uint8_t final_buf[MARKER_SIZE];
        SIZE_T r = 0;
        if (ReadProcessMemory(target, (LPCVOID)marker_va, final_buf,
                              MARKER_SIZE, &r) && r == MARKER_SIZE) {
            int ok = 1;
            for (int i = 0; i < MARKER_SIZE; i += 8) {
                uint64_t v;
                memcpy(&v, final_buf + i, 8);
                if (v != prm.write_tick) { ok = 0; break; }
            }
            write_ok = ok;
        }
        printf("ROBRUN_WRITE_VERIFIED=%d\n", write_ok);
    }

    int discovery_ok = out.out_status == ROBRUN_STATUS_OK && out.out_target_cr3 != 0 &&
                       out.out_dbg[63] >= 60;
    int success = discovery_ok &&
                  (!marker_va || (read_ok && (!do_write || write_ok)));
    printf("ROBRUN_TARGET_DISCOVERED=%d\n", discovery_ok ? 1 : 0);
    printf("ROBRUN_TARGET_ACTIVE=%lu\n", out.out_target_active);
    printf("ROBRUN_REATTACH_COUNT=%lu\n", out.out_reattach_count);
    printf("ROBRUN_SMOKE_VERIFIED=%d\n", marker_va && success ? 1 : 0);

    /* The raw PML4 mapping has no Mm/VAD owner. Keep the host alive rather
       than risking MmDeleteProcessAddressSpace during process teardown. */
    if (!keep && we_started_target && target) {
        TerminateProcess(target, 0);
        printf("[cleanup] target terminated\n");
    }
    printf("[keep] host pid=%lu left running\n", host_pid);

    robrun_unload_local(&img);
    CloseHandle(thread);
    CloseHandle(host);
    if (target) CloseHandle(target);
    CloseHandle(host_pi.hThread);
    if (success) {
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_RETURNED,
                                  ROBRUN_BOOT_FAILURE_NONE, 3, "");
    } else {
        print_bootstrapper_status(ROBRUN_BOOT_OUTCOME_FAILED,
                                  ROBRUN_BOOT_FAILURE_PIPELINE, 2,
                                  "Target discovery or physical verification failed");
    }
    RX_LOADER_VM_TIGER_END
    return success ? 0 : 1;
}
