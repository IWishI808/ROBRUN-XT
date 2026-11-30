# ROB RUN External — Mission Goal

## The chain (ARTIC replica, all on ring1-amd)

1. **loader.exe** (admin, on ring1-amd):
   - deploys `AsIO2.sys` (SHA-256 a7860e11…) and starts the manual-start service `Asusgio2`
     → **the driver is running BEFORE mpnotify exists**.
   - adds the AES-128-ECB `ASUSCERT` resource to mpnotify so its direct
     AsIO2 open passes the IRP_MJ_CREATE caller gate.
   - creates **mpnotify.exe SUSPENDED with Explorer as reported parent**
     (`C:\Windows\System32\mpnotify.exe`, no args — ARTIC-identical).
   - **manually maps RR-EXT.exe into that mpnotify at 0x180000000**
     (pathless image, not in the PEB module list — ARTIC-identical), writes the
     params block into the `.params` section, starts the entry.

2. **RR-EXT payload (inside mpnotify — not a new process)**:
   - resolves ntdll from the host PEB by FNV-1a hash, follows forwarded exports.
   - opens AsIO2 directly and takes the single-instance mutex
     `Local\IgniteRobRunPhysicalMap`.
   - bootstraps through temporary views, then installs a randomized PML4/PDPT
     window of contiguous 1 GiB pages sized to cover physical RAM, unmaps the
     bootstrap view, and closes AsIO2;
     subsequent physical accesses are plain memcpys with no section handle/VAD.
   - resolves ntoskrnl and the `PsInitialSystemProcess` export inside mpnotify
     through native module/file APIs (no loader-side PSAPI resolution).
   - scans the **low stub `[0, 0x90000)`** for the System CR3, validates the
     ntoskrnl MZ and requires `PsInitialSystemProcess->DirectoryTableBase` to
     equal the candidate, then uses the recovered fixed EPROCESS offsets.
   - walks `ActiveProcessLinks` to find the host (by pid) and the target
     (by name) → records EPROCESS / image base / CR3 like ARTIC's global record.
   - reads + writes the target through the CR3 walk (cached page-table pages),
     verifying the planted marker (`ROBRUN_SMOKE_VERIFIED=1`).
   - spawns one fullscreen **`Menu` / `SDL_app` window** through statically
     linked SDL2, with menu controls and ESP drawing in the same frame loop.
   - remains alive until reboot so Mm never tears down the untracked raw PML4E.

## Acceptance criteria (definition of "over")

- [x] `ROBRUN_SMOKE_VERIFIED=1` — PROVEN with charmap.exe (notepad's Store-app chain
      is wedged on this box after repeated kill cycles; charmap is a plain Win32 app).
      Chain: driver → ASUSCERT → mpnotify (Explorer parent, session 1 desktop) →
      pathless map → structural scan → walk → read+write verified.
- [x] RR-EXT menu window: created on the user's desktop (session 1,
      winsta0\default), GUI stage 60 (message loop), mpnotify survives.
      Live marker read (1 s timer) + READ TEST / WRITE TICK buttons wired.
- [x] Same chain passes with `ROB RUN.exe` as the target — SMOKE_VERIFIED=1,
      marker read verified against the game's memory.
- [x] No kernel bugchecks during the final runs.

## Session notes (2026-11-29)

- EasyAntiCheat (FC27.exe) running on the box blocks \Device\PhysicalMemory
  access through the driver (0xC0000022); close FC27/Steam before test runs.
- The loader session-hops both the host and the target to the console session's
  winsta0\default — running them from SSH/WMI puts them in invisible session 0.
- notepad.exe (Store app) handoff chain can wedge after kill cycles; charmap.exe
  is a reliable plain-Win32 smoke target.
- AsIO2 maps views PAGE_NOCACHE (0x204) — coherence handled by clflush in the
  engine's write paths.

## Current state (2026-11-29)

- Loader → host → manual map → payload: WORKING (proven repeatedly).
- Structural System-EPROCESS scan: WORKING (System EPROCESS + DTB + target
  EPROCESS/base/CR3 all found and validated on the last run).
- Identity window: verification passed (window read == temp read).
- Remaining failure: the FIRST target marker read (stage 7). Instrumenting the
  exact engine error now, then iterating on ring1-amd until green.
