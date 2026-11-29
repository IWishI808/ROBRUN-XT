# ROB RUN External — Mission Goal

## The chain (ARTIC replica, all on ring1-amd)

1. **loader.exe** (admin, on ring1-amd):
   - deploys `AsIO2.sys` (SHA-256 a7860e11…) and starts the manual-start service `Asusgio2`
     → **the driver is running BEFORE mpnotify exists**.
   - patches `C:\Windows\System32\mpnotify.exe` with the AES-128-ECB `ASUSCERT`
     RCDATA resource (backup `.orig`) so the driver's IRP_MJ_CREATE caller gate
     accepts our host (backup/restore handled).
   - creates **mpnotify.exe SUSPENDED with Explorer as reported parent**
     (`C:\Windows\System32\mpnotify.exe`, no args — ARTIC-identical).
   - **manually maps RR-EXT.exe into that mpnotify at 0x180000000**
     (pathless image, not in the PEB module list — ARTIC-identical), writes the
     params block into the `.params` section, starts the entry.

2. **RR-EXT payload (inside mpnotify — not a new process)**:
   - resolves ntdll from the host PEB by FNV-1a hash, follows forwarded exports.
   - opens `\\.\Asusgio2`, takes the single-instance mutex
     `Local\IgniteRobRunPhysicalMap`.
   - maps **one persistent 256 GiB view** of `\Device\PhysicalMemory` (phys 0)
     = the identity window; every later access is a plain memcpy — zero IOCTLs.
   - structurally scans RAM for the **System EPROCESS** (pid 4, "System",
     kernel-VA links at the offsets verified for build 26200.9974), validates
     the DTB by walking ntoskrnl to its MZ and by requiring the live
     PsInitialSystemProcess pointer to resolve back to the candidate.
   - walks `ActiveProcessLinks` to find the host (by pid) and the target
     (by name) → records EPROCESS / image base / CR3 like ARTIC's global record.
   - reads + writes the target through the CR3 walk (cached page-table pages),
     verifying the planted marker (`ROBRUN_SMOKE_VERIFIED=1`).
   - spawns the **RR-EXT menu window** (owner-drawn cheat menu) with live
     marker read (1 s timer) and READ TEST / WRITE TICK buttons.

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
