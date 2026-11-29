# OpenCode session export

- Title: Extract ARTIC host-creation and engine details
- Directory: /Users/youssi/Documents/Git/rob-run-externa
- Started: 2026-11-26 01:46:31 UTC
- Messages: 23

## USER

You are a subagent spawned by another session.
Thoroughness: very thorough. You are researching reverse-engineering evidence in /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ (local files, read directly — do NOT use ssh).

Two research goals:

GOAL A — ARTIC's mpnotify.exe host creation, to reproduce it exactly:
Sources: 20261125-mpnotify-behavior-audit.md, 20261125-hidden-process-audit.md, process-start-capture-20261125-live.jsonl, createprocess-capture.log, dump-mpnotify-6068.ps1, watch-artic-payload.ps1, mpnotify-capture-20261125/, mpnotify-6068-service-window.json
Answer:
1. The exact command line / arguments with which mpnotify.exe was observed running under ARTIC (search the JSONL and capture logs for "mpnotify" entries, quote the raw record fields: image path, command line, parent).
2. When mpnotify appeared relative to ARTIC's flow (pre-key/post-key?), how long it lived, and whether multiple instances appeared (PIDs 6068, 3608, 11820 mentioned in files).
3. What the audit docs concluded about how the payload image at 0x180000000 was established (allocation type, protection, when writes happened) and anything about thread creation inside the host.
4. Any evidence of the named mutex Local\IgniteRobRunPhysicalMap usage timing (when created relative to driver activity).
5. From dump-mpnotify-6068.ps1: how a VAD dump at a specific base was performed (which hypervisor script), and the exact artifact names produced.

GOAL B — the payload memory engine, to reimplement it exactly:
Sources: ida-mpnotify-physical.log, ida-mpnotify-memory-xrefs.log, ida-mpnotify-3608.log (decompilation log), PayloadCopyCapture.cs, PayloadCopySmoke.cs, run-payload-copy-smoke.ps1, 20261126-artic-robrun-ctf-findings.md section 15, HvEprocessPoolScan.cs, HvKernelProcessName.cs, HvProcess.cs
Answer:
1. For sub_180055070 (4-level page walk): quote the decompiled logic — how CR3 is masked/offset, each level's index shift, present-bit checks, large-page handling (which levels, shift used for 2MB/1GB), the physical mask constant, and what it returns on failure.
2. For sub_180053D18 (temporary map path): the exact 40-byte request construction (which field gets what), the IOCTL numbers used, and the copy loop between caller buffer and view (sizes handled: 1,2,4,8, bulk?).
3. For sub_180053A80 (copy through view): the exact direction semantics of a11 (0=read from view? 1=write?), and how it decides between using an existing view vs. the temporary path (context offset 0x18 nonzero check).
4. For sub_1800593E0 (high-level wrapper): the argument layout (RCX=ctx, RDX=va, R8=buf, R9=size, +0x28 write, +0x30 CR3, +0x38 cache selector), the 4KiB boundary splitting logic, and any thread-local/cached translation structure (what is cached: (CR3, VA>>12)→PA? lifetime? invalidation?).
5. Context structure: any evidence of what the "memory context" (RCX) contains at offsets 0x10/0x18/0x20 (section handle? view base? section object?) and its size.
6. From PayloadCopyCapture.cs: how the observer hook at RVA 0x372200 / 0x593EF was installed and what arguments were logged (the 8 fields) — this tells us the exact runtime calling convention of sub_1800593E0.
7. From HvEprocessPoolScan.cs / HvKernelProcessName.cs: the exact EPROCESS offsets used for the running Windows build (ImageFileName offset, DirectoryTableBase offset, pool tag 'Proc' value, ActiveProcessLinks offset, UniqueProcessId offset) and how the scan validated candidates. Quote the constants.
8. From run-payload-copy-smoke.ps1 and PayloadCopySmoke.cs: the smoke-test harness pattern on ENZO (how tests were compiled/run, output markers like BENIGN_COPY_OBSERVER_VERIFIED=1).

Return a compact structured report with file:line references for every claim.

## ASSISTANT

> [tool]   {"pattern": "**/*", "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis"}

> [tool]   {"command": "ls -la /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/"}

## ASSISTANT

I'll research both goals in parallel. Starting with the audit docs and key files.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/20261125-mpnotify-behavior-audit.md"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/20261125-hidden-process-audit.md"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/process-start-capture-20261125-live.jsonl"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/dump-mpnotify-6068.ps1"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/watch-artic-payload.ps1"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-6068-service-window.json"}

## ASSISTANT

Now let me explore the capture directory and search the createprocess log for mpnotify entries, plus read the CTF findings doc.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125"}

> [tool]   {"pattern": "mpnotify", "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/createprocess-capture.log", "limit": 60}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/20261126-artic-robrun-ctf-findings.md"}

## ASSISTANT

Now the GOAL B decompilation logs and C# sources.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-physical.log"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/PayloadCopyCapture.cs"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/PayloadCopySmoke.cs"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/run-payload-copy-smoke.ps1"}

## ASSISTANT

Now the memory-xrefs log, EPROCESS scan sources, and capture directory contents.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-memory-xrefs.log"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvEprocessPoolScan.cs"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvKernelProcessName.cs"}

## ASSISTANT

Now searching for sub_180055070's decompiled body and reading the rest of the xrefs log.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-more.log", "pattern": "0x180055070|sub_180055070|sub_1800593E0|sub_1800532B8", "limit": 30}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-memory-xrefs.log", "offset": 1506, "limit": 700}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvProcess.cs"}

## ASSISTANT

Found the page walker at ida-mpnotify-more.log:405. Let me read it plus locate sub_1800593E0's own body.

> [tool]   {"limit": 120, "offset": 380, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-more.log"}

> [tool]   {"limit": 50, "offset": 1, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-more.log"}

> [tool]   {"limit": 40, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis", "pattern": "sub_1800593E0\\(", "include": "ida-mpnotify-*.log"}

## ASSISTANT

> [tool]   {"limit": 80, "offset": 500, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-more.log"}

> [tool]   {"limit": 200, "offset": 2890, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-memory-xrefs.log"}

> [tool]   {"limit": 90, "offset": 40, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-more.log"}

## ASSISTANT

The page walker is complete. Now reading the rest of sub_1800593E0, the observer shellcode, and the capture directory files.

> [tool]   {"limit": 330, "offset": 3089, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-memory-xrefs.log"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload_copy_observer.s"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-11820-hv-process.txt"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125/window-owner.txt"}

## ASSISTANT

Now the remaining pieces: the rest of the wrapper's cache logic, shadow-translate helpers, VAD dump tooling, and the NPT capture log.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvUserVadDump.cs"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125/live-executable-mappings.txt"}

> [tool]   {"limit": 60, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125/mpnotify-capture.log"}

> [tool]   {"command": "grep -n \"sub_180058F58\\|sub_180059138\\|sub_180054240\\|sub_180052AE0\" /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-3608.log | head -40; echo ---; ls /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-smoke-20261125/ /Users/yous

## ASSISTANT

> [tool]   {"limit": 210, "offset": 6584, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-3608.log"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-smoke-20261125/events.txt"}

> [tool]   {"command": "grep -n \"mpnotify\" /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125/mpnotify-capture.log | head; echo ---; tail -20 /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125/mpnotify-capture.log"}

## ASSISTANT

The TLS-cached translation is now clear. Next: the real captured copy event (ground truth for the calling convention), the context-structure dumps, and the launcher creation records.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-runtime/events.txt"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-runtime/copy-controller-output.log"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && for f in payload-context.bin payload-context-second.bin payload-global-pointer.bin host-3608-context.bin host-3608-global-pointer.bin host-3608-first-code.bin; do echo \"== $f\"; xxd \"$f\" | head -12; done"}

> [tool]   {"limit": 30, "offset": 250, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-capture-20261125/mpnotify-capture.log"}

## ASSISTANT

The real captured event confirms the runtime calling convention. Now the VAD inventory output, the NPT capture tool, and pool-tag constants.

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/mpnotify-6068-strings.log"}

> [tool]   {"limit": 120, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvMpnotifyCapture.cs"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -rn \"0x636F7250\\|'Proc'\\|u\\\"Proc\\|636F7250\" --include=\"*.cs\" . | head -10; echo ---; grep -rln \"IgniteRobRun\" . | head; echo ---; grep -n \"IgniteRobRun\" mpnotify-6068-strings.log ida-mpnotify-*.log 2>

## ASSISTANT

> [tool]   {"limit": 150, "offset": 120, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvMpnotifyCapture.cs"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -ln \"VAD_BEGIN range=\" *.cs 2>/dev/null; echo ---; grep -rn \"prekey\\|pre-key\\|pre key\" --include=\"*.md\" --include=\"*.txt\" . | head -8; echo ---; grep -n \"11820\" startup3-final.log | head -8; echo ---; 

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && echo \"== host-3608-context.bin\"; xxd payload-copy-runtime/host-3608-context.bin | head -10; echo \"== host-3608-global-pointer.bin\"; xxd payload-copy-runtime/host-3608-global-pointer.bin; echo \"== smoke controller-

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"4D4746000\" startup3-final.log | head -6; echo ---; grep -n \"VAD_BEGIN\" HvTargetedStringScan.cs | head -3; grep -n \"HV_TARGET\\b\\|VAD_BEGIN\\|VAD_UNREADABLE\\|HIT pattern\" HvTargetedStringScan.cs | head 

## ASSISTANT

Let me read the rest of sub_180054240 (the context builder) in the xrefs log, and the remainder of sub_1800593E0's caller block at 0x3579.

> [tool]   {"limit": 130, "offset": 2205, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-memory-xrefs.log"}

> [tool]   {"limit": 90, "offset": 3560, "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-memory-xrefs.log"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"WriteAllBytes\\|vad-\\|DumpRegion\\|maximumRegion\\|MaximumRegion\" HvTargetedStringScan.cs | head -10; echo ---; sed -n '280,320p' HvTargetedStringScan.cs"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"Tag\\|Proc\\b\" HvEprocessPoolScan.cs HvKernelProcessName.cs | head; echo ---; grep -rn \"0x6F7250\\|'Pro\\|\\\"Proc\\\"\\|Proc'\\|PoolTag\" --include=\"*.cs\" . | head -12; echo ---; grep -n \"Proc\" HvPoolS

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -rn \"636F7250\\|'Proc'\\|Proc'\" --include=\"*.cpp\" --include=\"*.txt\" --include=\"*.log\" --include=\"*.md\" . 2>/dev/null | grep -iv \"process\\|procname\" | head -12"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -in \"tag\" eprocess-pool-scan-20261125.txt | head -5; echo ---; head -20 eprocess-pool-scan-20261125.txt; echo ---; grep -in \"tag\" dump-pool-scan-20261125.txt | head -5"}

## ASSISTANT

I now have all the evidence needed for both goals. Here is the consolidated report.

---

# RESEARCH REPORT — ARTIC mpnotify host + payload memory engine

All paths under `/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/` (written as `loader-analysis/…` below).

## GOAL A — ARTIC's mpnotify.exe host creation

### A1. Exact command line / image path / parent

- **Command line (ground truth, read from the target's own PEB via hypervisor)** — `loader-analysis/mpnotify-capture-20261125/mpnotify-capture.log:268`:
  ```
  TARGET_PEB seq=108 pid=7672 eprocess=0xFFFF808EB5C790C0 dtb=0x533923000 peb=0x894C87A000 params=0x1F067EF0000 path="C:\Windows\System32\mpnotify.exe" command="'C:\Windows\System32\mpnotify.exe'"
  ```
  i.e. **image path = `C:\Windows\System32\mpnotify.exe`, command line = `C:\Windows\System32\mpnotify.exe` with NO arguments**. (Inner quotes are the tool's escaping — `HvMpnotifyCapture.cs:121-125` reads `RTL_USER_PROCESS_PARAMETERS` at `peb+0x20`, `ImagePathName` at `params+0x60`, `CommandLine` at `params+0x70` as `UNICODE_STRING`s.)
- Creation event in the launcher's address space — `mpnotify-capture.log:266-267`:
  ```
  PROCESS_EVENT utc=2026-11-25T11:43:27.2598382Z seq=108 kind=10 pid=7672 eprocess=0xFFFF808EB5C790C0 cr3=0x533923000 image=0x7FF770530000 caller_cr3=0x4EEBD3000 name="mpnotify.exe"
  MPNOTIFY_LINK seq=108 launcher_cr3=0x4EEBD3000 same_caller_cr3=1
  ```
  `caller_cr3=0x4EEBD3000` = the ARTIC helper's CR3 (launcher `ojfo7s3uk7u130m2.exe` PID 6116, created 11:43:06.376, seq 90 — `20261125-hidden-process-audit.md:44-45`). Windows separately reported **Explorer** as the parent: parent PID 7628 for 6068 (`process-start-capture-20261125-live.jsonl:45`; live readback = `C:\WINDOWS\Explorer.EXE`, `hidden-process-audit.md:30`), parent PID 7820 `explorer.exe` for 7672 (`hidden-process-audit.md:48`). Audit conclusion: "The reported parent PID and the captured caller address space describe different observations… The exact launch or injection mechanism remains unverified" (`hidden-process-audit.md:52`; `20261126-artic-robrun-ctf-findings.md:53`).
- WMI record for the PID-6068 boot — `process-start-capture-20261125-live.jsonl:45`: `{"Kind":"PROCESS_START","Utc":"2026-11-25T12:54:36.1874605Z","ProcessId":6068,"ParentProcessId":7628,"Name":"mpnotify.exe","Path":"C:\\Windows\\System32\\mpnotify.exe"}` (no CommandLine field — `Win32_ProcessStartTrace` doesn't provide one; `createprocess-capture.log` contains **zero** `mpnotify` matches).
- Host image identity at creation: `mpnotify-capture.log:269-270` — `TARGET_IMAGE seq=108 base=0x7FF770530000 mz=1 sha256=3b54e91545a79f64c7d086d69f446727919ded11ff7c6b7f6dad9db8bf9c2b49` + one `MPNOTIFY_IMAGE_STATE` line (first page stable during the 5 s watch, re-read every 20 ms — `HvMpnotifyCapture.cs:218-244`).

### A2. Timing, lifetime, multiple instances

- **Start time (exact)**: `2026-11-25T12:54:34.8129545Z` — locked by `dump-mpnotify-6068.ps1:5`. WMI event delivered at 12:54:36.19 (`jsonl:45`).
- **Relative to ARTIC's flow**: helper (`ojfo7s3uk7u130m2.exe`, from `C:\Users\yo\Downloads\`) started 12:53:38→12:54:12 with several UAC `consent.exe` pairs (`jsonl:10,14,17,20,32,35`); `ROB RUN.exe` launched 12:54:01.672 (`jsonl:23`); `mpnotify.exe` appeared at 12:54:36 — ≈58 s after the first helper start, ≈35 s after the game. In the hypervisor NPT run: launcher created 11:43:06.376 → mpnotify created 11:43:27.260 (**20.9 s later**, in the launcher's CR3) (`hidden-process-audit.md:44-45`). "Pre-key" in the docs refers to the loader's pre-login state (`artic-static-20261125.md:6-9`); no capture pins mpnotify against the exact key-entry moment.
- **Lifetime of 6068**: live in Session 1 at 12:56:43 (`hidden-process-audit.md:30`), dumped at 13:14:08 (686,708,689 bytes, `hidden-process-audit.md:36`), **still live at 13:45 UTC** (`20261125-mpnotify-behavior-audit.md:10`). No observed termination.
- **Multiple instances — yes, one per launch, PIDs differ per boot**: 7672 (11:43:27, `mpnotify-capture.log:266`; owned the fullscreen `Menu`/`SDL_app` 1920×1080 window — `mpnotify-capture-20261125/window-owner.txt:3`), 6068 (12:54:36), 11648 (inserted 15:51:31 — `20261125-mpnotify-behavior-audit.md:37`, `startup3-final.log:42261`), 11820 (started 15:55:19, DTB `0x4D4746000` — `mpnotify-11820-hv-process.txt:1`; issued `IofCallDriver` to device `0xFFFF9D8DA98ED730` with `ioctl=0xA040A480` (seq 22924) and `0xA0402450` (seq 22927) at 15:55:20, 40-byte buffered inputs, buffers not captured — `startup3-final.log:91905,91918`; `behavior-audit:39`), 3088 (first verified 40-byte map/unmap capture, EPROCESS `0xFFFFBB8A3FB240C0`, DTB `0x531181000` — `behavior-audit:59`), 3608 (final host, EPROCESS `0xFFFFAB86A8E130C0`, CR3 `0x7079FB000`, 3,460 complete requests — `findings:119-127`). Earlier runs also recorded 7904 and 6528 (`hidden-process-audit.md:52`).
- Service events in the launch window (EasyAntiCheat, not ARTIC): `mpnotify-6068-service-window.json:30,3` — 7045 installs at 12:54:00.079 and 12:55:08.999.

### A3. How the 0x180000000 payload image was established

- **VAD attributes (hypervisor VAD scan of PID 6068)** — `mpnotify-6068-strings.log:4-5,10`: `VAD_BEGIN range=0x180000000-0x181F5E000 size=0x1F5E000 type=0 protection=6 private=0 path=""` — i.e. **MEM_PRIVATE, protection index 6 = PAGE_EXECUTE_READWRITE, no file path, 32,890,880 bytes**; first page `0x180000000-0x180001000` unreadable and last `0x181F59000-0x181F5E000` unreadable. Produced by `HvTargetedStringScan.cs` (format at `HvTargetedStringScan.cs:301`, exec filter at `HvUserVadDump.cs:176-187`, budget `MaximumRegion=0x4000000` at `HvTargetedStringScan.cs:12`).
- **Establishment**: never captured at allocation time. Conclusions from evidence: `.text` of the signed host byte-identical to disk (8,192 bytes, zero diffs; other sections have runtime changes) — `behavior-audit:12`; the region is outside the PEB module list (74 modules, none covering it) — `behavior-audit:16`; "This proves an externally mapped image, not a normal DLL load" — `behavior-audit:73`; the recovered image "supports manual allocation, image writes, relocations, and import resolution. This is consistent with a BlackBone-style manual PE map" — `findings:57`. First page is zero in the reconstruction because reads failed — "do not distinguish deliberate header erasure from an unmapped or inaccessible page" (`behavior-audit:16`, `findings:33`). Determinism: the first code page `0x180001000` matched all 4,096 bytes across hosts (`findings:55`); 11,656 unwind entries recovered at RVA `0x1F34000`.
- **When writes happened**: no write-time capture. The image was already fully populated when first dumped (13:14 minidump; later hypervisor scan), 99.93 % recoverable, sha256 `662d555ae0630eed79bad3db84a9c6e431545c460b9e989db1c00bc2305c798a`, 24,576 unreadable bytes (`behavior-audit:16`).
- **Thread creation inside the host**: no ARTIC-side thread-creation evidence was captured (the NPT capture watches only `PspInsertProcess`, kind=10 — `HvMpnotifyCapture.cs:16,199`). The only thread-RIP tooling is the analyst's sampler (`HvUserVadDump.cs:228-255`: thread list `EPROCESS+0x370`, ETHREAD at `link-0x578`, TID at `+0x508+8`, KTRAP_FRAME at `+0x90`, RIP at `trap+0x168`). The `CreateRemoteThread` use at `findings:213` is the analyst's own dumper DLL, not ARTIC.

### A4. `Local\IgniteRobRunPhysicalMap` mutex timing

- String located in the payload at `0x1817BF168` (`mpnotify-6068-strings.log:7-8`).
- Decompiled usage — `ida-mpnotify-memory-xrefs.log:751-761` (in init routine `sub_1800551E8`):
  ```c
  if ( *(_QWORD *)(a4 + 96) != 0 ) return 0;                       // re-entry guard at +0x60
  MutexA_ptr = CreateMutexA_ptr(a4, a2, 0, 0, aLocalIgniterob);    // "Local\IgniteRobRunPhysicalMap"
  if ( MutexA_ptr == 0 ) return 0;
  if ( (unsigned int)GetLastError_ptr() == 183 ) { CloseHandle_ptr(...); return 0; }  // already running
  *(_QWORD *)(v6 + 96) = MutexA_ptr;
  ```
  ( corroborated by `findings:59,284`, `behavior-audit:18`.)
- **Ordering vs driver activity (structural)**: the device handle is opened and stored at ctx+88 **after** the mutex block — `xrefs:868-869` (`v56 = sub_1800535D4(...); *(_QWORD *)(v57 + 88) = v56;`), and `sub_180053D18` bails if `*(ctx+88) == -1` (`ida-mpnotify-physical.log:223-226`). So mutex creation precedes the first ASUS IOCTL. Runtime: the first ASUS calls from a fresh mpnotify (11820) occurred ~1 s after process creation (15:55:19 → 15:55:20, `startup3-final.log:91905,91918`), so the mutex must be created within that first second on the standard path. No runtime capture of the `CreateMutexA` moment itself exists in these files.

### A5. Dump methodology + artifact names

- `dump-mpnotify-6068.ps1` is **not** a VAD dump — it is the target-locked full-process **minidump**: identity lock on PID/name/path/start-time (`:3-19`), `OpenProcess(0x0410)` (`:45`), `MiniDumpWriteDump` with `dumpType 0x00020002` (`:58-66`), output `C:\Users\yo\AppData\Local\Temp\ring1-ctf-live\mpnotify-6068-20261125-125434-full.dmp` (`:6`), emits `DUMP_COMPLETE` JSON with Bytes + SHA256 (`:81-90`). Result: 686,708,689 bytes, sha256 `89708a42…` (`behavior-audit:12`).
- The **VAD-region dump at 0x180000000** was done by the hypervisor script **`HvUserVadDump.cs`** (`HvUserVadDump.exe`): walks the VAD tree from `EPROCESS+0x558` (`:148`), decodes `StartingVpn/EndingVpn` at `+0x18/+0x1C/+0x20/+0x21` and `VadFlags` at `+0x30` (`type=(flags>>4)&7`, `protection=(flags>>7)&0x1F`, `private=(flags>>20)&1`) (`:168-175`), resolves the file path for type==2 via Subsection→ControlArea+0x40→FileObject+0x58 (`:179-186`), filters executable pathless regions, reads page-by-page with the target CR3 (`:208-215`), and writes the exact artifacts:
  - `vad-<START:016X>-<SIZE:X>.bin` → **`vad-0000000180000000-1F5E000.bin`** (`:216`)
  - **`vad-metadata.tsv`** with columns `start, size, path, missing, sha256, name` (`:218-227`)
  (referenced as "Region dump"/"Region metadata" at `behavior-audit:16`).
- The VAD **inventory** (string hits inside the region) came from `HvTargetedStringScan.cs` → `mpnotify-6068-strings.log`.

---

## GOAL B — The payload memory engine

### B1. `sub_180055070` — 4-level page walk (`ida-mpnotify-more.log:405-514`)

- CR3/entry base: `v9 = *(_QWORD *)(a4 + 32);` (ctx+0x20); `if (v9 == 0) return 0;` (`:441-443`). The CR3 is used **raw** (no mask applied in the walker; assumed page-aligned); the physical mask is applied per-entry: **`0xFFFFFFFFFF000`** (40-bit).
- Level 1 (PML4): `sub_180053D18(a4, a2, v9 + 8 * ((a3 >> 39) & 0x1FF), a4, &a7, 8u, …, 0, 1)`, then `|| (a7 & 1) == 0` → present check (`:445-446`). Every level read is an **8-byte read** through the physical helper with direction=0, validation-skip a12=1.
- Level 2 (PDPT): address = `(entry & 0xFFFFFFFFFF000) | (8 * ((a3 >> 30) & 0x1FF))`; present check (`:447-460`).
- **1 GB large page at PDPT**: `if ((a7 & 0x80u) != 0) { v14 = a7 & 0xFFFFFFFFFF000; v15 = a3 & 0x3FFFFFFF; return v15 + v14; }` (`:464-469`).
- Level 3 (PD): `(entry & 0xFFFFFFFFFF000) | (8 * ((a3 >> 21) & 0x1FF))`; present check (`:470-486`).
- **2 MB large page at PD**: `if ((a7 & 0x80u) != 0) { …; v15 = a3 & 0x1FFFFF; return v15 + v14; }` (`:487-492`).
- Level 4 (PT): `(entry & 0xFFFFFFFFFF000) | (8 * ((a3 >> 12) & 0x1FF))`; present check; **return `a3 & 0xFFF | entry & 0xFFFFFFFFFF000`** (`:493-508`).
- **Failure return: 0** (every early exit, `:510-513`).
- Contrast: the wrapper's fresh walker `sub_180058F58` **rejects** the PDPT PS bit (`(SBYTE8(v29) & 0x80u) == 0`, `ida-mpnotify-3608.log:6647`) and requires `(entry & 0x61) == 0x61` on PML4Es when the CR3 differs from the current one (`:6630`); it handles only 2 MB pages (`:6663-6664`).

### B2. `sub_180053D18` — temporary map path (`ida-mpnotify-physical.log:130-422`)

- Flow: `a12 == 0` → context validation via `sub_1800532B8`, fail → return 0 (`:219-220`); `*(ctx + 0x18) != 0` → existing view, delegate to `sub_180053A80` (`:221-222`); else `v17 = ctx + 88`, `*v17 == -1` → return 0 (no device handle) (`:223-226`).
- **40-byte request construction** (`:227-231`, locals at `[rsp+0x58]`): `v69[0] = size (a6)`, `v69[1] = physical address (a3)`, `v70` = 16 zero bytes (→ section handle @0x10, mapped view @0x18), `v71` = 0 (→ section object @0x20). Matches the driver-side five-field layout (`behavior-audit:49`, `findings:80-92`).
- IOCTLs (dynamic `DeviceIoControl`, FNV-1a-lowercase export hashing: seed `1919508678`→`224899961` for DeviceIoControl, `:253-263`; second resolver seed `3396275320`→`209530671`, `:400-410`):
  - Map: `v18(v17, v14, 2688590976LL, *v17, v69, 40)` → **`0xA040A480`**, 40-byte in/out buffer, `hDevice = *(ctx+0x58)` (`:272-273`); view = `v70.m128i_i64[1]`, 0 → fail (`:274-276`).
  - Copy (`:277-379`): `a11 != 0` (write) → helper `qword_181F306E8` (seed `1112876834` → hash `13150383`), source = caller buffer, dest = view; `a11 == 0` (read) → helper `qword_181F306D0` (seed `1224265731` → hash `559238054`), source = view, dest = caller buffer. Call shape `v31(v28, v29, src, dst, size)` (`:379`).
  - Unmap: `v53(v51, v52, 2688558160LL, *v51, v69, 40)` → **`0xA0402450`** with the same 40-byte buffer (now holding handle/view/object) (`:420`).
- Sizes handled: 1 byte (`xrefs:1947`), 4 bytes (`xrefs:1883`), 8 bytes inline, 0x1000 (`xrefs:2160`), 0x10000 (`xrefs:2198`), and arbitrary bulk via the dynamically resolved memcpy-style helpers (`physical.log:479-481,527-529,571`). Live-captured request sizes: 8×3452, 4×2, 4096×4, 65536×2 (`findings:129-136`).

### B3. `sub_180053A80` — copy through view (`ida-mpnotify-physical.log:425-577`)

- Guards: `a5 != 0 && a6 != 0`; overflow guard `a3 <= ~a6`; view base `v16 = *(_QWORD *)(a4 + 24)`; bound `v16 <= ~a6 - a3` (`:466-474`).
- **Direction: `a11=0` → read from the physical view into the caller buffer; `a11=1` → write from the caller buffer into the view** (confirmed at `behavior-audit:65`, `findings:157`).
- 8-byte fast paths: write `*(_QWORD *)(v16 + a3) = *a5; return 1;` (`:475-481`); read `*a5 = *(_QWORD *)(v16 + a3); return 1;` (`:525-528`). Here `v16 + a3` = **view_base + physical address** → the cached view is a 1:1 physical-memory window starting at PA 0.
- Other sizes: dynamically resolved copier — write path `qword_181F306C8` (seed `727712850`→`335645279`), read path `qword_181F306C0` (seed `2203079468`→`2140473157`), invoked as `v17(a5, j, src, dst, size)` (`:482-519, 530-566, 571`).
- Existing-view vs temporary decision is made by the **caller** `sub_180053D18`: `if (*(_QWORD *)(ctx + 0x18) != 0) return sub_180053A80(...)` — **the ctx+0x18-nonzero check** (`physical.log:221-222`); ctx+0x18 is set by init to the self-map VA of a 1 GiB-page identity map the payload installs into its own page tables (`xrefs:1210-1234`: scan ctx+0x28 PML4 entries for a free slot, write PML4E `0x17` (PFN 23), write 256 PDPTEs `(j<<30) | 0x87` (present|rw|user|PS), store the resulting VA at `v24[3]` = ctx+0x18, plus `v24[7] = v194; v24[8] = v401;`).

### B4. `sub_1800593E0` — high-level wrapper (`ida-mpnotify-memory-xrefs.log:2897-3174`; also `ida-mpnotify-3608.log:6789`)

- **Runtime-verified argument layout** (RCX=ctx, RDX=va, R8=buf, R9=size, `[rsp+0x28]`=write, `[rsp+0x30]`=request CR3, `[rsp+0x38]`=cache): `behavior-audit:79`, `findings:160-171`, smoke delegate `PayloadCopySmoke.cs:17-18`, and the **real captured event** `payload-copy-runtime/events.txt:1`:
  ```
  seq=1 write=0 address=0x7FFF5AC551C8 size=8 buffer=0x4E92CFF550 request_cr3=0x7F9D43000 caller_cr3=0x7079FB000 context=0x1923C8CA0F0 cache=337470551040 return=0x1800EF37E rip=0x180372226 data=
  ```
  The event passed the controller's sanity checks (`write ∈ {0,1}`, `size ≤ 0x100000000` — `PayloadCopyCapture.cs:302`), which is incompatible with the IDA-inferred 13-arg prototype (IDA itself warns prototypes are unreliable, `findings:281`).
- Validation: `if (a5 == 0 || (a6 - 1) > 0xFFFFFFFF || a3 > ~a6) return 0;` (`:2980`).
- Per-iteration flow: lock at `a4 + 528` (qword index → byte **0x1080**) (`:2983`); `sub_18027F560/580` enter/exit around translation only (`:2987,2993`); translate via **cache selector a13**: `a13 != 0 → sub_180059138` (TLS-cached) else `sub_180058F58` (fresh), passing `a12` = CR3 (`:2988-2991`); PA==0 → return 0 (`:2998`).
- **4 KiB boundary splitting**: `v28 = 4096 - (v24 & 0xFFF); if (remaining < v28) v28 = remaining;` (`:2994-2997`).
- Range validation: `if (v24 < 0x1000 || v24 >= a4[9])` (ctx+0x48 = physical upper bound) → return 0 (`:3156`); then scan the view-range vector `a4[13]..a4[15]` (byte offsets 0x68/0x70/0x78) of (base,size) pairs — `if (v24 >= *i && v24 < i[1] + *i) break;` else return 0 (`:3158-3164`); copy chunk via `sub_180053D18(v24, a4, buf + copied, chunk, a11, 0)` (`:3165`); loop until `size - copied == 0` → return 1 (`:3167-3173`).
- **Cached translation structures**:
  - Context-level PML4E cache at ctx+0x80..0x1080 (512 entries), used by `sub_180058F58` only when the request CR3 equals `*(qword_181F31C98 + 72)` (the global record's current CR3) — `ida-mpnotify-3608.log:6613-6623`; refreshed by `sub_1800526E0`, which re-reads the PML4 page at the current CR3, patches the cached entries, and **bumps the generation counter at ctx+4232** (`xrefs:2154-2170`).
  - Per-thread (TLS) cache — `sub_180059138` ("tls_cached_translation", `ida-mpnotify-3608.log:6688-6785`): array from `gs:[0x58]` (ThreadLocalStoragePointer) slot `dword_181F2F9CC`. Cached: CR3 (slot 2909), generation tag (slot 2908, compared to ctx+4232), single-entry page bases PDPT (2906), PD (2907), PT (856), and **four whole cached page-table pages**: PML4 page at +858 qwords (byte 6864), PDPT at +1370 (10960), PD at +1882 (15056), PT at +2394 (19152). On generation mismatch or CR3 change: zero the slots and `memset(page-cache, 0x4000)` then re-read pages via `sub_180053D18(..., 0x1000u, …, 0, 0)` (`:6716-6732`). So it caches **page-table pages keyed by (CR3, generation)** — not (VA>>12)→PA pairs; the PA is recomputed each call from cached pages. PD-level 2 MB honored (`:6765-6766`), PDPT PS rejected (`:6751`).

### B5. Memory context (RCX) structure

- **Context offsets proven from code**: +0x18 cached physical view base (`physical.log:221`; set at `xrefs:1234`); +0x20 PML4 base used by `sub_180055070` (`more.log:441`); +0x28 second PML4 base used for free-slot scans (`xrefs:1150`) and passed as request CR3 by a caller (`ida-mpnotify-3608.log:8037` passes `v24[5]`); +0x48 physical upper bound (`xrefs:3156`); +0x58 device handle (-1 sentinel) (`physical.log:223-226,272`); +0x68/0x70/0x78 vector of mapped (base,size) physical ranges (`xrefs:3000-3164`); +0x80 cached PML4Es (512×8B, `3608.log:6615`); **+0x1080 (4224) lock object** (`xrefs:3589`, `sub_18027F550(a4, a4+4224, …)` at `xrefs:2154`); **+0x1088 (4232) generation counter** (`xrefs:2169`). ⇒ context size **≥ 0x1090 bytes**.
- The **section handle/view/section-object trio at 0x10/0x18/0x20 belongs to the 40-byte ASUS request, not the context** (`behavior-audit:49`: "The helper writes the section handle at offset 0x10, the mapped virtual address at offset 0x18, and the referenced section object at offset 0x20").
- **Distinct "global record"** (128-byte dumps `payload-context.bin`, `payload-context-second.bin`, `payload-copy-runtime/host-3608-context.bin`; global pointer `payload-global-pointer.bin` = `0x20B17C6BE10`, `host-3608-global-pointer.bin` = `0x1923C8713C0` — different from the event's RCX `0x1923C8CA0F0`, so separate allocations): +0x00 = payload-image pointer `0x180BA7AA8`; +0x38 = target EPROCESS (`0xFFFFAB86A8F64080` in the 3608 dump / `0xFFFFBB8A3FB84080` older); +0x40 = target image base (`0x7FFF52A00000`); **+0x48 = target CR3 (`0x7F9D43000` / older `0x584C40000`)** — exactly the record the audits describe (`findings:185`, `behavior-audit:77`); +0x50 = cached "MZ…" DOS header of the target. The code reads this record's CR3 via `*(qword_181F31C98 + 72)` (`3608.log:6613`, `xrefs:3586`).

### B6. Observer hook installation (RVA 0x372200 cave / 0x593EF resume)

- Constants — `PayloadCopyCapture.cs:10-14`: `HookRva=0x593E0`, `StubRva=0x372200`, `Displaced=15`, `CaveSize=0xE00`, `LogSize=192`.
- Preflight: EPT translate of target+stub GPAs (hypercall type 2, `:260-264`); verify the exact 15-byte prologue `{48 8B C4, 48 89 58 08, 4C 89 48 20, 4C 89 40 18}` at the hook site (`:265-266`); verify the cave is zero-filled, write the 116-byte shellcode, verify, flush logs (`:267-271`); install via `install_ept_codepatch` = hypercall `CallInfo(25)` with a 16-byte parameter block `{u32 displaced=15, u64 stub VA}` (`:153-167,272-276`); the stub's resume address `target+15` (= RVA **0x593EF**) is patched into the shellcode's `0x41414141/0x42424242` halves (`:257-259`). Retirement: hypercall `CallInfo(11)` with 20 retries on result 2 (`:169-181`), then restore the cave.
- Stub (`payload_copy_observer.s`): after `push rcx`, spills **[rsp+0x30]→[rsp+0x10]** (entry `[rsp+0x28]` = write), **[rsp+0x38]→[rsp+0x18]** (entry `[rsp+0x30]` = request CR3), **[rsp+0x40]→[rsp+0x20]** (entry `[rsp+0x38]` = cache) (`:6-12`); triggers the log with `mov ecx, 0x0DA7C1A5; cpuid` (`:13-14`); preserves flags/GPRs (`:17-49`); replays the 15 displaced bytes (`:51-54`); jumps back via `push imm32; mov dword [rsp+4], imm32; ret` (`:55-56`).
- **Logged fields** (192-byte record; `PayloadCopyCapture.cs:286-297`): 0x08 context (RCX), 0x10 address (RDX), 0x40 buffer (R8), 0x48 size (R9), 0x80 rip, 0x88 caller CR3, 0x90 return address, 0x98 write, 0xA0 request CR3, 0xA8 cache — these 8 argument fields + rip/CR3 establish the exact runtime calling convention of `sub_1800593E0`.

### B7. EPROCESS offsets for build 10.0.26200.9974

- `HvEprocessPoolScan.cs:12-21` (quote):
  ```csharp
  KernelFloor = 0xFFFF800000000000; PhysicalMask = 0x000FFFFFFFFFF000;
  Present = 1; LargePage = 1UL << 7;
  OffDtb = 0x28; OffPid = 0x1D0; OffActiveLinks = 0x1D8;
  OffImageBase = 0x2B0; OffImageName = 0x338; OffThreadListHead = 0x370;
  ```
- `HvKernelProcessName.cs:219-222`: same hard-coded `0x1D0` (pid), `0x28` (dtb), `0x2B0` (image), `0x338` (16-byte ImageFileName), plus PDB-derived offsets (`SeAuditProcessCreationInfo`, `_SE_AUDIT_PROCESS_CREATION_INFO.ImageFileName`, `_OBJECT_NAME_INFORMATION.Name`, `InheritedFromUniqueProcessId`, `:242-256`). `HvProcess.cs:96-106` additionally uses UserDirectoryTableBase `+0x158`.
- **Pool tag 'Proc'**: no such constant exists in these sources (grep over all `.cs` = 0 hits); the pool scan validated candidates **structurally**, not by tag — see `eprocess-pool-scan-20261125.txt:1-20` (`HV_POOL_EPROCESS …` lines). (The earlier PDB-less handle probe even failed on `_EPROCESS.DirectoryTableBase` — `behavior-audit:33`.)
- Candidate validation (`HvEprocessPoolScan.cs:163-213`): kernel VA + 16-byte alignment; `pid` in 1..0x100000 with `(pid & 3) == 0`; CR3 plausibility (page-aligned, `< 2^52`, `:157-161`); imageBase sanity for `.exe` names; thread-list Flink/Blink ≥ KernelFloor; exact 16-byte printable name at +0x338 matching the found page name with at least one letter (`TryName`, `:115-134`); active-list membership via `PsInitialSystemProcess+0x1D8` walk (4096-iteration cap, `:136-155`) to classify hidden; optional MZ check at imageBase through the candidate's own DTB (`:199-204`); plus an erased-name structural pass (`:244-280`).

### B8. Smoke-test harness (ENZO)

- Compile/run — `run-payload-copy-smoke.ps1:15-19`: `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize+` for both `PayloadCopySmoke.cs` and `PayloadCopyCapture.cs`; `:21-38` starts the smoke target, parses `ready.txt` (`pid=… cr3=… base=…`), computes `targetAddress = base + 0x593E0`; `:41-51` launches `PayloadCopyCapture.exe <pid> <cr3> <base> payload_copy_observer.bin capture 3 0 <cr3>`; `:53-67` waits for `PAYLOAD_COPY_ARMED` → prints `SMOKE_OBSERVER_ARMED=1`; `:68` writes `trigger.txt`; `:69-77` requires `PAYLOAD_COPY_COMPLETE events=3` and `capture\cleanup-complete.txt`; `:82-88` asserts the event patterns and prints **`BENIGN_COPY_OBSERVER_VERIFIED=1`** (`:88`); `:91-111` finally-block cleanup (stop-capture.txt, `PayloadCopyCapture.exe remove <target>`, `release.txt`, force-kill, hard fail if hook removal failed).
- Target behavior — `PayloadCopySmoke.cs:50-58`: 0x600000 RWX region, 15-byte original prologue + `mov rax, 0x1122334455667788; ret` at +0x593E0; `:60-64` publishes CR3 via hypercall type 3; `:70-79` three calls — read(`0x12345000`,8,w=0,ctx=0x1111), write(`0x12346000`,8,w=1,ctx=0x2222), read again(ctx=0x3333) — asserting the original "function" result `0x1122334455667788` was preserved.
- Verified artifacts: `payload-copy-smoke-20261125/events.txt:1-3` (write=0/1/0 pattern, `data=0102030405060708` on the write), `controller-output.log` (`PAYLOAD_COPY_TRANSLATE → PAYLOAD_COPY_ARMED → 3× PAYLOAD_COPY_EVENT → PAYLOAD_COPY_COMPLETE events=3`). Findings: "The orchestrator produced BENIGN_COPY_OBSERVER_VERIFIED=1. The first immediate-call test missed the second event, so rapid event loss remains a limitation" (`behavior-audit:83`, `findings:109-111`).

### Cross-cutting caveats (verbatim from the docs)

Cached views mean IOCTL captures are not a complete access trace (`findings:14,172,239`); copy direction/completion and any game write remain unverified (`behavior-audit:91`, `findings:16,207,241`); IDA prototypes are unreliable where structures are missing (`findings:281`); kernel addresses/CR3s are boot- and instance-specific (`findings:242`).
