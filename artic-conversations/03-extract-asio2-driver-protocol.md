# OpenCode session export

- Title: Extract AsIO2 driver protocol details
- Directory: /Users/youssi/Documents/Git/rob-run-externa
- Started: 2026-11-26 01:46:31 UTC
- Messages: 32

## USER

You are a subagent spawned by another session.
Thoroughness: very thorough. You are researching reverse-engineering evidence in /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ (local files, read directly — do NOT use ssh).

Goal: extract EVERYTHING needed to reimplement, byte-for-byte, the client-side protocol used against the ASUS AsIO2.sys driver (\Driver\Asusgio2). Primary sources:
- ida-asusgio2-v3.log and ida-asusgio2-disasm-v2.log (IDA analysis of AsIO2.sys)
- dispatch-check.txt, HvIoctlAutoTarget.cs, HvIoctlViewCapture.cs, start-ioctl-watch.ps1, start-artic-capture.ps1
- asus-target-20261125-02/ directory (first verified ARTIC driver requests; look at asus-output.log and any input .bin files)

Answer precisely, quoting the evidence (disassembly lines / captured buffers):
1. Device name to open from usermode: exact \Device\... name and DOS symlink (e.g. \\.\AsIO2)? Look in the IDA logs for device/symlink string creation (IoCreateDevice, IoCreateSymbolicLink, RtlInitUnicodeString strings) and in the .cs/.ps1 scripts for the path actually used to CreateFile.
2. Full IOCTL code list handled by sub_140001940 (dispatch) with their handlers: we know 0xA040A480 (map physical) and 0xA0402450 (unmap). List any other IOCTLs (read MSR, port IO, version, etc.) with their code values and buffer layouts if documented.
3. For 0xA040A480 (map): exact semantics from the decompilation of 0x140002384 and the IOCTL handler — input/output buffer lengths, METHOD_ (buffered/direct/neither), how the physical address is translated (HalTranslateBusAddress? bus number?), page alignment behavior of the returned view (evidence: map 4 bytes at phys 0x11C032C22 returned view 0x1923CAA2C22 — low 12 bits preserved), what ViewSize is requested, what access mask, what process handle is passed to ZwMapViewOfSection (current process? -1?), and the returned struct fields at +0x10 (handle), +0x18 (view VA), +0x20 (section object).
4. For 0xA0402450 (unmap): input layout and handler 0x140002628 semantics (order of ZwUnmapViewOfSection / ObfDereferenceObject / ZwClose, which fields are consumed).
5. Any capture evidence of the 40-byte input buffers: quote a few examples from asus-output.log (sequence numbers, sizes, physical addresses) and, if any input .bin files exist in asus-target-20261125-02/, list their sizes.
6. Anything about driver version/identity checks: device object name \Driver\Asusgio2, service name Asusgio2, driver file path used on disk, whether the .cs scripts created/started the service and how (sc.exe lines or PowerShell).
7. Whether any script opened the device with a specific DesiredAccess/ShareMode, and any evidence of the driver requiring admin.

Return a compact structured report with file:line references for every claim.

## ASSISTANT

I'll start by exploring the directory structure and then dig into each source file.

> [tool]   {"command": "ls -laR /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ 2>/dev/null | head -100"}

> [tool]   {"pattern": "**/*", "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis"}

## ASSISTANT

> [tool]   {"command": "ls -la /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ | grep -iE \"asus|ida-asusgio2|dispatch-check|HvIoctl|start-ioctl|start-artic\"; echo \"---\"; ls -la /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02/"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/dispatch-check.txt"}

## ASSISTANT

Now let me read the main IDA logs and scripts in parallel:

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-asusgio2-v3.log"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-asusgio2-disasm-v2.log"}

## ASSISTANT

Excellent — the IDA logs are rich. Now let me read the .cs/.ps1 scripts and the remaining IDA logs:

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvIoctlViewCapture.cs"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/HvIoctlAutoTarget.cs"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/start-ioctl-watch.ps1"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/start-artic-capture.ps1"}

## ASSISTANT

The .cs scripts are hypervisor-side watchers. Now let me search for the device path strings and the DriverEntry function across all files:

> [tool]   {"pattern": "AsIO2|Asusgio|Asusgio2|\\\\\\\\\\\\.\\\\\\\\|\\\\\\\\Device\\\\\\\\", "path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis", "include": "*.{cs,ps1,txt,md,log}", "limit": 120}

> [tool]   {"command": "ls -la /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-service-20261125-01/ /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-01/"}

## ASSISTANT

The audit MD has a dedicated AsIO2 protocol section. Let me read it and the other IDA logs:

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/20261125-mpnotify-behavior-audit.md"}

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-asusgio2-v2.log"}

## ASSISTANT

Now let me check the first disasm log for DriverEntry/device creation, and sample the capture evidence:

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-asusgio2-disasm.log", "pattern": "DISASM|Asusgio|Device|Symbolic|RtlInitUnicode|IoCreateDevice|sub_140001628|sub_140001F18"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02 && for f in iof-input-3677.bin iof-input-3679.bin iof-input-3681.bin iof-input-3683.bin iof-input-3685.bin iof-input-3689.bin iof-input-3691.bin iof-input-3693.bin iof-input-3695.bin iof-input-3699

## ASSISTANT

The 40-byte buffers confirm the layout beautifully. Now the DriverEntry/device name and capture logs:

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-asusgio2.log"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02 && head -60 asus-output.log; echo ...; grep -c \"\" asus-output.log"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02 && grep -n \"event=IofCallDriver\" asus-output.log | head -40; echo ===; grep -n \"Asusgio\" asus-output.log | head -20; echo ===; grep -n \"input_hex\" asus-output.log | head -12"}

> [tool]   {"command": "ls -la /Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/ 2>/dev/null; echo ===; strings -el /Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/AsIO2.sys 2>/dev/null | grep -iE \"device|asus|asio|gio|\\\\\\\\\\\\\\\\\" | head -40"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02 && sed -n '14560,14700p' asus-output.log"}

> [tool]   {"command": "strings -a -n 4 /Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/AsIO2.sys | grep -viE \"^[A-Za-z_]*(dll|api|exe)$\" | head -60; echo \"=== UTF16:\"; strings -a -el -n 3 /Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/AsIO2.sys | head -60"}

## ASSISTANT

The payload opens the device via `NtCreateFile path="\??\Asusgio2"` — that's the DOS device name. Let me extract UTF-16 strings from the .sys binary and read the service/process logs:

> [tool]   {"command": "python3 -c \"\nimport re\ndata = open('/Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/AsIO2.sys','rb').read()\n# UTF-16LE strings\nfor m in re.finditer(rb'(?:[\\x20-\\x7e]\\x00){4,}', data):\n    print(hex(m.start()), m.group().decode('utf-16le'))\nprint('=== ASCII ===')\nfo

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02/process-3088.log", "limit": 80}

## ASSISTANT

Key strings found in the driver binary: `\Device\Asusgio2`, `\DosDevices\Asusgio2`, `\Device\PhysicalMemory`, `ASUSCERT`. Let me now read the final findings report and check the service creation log:

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/20261126-artic-robrun-ctf-findings.md"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-service-20261125-01 && grep -nE \"sc |create|start|binPath|Asusgio|AsIO2|SERVICE|service \" service-output.log | head -50"}

## ASSISTANT

The final report confirms the protocol. Now let me dig into the remaining details — the exact NtCreateFile line, service creation, and the payload's CreateFile/DeviceIoControl usage:

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/asus-target-20261125-02 && grep -n \"Asusgio2\" asus-output.log | head; echo ===; sed -n '14599,14602p' asus-output.log; echo ===; grep -c \"ioctl=0xA040A480\" asus-output.log; grep -c \"ioctl=0xA0402450\" asus-output.log

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && head -30 asus-service-20261125-01/service-output.log; echo ===DRIVEROBJ===; sed -n '40,70p' asus-service-20261125-01/driver-objects-v3.log; echo ===; sed -n '44,56p' payload-copy-runtime/driver-objects.log"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader && grep -rn \"IOF_EVENT_TIME\" --include=\"*.cs\" --include=\"*.c\" --include=\"*.h\" --include=\"*.cpp\" --include=\"*.ps1\" . 2>/dev/null | head -10; echo ===SC===; grep -rn -E \"sc\\.exe|service.*create|CreateService|binPath\" build/loader-

> [tool]   {"command": "ls -la /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-runtime/asus-current/ 2>/dev/null | head -30; echo ===; cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-runtime/asus-current 2>/dev/null && grep -n \"seq=1 \\|seq=1\\b\" art

## ASSISTANT

The collector source is `commands-enzo-current.cpp`. Let me check how NtCreateFile events are printed (to decode `major=0xC0100080`), grab the seq 11/12 evidence, and find service-start evidence:

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && sed -n '2280,2420p' commands-enzo-current.cpp"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/payload-copy-runtime/asus-current && grep -n -A4 \"seq=11 event\\|seq=12 event\" artic-restart-output.log; echo ===; grep -n -A4 \"seq=2941 event\\|seq=2942 event\" artic-restart-output.log | head -12; echo ===TAIL===; ta

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"print_iof_capture\\|event=\\|NtCreateFile\\|IofCallDriver\\|IoCreateDevice\" commands-enzo-current.cpp | head -30"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && sed -n '1495,1600p' commands-enzo-current.cpp"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && sed -n '1600,1680p' commands-enzo-current.cpp"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader && grep -rn \"Asusgio\" --include=\"*.ps1\" --include=\"*.cmd\" --include=\"*.bat\" --include=\"*.txt\" build/ 2>/dev/null | head -20; echo ===; grep -rn -i \"asusgio2\" build/loader-analysis/kernel-post-start.log build/loader-analysis/*.log 2

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"driver_path\" asus-service-20261125-01/service-output.log | head -10; echo ===; grep -n -i \"asio2\" asus-service-20261125-01/service-output.log | head -20; echo ===140001F18===; grep -rn \"140001F18\\|140001

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"NtCreateFile\" commands-enzo-current.cpp | head; grep -n \"NtCreateFile\" kernel-implant-live.cpp kernel-implant-main-cr3.cpp 2>/dev/null | head -20"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"6D5BA9000\" asus-target-20261125-02/process-3088.log | head -3; echo ===SVC===; grep -nE \"event=NtLoadDriver|event=IoCreateDriver|event=NtOpenFile|\\.sys\" asus-service-20261125-01/service-output.log | head 

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && sed -n '91900,91925p' startup3-final.log"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git && grep -rn \"Asusgio2\" --include=\"*.ps1\" --include=\"*.cs\" --include=\"*.cmd\" --include=\"*.bat\" . 2>/dev/null | grep -v Binary | head; echo ===ACCESSDENIED===; grep -rln \"ACCESS_DENIED\\|C0000022\" ringx-loader/build/loader-analysis/*.log ringx-lo

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && tail -30 asus-service-20261125-01/service-output.log; echo ===HEAD-V3===; head -20 asus-service-20261125-01/driver-objects-v3.log"}

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -rn \"C0000022\\|ACCESS_DENIED\" *.md 2>/dev/null | head; echo ===PSCS===; grep -rln \"Asusgio\" *.cs *.ps1 2>/dev/null; echo ===DISPATCHLOG===; grep -n \"Asusgio\\|0x1940\\|dispatch\" dispatch-check.txt 2>/dev/nu

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && ls -la ida-mpnotify-*.log 2>/dev/null; grep -n \"DeviceIoControl\\|CreateFile\\|0xA040A480\\|0xA0402450\\|A040A480\\|A0402450\" ida-mpnotify-payload-v2-init.log ida-mpnotify-more.log ida-mpnotify-physical.log ida-mpnot

## ASSISTANT

> [tool]   {"path": "/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/ida-mpnotify-physical.log", "offset": 180, "limit": 290}

## ASSISTANT

The payload-side call is confirmed. Let me find where the payload opens the device (DesiredAccess/ShareMode):

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n \"CreateFile\\|Asusgio\\|GENERIC\\|0xC0100080\\|C0100080\" ida-mpnotify-payload-v2-init.log ida-mpnotify-more.log ida-mpnotify-memory-xrefs.log ida-mpnotify-3608.log 2>/dev/null | head -30"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && sed -n '120,180p' ida-mpnotify-physical.log"}

## ASSISTANT

Let me check the background grep result and look for the on-disk driver path and service handling:

> [tool]   {"command": "cat /Users/youssi/.local/share/opencode/shell/5a54eadec7e8456aed00706f800276cac1dd77fc/sh_215998a5f001Em2802PpXfCtt1.out 2>/dev/null | head -40"}

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -rn \"AsIO2.sys\" --include=\"*.md\" --include=\"*.log\" --include=\"*.ps1\" --include=\"*.txt\" . 2>/dev/null | grep -viE \"PE_Dumps|ida-asusgio2-stdout|Loading file\" | head -20"}

## ASSISTANT

The background search confirms: no script in the repo creates/starts the Asusgio2 service. Let me compute the RVAs of the device-name strings in the binary and check the remaining helper script:

> [tool]   {"command": "python3 -c \"\nimport struct\ndata = open('/Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/AsIO2.sys','rb').read()\npe = struct.unpack_from('<I', data, 0x3C)[0]\nnsec = struct.unpack_from('<H', data, pe+6)[0]\noptsz = struct.unpack_from('<H', data, pe+20)[0]\nsecs = pe + 24 +

## ASSISTANT

> [tool]   {"command": "cd /Users/youssi/Documents/Git/ringx-loader/build/loader-analysis && grep -n -B1 \"Asusgio2\" payload-copy-runtime/asus-current/artic-restart-output.log | grep -v \"driver=\" | head; echo ===; grep -c \"path=\" payload-copy-runtime/asus-current/artic-restart-output.log; echo ===V3LOG-CH

## ASSISTANT

All evidence is gathered. Here is the complete structured report.

---

# AsIO2.sys (`\Driver\Asusgio2`) client-side protocol — full reimplementation evidence

Sources: `/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/` (all paths below relative to that dir unless absolute).

## 1. Device name to open from usermode

**Device (NT): `\Device\Asusgio2`; DOS symlink: `\DosDevices\Asusgio2` → usermode path `\\.\Asusgio2` (NT: `\??\Asusgio2`).**

- Strings inside the analyzed binary `PE_Dumps/asusgio2/AsIO2.sys` (34,384 bytes, SHA-256 `a7860e110f7a292d621006b7208a634504fb5be417fd71e219060381b9a891e6`, image size `0x9000`, entry RVA `0x7000` — [20261126-artic-robrun-ctf-findings.md:29,63](/Users/youssi/Documents/Git/ringx-loader/build/loader-analysis/20261126-artic-robrun-ctf-findings.md)):
  - file offset `0x2870` → VA `0x140003470`: `\Device\Asusgio2`
  - file offset `0x28A0` → VA `0x1400034A0`: `\DosDevices\Asusgio2`
  - file offset `0x28D0` → VA `0x1400034D0`: `\Device\PhysicalMemory`
  - file offset `0x2900` → VA `0x140003500`: `ZwQueryInformationProcess`
  - file offset `0x2980` → VA `0x140003580`: `ASUSCERT`
  - PDB path (file `0x2E90`, RVA `0x4490`): `D:\Working\MB\GLCKIO2\x64\Release\AsIO2_64.pdb`
- **Live confirmation of what the ARTIC payload actually opens** — captured `NtCreateFile` event in `asus-target-20261125-02/asus-output.log:14601-14602`:
  ```
  iof_call_va=0xFFFFF80622DDB030 armed=1 active=1 seq=3659 event=NtCreateFile device=0x1443EEF8 irp=0x1443EEA0 major=0xC0100080 ioctl=0x1443EE70 cr3=0x6D5BA9000
  path="\??\Asusgio2"
  ```
  i.e. `NtCreateFile("\??\Asusgio2", ...)`, equivalent to `CreateFile("\\\\.\\Asusgio2", ...)`.
- Live device/driver identity: `HV_DEVICE name=Asusgio2 object=0xFFFFBB8A3CB77E10 driver=0xFFFFBB8A3B8FBBD0 type=4 start=0xFFFFF80670710000 size=0x9000 path=\Driver\Asusgio2` (`asus-service-20261125-01/driver-objects-v3.log:52`; second boot: `payload-copy-runtime/driver-objects.log:52`, base `0xFFFFF802AD210000`).
- The IDA logs never decompiled `DriverEntry`'s helper `sub_140001628` (only `DriverEntry 0x140007000 → return sub_140001628(DriverObject);` — `ida-asusgio2-v3.log:86-91`), so device creation is proven by strings + live capture, not by decompilation.
- Related-but-distinct device seen in an earlier boot trace: `path="\??\Asusgio3"` (`startup3-output.log:42343`) — not the device used here.

## 2. Full IOCTL table of `sub_140001940` (dispatch)

Dispatch decompiled: `ida-asusgio2-v3.log:104-283`; disassembly: `ida-asusgio2-disasm-v2.log:83-271`. IOCTL immediates found by script: `0xA0402450` at `0x1400019C8` (`ida-asusgio2-v3.log:93`) and `0xA040A480` at `0x140001ABE` (`ida-asusgio2-v3.log:285`). All are `METHOD_BUFFERED` (low 2 bits = 0), custom device type `0xA040`.

| IOCTL | Handler | Semantics / buffer layout |
|---|---|---|
| `0xA040A480` | `0x140001B0C` → `sub_140002384` (x64) / `sub_1400020E4` (WoW64) | **map physical memory** (see §3) |
| `0xA040244C` | same target `0x140001B0C` (`disasm-v2.log:116-117`) | alias of map |
| `0xA0402450` | `0x140001A3E` → `sub_140002628` (x64) / inline `ZwUnmapViewOfSection` (WoW64) | **unmap** (see §4) |
| `0xA0406400` / `0xA0406404` / `0xA0406408` | `sub_140001C44` (port IN: `__inbyte`/`__inword`/`__indword`) | selected by arithmetic trick `((code+0x5FBF9C00)&0xFFFFFFF3)==0` (`disasm-v2.log:120-127`; decompiled `v3.log:218-225`). Input: `u32 port` at +0x00; requires `InputBufferLength==4 && OutputBufferLength>=width` (`v3.log:573`); HAL-translates port (Isa, bus 0, AddressSpace=1), reads byte/word/dword, writes result to `SystemBuffer[0]`, `Information=width` (`v3.log:575-621`) |
| `0xA040640C` | none | explicitly excluded from the family (`v3.log:218`, `disasm-v2.log:123-124,130-133`) → falls to default |
| `0xA0406458` | `sub_140002598` (`disasm-v2.log:130-131,140-146`) | **MSR read**: `*(u64*)SystemBuffer = __readmsr(*(u32*)SystemBuffer);` `Information=8` (`v3.log:949-957`). No length check |
| `0xA040A440` / `0xA040A444` / `0xA040A448` | `0x140001A09`; 64-bit process → inline OUT at `0x140001BAF`; 32-bit → `sub_140001D48` | **port OUT**. x64 layout: `u16 port` @+0x00, value @+0x04 (byte/word/dword), width selector `u8` @+0x08 (1/2/4, default = no-op success) — `disasm-v2.log:236-259`, `v3.log:239-254`. Requires `InputBufferLength != 0` else `0xC000000D` (`disasm-v2.log:260`). WoW64: width fixed by IOCTL code (A440=1, A444=2, A448=4), requires `InLen >= width+4` (`v3.log:663`) |
| `0xA040A45C` | `sub_140002674` (`disasm-v2.log:233-235`) | **MSR write + read-back**: requires `InLen==12 && OutLen>=8` (`v3.log:1016`); input `u32 idx`@+0, `u32 value_lo`@+4, `u32 value_hi`@+8; `__writemsr(idx, hi<<32|lo)`, output `u64` read-back value, `Information=8` (`v3.log:1018-1021`) |
| `0xA040A460` | `sub_1400025CC` (`disasm-v2.log:230-232`) | **MSR 0x2D swap**: requires `InLen==4 && OutLen>=4`; reads MSR 0x2D, sets low dword to input, output = previous high dword, `Information=4` (`v3.log:1033-1039`) |
| `0xA040A464` | `sub_140001738` (`disasm-v2.log:223-224`) | **TSC frequency (MHz)**: requires `InLen==4 && OutLen>=4`; measures TSC delta across a 500 µs `KeDelayExecutionThread`, smoothing state in globals `dword_140005018`/`dword_14000501C`; output `u32` MHz, `Information=4` (`v3.log:973-998`, delay helper `sub_140002570` at `disasm-v2.log:398-407`) |
| `0xA040A488` | `0x140001ADF` | `MmAllocateContiguousMemory(*(u32*)SystemBuffer, 0xFFFFFFFF)`; output `u64 {phys.LowPart, VA}` at `SystemBuffer`, `Information=8` (`disasm-v2.log:183-193`, `v3.log:168-174`) |
| `0xA040A48C` | fall-through `0x140001AD8` | no-op success, `Information=0` (`disasm-v2.log:179-182`) |
| (any other DeviceControl) | `0x140001C12` | `STATUS_NOT_IMPLEMENTED` `0xC0000002` (initial `ebx` at `disasm-v2.log:99`) |

Also: `IRP_MJ_CREATE` (0) → `sub_140001F18`; returns 0 ⇒ `STATUS_ACCESS_DENIED` (`0xC0000022`), else success — `disasm-v2.log:262-266` (`neg al; sbb ebx,ebx; not ebx; and ebx,0C0000022h`), `v3.log:133-136`. `IRP_MJ_CLOSE` (2) → success (`v3.log:138-139`). `sub_140001F18` itself was never decompiled (gap).

## 3. `0xA040A480` — map physical memory (x64: `sub_140002384` @ `0x140002384`)

- **METHOD**: `0xA040A480 & 3 = 0` → METHOD_BUFFERED; captured requests show `input_length=40 output_length=40 buffer=<kernel SystemBuffer>` (`asus-target-20261125-02/asus-output.log:14684`).
- **Entry conditions** (dispatch, `disasm-v2.log:201-213`): 32-bit process → `sub_1400020E4`; x64: `InputBufferLength == 0` → `STATUS_INVALID_PARAMETER` `0xC000000D` (`disasm-v2.log:260`); otherwise the whole input is `memcpy`'d into a 40-byte stack buffer (`sub_140003040`), and on success the **same buffer is copied back** and `IoStatus.Information = InputBufferLength` (40) (`disasm-v2.log:203-221`).
- **Input/output struct (40 bytes, five `u64` fields)** — confirmed by both the disasm (arg wiring: `rdx=[buf+0x00]` CommitSize, `rcx=[buf+0x08]` BusAddress, outs `&[buf+0x18]`/`&[buf+0x10]`/`&[buf+0x20]` — `disasm-v2.log:203-213`; decompiler `sub_140002384(v21[1], &v22)` `v3.log:226`) and every captured buffer:

  | Offset | Meaning | Direction |
  |---|---|---|
  | `0x00` | bytes to map (ViewSize/CommitSize) | IN |
  | `0x08` | physical address | IN |
  | `0x10` | section handle | OUT |
  | `0x18` | mapped view VA (in requestor's process) | OUT |
  | `0x20` | referenced section object | OUT |
  | `0x28` | (unused tail; copied back) | — |

- **Handler `sub_140002384`** (`v3.log:445-522`; disasm `disasm-v2.log:272-396`):
  1. `RtlInitUnicodeString(L"\Device\PhysicalMemory")` (`disasm-v2.log:283`); `OBJECT_ATTRIBUTES{Length=0x30, RootDirectory=NULL, ObjectName=…, Attributes=0x40 (OBJ_CASE_INSENSITIVE), SD=NULL}` (`disasm-v2.log:293-301`); `ZwOpenSection(&SectionHandle, 0xF001F /*SECTION_ALL_ACCESS*/, &OA)` (`disasm-v2.log:295-302`).
  2. `ObReferenceObjectByHandle(handle, 0xF001F, NULL, KernelMode(0), &Object, NULL)` → object stored to `+0x20` out (`disasm-v2.log:306-315`).
  3. Translation: `AddressSpace=0` (memory space); `TranslatedAddress = translate(BusAddress)`; `BusAddressa = translate(BusAddress + CommitSize)`; both `HalTranslateBusAddress(Isa /*1*/, BusNumber 0, …)` (`disasm-v2.log:316-341`, `v3.log:479-489`). On x64 Isa/memory this is identity. If either translation fails → `ZwClose(handle)` and return (view stays 0; the payload treats view==0 as failure — `ida-mpnotify-physical.log:274-276`).
  4. `SectionOffset = TranslatedAddress` (the raw, possibly unaligned physical address); `CommitSize = translate(phys+size) − translate(phys)`; `ZwMapViewOfSection(SectionHandle, (HANDLE)-1 /* current process */, &BaseAddress, ZeroBits 0, CommitSize, &SectionOffset, &ViewSize, ViewShare (1), 0, Win32Protect 0x204 = PAGE_READWRITE|PAGE_NOCACHE)` (`disasm-v2.log:342-360`, `v3.log:488-500`). ViewSize in = the caller's byte count (captures: 4, 8, 4096, 65536 — §5); Mm rounds up internally.
  5. On `STATUS_CONFLICTING_ADDRESSES` `0xC0000018` → retry with `Win32Protect = 4` (`PAGE_READWRITE`) (`disasm-v2.log:362-378`).
  6. Success: `*ViewVA = BaseAddress + (TranslatedAddress − SectionOffset)` (`disasm-v2.log:381-385`, `v3.log:515`).
  7. Failure path: `ZwClose(handle)` only (`disasm-v2.log:386-387`) — note the section object stays referenced only on success.
- **Page-alignment behavior (observed, byte-exact)**: the returned view VA preserves the low 12 bits of the requested physical address, so `viewVA[i]` ↔ `phys[i]`:
  - map 4 bytes at phys `0x11C032C22` → view `0x1923CAA2C22` (final capture seq 11/12, `payload-copy-runtime/asus-current/artic-restart-output.log:86,92`);
  - map 8 bytes at phys `0x1AEBB8` → view `0x20B1802EBB8` (`asus-target-20261125-02/asus-output.log:14685,14695`);
  - map 65536 bytes at phys `0x0` → view `0x1923CAA0000` (page-aligned; seq 1/2, `artic-restart-output.log:25,31`).
  Mechanistically the delta term `TranslatedAddress − SectionOffset` is what handles the bus-translate offset; since Mm's PhysicalMemory mapping preserves the sub-page offset, the effective result is "low 12 bits preserved" (this is the classic WinIo-style `PhysicalMemory` map).
- **Process handle**: `(HANDLE)0xFFFFFFFFFFFFFFFF` = **current process** in both map helpers (`v3.log:404,422,492,502-511`; `disasm-v2.log:345,351,371`). The view therefore lands in the calling (payload) process — corroborated by `HvIoctlViewCapture.cs:147` reading view bytes under the host's CR3.
- The WoW64 variant `sub_1400020E4` (`v3.log:289-442`) uses a different 24-byte struct and `OBJ_KERNEL_HANDLE` attributes (`0x240`) — irrelevant for the PE32+ host (findings MD §5, line 92).

## 4. `0xA0402450` — unmap (`sub_140002628` @ `0x140002628`)

- Dispatch x64 path (`disasm-v2.log:147-166`): requires `InputBufferLength != 0` else `0xC000000D` (`disasm-v2.log:260`); `memcpy` input into the same 40-byte stack buffer; then `rcx = [buf+0x10]` (SectionHandle), `rdx = [buf+0x18]` (BaseAddress/view VA), `r8 = [buf+0x20]` (Object) → `sub_140002628`. Fields `+0x00`/`+0x08` (size/phys) are **not consumed**. WoW64 path: only needs `InputBufferLength >= 4` and does `ZwUnmapViewOfSection(-1, *(u32*)SystemBuffer)`; `InputBufferLength < 4` → `0xC000009A` (`disasm-v2.log:147-156`, `v3.log:200-208`).
- `sub_140002628` order of operations (`v3.log:527-537`):
  ```
  v5 = ZwUnmapViewOfSection((HANDLE)-1, BaseAddress);   // 1. unmap view (current process)
  if (Object) ObfDereferenceObject(Object);             // 2. deref section object
  ZwClose(Handle);                                      // 3. close section handle
  return v5;                                            // status of the unmap
  ```
  (`disasm-v2.log` for this function is not in the v2 range dump; decompilation only.) `IoStatus.Information` stays 0; `IoStatus.Status` = returned value.

## 5. Captured 40-byte input buffers (first verified ARTIC requests)

Directory `asus-target-20261125-02/`: **10 input `.bin` files, each exactly 40 bytes**: `iof-input-3677.bin, 3679, 3681, 3683, 3685, 3689, 3691, 3693, 3695, 3699` (also `host-3088-header.bin` and `payload-3088-first-code.bin`, 4096 bytes each — not protocol data). All bytes match the logged `input_hex` (audit MD line 59).

Examples from `asus-target-20261125-02/asus-output.log` (host = `mpnotify.exe` PID 3088, CR3 `0x531181000`, device `0xFFFFBB8A3CB77E10`, all `major=0xE`, `input_length=40 output_length=40 input_captured=40`):

```
:14672  seq=3677 ioctl=0xA0402450 (unmap, leftover view)
:14675  input_hex=080000000000000098B268FE04000000640500000000000098B202180B020000F0F52E548194FFFF
         {size=8, phys=0x4FE68B298, handle=0x564, view=0x20B1802DB98, object=0xFFFF9481542EF5F0}
:14682  seq=3679 ioctl=0xA040A480 (map)
:14685  input_hex=0800000000000000B8EB1A0000000000000000000000000000000000000000000000000000000000
         {size=8, phys=0x1AEBB8, handle=0, view=0, object=0}
:14692  seq=3681 ioctl=0xA0402450 (unmap of the above)
:14695  input_hex=0800000000000000B8EB1A00000000006405000000000000B8EB02180B020000F0F52E548194FFFF
         {size=8, phys=0x1AEBB8, handle=0x564, view=0x20B1802EBB8, object=0xFFFF9481542EF5F0}
:14702  seq=3683 map  size=8 phys=0x312140           (:14705)
:14712  seq=3685 unmap handle=0x564 view=0x20B18021240 (:14715)
:14730  seq=3689 unmap phys=0x13BC9DDB0 view=0x20B1802DDB0 (:14733)
:14740  seq=3691 map  size=8 phys=0x52ED79258        (:14743)
:14750  seq=3693 unmap view=0x20B18029258            (:14753)
:14760  seq=3695 map  size=8 phys=0x1AEBB8           (:14763)
:14778  seq=3699 map  size=8 phys=0x13BC9DEF8        (:14781)
```

Final full burst (3,460 requests = 1,730 pairs, `dropped=0 timeouts=0`): `payload-copy-runtime/asus-current/artic-restart-output.log:22-26` (seq 1: map 65536 @ phys 0), `:28-32` (seq 2: unmap handle `0x560`, view `0x1923CAA0000`, object `0xFFFFE68CEA2EE3D0`), `:83-87` (seq 11: map **4 bytes @ phys `0x11C032C22`**), `:89-93` (seq 12: unmap handle `0x560`, view **`0x1923CAA2C22`**, same object), `:17663-17672` (seq 2941/2942: 4096-byte pair), `IOF_CAPTURE_COMPLETE seq=3460 dropped=0 timeouts=0`. Size distribution: 8 B ×3452, 4 B ×2, 4096 ×4, 65536 ×2 (findings MD:129-137). Earlier bufferless confirmation: `startup3-final.log:91906-91919` (`input_length=40 output_length=40 buffer=0x0 input_captured=0`).

## 6. Driver version / identity / service

- Device `\Device\Asusgio2` (name `Asusgio2`), driver `\Driver\Asusgio2`, image base `0xFFFFF80670710000` size `0x9000` (`driver-objects-v3.log:52`); dispatch slot `DRIVER_OBJECT+0xE0` (`MajorFunction` base `+0x70`, `0x70+14*8` — `HvIoctlAutoTarget.cs:13,169`) = `0xFFFFF80670711940` = `AsIO2+0x1940` (audit MD:53; `dispatch-check.txt:20-21` shows `value: 0xfffff802ad211940` for the earlier boot with base `0xFFFFF802AD210000`). Loaded `.text` matched all 9,618 bytes of the local file (`asus-service-20261125-01/AsIO2-live-text.bin`).
- Service: **`Asusgio2`, manual-start service** (`20261126-artic-robrun-ctf-findings.md:63`). **No script in the repo creates/starts it** — repo-wide grep for `Asusgio2` in `*.ps1/*.cs/*.cmd/*.bat` returns nothing; the audit states *"The signed ASUS service was then started normally by the investigator"* (audit MD:53) and *service-start events must not be attributed to ARTIC* (findings MD:76). The `.cs` scripts (`HvIoctlAutoTarget.cs`, `HvIoctlViewCapture.cs`) never open the device at all — they are hypervisor-hypercall observers (CPUID `0xC1A5|…` calls, `HvIoctlAutoTarget.cs:10-43`); `start-ioctl-watch.ps1` / `start-artic-capture.ps1` only launch collector processes via `Win32_Process.Create` (`start-ioctl-watch.ps1:35-43`, `start-artic-capture.ps1:32-47`).
- On-disk Windows path of `AsIO2.sys` is not captured in these files; the local analysis copy is `/Users/youssi/Documents/Git/ringx-loader/PE_Dumps/asusgio2/AsIO2.sys` (identity in findings MD:29; internal build path `D:\Working\MB\GLCKIO2\x64\Release\AsIO2_64.pdb`).

## 7. DesiredAccess / ShareMode / admin requirement

- **Scripts**: none open the device (see §6).
- **Payload's open**: the only captured open is `NtCreateFile("\??\Asusgio2")` with raw snapshot field `major=0xC0100080` (`asus-output.log:14601`). The collector prints generic snapshot fields for NtCreateFile events (`commands-enzo-current.cpp:1526-1536`; kind 3 has no dedicated decoding beyond `path=` at `:1646-1656`), but `0xC0100080` decomposes exactly as `GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE|FILE_READ_ATTRIBUTES` — consistent with a read/write device open. (Compare the control open of `\??\PhysicalDrive0` with `0x100080` at `asus-output.log` seq 3.) ShareMode was not captured.
- **Admin / access gating evidence**:
  - `IRP_MJ_CREATE` handler `sub_140001F18` can fail the open with `STATUS_ACCESS_DENIED 0xC0000022` (`disasm-v2.log:262-266`).
  - *"Direct read/write `NtOpenFile` access to `\Device\Asusgio2` returned `STATUS_ACCESS_DENIED`; no ACL bypass or custom IOCTL was attempted"* (audit MD:53) — i.e., the device rejects plain opens; the payload host opens it successfully, suggesting a caller check. Supporting (unproven) hint: the driver carries `ZwQueryInformationProcess` and `ASUSCERT` strings (§1) likely resolved/used in the create path — `sub_140001F18` was never decompiled, so the exact check (admin? process name? cert?) is a documented gap.
- **Payload-side usage context** (recovered host code, `ida-mpnotify-physical.log`): device handle cached at context `+88` (`v17 = v15+88`, initialized `-1`, bail if `*v17 == -1` — lines 223-226); request built as `{size=a6 @+0, phys=a3 @+8, zeros}` (lines 227-231); `DeviceIoControl` resolved by FNV-1a export hash → call with `0xA040A480` and size 40 (line 272); view read back from `+0x18` (line 274); copy direction selected by `a11` into `sub_180053A80` (lines 278-379; findings MD:157); final `DeviceIoControl(..., 0xA0402450 /*2688558160*/, ..., 40)` reusing the same buffer (line 420). Findings MD §15 summarizes the same cycle (lines 299-304).
