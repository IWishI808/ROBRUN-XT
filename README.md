# rob-run-externa

Independent reproduction of the ARTIC / ROB RUN external chain, recovered in
the 2026-11-25/26 analysis (see
`ringx-loader/build/loader-analysis/20261126-artic-robrun-ctf-findings.md`).

## Reproduced chain

1. **Signed driver** — `AsIO2.sys` (ASUSTeK-signed, SHA-256
   `a7860e110f7a292d621006b7208a634504fb5be417fd71e219060381b9a891e6`)
   deployed by the loader (embedded bytes, later also downloadable from
   ringxdownloads.com), manual-start kernel service `Asusgio2`, device
   `\Device\Asusgio2` / `\\.\Asusgio2`.
2. **Signed host** — `C:\Windows\System32\mpnotify.exe` created suspended
   (parent spoofed to Explorer). The loader patches the on-disk host with an
   `ASUSCERT` RCDATA resource — required by the driver's IRP_MJ_CREATE caller
   gate (AES-128-ECB, key `AA7E151628AED2A6ABF7158809CF4F3C`, timestamp within
   2 h of the PE TimeDateStamp; original kept as `mpnotify.exe.orig`).
3. **Pathless payload** — a freestanding PE32+ image manually mapped at the
   preferred base `0x180000000` (MEM_PRIVATE / RWX, outside the PEB module
   list), thread started via `NtCreateThreadEx`. The payload resolves ntdll
   exports by FNV-1a name hash through the host PEB (loader passes the PEB
   address).
4. **Payload behavior (ARTIC replica)** —
   - single-instance mutex `Local\IgniteRobRunPhysicalMap` (collision = 183
     already-running handling);
   - opens `\??\Asusgio2` with the buffered 40-byte protocol;
   - bootstraps kernel state with physical reads: scan for the System
     EPROCESS ('Proc' pool tag, pid 4, DTB self-map), walk
     `ActiveProcessLinks` for the host (by PID) and the target (by name),
     record target EPROCESS/image base/CR3 like the recovered global record;
   - installs a 1:1 physical identity window into its own page tables (free
     PML4 slot ← `0x17`, 256 PDPTEs `(j<<30)|0x87` at physical `0x17000`);
   - after that, physical memory access costs **zero IOCTLs** (direct
     dereference through the identity VA), with the temporary
     `map → copy → unmap` cycle only for bootstrap.
5. **Engine core** (portable, `src/common/engine_core.c`) — exact replica of
   the recovered routines: 4-level walk `sub_180055070` (8-byte physical PTE
   reads, 1 GiB/2 MiB pages, mask `0xFFFFFFFFFF000`, CR3 mask), temporary
   cycle `sub_180053D18` (40-byte request layout verified against captured
   buffers), view copy `sub_180053A80` (write flag, direct deref), wrapper
   `sub_1800593E0` (4 KiB splitting, validation, lock, cached page-table-page
   walk `sub_180058F58/9138` keyed by (CR3, generation), 0x61 PML4E check on
   foreign CR3s, 1 GiB rejected on the cached path).

## Components

- `src/common/` — protocol header (wire layout asserted), engine core,
  SHA-256 (driver verification), params contract.
- `src/payload/` — the mapped payload (CRT-free, no imports).
- `src/loader/` — orchestration: driver deploy/service, ASUSCERT host patch,
  suspended host creation with Explorer parent, manual mapper, params, poll,
  verification, crash dump.
- `tests/` — host-side suite (synthetic 8 GiB physical model):
  - `test_pagewalk.c` — walk semantics, large pages, not-present, masks,
    cached-path rules, generation invalidation;
  - `test_memaccess.c` — boundary splitting, temporary cycle pair counts,
    identity-window zero-IOCTL path, setup writes (PML4E/PDPTEs);
  - `test_request_layout.c` — 40-byte wire layout vs captured ARTIC buffers;
  - `test_asuscert.c` — AES-128 vs FIPS-197 + ASUSCERT vector.

Run: `cc -std=c11 -Isrc/common -o build/test_X tests/test_X.c src/common/engine_core.c && ./build/test_X`

## Build & run

- Build (Windows, VS 2020+): `cmd /c build\build.cmd` → `out\loader.exe`,
  `out\payload.bin`.
- Run: `loader.exe [--target name.exe] [--no-write] [--keep]`.
  Default smoke target: `notepad.exe` (marker buffer planted by the loader
  with ordinary APIs as validation ground truth; the payload reads it via the
  physical engine and writes a tick pattern back).

## Current status

- Driver deploy/service, ASUSCERT gate, host creation, mapping, PEB walk,
  device open, EPROCESS bootstrap: working.
- Physical scan: 4 MiB spans over firmware RAM ranges (from
  `HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated`),
  holes avoided (16 MiB spans hung at 0x1100000 before this).
- Scan throughput is the open item: ~2500 poll iterations per 4 MiB span
  (uncached mapping view). Identity-window installation happens after the
  bootstrap scan; only then IOCTLs drop to zero.

## Deviations (documented)

- Parent spoofing is best-effort (Explorer attribute), exact ARTIC API
  unproven.
- Translation cache is a ctx-level page-table-page cache (single, lock
  guarded) instead of ARTIC's TLS block; observable IOCTL behavior is
  equivalent.
- The payload carries no import table by design; the loader processes none.
