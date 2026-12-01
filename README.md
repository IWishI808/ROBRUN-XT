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
   (parent spoofed to Explorer). Its image carries the `ASUSCERT` resource
   required by AsIO2's caller gate, and the payload opens the device directly
   from inside mpnotify.
3. **Pathless payload** — a statically linked SDL2/CRT PE32+ image manually
   mapped at `0x180000000` (MEM_PRIVATE / RWX, outside the PEB module list),
   with its PE header pages decommitted. A transparent borderless `Menu`/`SDL_app`
   window handles menu controls and ESP rendering without hiding the game. The thread starts via
   `NtCreateThreadEx`; ntdll exports are resolved by FNV-1a name hash through
   the host PEB.
4. **Payload behavior (ARTIC replica)** —
   - single-instance mutex `Local\IgniteRobRunPhysicalMap` (collision = 183
     already-running handling);
   - opens `\??\Asusgio2` directly with the buffered 40-byte protocol,
     then closes it after the page-table window is ready;
   - resolves ntoskrnl through `SystemModuleInformation` and parses
     `PsInitialSystemProcess` from its export table inside mpnotify;
   - bootstraps kernel state with physical reads: discover the System CR3 in
     the low stub `[0, 0x90000)`, validate `PsInitialSystemProcess` and the
     System DTB, then walk `ActiveProcessLinks` for host and target without a
     marker, recording EPROCESS/image base/CR3 like the recovered global record;
   - installs a 1:1 physical identity window into its own page tables using
     ARTIC's randomized free PML4 slot and starting PDPT index, with PML4E
     `0x17` and contiguous 1 GiB pages from physical `0x0`;
   - after that, physical memory access costs **zero IOCTLs** through direct
     WB dereference; temporary `map → copy → unmap` cycles are used only during
     bootstrap, and the bootstrap section view is unmapped before the GUI starts.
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
- `src/payload/` — the mapped payload with static SDL2/MSVC runtime and a
  transparent `Menu`/`SDL_app` window for menu and ESP rendering. The BlueLock
  interface provides six main tabs, with Poppins and Font Awesome atlases
  rendered through `SDL_RenderGeometry`.
- `src/loader/` — orchestration: driver deploy/service, host ASUSCERT setup,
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
  `out\RR-EXT.exe`.
- Run: `loader.exe [--target name.exe] [--marker] [--no-write] [--keep]`.
  Discovery defaults to physical EPROCESS/PEB/image validation with no target
  handle or marker operations. `--marker` opts into the benign notepad smoke
  test (marker allocation, physical read, and tick write); `--no-write` keeps
  only the read check. Marker setup failure falls back to physical-only mode.
  Once the payload starts, mpnotify is left alive: terminating a process with
  an Mm-untracked raw PML4E can bugcheck during address-space teardown.
- Press **Insert** to hide/show the compact menu. Hidden mode keeps ESP visible
  and makes the overlay click-through; **Escape** also hides the menu.
- `loader.exe --cleanup` removes only recognized injected hosts, restoring
  their raw PML4 entry before process termination. Other mpnotify processes
  are left untouched.

## Current status

- Driver deploy/service, ASUSCERT gate, host creation, mapping, PEB walk,
  device open, EPROCESS bootstrap: working.
- Low-stub System CR3 discovery and ActiveProcessLinks target discovery work
  without a marker on ring1-amd.
- The identity window is installed before feature reads, with zero driver
  IOCTLs afterward; the full workflow is verified on ring1-amd.

## Deviations (documented)

- Parent spoofing is best-effort (Explorer attribute), exact ARTIC API
  unproven.
- Translation cache is a ctx-level page-table-page cache (single, lock
  guarded) instead of ARTIC's TLS block; observable IOCTL behavior is
  equivalent.
- SDL2 and the MSVC runtime are statically linked; the manual mapper resolves
  the resulting Win32 import table before decommitting the PE header pages.
