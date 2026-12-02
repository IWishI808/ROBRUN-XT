#!/usr/bin/env python3
"""Decode a robrun_diag.bin produced by the RR-EXT payload.

Usage:
    python3 tools/read_diag.py robrun_diag.bin

Pull the file from a customer machine through the relay first:
    python3 tools/debug_shell_client.py            # pick the agent
    PS> !download C:\\Windows\\Temp\\robrun_diag.bin robrun_diag.bin

The record layout is pinned by tests/test_features_diag.c; a mismatched build is
rejected by the magic/version/size/checksum check instead of being misread.
"""
import struct
import sys

MAGIC = 0x3147494452425246
VERSION = 1

FAIL_SLOTS = 64
NAME_SLOTS = 96
NAME_LEN = 48

VERDICT = {
    0: "UNKNOWN",
    1: "OK",
    2: "NO_MODULES (UnityPlayer/GameAssembly not found)",
    3: "NO_GOM (GameObjectManager slot unreadable)",
    4: "ENTRY_ABSENT (list walked, no UnityEntry name)",
    5: "LIST_UNSTABLE (>5% of node names unreadable)",
    6: "NO_COMPONENT (UnityEntry GO found, component missing)",
}

STAGE = {0: "-", 1: "PML4", 2: "PDPT", 3: "PD", 4: "PT", 9: "phys-read"}


def fnv1a(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv
    if len(args) != 1:
        print(__doc__)
        return 2
    raw = open(args[0], "rb").read()

    magic, version, size, checksum = struct.unpack_from("<QIII", raw, 0)
    if magic != MAGIC:
        print(f"bad magic 0x{magic:016X} — not a payload diag record")
        return 1
    if version != VERSION:
        print(f"unsupported version {version} (expected {VERSION})")
        return 1
    if size != len(raw):
        print(f"size field {size} != file length {len(raw)}")
        return 1
    body = bytearray(raw)
    struct.pack_into("<I", body, 16, 0)
    if fnv1a(bytes(body)) != checksum:
        print("checksum mismatch — file truncated or from a different build")
        return 1

    (verdict, target_pid, chain_stage, mm_runs) = struct.unpack_from("<IIII", raw, 20)
    (self_cr3, target_cr3, mod_up, mod_ga, gom, cam, ue_go, ue_comp,
     phys_upper, id_va, id_size) = struct.unpack_from("<11Q", raw, 40)
    (n0, n1, n2, k0, k1, k2, l_ue, l_br, name_count, fail_count,
     fail_total, read_total, write_total, _reserved) = struct.unpack_from("<14I", raw, 128)
    l_nodes, l_names = (n0, n1, n2), (k0, k1, k2)

    if as_json:
        import json as _json
        print(_json.dumps({
            "verdict": verdict,
            "verdict_name": VERDICT.get(verdict, hex(verdict)),
            "chain_stage": chain_stage, "target_pid": target_pid,
            "self_cr3": self_cr3, "target_cr3": target_cr3,
            "unityplayer": mod_up, "gameassembly": mod_ga, "gom": gom,
            "camera": cam, "ue_go": ue_go, "ue_comp": ue_comp,
            "phys_upper": phys_upper, "identity_va": id_va, "identity_size": id_size,
            "list_nodes": list(l_nodes), "list_names": list(l_names),
            "ue_hits": l_ue, "br_hits": l_br, "name_count": name_count,
            "fail_count": fail_count, "fail_total": fail_total,
            "read_total": read_total, "write_total": write_total,
        }, indent=2))
        return 0

    print(f"verdict        : {VERDICT.get(verdict, hex(verdict))}")
    print(f"chain stage    : {chain_stage}")
    print(f"target pid     : {target_pid}")
    print(f"self cr3       : 0x{self_cr3:X}")
    print(f"target cr3     : 0x{target_cr3:X}")
    print(f"UnityPlayer    : 0x{mod_up:X}")
    print(f"GameAssembly   : 0x{mod_ga:X}")
    print(f"GameObjectMgr  : 0x{gom:X}")
    print(f"camera         : 0x{cam:X}")
    print(f"UnityEntry GO  : 0x{ue_go:X}")
    print(f"UnityEntry comp: 0x{ue_comp:X}")
    print(f"identity window: 0x{id_va:X} size 0x{id_size:X}  (covers {id_size / 2**30:.1f} GiB)")
    print(f"phys upper     : 0x{phys_upper:X}")
    print(f"Mm runs used   : {mm_runs}" + ("  <-- >8: identity fast path truncated"
                                          if mm_runs > 8 else ""))
    print(f"reads          : ok={read_total} fail={fail_total}"
          + (f" ({fail_total * 100.0 / max(1, read_total + fail_total):.3f}%)"
             if read_total + fail_total else ""))
    print(f"writes         : ok={write_total}")
    print()
    for i in range(3):
        print(f"GOM list[{i}]    : nodes={l_nodes[i]} names_ok={l_names[i]}"
              + (f"  ({(l_names[i] * 100.0 / l_nodes[i]):.1f}% readable)"
                 if l_nodes[i] else ""))
    print(f"UnityEntry hits: {l_ue}   [Entry] hits: {l_br}")

    base = 184
    if fail_count:
        print(f"\nfailed reads ({fail_count} distinct VAs, {fail_total} total):")
        for i in range(fail_count):
            va, cr3, stage, err, count, _ = struct.unpack_from("<QQIIII", raw, base + i * 32)
            print(f"  va=0x{va:X} cr3=0x{cr3:X} stage={STAGE.get(stage, stage)} "
                  f"err={err} x{count}")

    probe_off = 184 + FAIL_SLOTS * 32 + NAME_SLOTS * 64
    ue_klass, ue_klass_rva = struct.unpack_from("<QQ", raw, probe_off)
    if ue_klass:
        print(f"\nUnityEntry klass: 0x{ue_klass:X}   RVA=0x{ue_klass_rva:X}"
              + ("   <-- seed this per GameAssembly build" if ue_klass_rva else ""))
    game_obj, probe_count = struct.unpack_from("<QI", raw, probe_off + 16)
    if game_obj:
        print(f"\nGame object     : 0x{game_obj:X}")
        print(f"chain probe ({probe_count} fields with a readable class):")
        pbase = probe_off + 32
        for i in range(min(probe_count, 48)):
            off, klass, ptr, kptr, nptr = struct.unpack_from("<IIQQQ", raw, pbase + i * 72)
            nm = raw[pbase + i * 72 + 32: pbase + i * 72 + 72].split(b"\0")[0]
            mark = "  <== GameModel" if nm == b"GameModel" else ""
            extra = ""
            if not nm and (kptr or nptr):
                extra = f"   [klass=0x{kptr:X} nameptr=0x{nptr:X}]"
            print(f"  game+0x{off:03X} = 0x{ptr:X}  {nm.decode('utf-8','replace')}{mark}{extra}")

    if name_count:
        print(f"\nGOM census ({name_count} names):")
        nbase = base + FAIL_SLOTS * 32
        for i in range(name_count):
            go, nhash, nlen = struct.unpack_from("<QII", raw, nbase + i * 64)
            name = raw[nbase + i * 64 + 16: nbase + i * 64 + 16 + NAME_LEN].split(b"\0")[0]
            mark = "  <== " if b"UnityEntry" in name else ""
            print(f"  [{i:02d}] go=0x{go:X} h=0x{nhash:08X} {name.decode('utf-8', 'replace')}{mark}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
