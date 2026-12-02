# Locate the payload params block + GOMDIAG telemetry inside the mapped image (headers are wiped).
$ErrorActionPreference = 'Continue'
$cs = @'
using System;
using System.Runtime.InteropServices;
public static class PayScan {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int p);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, int n, out IntPtr r);
    [DllImport("advapi32.dll")] public static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll")] public static extern bool LookupPrivilegeValue(string s, string n, out long l);
    [DllImport("advapi32.dll")] public static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP n, uint b, IntPtr p, IntPtr r);
    [StructLayout(LayoutKind.Sequential)] public struct TP { public uint Count; public long Luid; public uint Attr; }
    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    public static void Priv() {
        IntPtr t; long l;
        if (OpenProcessToken(GetCurrentProcess(), 0x28, out t) && LookupPrivilegeValue(null, "SeDebugPrivilege", out l)) {
            TP tp = new TP(); tp.Count = 1; tp.Luid = l; tp.Attr = 2;
            AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
    }
    public static byte[] Read(IntPtr h, ulong a, int n) {
        byte[] b = new byte[n]; IntPtr got;
        if (!ReadProcessMemory(h, (IntPtr)(long)a, b, n, out got)) return null;
        return b;
    }
}
'@
if (-not ("PayScan" -as [type])) { Add-Type -TypeDefinition $cs }
[PayScan]::Priv()
function U32($b,$o){ [BitConverter]::ToUInt32($b,$o) }
function U64($b,$o){ [BitConverter]::ToUInt64($b,$o) }
function I32($b,$o){ [BitConverter]::ToInt32($b,$o) }

$p = Get-Process -Name mpnotify -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $p) { Write-Output "no mpnotify"; exit }
$h = [PayScan]::OpenProcess(0x0410, $false, $p.Id)
Write-Output ("SCAN: mpnotify pid={0} start={1}" -f $p.Id, $p.StartTime)

$start = [uint64]0x180000000; $end = [uint64]0x180600000
$paramsVa = [uint64]0; $gomVa = [uint64]0
for ($off = $start; $off -lt $end; $off += 1MB) {
    $len = [int][math]::Min(1MB, $end - $off)
    $buf = [PayScan]::Read($h, $off, $len)
    if ($null -eq $buf) { continue }
    if (-not $paramsVa) {
        for ($i = 0; $i -lt $len - 32; $i += 4) {
            if ((U32 $buf $i) -eq 0x31584252 -and (U32 $buf ($i+4)) -eq 1 -and (U32 $buf ($i+12)) -eq [uint32]$p.Id) {
                $paramsVa = $off + [uint64]$i; break
            }
        }
    }
    if (-not $gomVa) {
        $idx = [Text.Encoding]::ASCII.GetString($buf).IndexOf('GOMDIAG')
        if ($idx -ge 0) { $gomVa = $off + [uint64]$idx }
    }
    if ($paramsVa -and $gomVa) { break }
}
Write-Output ("SCAN: params_va=0x{0:X} gomdiag_va=0x{1:X}" -f $paramsVa, $gomVa)

if ($paramsVa) {
    $prm = [PayScan]::Read($h, $paramsVa, 0x5D0)
    Write-Output ("PARAMS: ver={0} flags=0x{1:X} host_pid={2} target_pid={3}" -f (U32 $prm 4), (U32 $prm 8), (U32 $prm 0x0C), (U32 $prm 0x10))
    $nameLen = 0; while ($nameLen -lt 60 -and [BitConverter]::ToUInt16($prm, 0x458 + 2*$nameLen) -ne 0) { $nameLen++ }
    Write-Output ("PARAMS: target_name='{0}'" -f [Text.Encoding]::Unicode.GetString($prm, 0x458, 2*$nameLen))
    Write-Output ("PARAMS: out_status={0} done={1} active={2} reattach={3} ioctl_pairs={4}" -f (U32 $prm 0x4D0), (U32 $prm 0x504), (U32 $prm 0x5CC), (U32 $prm 0x5C8), (U32 $prm 0x500))
    Write-Output ("PARAMS: ram_upper=0x{0:X} fw_ranges={1} psi_rva=0x{2:X} nt_base=0x{3:X}" -f (U64 $prm 0x30), (U32 $prm 0x50), (U32 $prm 0x48), (U64 $prm 0x40))
    Write-Output ("PARAMS: self_cr3=0x{0:X} target_cr3=0x{1:X} eproc=0x{2:X} base=0x{3:X}" -f (U64 $prm 0x4D8), (U64 $prm 0x4E0), (U64 $prm 0x4E8), (U64 $prm 0x4F0))
    Write-Output ("PARAMS: identity_va=0x{0:X} host_peb=0x{1:X} marker_va=0x{2:X}" -f (U64 $prm 0x4F8), (U64 $prm 0x38), (U64 $prm 0x18))
    Write-Output ("PARAMS: out_dbg=" + (($prm[0x588..0x5C7] | ForEach-Object { $_.ToString('x2') }) -join ''))
    $rc = (U32 $prm 0x50)
    if ($rc -gt 0 -and $rc -le 64) {
        for ($i = 0; $i -lt $rc; $i++) {
            Write-Output ("PARAMS: fw_range[{0}] base=0x{1:X} size=0x{2:X}" -f $i, (U64 $prm (0x58 + 16*$i)), (U64 $prm (0x60 + 16*$i)))
        }
    }
}

if ($gomVa) {
    $g = [PayScan]::Read($h, $gomVa, 1024)
    Write-Output ("GOM: mod_up=0x{0:X} mod_ga=0x{1:X} gom=0x{2:X}" -f (U64 $g 8), (U64 $g 16), (U64 $g 24))
    Write-Output ("GOM: heads=[0x{0:X},0x{1:X},0x{2:X}] nodes=[0x{3:X},0x{4:X},0x{5:X}] gos=[0x{6:X},0x{7:X},0x{8:X}]" -f `
        (U64 $g 32), (U64 $g 40), (U64 $g 48), (U64 $g 56), (U64 $g 64), (U64 $g 72), (U64 $g 80), (U64 $g 88), (U64 $g 96))
    Write-Output ("GOM: last_fail_va=0x{0:X} last_pml4e=0x{1:X} last_walk_stage={2} rf={3}" -f (U64 $g 104), (U64 $g 112), (U32 $g 120), (U32 $g 124))
    Write-Output ("GOM: steps=[{0},{1},{2}] names_ok=[{3},{4},{5}] ue_go=0x{6:X} ue_comp=0x{7:X}" -f `
        (U32 $g 128), (U32 $g 132), (U32 $g 136), (U32 $g 140), (U32 $g 144), (U32 $g 148), (U64 $g 160), (U64 $g 168))
    $samples = @()
    for ($i = 0; $i -lt 24; $i++) {
        $off = 176 + $i*32
        $z = [Array]::IndexOf($g, [byte]0, $off, 32)
        $l = if ($z -ge 0) { $z - $off } else { 32 }
        if ($l -gt 0) { $samples += [Text.Encoding]::ASCII.GetString($g, $off, $l) }
    }
    Write-Output ("GOM: samples=" + ($samples -join ' | '))
}

# g_ui chain status strings anywhere in .data
$dataStart = [uint64]0x1801DB000; $dataEnd = [uint64]0x180556000
$hits = @()
for ($off = $dataStart; $off -lt $dataEnd; $off += 1MB) {
    $len = [int][math]::Min(1MB, $dataEnd - $off)
    $buf = [PayScan]::Read($h, $off, $len)
    if ($null -eq $buf) { continue }
    $txt = [Text.Encoding]::ASCII.GetString($buf)
    foreach ($needle in @('Waiting for ROB RUN', 'UnityEntry', 'GOM', 'Main Menu', 'In Match', 'PASS:', 'FAIL')) {
        $idx = $txt.IndexOf($needle)
        while ($idx -ge 0) {
            $z = $txt.IndexOf([char]0, $idx)
            if ($z -gt $idx -and ($z - $idx) -lt 96) { $hits += ("0x{0:X}: {1}" -f ($off + [uint64]$idx), $txt.Substring($idx, $z - $idx)) }
            $idx = $txt.IndexOf($needle, $idx + 1)
        }
    }
}
Write-Output ("UI: strings=" + ($hits -join ' || '))
[PayScan]::CloseHandle($h) | Out-Null
Write-Output "SCAN: done"
