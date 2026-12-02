# Read the payload's GOM diagnostic block with the verified layout, twice, to see whether the game is live.
$ErrorActionPreference = 'Continue'
$cs = @'
using System;
using System.Runtime.InteropServices;
public static class G5 {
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
if (-not ("G5" -as [type])) { Add-Type -TypeDefinition $cs }
[G5]::Priv()
$mp = Get-Process -Name mpnotify -ErrorAction SilentlyContinue | Select-Object -First 1
$h = [G5]::OpenProcess(0x0410, $false, $mp.Id)
function U32($b,$o){ [BitConverter]::ToUInt32($b,$o) }
function U64($b,$o){ [BitConverter]::ToUInt64($b,$o) }

$GOM = [uint64]0x1801DB200
for ($round = 1; $round -le 3; $round++) {
    $b = [G5]::Read($h, $GOM, 0x400)
    if ($null -eq $b) { Write-Output "read failed"; break }
    Write-Output ("--- round {0} ---" -f $round)
    Write-Output ("  mod_up=0x{0:X} mod_ga=0x{1:X} gom=0x{2:X}" -f (U64 $b 8), (U64 $b 16), (U64 $b 24))
    Write-Output ("  heads=[0x{0:X},0x{1:X},0x{2:X}]" -f (U64 $b 0x20), (U64 $b 0x28), (U64 $b 0x30))
    Write-Output ("  nodes=[0x{0:X},0x{1:X},0x{2:X}] gos=[0x{3:X},0x{4:X},0x{5:X}]" -f `
        (U64 $b 0x38), (U64 $b 0x40), (U64 $b 0x48), (U64 $b 0x50), (U64 $b 0x58), (U64 $b 0x60))
    Write-Output ("  last_fail_va=0x{0:X} last_pml4e=0x{1:X} walk_stage={2} rf={3}" -f `
        (U64 $b 0x68), (U64 $b 0x70), (U32 $b 0x78), (U32 $b 0x7C))
    Write-Output ("  steps=[{0},{1},{2}] names_ok=[{3},{4},{5}] ue_go=0x{6:X} ue_comp=0x{7:X}" -f `
        (U32 $b 0x80), (U32 $b 0x84), (U32 $b 0x88), (U32 $b 0x8C), (U32 $b 0x90), (U32 $b 0x94), (U64 $b 0xA0), (U64 $b 0xA8))
    $names = @()
    for ($i = 0; $i -lt 24; $i++) {
        $off = 0xB0 + $i*32
        $z = [Array]::IndexOf($b, [byte]0, $off, 32)
        $l = if ($z -ge 0) { $z - $off } else { 32 }
        if ($l -gt 0) { $names += ("[{0}]{1}" -f $i, [Text.Encoding]::ASCII.GetString($b, $off, $l)) }
    }
    Write-Output ("  samples: " + ($names -join ' '))
    Start-Sleep -Milliseconds 1500
}
[G5]::CloseHandle($h) | Out-Null
