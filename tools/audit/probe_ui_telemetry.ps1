# Dump g_ui telemetry around the live chain-status copy.
$ErrorActionPreference = 'Continue'
$cs = @'
using System;
using System.Runtime.InteropServices;
public static class PS4 {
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
if (-not ("PS4" -as [type])) { Add-Type -TypeDefinition $cs }
[PS4]::Priv()
$p = Get-Process -Name mpnotify -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $p) { Write-Output "no mpnotify"; exit }
$h = [PS4]::OpenProcess(0x0410, $false, $p.Id)
function I32($b,$o){ [BitConverter]::ToInt32($b,$o) }
function U32($b,$o){ [BitConverter]::ToUInt32($b,$o) }
function U64($b,$o){ [BitConverter]::ToUInt64($b,$o) }

$cs_va = [uint64]0x1805556D4
$b = [PS4]::Read($h, $cs_va - 0x40, 0x180)
if ($null -eq $b) { Write-Output "read failed"; exit }
$txt = [Text.Encoding]::ASCII.GetString($b, 0x40, 80)
Write-Output ("CHAIN: '{0}'" -f $txt.Substring(0, $txt.IndexOf([char]0)))
Write-Output ("CHAIN: stage={0} camera_valid={1} actors={2} loot={3} veh={4} stn={5} base={6}" -f `
    (I32 $b 0x3C), (I32 $b 0x24), (I32 $b 0x28), (I32 $b 0x2C), (I32 $b 0x30), (I32 $b 0x34), (I32 $b 0x38))
Write-Output ("RW: read={0} write={1} read_fail={2} write_fail={3}" -f (U32 $b 0x94), (U32 $b 0x98), (U32 $b 0x9C), (U32 $b 0xA0))
Write-Output ("RW: last_read_va=0x{0:X} last_write_va=0x{1:X}" -f (U64 $b 0xA8), (U64 $b 0xB0))
Write-Output ("RW: test_requested={0} test_status={1}" -f (I32 $b 0xB8), (I32 $b 0xBC))
$sm = [Text.Encoding]::ASCII.GetString($b, 0xC0, 96)
Write-Output ("RW: summary='{0}'" -f $sm.Substring(0, $sm.IndexOf([char]0)))

Write-Output "RAW:"
for ($o = 0; $o -lt 0x180; $o += 0x20) {
    $hex = ""
    for ($k = 0; $k -lt 0x20; $k++) { $hex += $b[$o+$k].ToString('x2') }
    $offStr = ($cs_va - 0x40 + [uint64]$o - $cs_va).ToString()
    Write-Output ("  {0,-6} {1}" -f $offStr, $hex)
}
[PS4]::CloseHandle($h) | Out-Null
