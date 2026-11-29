param([string]$AddrHex, [int]$Len = 64, [string]$ProcName = "mpnotify")
$code = @'
using System; using System.Runtime.InteropServices;
public class RA {
  [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
  [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, IntPtr n, out IntPtr r);
}
'@
if (-not ("RA2" -as [type])) { $code = $code -replace "class RA ", "class RA2 "; Add-Type -TypeDefinition $code }
$p = Get-Process $ProcName -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $p) { Write-Output "no $ProcName"; exit 1 }
$h = [RA2]::OpenProcess(0x10, $false, $p.Id)
if ($h -eq [IntPtr]::Zero) { Write-Output "open failed"; exit 1 }
$buf = New-Object byte[] $Len
$r = [IntPtr]::Zero
$addr = [IntPtr]([int64]([Convert]::ToInt64($AddrHex, 16)))
[RA2]::ReadProcessMemory($h, $addr, $buf, [IntPtr]$Len, [ref]$r) | Out-Null
if ($r -eq [IntPtr]::Zero) { Write-Output ('READ FAILED err=' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
$sb = ""
for ($i = 0; $i -lt $Len; $i++) {
  if ($i -ne 0 -and ($i % 8) -eq 0) { $sb += "  " }
  $sb += $buf[$i].ToString("x2")
}
Write-Output ("[{0}] {1}" -f $AddrHex, $sb)
