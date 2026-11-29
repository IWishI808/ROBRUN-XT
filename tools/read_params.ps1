param([int]$RvaHex, [int]$Offset, [int]$Len = 32)
$code = @'
using System; using System.Runtime.InteropServices;
public class RP {
  [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
  [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, IntPtr n, out IntPtr r);
}
'@
if (-not ("RP" -as [type])) { Add-Type -TypeDefinition $code }
$p = Get-Process mpnotify -ErrorAction SilentlyContinue
if (-not $p) { Write-Output "no mpnotify"; exit 1 }
$h = [RP]::OpenProcess(0x10, $false, $p.Id)
if ($h -eq [IntPtr]::Zero) { Write-Output "open failed"; exit 1 }
$buf = New-Object byte[] $Len
$r = [IntPtr]::Zero
$addr = [IntPtr]([int64](0x180000000 + $RvaHex + $Offset))
[RP]::ReadProcessMemory($h, $addr, $buf, [IntPtr]$Len, [ref]$r) | Out-Null
$sb = ""
for ($i = 0; $i -lt $Len; $i++) {
  if ($i -ne 0 -and ($i % 8) -eq 0) { $sb += " " }
  $sb += $buf[$i].ToString("x2")
}
Write-Output ("[0x{0:X}] {1}" -f ($RvaHex + $Offset), $sb)
