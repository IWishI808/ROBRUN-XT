# Fast poller: waits for a NEW mpnotify host, then traces payload stages at
# 250 ms. Every line is written unbuffered (AppendAllText) to poll-out.txt.
$log = "C:\Users\yo\rob-run-externa\poll-out.txt"
function Log($m) { [IO.File]::AppendAllText($log, ("{0} {1}`r`n" -f (Get-Date -Format "HH:mm:ss.fff"), $m)) }
$src = @'
using System; using System.Runtime.InteropServices;
public class R { [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(int a, bool i, int p);
[DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, IntPtr s, out IntPtr r); }
'@
Add-Type -TypeDefinition $src
Log "POLLER_START"
$before = @(Get-Process mpnotify -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
$host2 = $null
for ($i = 0; $i -lt 160; $i++) {
    $now = Get-Process mpnotify -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id
    $new = $now | Where-Object { $before -notcontains $_ }
    if ($new) { $host2 = $new | Select-Object -First 1; break }
    Start-Sleep -Milliseconds 250
}
if (-not $host2) { Log "NO_NEW_HOST"; exit 1 }
Log "HOST_PID=$host2"
$h = [R]::OpenProcess(0x1F0FFF, $false, $host2)
if ($h -eq [IntPtr]::Zero) { Log "OPEN_FAIL"; exit 1 }
$last = -1
$buf = New-Object byte[] 256
for ($i = 0; $i -lt 400; $i++) {
    $n = [IntPtr]::Zero
    if (-not [R]::ReadProcessMemory($h, [IntPtr]0x180017000, $buf, [IntPtr]256, [ref]$n)) {
        Log ("HOST_GONE last_stage=$last")
        break
    }
    $status = [BitConverter]::ToUInt32($buf, 0xA8)
    $pairs  = [BitConverter]::ToUInt32($buf, 0xD8)
    $done   = [BitConverter]::ToUInt32($buf, 0xDC)
    if ($status -ne $last) { Log ("stage=$status pairs=$pairs done=$done"); $last = $status }
    if ($done -eq 1) { Log "DONE"; break }
    Start-Sleep -Milliseconds 250
}
