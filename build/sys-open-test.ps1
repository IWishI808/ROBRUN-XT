$code = @"
using System; using System.Runtime.InteropServices;
public class NS {
  [StructLayout(LayoutKind.Sequential)] public struct UNS { public ushort Len; public ushort Max; public IntPtr Buf; }
  [StructLayout(LayoutKind.Sequential)] public struct OA { public uint Len; public IntPtr Root; public IntPtr Name; public uint Attr; public IntPtr SD; public IntPtr SQOS; }
  [DllImport("ntdll.dll")] public static extern int NtOpenSection(out IntPtr h, uint access, ref OA oa);
  [DllImport("ntdll.dll")] public static extern int RtlInitUnicodeString(ref UNS us, [MarshalAs(UnmanagedType.LPWStr)] string s);
}
"@
Add-Type -TypeDefinition $code
$who = whoami
foreach ($acc in 0xF001F, 0x4, 0x1, 0x100000) {
  $us = New-Object NS+UNS
  [NS]::RtlInitUnicodeString([ref]$us, '\Device\PhysicalMemory') | Out-Null
  $oa = New-Object NS+OA
  $oa.Len = [UInt32][Runtime.InteropServices.Marshal]::SizeOf($oa)
  $oa.Name = [Runtime.InteropServices.Marshal]::AllocHGlobal(16)
  [Runtime.InteropServices.Marshal]::StructureToPtr($us, $oa.Name, $false)
  $h = [IntPtr]::Zero
  $st = [NS]::NtOpenSection([ref]$h, $acc, [ref]$oa)
  ("who=$who acc=0x{0:X} st=0x{1:X8}" -f $acc, $st) | Out-File 'D:\Games\rob-run-externa-run\sys-open.txt' -Append
}
