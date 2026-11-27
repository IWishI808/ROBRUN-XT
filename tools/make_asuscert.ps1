# Generate the ASUSCERT blob for the loader binary (AES-128-ECB, no padding)
# of le64(unix_time) + 8 zero bytes, using the ASUS key. The linked PE's
# TimeDateStamp will be within minutes of this value (limit: 7200 s).
$ErrorActionPreference = 'Stop'
$key = [byte[]](0xAA,0x7E,0x15,0x16,0x28,0xAE,0xD2,0xA6,0xAB,0xF7,0x15,0x88,0x09,0xCF,0x4F,0x3C)
$unix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$plain = New-Object byte[] 16
$b = [BitConverter]::GetBytes([UInt64]$unix)
[Array]::Copy($b, $plain, 8)
$aes = New-Object System.Security.Cryptography.AesCryptoServiceProvider
$aes.Key = $key
$aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
$aes.Padding = [System.Security.Cryptography.PaddingMode]::None
$enc = $aes.CreateEncryptor()
$out = $enc.TransformFinalBlock($plain, 0, 16)
[System.IO.File]::WriteAllBytes((Join-Path (Get-Location) 'asuscert.bin'), $out)
Set-Content -Path (Join-Path (Get-Location) 'loader_asuscert.rc') -Value 'ASUSCERT RCDATA "asuscert.bin"' -Encoding Ascii
Write-Output ("asuscert generated ts=" + $unix + " blob=" + (($out | ForEach-Object { $_.ToString('x2') }) -join ''))
