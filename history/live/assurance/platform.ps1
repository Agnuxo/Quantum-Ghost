# Quantum Ghost Live. Read-only platform capability observation. MIT.
# Francisco Angulo de Lafuente. No key enumeration, provisioning or signing.
$ErrorActionPreference = 'Stop'
if (-not ('PlatformCapabilities' -as [type])) {
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PlatformCapabilities {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct Entry { public IntPtr name; public uint cls; public uint ops; public uint flags; }
  [DllImport("ncrypt.dll",CharSet=CharSet.Unicode)]
  public static extern uint NCryptOpenStorageProvider(out IntPtr h, string name, uint flags);
  [DllImport("ncrypt.dll")]
  public static extern uint NCryptEnumAlgorithms(IntPtr h, uint mask, out uint count, out IntPtr entries, uint flags);
  [DllImport("ncrypt.dll")] public static extern uint NCryptFreeBuffer(IntPtr p);
  [DllImport("ncrypt.dll")] public static extern uint NCryptFreeObject(IntPtr h);
}
"@
}
$info = [ordered]@{provider='Microsoft Platform Crypto Provider';open='unknown';enumeration='unknown';signatures=@();key_operations_performed=$false;hardware_custody_tested=$false}
$h=[IntPtr]::Zero
$ptr=[IntPtr]::Zero
try {
 $code=[PlatformCapabilities]::NCryptOpenStorageProvider([ref]$h,$info.provider,0)
 $info.open='0x{0:X8}' -f $code
 if($code -eq 0){
  [uint32]$n=0
  $status=[PlatformCapabilities]::NCryptEnumAlgorithms($h,0x10,[ref]$n,[ref]$ptr,0)
  $info.enumeration='0x{0:X8}' -f $status
  if ($status -eq 0 -and $n -le 1024) {
    $stride=[Runtime.InteropServices.Marshal]::SizeOf([type][PlatformCapabilities+Entry])
    for($i=0;$i -lt $n;$i++){
      $item=[Runtime.InteropServices.Marshal]::PtrToStructure([IntPtr]::Add($ptr,$stride*$i),[type][PlatformCapabilities+Entry])
      $info.signatures+=[Runtime.InteropServices.Marshal]::PtrToStringUni($item.name)
    }
  }
 }
} finally {
 if($ptr -ne [IntPtr]::Zero){[void][PlatformCapabilities]::NCryptFreeBuffer($ptr)}
 if($h -ne [IntPtr]::Zero){[void][PlatformCapabilities]::NCryptFreeObject($h)}
}
$info | ConvertTo-Json -Depth 3
