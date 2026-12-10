# Lo que el registro no tiene: los KB instalados y el tipo de chasis, por CIM y de solo lectura.
# El resto del inventario lo lee la sonda en Go, directo del registro (windows_registry.go).
# Cada lectura con tope de tiempo: con WMI dañado o lento, el inventario sale igual, sin estos datos.
# Los KB por Win32_QuickFixEngineering, la clase que lee Get-HotFix. Nunca Win32_Product.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$kb = @()
try {
    $kb = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -OperationTimeoutSec 30 |
            ForEach-Object { "$($_.HotFixID)".Trim() } | Where-Object { $_ -ne '' })
} catch { $kb = @() }
$chassis = @()
try {
    $chassis = @(Get-CimInstance -ClassName Win32_SystemEnclosure -OperationTimeoutSec 30 | ForEach-Object { $_.ChassisTypes } |
                 Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
} catch { $chassis = @() }
ConvertTo-Json -InputObject ([ordered]@{ kb = [object[]]$kb; chassis = [object[]]$chassis }) -Depth 3 -Compress
