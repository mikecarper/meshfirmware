$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'firmware.cmd'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw "Parse failed $errors" }
foreach ($name in @('GetModelFromNode', 'Get-MountedDfuPort', 'Get-MountedFirmwareHint',
                    'Resolve-UsbParentInstanceId', 'Test-UsbIdentityIsNrf52Dfu', 'Invoke-RadioCli')) {
    $fn = $ast.Find({ param($n)
        $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
    }, $true)
    Invoke-Expression $fn.Extent.Text
}
$ScriptPath = $root
$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $dir
$script:duplicate = $false
function Get-CimInstance {
    param($ClassName, $Filter)
    return [pscustomobject]@{ DeviceID = $dir }
}
function Get-CimAssociatedInstance {
    param($InputObject, $Association)
    if ($Association -eq 'Win32_LogicalDiskToPartition') { return [pscustomobject]@{ DiskIndex = 1 } }
    return [pscustomobject]@{ PNPDeviceID = 'USBSTOR\DISK' }
}
function Get-UsbPnpProperties { param($InstanceId, $KeyNames) return @{ DEVPKEY_Device_Parent = 'USB\VID_239A&PID_0029\ABC' } }
function Get-AvailableComPorts { return 'COM1','COM2' }
function Get-UsbComPortIdentity {
    param($ComPort)
    $serial = if ($ComPort -eq 'COM2' -or $script:duplicate) { 'ABC' } else { 'OTHER' }
    return [pscustomobject]@{ ParentInstanceId = "USB\VID_239A&PID_0029\$serial"; BusReportedDescription = 'DFU' }
}
try {
    $info = Join-Path $dir 'INFO_UF2.TXT'
    $catalog = Join-Path $dir 'catalog.json'
    @('UF2 Bootloader 0.11.0','Model: RAK4631','Board-ID: 4631A') | Set-Content -LiteralPath $info -Encoding Ascii
    '{"device":[{"name":"RAK WisBlock / WisMesh (RAK 4631)","type":"nrf52"}]}' | Set-Content -LiteralPath $catalog -Encoding UTF8
    $drive = GetModelFromNode
    if ($drive[0] -ne 'RAK4631' -or $drive[1] -ne $dir) { throw 'Mounted drive selection failed' }
    $port = Get-MountedDfuPort $dir
    if ($port.ComPort -ne 'COM2') { throw 'Selected unrelated COM port' }
    $hw = [pscustomobject]@{ UsbIdentity = $port.Identity; DfuDrive = $dir }
    $names = @('Another device', 'RAK WisBlock / WisMesh (RAK 4631)')
    $hint = Get-MountedFirmwareHint $hw $catalog $names
    if ($hint.MatchIdx -ne 2 -or $hint.Match -cne $names[1]) { throw 'Unique hardware hint missing' }
    $script:duplicate = $true
    try { Get-MountedDfuPort $dir; throw 'Ambiguous serial accepted' }
    catch { if ($_.Exception.Message -notlike 'Could not match*') { throw } }
    Write-Host 'PASS Windows mounted UF2 selection, exact catalog hint and duplicate rejection'
} finally {
    Remove-Item -LiteralPath $info, $catalog -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $dir -Force
}
