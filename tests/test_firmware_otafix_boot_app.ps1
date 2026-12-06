# Hermetic DFU-to-application backup orchestration; no USB or Python is opened.
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot 'firmware.cmd'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Parse errors: $parseErrors" }
foreach ($name in @('Request-OtafixApplicationForBackup', 'Request-MeshCoreUsbBackupBeforeFlash', 'Invoke-OtafixBootApplication')) {
    $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if ($null -eq $definition) { throw "Missing $name" }
    Invoke-Expression $definition.Extent.Text
}
function Assert-True($Condition, $Message) { if (-not $Condition) { throw $Message } }
$identity = [pscustomobject]@{ SerialNumber = 'selected-radio'; Dfu = $true }
$application = [pscustomobject]@{ SerialNumber = 'selected-radio'; Dfu = $false }
function Get-UsbComPortIdentity {
    param($ComPort)
    if ($ComPort -eq 'COM9') { return $identity }
    if ($ComPort -eq 'COM12') { return $script:returnedIdentity }
    return $null
}
function Test-UsbComPortIdentityMatch { param($Expected, $Actual) return $Expected.SerialNumber -eq $Actual.SerialNumber }
function Test-UsbIdentityIsNrf52Dfu { param($Identity) return $Identity.Dfu }
function Resolve-Nrf52PrimaryUsbSelection { param($SelectedComPort, $UsbIdentity) return [pscustomobject]@{ ComPort = $SelectedComPort; UsbIdentity = $UsbIdentity } }
function Resolve-OtafixBootAppTool { return 'helper with spaces.py' }
function Resolve-MeshCoreBackupTool { return 'backup helper.py' }
function Ensure-MeshCoreBackupDependencies { param($ToolPath) $script:events.Add('dependencies') }
function FakeOtafixPython {
    $script:helperArgs = @($args); $script:events.Add('start-command'); $global:LASTEXITCODE = $script:helperExit
    if ($script:multiPort) { return '{"ok":true,"state":"application","port":null,"ports":["COM12","COM14"]}' }
    if ($script:helperExit -eq 0) { return '{"ok":true,"state":"application","port":"COM12"}' }
    return '{"ok":false,"state":"unconfirmed"}'
}
$pythonCommand = 'FakeOtafixPython'
function Read-Host {
    param($Prompt)
    if ($Prompt -like 'Ask this DFU*') { $script:events.Add('restart-choice'); return $script:answer }
    if ($Prompt -like 'Create and verify*') { $script:events.Add('backup-choice'); return 'y' }
    throw "Unexpected prompt: $Prompt"
}
function Test-CachedMeshCoreUsbBackup { param($Hardware, $UsbIdentity, [switch]$RequireSafeForWipe, [switch]$Quiet) return $false }
$archive = [IO.Path]::GetTempFileName()
function Invoke-MeshCoreUsbBackup {
    param($ComPort, $UsbIdentity, $DeviceHint, $RoleHint)
    Assert-True ($ComPort -eq 'COM12' -and $UsbIdentity.SerialNumber -eq 'selected-radio') 'Backup lost selected physical identity.'
    $script:events.Add('backup')
    return [pscustomobject]@{ ExitCode = 0; Summary = [pscustomobject]@{ ok = $true; exit_code = 0; path = $archive } }
}
function Invoke-MeshCoreBackupHelper { param($Arguments, [switch]$Quiet) $script:events.Add('verify'); return [pscustomobject]@{ ExitCode = 0; Summary = [pscustomobject]@{ ok = $true } } }
function Confirm-MeshCoreUsbBackupForAction { throw 'Restart/backup must not authorize a firmware action.' }
function Reset-Case {
    $script:events = New-Object 'System.Collections.Generic.List[string]'
    $script:helperArgs = @(); $script:helperExit = 0; $script:answer = 'y'; $script:returnedIdentity = $application
    $script:Nrf52DfuTransferActive = $false; $script:Nrf52RecoveryActive = $false
    $script:multiPort = $false
}
try {
    Reset-Case
    $hw = [pscustomobject]@{ ComPort = 'COM9'; HWNameFile = 'Test nRF52'; Role = 'companion'; BackupOnly = $true }
    $result = Request-MeshCoreUsbBackupBeforeFlash -Hardware $hw -ComPort COM9 -UsbIdentity $identity -Action backup-only
    Assert-True ($result.Verified -and $hw.ComPort -eq 'COM12') 'Confirmed application did not produce a fresh verified backup.'
    Assert-True (($script:events -join ',') -eq 'restart-choice,dependencies,start-command,backup-choice,backup,verify,verify') 'Restart/backup order changed or a firmware operation ran.'
    Assert-True (($script:helperArgs -join '|') -eq 'helper with spaces.py|--port|COM9|--expected-serial|selected-radio|--wait-seconds|15') 'The helper was not bound to the selected radio exactly once.'
    Reset-Case; $script:multiPort = $true
    function Resolve-UsbComPortForIdentity { param($Identity, $TimeoutSec) return 'COM12' }
    Assert-True ((Request-OtafixApplicationForBackup -ComPort COM9 -UsbIdentity $identity) -eq 'COM12') 'Full Companion primary port was not selected from its two CDC interfaces.'
    foreach ($scenario in @('decline', 'old-bootloader', 'missing-serial')) {
        Reset-Case; $selected = $identity
        if ($scenario -eq 'decline') { $script:answer = '' }
        if ($scenario -eq 'old-bootloader') { $script:helperExit = 1 }
        if ($scenario -eq 'missing-serial') { $selected = [pscustomobject]@{ SerialNumber = ''; Dfu = $true } }
        $port = Request-OtafixApplicationForBackup -ComPort COM9 -UsbIdentity $selected
        Assert-True ([string]::IsNullOrEmpty($port)) "$scenario unexpectedly selected an application."
        Assert-True (-not $script:events.Contains('backup')) "$scenario read private state."
        Assert-True (($script:events | Where-Object { $_ -eq 'start-command' }).Count -le 1) "$scenario retried the start command."
        if ($scenario -ne 'old-bootloader') { Assert-True (-not $script:events.Contains('start-command')) "$scenario sent a command." }
    }
    foreach ($scenario in @('wrong-radio', 'still-dfu', 'active-transfer', 'active-recovery')) {
        Reset-Case
        if ($scenario -eq 'wrong-radio') { $script:returnedIdentity = [pscustomobject]@{ SerialNumber = 'different-radio'; Dfu = $false } }
        if ($scenario -eq 'still-dfu') { $script:returnedIdentity = $identity }
        if ($scenario -eq 'active-transfer') { $script:Nrf52DfuTransferActive = $true }
        if ($scenario -eq 'active-recovery') { $script:Nrf52RecoveryActive = $true }
        $rejected = $false
        try { Request-OtafixApplicationForBackup -ComPort COM9 -UsbIdentity $identity | Out-Null } catch { $rejected = $true }
        Assert-True $rejected "$scenario was accepted."
        Assert-True (-not $script:events.Contains('backup')) "$scenario attempted a backup."
        if ($scenario -like 'active-*') { Assert-True ($script:events.Count -eq 0) "$scenario prompted or sent a start command." }
    }
    Write-Host 'PASS explicit one-shot OTAFIX application start, same-radio backup and fail-closed guards'
}
finally { Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue }
