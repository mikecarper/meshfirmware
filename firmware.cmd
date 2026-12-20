# 2>NUL & @powershell -nop -ep bypass "(gc '%~f0')-join[Environment]::NewLine|iex" & goto :eof

#Example execute:
# powershell -ExecutionPolicy ByPass -File c:\git\meshfirmware\firmware.ps1

# Typical defaults: gray text on a dark-blue (or black) background
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.BackgroundColor = 'Black'    # or 'DarkBlue' if you prefer

Write-Host ""
Write-Host ""
Write-Host ""
Write-Host ""

# Flag to track if Ctrl-C has been pressed
$scriptOver = $false

# Register a Ctrl-C handler:
$null = Register-ObjectEvent -InputObject ([System.Console]) -EventName CancelKeyPress -Action {
	# $EventArgs is in scope here:
	$EventArgs.Cancel = $true
	
	if (-not $scriptOver) {
		# First Ctrl-C press: prompt user
		Write-Host "`nCaught Ctrl-C." -ForegroundColor Yellow
		$scriptOver = $true
		Read-Host "Press Enter to exit (via Ctrl-C)"
	} else {
		# Second Ctrl-C press: exit without prompt
		Write-Host "`nExiting script..." -ForegroundColor Red
		exit
	}
}

$ScriptPath = $PSScriptRoot
if ([string]::IsNullOrEmpty($ScriptPath)) {
    $ScriptPath = (Get-Location).Path
}

$pythonCommand = ""
$script:FirmwareToolUpdatesStarted = $false
$script:FirmwareToolUpdateJob = $null
$script:FirmwareToolUseMutex = $null
$script:FirmwareToolUseLocked = $false
$PORTABLE_PYTHON_DIR="${ScriptPath}\winpython"
$PORTABLE_PYTHON_URL="https://api.github.com/repos/winpython/winpython/releases/latest"

$MT_REPO_API_URL="https://api.github.com/repos/meshtastic/meshtastic.github.io/contents"
$MT_WEB_HARDWARE_LIST_URL="https://raw.githubusercontent.com/meshtastic/web-flasher/refs/heads/main/public/data/hardware-list.json"

$MC_CONFIG_URL = "https://flasher.meshcore.io/config.json"
$MC_RELEASE_URL = "https://flasher.meshcore.io/releases"
$MC_CONFIG_FALLBACK_URL = "https://apps.meshamerica.com/proxy/flasher/config.json"
$MC_RELEASE_FALLBACK_URL = "https://apps.meshamerica.com/proxy/flasher/releases"
$KEYMIND_GITHUB_TREE_URL = "https://api.github.com/repos/mikecarper/MeshCore/git/trees/keymindCascade?recursive=1"
$KEYMIND_RAW_BASE_URL = "https://raw.githubusercontent.com/mikecarper/MeshCore/keymindCascade"
$KEYMIND_CASCADE_FALLBACK_URL = "$KEYMIND_RAW_BASE_URL/mesh-america/keymind-cascade-v1.16.0-provider.json"
$KEYMIND_CASCADE_LOGGING_FALLBACK_URL = "$KEYMIND_RAW_BASE_URL/mesh-america/keymind-cascade-logging-v1.16.0-provider.json"
$MESHCORE_BACKUP_TOOL_URL = "https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/meshcore_backup.py"
$MESHCORE_BACKUP_TOOL_VERSION = '0.2.4'
$MESHCORE_BACKUP_TOOL_SHA256 = '5183f5a250eb44380abb15801295a180dfe4d807b7705c54254a2d947db616f7'
$OTAFIX_BOOT_APP_TOOL_URL = 'https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/otafix_boot_app.py'
$OTAFIX_BOOT_APP_TOOL_SHA256 = 'c01f77f5feb595d495165d065db44dc225b1e6fcc967b8c5952e38ab9ceb4f2e'
$MESHCORE_PARTITION_TOOL_URL = 'https://raw.githubusercontent.com/mikecarper/meshfirmware/e0c6ee2dce3ef5a80d3560577ab703a98900336d/tools/meshcore_partition_expansion.py'
$MESHCORE_PARTITION_TOOL_SHA256 = 'f91b2102865ef6a7378dd6a072d83895d972b17826cd5f1981bd98d2a13f2f64'
$MESHCORE_PARTITION_TOOL_MANIFEST = 'meshcore_partition_expansion.json'
$MESHCORE_PARTITION_TOOL_API_VERSION = 1
$MESHCORE_PARTITION_TOOL_PLAN_FORMAT = 'meshcore-usb-partition-expansion-v2'
$MESHCORE_PARTITION_TOOL_MAX_BYTES = 262144

$timeoutMeshtastic = 10 # Timeout duration in seconds
$baud = 1200 # 115200
$CACHE_TIMEOUT_SECONDS = 6 * 3600 # 6 hours
$script:DetectedMeshCoreBoard = ""
$script:DetectedMeshCoreVersion = ""

function Format-DetectedMeshCoreIdentity {
	param(
		[string]$Board = $script:DetectedMeshCoreBoard,
		[string]$Version = $script:DetectedMeshCoreVersion
	)

	$Board = if ($Board) { $Board.Trim() } else { "" }
	$Version = if ($Version) { $Version.Trim() } else { "" }
	if (-not $Board -and -not $Version) { return "" }
	if ($Board -and $Version) { return "Detected: $Board. $Version" }
	if ($Board) { return "Detected: $Board" }
	return "Detected: $Version"
}

function Write-DetectedMeshCoreIdentity {
	$summary = Format-DetectedMeshCoreIdentity
	if ($summary) { Write-Host $summary }
}

function Get-FileMd5Hash {
	param([Parameter(Mandatory=$true)][string]$Path)

	$stream = $null
	$md5 = $null
	try {
		$stream = [System.IO.File]::OpenRead($Path)
		$md5 = [System.Security.Cryptography.MD5]::Create()
		$hashBytes = $md5.ComputeHash($stream)
		return ([System.BitConverter]::ToString($hashBytes) -replace '-', '')
	}
	finally {
		if ($null -ne $md5) { $md5.Dispose() }
		if ($null -ne $stream) { $stream.Dispose() }
	}
}

function SetProjectVars($selectedNodeProject) {
	if ($selectedNodeProject -eq "MeshCore") {
		$global:REPO_OWNER           	= "meshcore-dev"
		$global:REPO_NAME            	= "MeshCore"
	}
	if ($selectedNodeProject -eq "Meshtastic") {
		$global:REPO_OWNER           	= "meshtastic"
		$global:REPO_NAME            	= "firmware"
	}

	$global:GITHUB_API_URL 				= "https://api.github.com/repos/$REPO_OWNER/$REPO_NAME/releases"
	 
	$global:FIRMWARE_ROOT        	  	= Join-Path $ScriptPath ("{0}_{1}" -f $REPO_OWNER, $REPO_NAME)
	$global:DOWNLOAD_DIR				= Join-Path $FIRMWARE_ROOT "downloads"
	
	$global:HARDWARE_LIST				= Join-Path $FIRMWARE_ROOT "hardware-list.json"
	$global:BLEOTA_FILE					= Join-Path $FIRMWARE_ROOT "bleota.json"
	$global:GITHUB_FILE              	= Join-Path $FIRMWARE_ROOT "github.json"
	$global:CONFIG_FILE              	= Join-Path $FIRMWARE_ROOT "config.json"
	$global:DEFAULT_CONFIG_FILE        = $CONFIG_FILE
	$global:CONFIG_SOURCE_FILE         = Join-Path $FIRMWARE_ROOT "00config_source.txt"
	$global:RELEASES_FILE            	= Join-Path $FIRMWARE_ROOT "releases.json"
	
	$global:SELECTED_DEVICE_FILE     	= Join-Path $FIRMWARE_ROOT "01device.txt"
	$global:ARCHITECTURE_FILE        	= Join-Path $FIRMWARE_ROOT "02architecture.txt"
	$global:ERASE_URL_FILE           	= Join-Path $FIRMWARE_ROOT "03erase.txt"
	$global:SELECTED_ROLE_FILE       	= Join-Path $FIRMWARE_ROOT "04role.txt"
	$global:SELECTED_TITLE_FILE        = Join-Path $FIRMWARE_ROOT "04title.txt"
	$global:SELECTED_SUBTITLE_FILE     = Join-Path $FIRMWARE_ROOT "04subtitle.txt"
	$global:SELECTED_VERSION_FILE    	= Join-Path $FIRMWARE_ROOT "05version.txt"
	$global:SELECTED_TYPE_FILE       	= Join-Path $FIRMWARE_ROOT "06type.txt"
	$global:SELECTED_URL_FILE        	= Join-Path $FIRMWARE_ROOT "07selected_url.txt"
	$global:DOWNLOADED_FILE_FILE     	= Join-Path $FIRMWARE_ROOT "08downloaded_file.txt"
	$global:DEVICE_PORT_FILE         	= Join-Path $FIRMWARE_ROOT "09device_port_file.txt"
	$global:DEVICE_PORT_NAME_FILE    	= Join-Path $FIRMWARE_ROOT "10device_port_name_file.txt"
	$global:AUTODETECT_DEVICE_FILE   	= Join-Path $FIRMWARE_ROOT "11autodetect_device_file.txt"
	$global:ESPTOOL_FILE             	= Join-Path $FIRMWARE_ROOT "12esptool_file.txt"
	$global:ERASE_FILE_FILE          	= Join-Path $FIRMWARE_ROOT "13erase_file.txt"
	
	$global:VERSIONS_TAGS_FILE			= Join-Path $FIRMWARE_ROOT "01versions_tags.txt"
	$global:VERSIONS_LABELS_FILE		= Join-Path $FIRMWARE_ROOT "02versions_labels.txt"
	$global:CHOSEN_TAG_FILE				= Join-Path $FIRMWARE_ROOT "03chosen_tag.txt"
	$global:MATCHING_FILES_FILE			= Join-Path $FIRMWARE_ROOT "07matching_files.txt"

	$cleanupFiles = @(
		$CONFIG_SOURCE_FILE,
		$SELECTED_DEVICE_FILE,
		$ARCHITECTURE_FILE,
		$ERASE_URL_FILE,
		$SELECTED_ROLE_FILE,
		$SELECTED_TITLE_FILE,
		$SELECTED_SUBTITLE_FILE,
		$SELECTED_VERSION_FILE,
		$SELECTED_TYPE_FILE,
		$SELECTED_URL_FILE,
		$DOWNLOADED_FILE_FILE,
		$DEVICE_PORT_FILE,
		$DEVICE_PORT_NAME_FILE,
		$AUTODETECT_DEVICE_FILE,
		$ESPTOOL_FILE,
		$ERASE_FILE_FILE,

		$VERSIONS_TAGS_FILE,
		$VERSIONS_LABELS_FILE,
		$CHOSEN_TAG_FILE,
		$MATCHING_FILES_FILE,
		$ARCHITECTURE_FILE
	)
	
	# delete any that exist
	foreach ($f in $cleanupFiles) {
		if (Test-Path $f) {
			Remove-Item $f -Force -ErrorAction Ignore | Out-Null
		}
	}
}

function Remove-TemporaryPath {
	param(
		[Parameter(Mandatory)][string]$Path,
		[switch]$Recurse
	)

	for ($attempt = 1; $attempt -le 8; $attempt++) {
		if (-not (Test-Path -LiteralPath $Path)) {
			return $true
		}

		try {
			Remove-Item -LiteralPath $Path -Force -Recurse:$Recurse -ErrorAction Stop
			return $true
		}
		catch {
			if ($attempt -ge 8) {
				throw
			}
			Start-Sleep -Milliseconds 250
		}
	}

	return (-not (Test-Path -LiteralPath $Path))
}

function Cleanup-ScriptTempArtifacts {
	param(
		[switch]$Quiet
	)

	$removedCount = 0

	$rootFiles = @(
		Join-Path $ScriptPath 'usb_devices.xml'
	)
	foreach ($rootFile in $rootFiles) {
		if (Test-Path -LiteralPath $rootFile) {
			try {
				Remove-TemporaryPath -Path $rootFile | Out-Null
				$removedCount++
			}
			catch {
				if (-not $Quiet) {
					Write-Warning ("Could not remove temporary file {0}: {1}" -f $rootFile, $_.Exception.Message)
				}
			}
		}
	}

	$rootPatterns = @(
		'tmp_*',
		'meshtastic_outputCOM*.txt',
		'meshtastic_errorCOM*.txt'
	)
	foreach ($pattern in $rootPatterns) {
		$matches = @(Get-ChildItem -Path $ScriptPath -Force -File -Filter $pattern -ErrorAction SilentlyContinue)
		foreach ($match in $matches) {
			try {
				Remove-TemporaryPath -Path $match.FullName | Out-Null
				$removedCount++
			}
			catch {
				if (-not $Quiet) {
					Write-Warning ("Could not remove temporary file {0}: {1}" -f $match.FullName, $_.Exception.Message)
				}
			}
		}
	}

	$serialDfuFiles = @(Get-ChildItem -Path (Join-Path $ScriptPath '*') -Recurse -Force -File -Include '*.serial-dfu.hex', '*.serial-dfu.zip' -ErrorAction SilentlyContinue)
	foreach ($serialDfuFile in $serialDfuFiles) {
		try {
			Remove-TemporaryPath -Path $serialDfuFile.FullName | Out-Null
			$removedCount++
		}
		catch {
			if (-not $Quiet) {
				Write-Warning ("Could not remove temporary file {0}: {1}" -f $serialDfuFile.FullName, $_.Exception.Message)
			}
		}
	}

	$nrfutilTempDir = Join-Path $ScriptPath '.tmp\nrfutil'
	if (Test-Path -LiteralPath $nrfutilTempDir) {
		try {
			Remove-TemporaryPath -Path $nrfutilTempDir -Recurse | Out-Null
			$removedCount++
		}
		catch {
			if (-not $Quiet) {
				Write-Warning ("Could not remove temporary folder {0}: {1}" -f $nrfutilTempDir, $_.Exception.Message)
			}
		}
	}

	$tmpRoot = Join-Path $ScriptPath '.tmp'
	if (Test-Path -LiteralPath $tmpRoot) {
		$tmpRootHasChildren = Get-ChildItem -LiteralPath $tmpRoot -Force -ErrorAction SilentlyContinue | Select-Object -First 1
		if (-not $tmpRootHasChildren) {
			try {
				Remove-TemporaryPath -Path $tmpRoot | Out-Null
				$removedCount++
			}
			catch {
				if (-not $Quiet) {
					Write-Warning ("Could not remove temporary folder {0}: {1}" -f $tmpRoot, $_.Exception.Message)
				}
			}
		}
	}

	if (-not $Quiet -and $removedCount -gt 0) {
		Write-Host "Cleaned up $removedCount temporary artifact(s)."
	}
}


function NormalizeString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline = $true)]
        [string] $InputString
    )
    process {
        # remove -, _, and any whitespace, then lowercase
        ($InputString -replace '[-_\s]', '').ToLower()
    }
}

# helper to convert a byte count into KB/MB/GB/TB automatically
function FormatSize {
    param([ulong]$Bytes)
    $x = switch ($Bytes) {
        { $_ -ge 1TB } { "{0:N2} TB" -f ($Bytes/1TB); break }
        { $_ -ge 1GB } { "{0:N2} GB" -f ($Bytes/1GB); break }
        { $_ -ge 1MB } { "{0:N2} MB" -f ($Bytes/1MB); break }
        { $_ -ge 1KB } { "{0:N2} KB" -f ($Bytes/1KB); break }
        default        { "$Bytes bytes" }
    }
	return $x
}


function GetPortablePython {
	$rel    = Invoke-RestMethod -Uri $PORTABLE_PYTHON_URL -Headers @{ 'User-Agent' = 'PowerShell' } -ErrorAction Stop

	# pick the newest 64-bit portable ZIP (e.g. Winpython64-3.13.3.0dot.zip)
	$asset  = $rel.assets |
			  Where-Object  { $_.name -match '(?i)^winpython(?:32|64)?[ _.-]?.*?dot(?:[a-z]*\d*)?\.zip$' } |
			  Sort-Object   -Property name -Descending |
			  Select-Object -First 1

	if (-not $asset) {
		throw "No matching zip found in the latest release of $repo."
	}

	$target = Join-Path $FIRMWARE_ROOT $asset.name
	# make sure the directory exists
	if (-not (Test-Path $FIRMWARE_ROOT)) {
		New-Item -ItemType Directory -Path $FIRMWARE_ROOT -Force | Out-Null
	}
	
	if (-not (Test-Path $target) -or ((Get-Item $target).Length -eq 0)) {
		Write-Host "Downloading $($asset.name) $($asset.browser_download_url) $target"
		Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $target -UseBasicParsing -Headers @{ 'User-Agent' = 'PowerShell' } -ErrorAction Stop
	}
	
	# 1) unzip to a temp workspace
	$tempDir = Join-Path $env:TEMP ("wpytmp_" + [guid]::NewGuid())
	Expand-Archive -LiteralPath $target -DestinationPath $tempDir -Force

	# 2) locate license.txt ***inside the extracted tree***
	$license = Get-ChildItem -Path $tempDir -Recurse -Filter license.txt `
			  | Select-Object -First 1
	if (-not $license) {
		Remove-Item $tempDir -Recurse -Force
		throw "license.txt not found in the WinPython zip aborting."
	}

	$zipRootDir = $license.Directory.FullName    # 'level where license.txt is found'

	# 3) make final destination & move contents
	New-Item -ItemType Directory -Path $PORTABLE_PYTHON_DIR -Force | Out-Null
	Move-Item -Path (Join-Path $zipRootDir '*') -Destination $PORTABLE_PYTHON_DIR -Force

	# 4) clean up the temp workspace
	Remove-Item $tempDir -Recurse -Force
}

# Function to fetch the latest stable Python version from GitHub
function Get-LatestPythonVersion {
    $url = "https://api.github.com/repos/actions/python-versions/releases/latest"
    $release = Invoke-RestMethod -Uri $url -Headers @{Accept = "application/vnd.github.v3+json"}
    $latestVersion = $release.tag_name
    return $latestVersion
}

function get_esptool_cmd() {
	Wait-FirmwareToolUpdates
	# The updater installs into this interpreter, not necessarily the environment
	# owning the first esptool.exe on PATH. Never probe one copy then flash another.
	if ([string]::IsNullOrWhiteSpace([string]$pythonCommand)) {
		throw 'Python is not configured for esptool. Restart firmware.cmd to check its tool installation.'
	}
	try { $null = Get-Command $pythonCommand -ErrorAction Stop }
	catch { throw "Cannot launch the selected esptool Python '$pythonCommand': $($_.Exception.Message)" }
	$previousErrorPreference = $ErrorActionPreference
	try {
		$ErrorActionPreference = 'Continue'
		$PSNativeCommandUseErrorActionPreference = $false
		$global:LASTEXITCODE = -1
		$output = @(& $pythonCommand -m esptool version 2>&1 | ForEach-Object {
			if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { [string]$_ }
		})
		$exitCode = $LASTEXITCODE
	}
	catch { throw "Could not run esptool with Python '$pythonCommand': $($_.Exception.Message)" }
	finally { $ErrorActionPreference = $previousErrorPreference }
	$versionOutput = ($output -join "`n").Trim()
	if ($exitCode -ne 0) {
		throw "esptool version check failed with Python '$pythonCommand' (exit $exitCode): $versionOutput"
	}
	if ($versionOutput -notmatch '(?im)(?:\besptool(?:\.py)?\s+v?|^\s*)(\d+)\.(\d+(?:\.\d+)*)') {
		throw "esptool returned no recognizable version with Python '$pythonCommand': $versionOutput"
	}
	$majorVersion = [int]$matches[1]
	$detectedVersion = "$($matches[1]).$($matches[2])"
	# run_cmd parses a Windows command line; quote the executable for paths with spaces.
	$ESPTOOL_CMD = '"' + $pythonCommand + '" -m esptool'
	$esptoolVersion = $versionOutput
	$script:ESPTOOL_VERSION = $esptoolVersion
	$script:ESPTOOL_PYTHON_COMMAND = $pythonCommand
	$script:ESPTOOL_WRITE_FLASH = "write_flash"
	$script:ESPTOOL_ERASE_FLASH = "erase_flash"
	$script:ESPTOOL_READ_FLASH_STATUS = "read_flash_status"
	$script:ESPTOOL_READ_FLASH = "read_flash"
	$script:ESPTOOL_FLASH_ID = "flash_id"
	$script:ESPTOOL_CHIP_ID = "chip_id"
	$script:ESPTOOL_READ_MAC = "read_mac"
	$script:ESPTOOL_WRITE_MEM = "write_mem"
	$script:ESPTOOL_NO_RESET = "no_reset"
	$script:ESPTOOL_HARD_RESET = "hard_reset"
	# esptool 4.8 does not support watchdog_reset. Native S3 requires v5+.
	$script:ESPTOOL_WATCHDOG_RESET = ""
	$script:ESPTOOL_USB_RESET = "usb_reset"
	$script:ESPTOOL_DEFAULT_RESET = "default_reset"
	if ($majorVersion -ge 5) {
		$script:ESPTOOL_WRITE_FLASH = "write-flash"
		$script:ESPTOOL_ERASE_FLASH = "erase-flash"
		$script:ESPTOOL_READ_FLASH_STATUS = "read-flash-status"
		$script:ESPTOOL_READ_FLASH = "read-flash"
		$script:ESPTOOL_FLASH_ID = "flash-id"
		$script:ESPTOOL_CHIP_ID = "chip-id"
		$script:ESPTOOL_READ_MAC = "read-mac"
		$script:ESPTOOL_WRITE_MEM = "write-mem"
		$script:ESPTOOL_NO_RESET = "no-reset"
		$script:ESPTOOL_HARD_RESET = "hard-reset"
		$script:ESPTOOL_WATCHDOG_RESET = "watchdog-reset"
		$script:ESPTOOL_USB_RESET = "usb-reset"
		$script:ESPTOOL_DEFAULT_RESET = "default-reset"
	}
	$toolDisplay = "esptool $detectedVersion (Python: $pythonCommand)"
	if ($script:LastEspToolDisplay -ne $toolDisplay) {
		Write-Host "ESP32 tools: $toolDisplay"
		$script:LastEspToolDisplay = $toolDisplay
	}
	return $ESPTOOL_CMD
}

if (-not ([type]::GetType('NativeMethods', $false))) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NativeMethods {
    [DllImport("shell32.dll", SetLastError = true)]
    public static extern IntPtr CommandLineToArgvW(
        [MarshalAs(UnmanagedType.LPWStr)] string lpCmdLine,
        out int pNumArgs);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LocalFree(IntPtr hMem);
}
'@
}

function Split-CommandLine {
    param([string]$cmd)

    [int]   $argc = 0
    [IntPtr]$argv = [NativeMethods]::CommandLineToArgvW($cmd, [ref]$argc)
    if ($argv -eq [IntPtr]::Zero) { throw "Cannot parse: $cmd" }

    try {
        # Copy the unmanaged pointer array into a managed IntPtr[]
        $ptrArr = New-Object IntPtr[] $argc
        [Runtime.InteropServices.Marshal]::Copy($argv, $ptrArr, 0, $argc)

        # Convert each pointer to a managed string
        $ptrArr | ForEach-Object {
            [Runtime.InteropServices.Marshal]::PtrToStringUni($_)
        }
    }
    finally {
        [NativeMethods]::LocalFree($argv) | Out-Null
    }
}

function run_cmd {
    param(
        [Parameter(Mandatory)][string] $CommandLine,
        [switch] $Stream          # -Stream -> live to console
    )
	

    # --- split exe + args -----------------------------------------------
    $parts = Split-CommandLine $CommandLine
    $exe   = $parts[0]
    $args  = if ($parts.Count -gt 1) { $parts[1..($parts.Count-1)] } else { @() }
	Write-Progress -Activity "$exe" -Status "$args"

    # --- stream or capture ----------------------------------------------
    if ($Stream) {
		try {
			$proc = Start-Process -FilePath $exe -ArgumentList $args -NoNewWindow -Wait -PassThru
			return $proc.ExitCode
		}
		finally {
			Write-Progress -Activity " " -Status " " -Completed
		}
    }

	# Windows PowerShell wraps native stderr in ErrorRecords. A successful
	# esptool warning (for example S3 has a MAC instead of chip-id) must not
	# become a terminating exception merely because the caller uses Stop.
	$previousErrorPreference = $ErrorActionPreference
	$null = Get-Command $exe -ErrorAction Stop
	try {
		$ErrorActionPreference = 'Continue'
		$PSNativeCommandUseErrorActionPreference = $false
		$output = & $exe @args 2>&1 | Out-String
		$exitCode = $LASTEXITCODE
	}
	finally {
		$ErrorActionPreference = $previousErrorPreference
	}
	if ($exitCode -ne 0) {
		throw "Native command failed (exit $exitCode): $CommandLine`n$output"
	}
	Write-Progress -Activity " " -Status " " -Completed
    return $output.TrimEnd()
}


function Enter-FirmwareToolUse {
	if (-not $script:FirmwareToolUseMutex -or $script:FirmwareToolUseLocked) { return }
	Write-Progress -Id 43 -Activity 'Waiting for firmware tools'
	try {
		while (-not $script:FirmwareToolUseMutex.WaitOne(1000)) { }
		$script:FirmwareToolUseLocked = $true
	}
	catch [System.Threading.AbandonedMutexException] {
		# Windows gives this process ownership when the previous window exited.
		$script:FirmwareToolUseLocked = $true
	}
	finally { Write-Progress -Id 43 -Activity 'Waiting for firmware tools' -Completed }
}

function Exit-FirmwareToolUse {
	if ($script:FirmwareToolUseMutex -and $script:FirmwareToolUseLocked) {
		$script:FirmwareToolUseMutex.ReleaseMutex()
		$script:FirmwareToolUseLocked = $false
	}
}

function Invoke-FirmwareToolUpdates {
	param(
		[string]$PythonCommand,
		[bool]$UsePipx,
		[string]$PipxPath,
		[bool]$UpdatePipx,
		[string]$LogPath,
		[string]$MutexName
	)
	# This body also runs in a separate PowerShell process via Start-Job.
	$ErrorActionPreference = 'Continue'
	$ProgressPreference = 'SilentlyContinue'
	$PSNativeCommandUseErrorActionPreference = $false
	$mutex = $null
	$locked = $false
	try {
		if ($MutexName) {
			$mutex = New-Object System.Threading.Mutex($false, $MutexName)
			try { $locked = $mutex.WaitOne() }
			catch [System.Threading.AbandonedMutexException] { $locked = $true }
		}
		$packages = @('pip', 'meshtastic[cli]', 'esptool')
		if ($UpdatePipx) { $packages += 'pipx' }
		if (-not $UsePipx) { $packages += 'adafruit-nrfutil' }
		foreach ($package in $packages) {
			$output = @(& $PythonCommand -m pip install --upgrade --disable-pip-version-check --no-warn-script-location --timeout 10 --retries 1 $package 2>&1)
			$exitCode = $LASTEXITCODE
			@("=== $package (exit $exitCode) ===") + @($output | ForEach-Object { [string]$_ }) | Add-Content -LiteralPath $LogPath
			[pscustomobject]@{ Tool = $package; Success = ($exitCode -eq 0) }
		}
		if ($UsePipx) {
			$exe = if ($PipxPath) { $PipxPath } else { $PythonCommand }
			$prefix = if ($PipxPath) { @() } else { @('-m', 'pipx') }
			$output = @(& $exe @prefix upgrade adafruit-nrfutil --pip-args '--disable-pip-version-check --timeout 10 --retries 1' 2>&1)
			$exitCode = $LASTEXITCODE
			@("=== adafruit-nrfutil (exit $exitCode) ===") + @($output | ForEach-Object { [string]$_ }) | Add-Content -LiteralPath $LogPath
			[pscustomobject]@{ Tool = 'adafruit-nrfutil'; Success = ($exitCode -eq 0) }
		}
	}
	finally {
		if ($locked) { $mutex.ReleaseMutex() }
		if ($mutex) { $mutex.Dispose() }
	}
}

function Start-FirmwareToolUpdates {
	[CmdletBinding()]
	param()
	if ($script:FirmwareToolUpdatesStarted) { return }
	$script:FirmwareToolUpdatesStarted = $true
	# Inventory has closed its USB/Python sessions. Menus use PowerShell only.
	Exit-FirmwareToolUse
	try {
		$logDir = Join-Path $ScriptPath '.tmp'
		New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop | Out-Null
		$script:FirmwareToolUpdateLog = Join-Path $logDir ("firmware-tool-update.$PID.log")
		$script:FirmwareToolUpdateJob = Start-Job -Name "FirmwareToolUpdates-$PID" `
			-ScriptBlock ${function:Invoke-FirmwareToolUpdates} `
			-ArgumentList $pythonCommand, $script:FirmwareToolUpdateUsePipx, $script:FirmwareToolUpdatePipxPath,
				$script:FirmwareToolUpdateUpdatePipx, $script:FirmwareToolUpdateLog, $script:FirmwareToolMutexName `
			-ErrorAction Stop
		Write-Host 'Updating firmware tools in the background while you choose firmware...'
	}
	catch {
		Write-Warning "Background tool updates could not start; using installed tools. $($_.Exception.Message)"
	}
}

function Wait-FirmwareToolUpdates {
	[CmdletBinding()]
	param()
	$job = $script:FirmwareToolUpdateJob
	if ($job) {
		if ($job.State -notin @('Completed', 'Failed', 'Stopped')) {
			Write-Host 'Finishing background tool updates before using the firmware tools...'
		}
		try {
			# Do not kill an installer midway through changing its package files.
			while ($job.State -notin @('Completed', 'Failed', 'Stopped')) {
				$null = Wait-Job -Job $job -Timeout 1
			}
			$results = @(Receive-Job -Job $job -ErrorAction SilentlyContinue)
			$failed = @($results | Where-Object { $_.Success -eq $false } | ForEach-Object { $_.Tool })
			if ($job.State -ne 'Completed' -or $job.ChildJobs[0].Error.Count -gt 0 -or $failed.Count -gt 0) {
				$detail = if ($failed.Count) { $failed -join ', ' } else { [string]$job.State }
				Write-Warning "Tool updates did not fully complete ($detail); using available installed tools. Log: $script:FirmwareToolUpdateLog"
			}
		}
		finally {
			Remove-Job -Job $job -ErrorAction SilentlyContinue
			$script:FirmwareToolUpdateJob = $null
		}
	}
	Enter-FirmwareToolUse
}

function check_requirements() {
	# Local readiness only: upgrades wait until USB inventory is finished.
	$python = Get-Command python -ErrorAction SilentlyContinue
	if ($python) {
		$pythonFile = if ($python.Source) { $python.Source } else { $python.Name }
		$null = & $pythonFile --version 2>$null
		if ($LASTEXITCODE -eq 0) { $global:pythonCommand = $pythonFile }
	}
	if ([string]::IsNullOrWhiteSpace($global:pythonCommand)) {
		$testPythonCommand = "$PORTABLE_PYTHON_DIR\python\python.exe"
		if (-not (Test-Path -LiteralPath $testPythonCommand -PathType Leaf)) { GetPortablePython }
		$null = & $testPythonCommand --version 2>$null
		if ($LASTEXITCODE -ne 0) { throw 'A working Python installation is required.' }
		$global:pythonCommand = $testPythonCommand
	}
	# pipx environments may be shared even by windows using different Python
	# interpreters, so protect all of this user's flasher tool use together.
	$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent()
	try { $key = $currentUser.User.Value }
	finally { $currentUser.Dispose() }
	$script:FirmwareToolMutexName = "Local\MeshFirmwareTools-$key"
	$script:FirmwareToolUseMutex = New-Object System.Threading.Mutex($false, $script:FirmwareToolMutexName)
	Enter-FirmwareToolUse
	$probe = @'
import importlib.metadata, json
tools = {}
for name, package in (('pip', 'pip'), ('meshtastic', 'meshtastic'), ('esptool', 'esptool'), ('pipx', 'pipx'), ('nordicsemi', 'adafruit-nrfutil')):
    try:
        importlib.metadata.version(package)
        tools[name] = True
    except importlib.metadata.PackageNotFoundError:
        tools[name] = False
print(json.dumps(tools))
'@
	$probeJson = @(& $pythonCommand -c $probe 2>$null)
	if ($LASTEXITCODE -ne 0) { throw 'Could not check installed firmware tools.' }
	$tools = ($probeJson -join '') | ConvertFrom-Json
	if (-not $tools.pip) {
		Write-Host 'Installing pip...'
		& $pythonCommand -m ensurepip *> $null
		if ($LASTEXITCODE -ne 0) { throw 'Could not install pip.' }
	}
	foreach ($package in @('meshtastic', 'esptool')) {
		if (-not $tools.$package) {
			$spec = if ($package -eq 'meshtastic') { 'meshtastic[cli]' } else { $package }
			Write-Host "$package is not installed. Installing..."
			& $pythonCommand -m pip install --disable-pip-version-check --no-warn-script-location $spec | Out-Host
			if ($LASTEXITCODE -ne 0) { throw "Could not install $package." }
		}
	}
	$pipx = Get-Command pipx -ErrorAction SilentlyContinue
	$script:FirmwareToolUpdatePipxPath = if ($pipx) { $pipx.Source } else { '' }
	$script:FirmwareToolUpdateUpdatePipx = [bool]$tools.pipx
	$script:FirmwareToolUpdateUsePipx = -not [bool]$tools.nordicsemi
	if (-not (Get-Command adafruit-nrfutil -ErrorAction SilentlyContinue) -and -not $tools.nordicsemi) {
		if (-not $pipx -and -not $tools.pipx) {
			Write-Host 'pipx is not installed. Installing...'
			& $pythonCommand -m pip install --disable-pip-version-check --no-warn-script-location pipx | Out-Host
			if ($LASTEXITCODE -ne 0) { throw 'Could not install pipx.' }
			$script:FirmwareToolUpdateUpdatePipx = $true
		}
		$exe = if ($pipx) { $pipx.Source } else { $pythonCommand }
		$prefix = if ($pipx) { @() } else { @('-m', 'pipx') }
		Write-Host 'adafruit-nrfutil is not installed. Installing...'
		& $exe @prefix install adafruit-nrfutil | Out-Host
		if ($LASTEXITCODE -ne 0) { throw 'Could not install adafruit-nrfutil.' }
		& $exe @prefix ensurepath *> $null
	}
}


function getallUSBCom($output) {
	# Enumerate just USB serial devices once, and reuse these devnodes for
	# physical identity instead of rescanning the entire PnP tree per COM port.
	$filter = "Name LIKE '%(COM%' AND PNPDeviceID LIKE 'USB%'"
	$comDevices = if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
		Get-CimInstance -ClassName Win32_PnPEntity -Filter $filter
	} else {
		Get-WmiObject -Class Win32_PnPEntity -Filter $filter
	}
	$comDevices = @($comDevices | Where-Object { $_.Present -ne $false -and ($null -eq $_.ConfigManagerErrorCode -or [int]$_.ConfigManagerErrorCode -eq 0) })
	
	# Initialize the array for storing the results
	$usbComDevices = @()

	foreach ($device in $comDevices) {
		$comPort = $null
		$comNum  = $null
		
		# Extract COM port from Name
		if ($device.Name -match 'COM(\d+)') {
			$comPort = $matches[0]      # e.g. COM3
			$comNum  = [int]$matches[1] # e.g. 3
		}

		# Some devices may not have HardwareID as expected
		$hardwareId = if ($device.HardwareID) {
			($device.HardwareID -split '\\')[-1]
		} else {
			"--"
		}

		# Add the device information to $usbComDevices
		$usbComDevices += [PSCustomObject]@{
			drive_letter      = $comPort
			device_name       = $HardwareID
			friendly_name     = $device.Name
			firmware_revision = "--"
			_com_sort         = $comNum   # temp sort key
			PnpDevice         = $device
		}
	}

	return $usbComDevices |
		Sort-Object @{ Expression = { if ($null -ne $_._com_sort) { $_._com_sort } else { [int]::MaxValue } } }, friendly_name |
		Select-Object drive_letter, device_name, friendly_name, firmware_revision, PnpDevice
}

function runMeshtasticCommand($selectedComPort, $command) {
	Wait-FirmwareToolUpdates
	# Define a temporary file to capture the output
	$tempOutputFile = Join-Path -Path $ScriptPath -ChildPath "meshtastic_output$selectedComPort.txt"
	$tempErrorFile = Join-Path -Path $ScriptPath -ChildPath "meshtastic_error$selectedComPort.txt"

	# Start the meshtastic process with a hidden window and capture the process ID
	#Write-Host "Running meshtastic command on port $selectedComPort"
	Write-Progress -Activity "running $pythonCommand -m meshtastic --port $selectedComPort $command"
	$process = Start-Process "$pythonCommand" -ArgumentList " -m meshtastic --port $selectedComPort $command" -PassThru -WindowStyle Hidden -RedirectStandardOutput $tempOutputFile -RedirectStandardError $tempErrorFile
	$processWait = $process.WaitForExit($timeoutMeshtastic * 1000)  # Timeout is in milliseconds
	
	
	$meshtasticOutput = ""
	$meshtasticError = ""
	# Check if the process exited within the timeout
	if ($processWait) {
		# If the process exits within the timeout, capture the output
		$meshtasticOutput = Get-Content $tempOutputFile -Raw
		$meshtasticError = Get-Content $tempErrorFile -Raw
		$process.Dispose()
	} else {
		# If the process did not exit within the timeout, forcefully kill it
		$meshtasticError = "Timed Out"
		$process.Kill()
	}
	Start-Sleep -Seconds 1
	
	# Clean up: remove temporary files
	try {
		Remove-Item $tempOutputFile -Force | out-null
		Remove-Item $tempErrorFile -Force | out-null
	} catch {
		Write-Warning "ERROR: Could not delete temporary files. Make sure no other process is using them."
	}
	return ,$meshtasticOutput, $meshtasticError
}

function getMeshtasticNodeInfo($selectedComPort) {
	$result = runMeshtasticCommand $selectedComPort "--info --no-nodes"
	$meshtasticOutput = $result[0]
	$meshtasticError  = $result[1]

	$deviceInfo = New-Object PSObject -property @{
		Success     = $false
		ComPort     = $selectedComPort
		Baud        = 0
		Project     = "Meshtastic"
		ExtraInfo   = ""
		Name        = ""
		HWName      = ""
		HWNameShort = ""
		FWVersion   = ""
	}
	
	if ($meshtasticError) {
		return $deviceInfo
	}
	$meshtasticOutput = $meshtasticOutput -replace '(\{|\}|\,)', "$1`n"
	$deviceInfo.Success = $true

	$splitted = $meshtasticOutput -split "`n"
	$splitted | ForEach-Object {
		# Split each line into key-value pairs
		$i = $_ -split ":", 2
		if ($i.Count -eq 2) {
			
			# Ensure that the line contains both key and value
			$key = $i[0].Trim() -replace '"', ""
			$value = $i[1].Trim() 

			# Matching keys and storing values
			if ($key -like "*Owner*") {
				$deviceInfo.Name = $value
				$deviceInfo.ExtraInfo = $value
			}
			if ($key -like "*pioEnv*") {
				$deviceInfo.HWName = $value -replace '"', ""  # Removing any quotes in the value
			}
			if ($key -like "*hwModel*") {
				$deviceInfo.HWNameShort = $value -replace '"', ""  # Removing any quotes in the value
			}
			if ($key -like "*firmwareVersion*") {
				$deviceInfo.FWVersion = $value -replace '"', ""  # Removing any quotes in the value
			}
		}
	}

	return $deviceInfo
}

function selectUSBCom() {
    param (
        [Parameter(Mandatory=$true)]
        $availableComPorts
    )
	# Display a menu with available COM ports
	$validPort = $false
	while (-not $validPort) {
		# Ask the user to enter the COM port to operate on
		$selectedComPort = Read-Host "Enter the COM port to operate on"

		# Normalize the input to ensure both 'COM7' and '7' are valid
		if ($selectedComPort -match '^\d+$') {
			# If it's just a number, prepend "COM" to it
			$selectedComPort = "COM$selectedComPort"
		}

		# Check if the selected COM port exists in the list of USB COM devices
		if ($availableComPorts -contains $selectedComPort) {
			Write-Host "Selected COM port is valid: $selectedComPort"
			# Proceed with further operations on the selected COM port
			$validPort = $true
		} else {
			Write-Host "Invalid COM port: $selectedComPort  Please select a valid COM port."
		}
	}

	Write-Progress -Activity " " -Status " " -Completed
    return $selectedComPort
}

function USBDeview() {

	if (-not (Test-Path $usbDeviewPath)) {
		Write-Host "USBDeview.exe not found. Downloading and extracting..."

		# Download the zip file
		Invoke-WebRequest -Uri $downloadUrl -OutFile $zipFilePath

		# Extract the zip file
		Expand-Archive -Path $zipFilePath -DestinationPath $extractFolderPath -Force

		# Check if the extraction was successful and move the exe to the desired location
		$extractedExePath = Join-Path -Path $extractFolderPath -ChildPath "USBDeview.exe"

		if (Test-Path $extractedExePath) {
			# Move the USBDeview.exe to the ScriptPath
			Move-Item -Path $extractedExePath -Destination $usbDeviewPath -Force
			Write-Host "USBDeview.exe extracted and moved successfully."
		} else {
			Write-Host "ERROR: Failed to extract USBDeview.exe."
		}

		# Clean up: Remove the downloaded zip file and extracted folder
		Remove-Item -Path $zipFilePath -Force
		Remove-Item -Path $extractFolderPath -Recurse -Force
	}

	# Define a path for the usb_devices.xml file
	$usbDevicesOutputPath = Join-Path -Path $ScriptPath -ChildPath "usb_devices.xml"
	if (Test-Path $usbDevicesOutputPath) {
		Remove-Item -Path $usbDevicesOutputPath -Force
	}

	# Run USBDeview and output the connected devices in XML format
	Write-Progress -Status "Getting USB Devices" -Activity "Running $ScriptPath\USBDeview.exe /sort DriveLetter /TrayIcon 0 /DisplayDisconnected 0 /sxml $usbDevicesOutputPath"
	$usbDevices = Start-Process -FilePath "$ScriptPath\USBDeview.exe" -ArgumentList "/sort DriveLetter /TrayIcon 0 /DisplayDisconnected 0 /sxml $usbDevicesOutputPath" -PassThru -Wait -NoNewWindow

	# Check if the XML output file exists
	if (Test-Path $usbDevicesOutputPath) {
		# Load the XML file
		[xml]$xmlContent = Get-Content -Path $usbDevicesOutputPath

		# Extract and display device information (e.g., drive letter, description, etc.)
		$usbDevicesList = $xmlContent.usb_devices_list.item

		# Filter out devices with drive letters starting with 'COM' and display relevant details
		$comDevices = $usbDevicesList | Where-Object { $_.drive_letter -like "COM*" }
		
		return $comDevices
	} else {
		Write-Host "Error: usb_devices.xml not found. USBDeview was not ran successfully."
		exit
	}
}

function Remove-Ansi {
    param([string]$s)
    if (-not $s) { return "" }

    # Remove ANSI CSI sequences (covers color codes and more)
    $s = [regex]::Replace($s, "`e\[[0-?]*[ -/]*[@-~]", "")
    # Some consoles stringify color codes as literal "[34m" text; strip those too
    $s = [regex]::Replace($s, '(?i)\[(?:\d{1,3}(?:;\d{1,3})*)m', "")

    # Optionally remove other control chars except tab/newline/carriage return
    $s = [regex]::Replace($s, "[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "")

    return $s
}

function Strip-Prefix([string]$s) {
    if (-not $s) { return "" }
    $s = Remove-Ansi $s
    return (($s -replace "`r","") -replace '^[\s>]*(->|>)+\s*','').Trim()
}

function Test-IsLogLine {
    param([string]$s)
    if (-not $s) { return $false }

    $t = (Remove-Ansi $s)
    $t = ($t -replace "`r","")
    $t = ($t -replace '^[\s>]*(->|>)+\s*','').Trim()

    return (
        $t -match '^[\W_]*(DEBUG|TRACE|INFO|WARN|ERROR)\s*(?:\:|\|)\s*' -or
        $t -match '^[\W_]*\[[^\]]+\]\s*(DEBUG|TRACE|INFO|WARN|ERROR)\b' -or
        $t -match '^\s*\[[^\]]+\]\s*$' -or
        $t -match '\[SerialConsole\].*\bState\s*:\s*\w+\b'
    )
}

function Get-VersionTokenFromText {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return "" }

    $patterns = @(
        '(?i)\b(?:powersaving|easyskymesh)[a-z0-9._\-+]*\d+(?:\.\d+)+(?:[A-Za-z0-9._\-+]*)\b',
        '(?i)\bv?\d+(?:\.\d+)+(?:[A-Za-z0-9._\-+]*)\b',
        '(?i)\b[a-z][a-z0-9_-]*\d+(?:\.\d+)+(?:[A-Za-z0-9._\-+]*)\b'
    )

    foreach ($pattern in $patterns) {
        $m = [regex]::Match($Text, $pattern)
        if ($m.Success) {
            return $m.Value
        }
    }

    return ""
}

function Get-UsableSerialResponse {
    param(
        [string]$Text,
        [ValidateSet('Generic', 'Board', 'Version', 'Name')]
        [string]$Kind = 'Generic',
        [int]$MaxLength = 32
    )

    if (-not $Text) { return "" }

    $t = Strip-Prefix $Text
    if (-not $t) { return "" }
    if (Test-IsLogLine $t) { return "" }

    if ($MaxLength -gt 0 -and $t.Length -gt $MaxLength) {
        $t = $t.Substring(0, $MaxLength).Trim()
    }

    $length = [Math]::Max(1, $t.Length)
    $cleanChars = [regex]::Matches($t, '[A-Za-z0-9 _\-\.\(\)\[\]/:+]').Count
    $questionChars = [regex]::Matches($t, '\?').Count

    if ($cleanChars -eq 0) { return "" }
    if (($cleanChars / $length) -lt 0.45) { return "" }

    switch ($Kind) {
        'Board' {
            if ($t -notmatch '[A-Za-z0-9]') { return "" }
            if ($questionChars -gt 0) { return "" }
        }
        'Version' {
            $versionToken = Get-VersionTokenFromText -Text $t
            if (-not $versionToken) { return "" }
            $t = $versionToken
            if ($t -match '(?i)\b(DEBUG|TRACE|INFO|WARN|ERROR)\b') { return "" }
            if ($questionChars -gt [Math]::Ceiling($length * 0.20)) { return "" }
        }
        'Name' {
            if ($questionChars -gt [Math]::Ceiling($length * 0.30)) { return "" }
        }
    }

    return $t
}

# Send a line and read whatever comes back for a short window
function Invoke-SerialCommand {
    param(
        [Parameter(Mandatory=$true)][System.IO.Ports.SerialPort]$Port,
        [Parameter(Mandatory=$true)][string]$Line,

        # Hard cap per attempt (send + read)
        [int]$TotalMs = 800,

        # Return early once we have a line and RX is quiet this long
        [int]$IdleMs = 120,

        # Optional: return immediately on first good line
        [switch]$ReturnFirstLine,

        # Retry behavior
        [int]$Attempts = 3,
        [int]$RetryDelayMs = 80,

        # Optional: do an extra "read only" pass before re-sending
        [int]$ExtraReadMs = 220,

        # Optional progress knobs
        [switch]$ShowProgress = $true,
        [int]$ProgressId = 42,
        [string]$Activity = "Serial"
    )

    if (-not $Port -or -not $Port.IsOpen) { return "" }

    # Lines to ignore (add more patterns as needed)
	$ignorePatterns = @(
		'^[\W_]*(DEBUG|TRACE|INFO|WARN|ERROR)\s*(?:\:|\|)\s*',
		'^[\W_]*\[[^\]]+\]\s*(DEBUG|TRACE|INFO|WARN|ERROR)\b',
		'.*\[SerialConsole\].*\bState\s*:\s*\w+\b',
		'^\s*#',
		'^\s*;',
		'^\s*$'
	)

    function Is-IgnoredLine([string]$t) {
        if (-not $t) { return $true }

        # Strip common prompt prefixes like "->" or ">"
        $t = ($t -replace '^[\s>]*(->|>)+\s*','').Trim()
        if (-not $t) { return $true }

        foreach ($pat in $ignorePatterns) {
            if ($t -match $pat) { return $true }
        }
        return $false
    }

    function Read-UsefulLine {
        param(
            [int]$ReadMs,
            [string]$CommandEcho
        )

        $sw   = [System.Diagnostics.Stopwatch]::StartNew()
        $idle = [System.Diagnostics.Stopwatch]::StartNew()

        $buf = New-Object System.Text.StringBuilder
        $lastGood = ""
        $processed = 0
        $lastPct = -1

        while ($sw.ElapsedMilliseconds -lt $ReadMs) {
            if ($ShowProgress) {
                $pct = [int](($sw.ElapsedMilliseconds * 100) / [Math]::Max(1,$ReadMs))
                if ($pct -ne $lastPct) {
                    $lastPct = $pct
                    Write-Progress -Id $ProgressId -Activity $Activity -Status "$($Port.PortName) @ $($Port.BaudRate) : $Line (rx)" -PercentComplete $pct
                }
            }

            try { $chunk = $Port.ReadExisting() } catch { $chunk = "" }

            if ($chunk) {
                [void]$buf.Append($chunk)
                $idle.Restart()
            } else {
                Start-Sleep -Milliseconds 10
            }

            # Parse only complete new lines (avoid reprocessing)
            $text = ($buf.ToString() -replace "`r","")
            $endedWithNL = $text.EndsWith("`n")
            $parts = $text -split "`n", -1

            $maxIndex = $parts.Count - 1
            if (-not $endedWithNL) { $maxIndex-- }  # last part is partial

            for ($i = $processed; $i -le $maxIndex; $i++) {
                $t = $parts[$i].Trim()

                # Skip exact echo of command
                if ($t -eq $CommandEcho) { continue }

                if (Is-IgnoredLine $t) { continue }
				if (Test-IsLogLine $t) { continue }

                # Strip prompt prefixes again after ignore check
                $t = ($t -replace '^[\s>]*(->|>)+\s*','').Trim()
                if (-not $t) { continue }

                $lastGood = $t
                if ($ReturnFirstLine) {
                    return $lastGood
                }
            }

            if ($maxIndex -ge $processed) {
                $processed = $maxIndex + 1
            }

            # Early exit: we have a line and the stream has been quiet long enough
            if ($lastGood -and $idle.ElapsedMilliseconds -ge $IdleMs) {
                break
            }
        }

        if (-not $lastGood -and $parts.Count -gt 0) {
            $tail = $parts[$parts.Count - 1].Trim()
            if ($tail -and $tail -ne $CommandEcho -and -not (Is-IgnoredLine $tail) -and -not (Test-IsLogLine $tail)) {
                $tail = ($tail -replace '^[\s>]*(->|>)+\s*','').Trim()
                if ($tail) {
                    $lastGood = $tail
                }
            }
        }

        return $lastGood
    }

    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        $statusBase = "$($Port.PortName) @ $($Port.BaudRate) : $Line (try $attempt/$Attempts)"
        if ($ShowProgress) {
            Write-Progress -Id $ProgressId -Activity $Activity -Status "$statusBase (send)" -PercentComplete 0
        }

        # Clear noise before send
        try { $Port.DiscardInBuffer() } catch { break }

        # Send
        try { $Port.WriteLine($Line) } catch { break }

        # Read response
        $resp = Read-UsefulLine -ReadMs $TotalMs -CommandEcho $Line
		# If a log line slipped through, do not consume an attempt
		if ($resp -and (Test-IsLogLine $resp)) {
			# net effect: for-loop increments it back, so attempt number stays the same
			$attempt--
			Start-Sleep -Milliseconds 20
			continue
		}

		if ($resp) {
			if ($ShowProgress) { Write-Progress -Id $ProgressId -Activity $Activity -Completed }
			return $resp
		}

        # If nothing, do an extra read-only pass (sometimes response arrives late)
        if ($ExtraReadMs -gt 0) {
			$resp2 = Read-UsefulLine -ReadMs $ExtraReadMs -CommandEcho $Line

			if ($resp2 -and (Test-IsLogLine $resp2)) {
				$attempt--
				Start-Sleep -Milliseconds 20
				continue
			}

			if ($resp2) {
				if ($ShowProgress) { Write-Progress -Id $ProgressId -Activity $Activity -Completed }
				return $resp2
			}
        }

        if ($attempt -lt $Attempts) {
            Start-Sleep -Milliseconds $RetryDelayMs
        }
    }

    if ($ShowProgress) { Write-Progress -Id $ProgressId -Activity $Activity -Completed }
    return ""
}

# Open a serial port and return the SerialPort object
function Open-SerialPort {
    param(
        [Parameter(Mandatory=$true)][string]$ComPort,
        [int]$Baud = 115200,
        [int]$ReadTimeoutMs = 300,
        [int]$WriteTimeoutMs = 300,
        [bool]$Dtr = $true,
        [bool]$Rts = $true
    )

    $sp = New-Object System.IO.Ports.SerialPort $ComPort, $Baud, "None", 8, "One"
    $sp.NewLine      = "`r`n"        # CRLF
    $sp.Encoding     = [System.Text.Encoding]::ASCII
    $sp.ReadTimeout  = $ReadTimeoutMs
    $sp.WriteTimeout = $WriteTimeoutMs
    $sp.Handshake    = [System.IO.Ports.Handshake]::None

    $sp.DtrEnable    = $Dtr
    $sp.RtsEnable    = $Rts

    try { $sp.Open() }
    catch { $sp.Dispose(); throw }

    # Give CDC/firmware a beat after open / DTR assert
    Start-Sleep -Milliseconds 120

    return $sp
}

function Invoke-MeshCoreBinaryCommand {
	param(
		[Parameter(Mandatory=$true)]$SerialPort,
		[Parameter(Mandatory=$true)][byte[]]$Payload,
		[Parameter(Mandatory=$true)][byte]$ExpectedResponseCode,
		[int]$TotalMs = 1500
	)

	if (-not $SerialPort -or -not $SerialPort.IsOpen) { return $null }

	try {
		$SerialPort.DiscardInBuffer()
		[byte[]]$frame = New-Object byte[] (3 + $Payload.Length)
		$frame[0] = 0x3c
		$frame[1] = [byte]($Payload.Length -band 0xff)
		$frame[2] = [byte](($Payload.Length -shr 8) -band 0xff)
		[Array]::Copy($Payload, 0, $frame, 3, $Payload.Length)
		$SerialPort.Write($frame, 0, $frame.Length)

		$received = New-Object 'System.Collections.Generic.List[byte]'
		$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
		while ($stopwatch.ElapsedMilliseconds -lt $TotalMs) {
			$available = $SerialPort.BytesToRead
			if ($available -gt 0) {
				[byte[]]$chunk = New-Object byte[] $available
				$count = $SerialPort.Read($chunk, 0, $chunk.Length)
				for ($j = 0; $j -lt $count; $j++) {
					$received.Add($chunk[$j])
				}
			}

			[byte[]]$bytes = $received.ToArray()
			for ($i = 0; $i + 3 -le $bytes.Length; $i++) {
				if ($bytes[$i] -ne 0x3e) { continue }
				$length = [int]$bytes[$i + 1] -bor ([int]$bytes[$i + 2] -shl 8)
				if ($length -lt 1 -or $length -gt 2048) { continue }
				if ($i + 3 + $length -gt $bytes.Length) { continue }

				[byte[]]$response = New-Object byte[] $length
				[Array]::Copy($bytes, $i + 3, $response, 0, $length)
				if ($response[0] -eq $ExpectedResponseCode) {
					return ,$response
				}
			}
			Start-Sleep -Milliseconds 10
		}
	}
	catch {
		Write-Verbose ("MeshCore binary command failed: {0}" -f $_.Exception.Message)
	}

	return $null
}

function Get-MeshCoreCompanionInfo {
	param(
		[Parameter(Mandatory=$true)]$SerialPort,
		[int]$TotalMs = 1500
	)

	[byte[]]$deviceQuery = @(0x16, 0x0e)
	[byte[]]$deviceInfo = Invoke-MeshCoreBinaryCommand `
		-SerialPort $SerialPort `
		-Payload $deviceQuery `
		-ExpectedResponseCode 0x0d `
		-TotalMs $TotalMs
	if (-not $deviceInfo -or $deviceInfo.Length -lt 80) { return $null }

	$ascii = [System.Text.Encoding]::ASCII
	$board = $ascii.GetString($deviceInfo, 20, 40).Split([char]0)[0].Trim()
	$version = $ascii.GetString($deviceInfo, 60, 20).Split([char]0)[0].Trim()
	$protocol = [int]$deviceInfo[1]

	if ($protocol -ge 14) {
		[byte[]]$command = $ascii.GetBytes("version")
		[byte[]]$cliPayload = New-Object byte[] (1 + $command.Length)
		$cliPayload[0] = 0x42
		[Array]::Copy($command, 0, $cliPayload, 1, $command.Length)
		[byte[]]$cliReply = Invoke-MeshCoreBinaryCommand `
			-SerialPort $SerialPort `
			-Payload $cliPayload `
			-ExpectedResponseCode 0x1d `
			-TotalMs $TotalMs
		if ($cliReply -and $cliReply.Length -gt 1) {
			$replyText = $ascii.GetString($cliReply, 1, $cliReply.Length - 1).Split([char]0)[0].Trim()
			if ($replyText -match '^Companion\s+(.+?)\s+\(protocol\s+') {
				$version = $matches[1]
			}
		}
	}

	$board = Get-UsableSerialResponse -Text $board -Kind Board -MaxLength 120
	$version = Get-UsableSerialResponse -Text $version -Kind Version -MaxLength 120
	if (-not $board -and -not $version) { return $null }

	return [pscustomobject]@{
		Board = $board
		Version = $version
		Protocol = $protocol
	}
}

function Read-ProtobufVarint {
	param([byte[]]$Bytes, [ref]$Offset)
	[uint64]$value = 0
	for ($i = 0; $i -lt 10; $i++) {
		if ($Offset.Value -ge $Bytes.Length) { throw 'Truncated protobuf varint.' }
		$byte = $Bytes[$Offset.Value]
		$Offset.Value++
		if ($i -eq 9 -and $byte -gt 1) { throw 'Protobuf varint overflow.' }
		$value = $value -bor ([uint64]($byte -band 0x7f) -shl (7 * $i))
		if (($byte -band 0x80) -eq 0) { return $value }
	}
	throw 'Unterminated protobuf varint.'
}

function ConvertFrom-ProtobufMessage {
	param([AllowEmptyCollection()][byte[]]$Bytes)
	$fields = @{}
	$offset = 0
	while ($offset -lt $Bytes.Length) {
		$key = Read-ProtobufVarint -Bytes $Bytes -Offset ([ref]$offset)
		if ($key -lt 8 -or $key -gt [uint32]::MaxValue) { throw 'Invalid protobuf field.' }
		$field = [int]($key -shr 3)
		$wire = [int]($key -band 7)
		if ($wire -eq 0) {
			$value = Read-ProtobufVarint -Bytes $Bytes -Offset ([ref]$offset)
		}
		else {
			switch ($wire) {
				1 { $length = [uint64]8 }
				2 { $length = Read-ProtobufVarint -Bytes $Bytes -Offset ([ref]$offset) }
				5 { $length = [uint64]4 }
				default { throw 'Unsupported protobuf wire type.' }
			}
			if ($length -gt ($Bytes.Length - $offset)) { throw 'Truncated protobuf field.' }
			$value = New-Object byte[] ([int]$length)
			if ($length) { [Array]::Copy($Bytes, $offset, $value, 0, [int]$length) }
			$offset += [int]$length
		}
		$fields[$field] = [pscustomobject]@{ WireType = $wire; Value = $value }
	}
	return $fields
}

function Get-MeshtasticIdentityFromPayload {
	param([byte[]]$Payload)
	try {
		$fields = ConvertFrom-ProtobufMessage -Bytes $Payload
		$utf8 = New-Object System.Text.UTF8Encoding($false, $true)
		$board = ''; $version = ''; $model = -1; [uint64]$node = 0
		if ($fields.ContainsKey(3) -and $fields[3].WireType -eq 2) {
			$info = ConvertFrom-ProtobufMessage -Bytes $fields[3].Value
			if ($info.ContainsKey(1) -and $info[1].WireType -eq 0 -and $info[1].Value -le [uint32]::MaxValue) {
				$node = $info[1].Value
			}
			if ($info.ContainsKey(13) -and $info[13].WireType -eq 2) {
				$board = Get-UsableSerialResponse -Text $utf8.GetString($info[13].Value) -Kind Board -MaxLength 120
			}
		}
		if ($fields.ContainsKey(13) -and $fields[13].WireType -eq 2) {
			$metadata = ConvertFrom-ProtobufMessage -Bytes $fields[13].Value
			if ($metadata.ContainsKey(1) -and $metadata[1].WireType -eq 2) {
				$version = Get-UsableSerialResponse -Text $utf8.GetString($metadata[1].Value) -Kind Version -MaxLength 120
			}
			if ($metadata.ContainsKey(9) -and $metadata[9].WireType -eq 0 -and
				$metadata[9].Value -gt 0 -and $metadata[9].Value -le [int]::MaxValue) {
				$model = [int]$metadata[9].Value
			}
		}
		if (-not $board -and -not $version -and $model -lt 0 -and $node -eq 0) { return $null }
		return [pscustomobject]@{ Board = $board; Version = $version; HardwareModel = $model; NodeNumber = $node; Name = '' }
	}
	catch { return $null }
}

function Invoke-MeshtasticInfoProbe {
	param($SerialPort, [int]$TotalMs = 750)
	$identity = $null
	try {
		$SerialPort.DiscardInBuffer()
		# Wake/resynchronize the stream, then ask for local configuration only
		# (official NODELESS_WANT_CONFIG_ID 69420). No radio packet is sent.
		[byte[]]$wake = @(0xc3) * 32
		$SerialPort.Write($wake, 0, $wake.Length)
		[byte[]]$query = @(0x94, 0xc3, 0x00, 0x04, 0x18, 0xac, 0x9e, 0x04)
		$SerialPort.Write($query, 0, $query.Length)
		$received = New-Object 'System.Collections.Generic.List[byte]'
		$sw = [Diagnostics.Stopwatch]::StartNew()
		$processed = @{}
		while ($sw.ElapsedMilliseconds -lt $TotalMs) {
			$available = [Math]::Min(4096, $SerialPort.BytesToRead)
			if ($available -gt 0) {
				[byte[]]$chunk = New-Object byte[] $available
				$count = $SerialPort.Read($chunk, 0, $chunk.Length)
				for ($j = 0; $j -lt $count; $j++) { $received.Add($chunk[$j]) }
			}
			[byte[]]$bytes = $received.ToArray()
			for ($i = 0; $i + 4 -le $bytes.Length; $i++) {
				if ($processed.ContainsKey($i) -or $bytes[$i] -ne 0x94 -or $bytes[$i + 1] -ne 0xc3) { continue }
				$length = ([int]$bytes[$i + 2] -shl 8) -bor [int]$bytes[$i + 3]
				if ($length -lt 1 -or $length -gt 512 -or $i + 4 + $length -gt $bytes.Length) { continue }
				$processed[$i] = $true
				[byte[]]$payload = New-Object byte[] $length
				[Array]::Copy($bytes, $i + 4, $payload, 0, $length)
				$reply = Get-MeshtasticIdentityFromPayload -Payload $payload
				if ($reply) {
					if (-not $identity) { $identity = $reply }
					else {
						if ($reply.Board) { $identity.Board = $reply.Board }
						if ($reply.Version) { $identity.Version = $reply.Version }
						if ($reply.HardwareModel -ge 0) { $identity.HardwareModel = $reply.HardwareModel }
						if ($reply.NodeNumber) { $identity.NodeNumber = $reply.NodeNumber }
					}
				}
				$i += 3 + $length
			}
			if ($identity -and $identity.Version -and ($identity.Board -or $identity.HardwareModel -ge 0)) { return $identity }
			# A continuously logging or busy device must not grow this buffer forever.
			if ($received.Count -gt 8192) { $received.RemoveRange(0, $received.Count - 1024); $processed.Clear() }
			Start-Sleep -Milliseconds 5
		}
	}
	catch { Write-Verbose "Quick Meshtastic probe: $($_.Exception.Message)" }
	finally {
		if ($identity -and $SerialPort.IsOpen) {
			# Balance this API session, but never send an MT disconnect to an
			# unidentified device or flush settings/perform a reset.
			try {
				[byte[]]$disconnect = @(0x94, 0xc3, 0x00, 0x02, 0x20, 0x01)
				$SerialPort.Write($disconnect, 0, $disconnect.Length)
			} catch { }
		}
	}
	return $identity
}

function Read-QuickSerialResponse {
	param($SerialPort, [string]$Command, [string]$Kind, [int]$TotalMs = 250)
	$SerialPort.DiscardInBuffer()
	$SerialPort.WriteLine($Command)
	$buffer = New-Object Text.StringBuilder
	$sw = [Diagnostics.Stopwatch]::StartNew()
	while ($sw.ElapsedMilliseconds -lt $TotalMs) {
		$chunk = $SerialPort.ReadExisting()
		if ($chunk) { [void]$buffer.Append($chunk) }
		$text = $buffer.ToString()
		$parts = $text -split "`n"
		for ($i = 0; $i -lt $parts.Count - 1; $i++) {
			$line = (Strip-Prefix $parts[$i]).Trim()
			if (-not $line -or $line -eq $Command -or $line -match '(?i)^(unknown command|error|invalid command|command not found)') { continue }
			$value = Get-UsableSerialResponse -Text $line -Kind $Kind -MaxLength 120
			if ($value) { return $value }
		}
		if ($parts.Count -gt 1) { [void]$buffer.Clear(); [void]$buffer.Append($parts[-1]) }
		if ($buffer.Length -gt 4096) { [void]$buffer.Clear() }
		Start-Sleep -Milliseconds 5
	}
	return ''
}

function Get-MeshCoreTextInfoProbe {
	param($SerialPort, [int]$TotalMs = 750)
	# Discard a partial command left by an unsuccessful binary probe. Empty
	# CR is harmless on both protocols and keeps 'board' from becoming '<board'.
	$SerialPort.WriteLine('')
	$budget = [Math]::Max(1, [int]($TotalMs / 3))
	$board = Read-QuickSerialResponse -SerialPort $SerialPort -Command 'board' -Kind Board -TotalMs $budget
	if (-not $board) { return $null }
	$version = Read-QuickSerialResponse -SerialPort $SerialPort -Command 'version' -Kind Version -TotalMs $budget
	if (-not $version) {
		$version = Read-QuickSerialResponse -SerialPort $SerialPort -Command 'ver' -Kind Version -TotalMs $budget
	}
	if (-not $version) { return $null }
	return [pscustomobject]@{ Board = $board; Version = $version; Name = '' }
}

function Get-FirmwareProbeOrder {
	param([psobject]$UsbIdentity)
	$description = [string]$UsbIdentity.BusReportedDescription
	if ($description -match '(?i)meshtastic') { return @('Meshtastic', 'MeshCore') }
	if ($description -match '(?i)meshcore') { return @('MeshCore', 'Meshtastic') }
	if ($null -eq $script:FirmwareProtocolHints) {
		$script:FirmwareProtocolHints = @{}
		$path = Join-Path $ScriptPath '.tmp\firmware-protocol-hints.json'
		if (Test-Path -LiteralPath $path) {
			try {
				$cache = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
				foreach ($property in $cache.PSObject.Properties) {
					if ($property.Value -in @('MeshCore', 'Meshtastic')) { $script:FirmwareProtocolHints[$property.Name] = $property.Value }
				}
			} catch { }
		}
	}
	$key = ([string]$UsbIdentity.SerialNumber).Trim().ToLowerInvariant()
	if ($key -and $script:FirmwareProtocolHints[$key] -eq 'Meshtastic') { return @('Meshtastic', 'MeshCore') }
	return @('MeshCore', 'Meshtastic')
}

function Save-FirmwareProbeHint {
	param([psobject]$UsbIdentity, [string]$Project)
	$key = ([string]$UsbIdentity.SerialNumber).Trim().ToLowerInvariant()
	if (-not $key -or $Project -notin @('MeshCore', 'Meshtastic')) { return }
	if ($null -eq $script:FirmwareProtocolHints) { $null = Get-FirmwareProbeOrder -UsbIdentity $null }
	$script:FirmwareProtocolHints[$key] = $Project
	try {
		$dir = Join-Path $ScriptPath '.tmp'
		New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
		$script:FirmwareProtocolHints | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'firmware-protocol-hints.json') -ErrorAction Stop
	} catch { Write-Verbose "Could not save protocol probe order: $($_.Exception.Message)" }
}

function Get-MeshtasticHardwareName {
	param([int]$Model)
	# Enum names come from the installed official SDK instead of a static board
	# table. Only a confirmed MT reply needs this small metadata lookup.
	try {
		$output = @(& $pythonCommand -c "from meshtastic.protobuf.mesh_pb2 import HardwareModel; print(HardwareModel.Name($Model))" 2>$null)
		if ($LASTEXITCODE -eq 0 -and $output.Count -and [string]$output[-1] -match '^[A-Z0-9_]+$') { return [string]$output[-1] }
	} catch { }
	return "Meshtastic model $Model"
}

function Get-QuickFirmwareNodeInfo {
	param([string]$ComPort, [psobject]$UsbIdentity, [int]$TotalMs = 750)
	$result = [pscustomobject]@{
		Success = $false; ComPort = $ComPort; Baud = 115200; Project = ''
		ExtraInfo = ''; HWName = ''; HWNameShort = ''; FWVersion = ''; ProbeState = 'unknown'
	}
	if ($UsbIdentity -and (Test-UsbIdentityIsNrf52Dfu -Identity $UsbIdentity)) {
		$result.ProbeState = 'dfu'; $result.ExtraInfo = 'DFU bootloader; application protocol unavailable'
		return $result
	}
	$controlLines = -not ($UsbIdentity -and
		$UsbIdentity.ParentInstanceId -match '^USB\\VID_303A&PID_1001(?:\\|&)' -and
		$UsbIdentity.BusReportedDescription -eq 'USB JTAG/serial debug unit')
	$sp = $null
	try {
		try { $sp = Open-SerialPort -ComPort $ComPort -Baud 115200 -ReadTimeoutMs 250 -WriteTimeoutMs 500 -Dtr $controlLines -Rts $controlLines }
		catch {
			$exception = $_.Exception
			while ($exception -and $exception -isnot [System.UnauthorizedAccessException]) { $exception = $exception.InnerException }
			if ($exception) { $result.ProbeState = 'busy'; $result.ExtraInfo = 'Serial port in use; close the other connection' }
			else { $result.ProbeState = 'unavailable'; $result.ExtraInfo = "Cannot open serial port: $($_.Exception.Message)" }
			return $result
		}
		foreach ($project in @(Get-FirmwareProbeOrder -UsbIdentity $UsbIdentity)) {
			$info = $null
			if ($project -eq 'MeshCore') {
				$info = Get-MeshCoreCompanionInfo -SerialPort $sp -TotalMs $TotalMs
				if (-not $info) { $info = Get-MeshCoreTextInfoProbe -SerialPort $sp -TotalMs $TotalMs }
			}
			else { $info = Invoke-MeshtasticInfoProbe -SerialPort $sp -TotalMs $TotalMs }
			if (-not $info) { continue }
			$board = $info.Board
			if ($project -eq 'Meshtastic' -and -not $board -and $info.HardwareModel -ge 0) {
				$board = Get-MeshtasticHardwareName -Model $info.HardwareModel
			}
			$result.Success = $true; $result.Project = $project; $result.ProbeState = 'identified'
			$result.HWName = $board; $result.HWNameShort = $board; $result.FWVersion = $info.Version
			$result.ExtraInfo = 'Quick serial identification; baud 115200'
			return $result
		}
	}
	catch { Write-Verbose "Quick firmware probe on ${ComPort}: $($_.Exception.Message)" }
	finally {
		if ($sp) {
			try { $sp.Close() } catch { Write-Verbose "Serial close on ${ComPort}: $($_.Exception.Message)" }
			try { $sp.Dispose() } catch { Write-Verbose "Serial disposal on ${ComPort}: $($_.Exception.Message)" }
		}
	}
	return $result
}

function Get-UsbNodeInfo {
	param([string]$ComPort, [psobject]$UsbIdentity, [switch]$QuickOnly)
	$info = Get-QuickFirmwareNodeInfo -ComPort $ComPort -UsbIdentity $UsbIdentity
	if ($QuickOnly -or $info.Success -or $info.ProbeState -in @('dfu', 'busy', 'unavailable')) { return $info }
	# Inventory is quick-only; waking/legacy probes are for the selected port.
	foreach ($project in @(Get-FirmwareProbeOrder -UsbIdentity $UsbIdentity)) {
		$legacy = if ($project -eq 'MeshCore') { getMeshCore -ComPort $ComPort } else { getMeshtasticNodeInfo $ComPort }
		if ($legacy.Success) { return $legacy }
	}
	return $info
}

function Invoke-UsbNodeProbes {
    param([AllowEmptyCollection()][psobject[]]$Devices = @(), [switch]$QuickOnly)

    $results = @{}
    $uniqueDevices = @{}
    $targets = @($Devices | Where-Object {
        $port = ([string]$_.ComPort).Trim()
        if (-not $port -or $uniqueDevices.ContainsKey($port)) { return $false }
        $uniqueDevices[$port] = $true
        return $true
    })
    if (-not $targets.Count) { return $results }
    if ($targets.Count -eq 1) {
        $device = $targets[0]
        try {
            $arguments = @{ ComPort = $device.ComPort; UsbIdentity = $device.UsbIdentity }
            if ($QuickOnly) { $arguments.QuickOnly = $true }
            $results[$device.ComPort] = Get-UsbNodeInfo @arguments
        }
        catch {
            $results[$device.ComPort] = [pscustomobject]@{
                Success = $false; ComPort = $device.ComPort; Baud = 115200; Project = ''
                ExtraInfo = "Serial probe failed: $($_.Exception.Message)"
                HWName = ''; HWNameShort = ''; FWVersion = ''; ProbeState = 'unavailable'
            }
        }
        return $results
    }

    # Each worker owns one serial port. MT and MC are still attempted in order
    # on that port, while independent radios can respond at the same time.
    $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($name in @(
        'Get-UsbNodeInfo', 'Get-QuickFirmwareNodeInfo', 'Get-FirmwareProbeOrder',
        'Open-SerialPort', 'Invoke-MeshCoreBinaryCommand', 'Get-MeshCoreCompanionInfo',
        'Get-MeshCoreTextInfoProbe', 'Read-QuickSerialResponse',
        'Invoke-MeshtasticInfoProbe', 'Get-MeshtasticIdentityFromPayload',
        'ConvertFrom-ProtobufMessage', 'Read-ProtobufVarint', 'Get-MeshtasticHardwareName',
        'getMeshCore', 'getMeshtasticNodeInfo', 'runMeshtasticCommand',
        'Invoke-SerialCommand', 'Invoke-SerialCommandWithRetry',
        'Enter-MeshCoreTerminalForProbe', 'Exit-MeshCoreTerminalAfterProbe',
        'Get-UsableSerialResponse', 'Get-VersionTokenFromText',
        'Remove-Ansi', 'Strip-Prefix', 'Test-IsLogLine',
        'Test-UsbIdentityIsNrf52Dfu', 'Get-UsbComPortIdentity',
        'Test-IsWindowsHost', 'Resolve-UsbParentInstanceId', 'Get-UsbInterfaceNumberFromInstanceId',
        'Get-UsbPnpProperties'
    )) {
        $definition = Get-Item -LiteralPath "Function:\$name" -ErrorAction SilentlyContinue
        if ($definition) {
            $entry = New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry `
                -ArgumentList $name, $definition.Definition
            $state.Commands.Add($entry)
        }
    }
    # Inventory holds the tool-use lock for the whole pool. Updater jobs and
    # their thread-owned mutex must stay in the parent runspace.
    $state.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry `
        -ArgumentList 'Wait-FirmwareToolUpdates', ''))
    $hints = @{}
    if ($script:FirmwareProtocolHints) {
        foreach ($key in $script:FirmwareProtocolHints.Keys) { $hints[$key] = $script:FirmwareProtocolHints[$key] }
    }
    $context = [pscustomobject]@{
        PythonCommand = [string]$global:pythonCommand
        ScriptPath = [string]$ScriptPath
        TimeoutMeshtastic = $timeoutMeshtastic
        ProtocolHints = $hints
        QuickOnly = [bool]$QuickOnly
    }
    $worker = {
        param($Device, $Context)
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $global:pythonCommand = $Context.PythonCommand
        $script:ScriptPath = $Context.ScriptPath
        $script:timeoutMeshtastic = $Context.TimeoutMeshtastic
        $script:FirmwareProtocolHints = @{}
        foreach ($key in $Context.ProtocolHints.Keys) { $script:FirmwareProtocolHints[$key] = $Context.ProtocolHints[$key] }
        try {
            $arguments = @{ ComPort = $Device.ComPort; UsbIdentity = $Device.UsbIdentity }
            if ($Context.QuickOnly) { $arguments.QuickOnly = $true }
            Get-UsbNodeInfo @arguments
        }
        catch {
            [pscustomobject]@{
                Success = $false; ComPort = $Device.ComPort; Baud = 115200; Project = ''
                ExtraInfo = "Serial probe failed: $($_.Exception.Message)"
                HWName = ''; HWNameShort = ''; FWVersion = ''; ProbeState = 'unavailable'
            }
        }
    }
    $pool = $null
    $workers = New-Object 'System.Collections.Generic.List[object]'
    try {
        $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(
            1, [Math]::Min(8, $targets.Count), $state, $Host)
        $pool.Open()
        foreach ($device in $targets) {
            $command = [powershell]::Create()
            try {
                $command.RunspacePool = $pool
                $null = $command.AddScript($worker.ToString()).AddArgument($device).AddArgument($context)
                $pending = $command.BeginInvoke()
                $workers.Add([pscustomobject]@{ ComPort = $device.ComPort; Command = $command; Pending = $pending; Ended = $false })
            }
            catch { $command.Dispose(); throw }
        }
        foreach ($item in $workers) {
            try {
                $output = @($item.Command.EndInvoke($item.Pending))
                if ($output.Count) { $results[$item.ComPort] = $output[-1] }
                else { throw 'The serial probe returned no result.' }
            }
            catch {
                $results[$item.ComPort] = [pscustomobject]@{
                    Success = $false; ComPort = $item.ComPort; Baud = 115200; Project = ''
                    ExtraInfo = "Serial probe failed: $($_.Exception.Message)"
                    HWName = ''; HWNameShort = ''; FWVersion = ''; ProbeState = 'unavailable'
                }
            }
            finally { $item.Ended = $true }
        }
    }
    finally {
        foreach ($item in $workers) {
            # Let started probes finish their serial cleanup even if launch or
            # collection failed; stopping a pipeline could strand a USB session.
            if (-not $item.Ended) {
                try { $null = $item.Command.EndInvoke($item.Pending) } catch { }
            }
            $item.Command.Dispose()
        }
        if ($pool) { $pool.Dispose() }
    }
    return $results
}

function Invoke-SerialCommandWithRetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        $SerialPort,

        [Parameter(Mandatory=$true)]
        [string]$Command,

        [int]$MaxAttempts = 3,
        [int]$TotalMs = 2000,
        [int]$ProgressId = 42,
        [string]$Activity = "Serial"
    )

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $response = Invoke-SerialCommand $SerialPort $Command `
            -TotalMs $TotalMs `
            -ProgressId $ProgressId `
            -Activity $Activity
		Write-Verbose ("{0} -> {1}" -f $Command, $response)
        if (-not [string]::IsNullOrWhiteSpace($response) -and $response -ne "Unknown command") {
            return $response
        }
    }

    return $null
}

function Enter-MeshCoreTerminalForProbe {
    param(
        [Parameter(Mandatory=$true)]$SerialPort,
        [int]$TotalMs = 1500
    )

    if (-not $SerialPort -or -not $SerialPort.IsOpen) { return $false }

    try { $SerialPort.DiscardInBuffer() } catch { }
    try {
        # A USB Full Companion may already have handed interface 00 to the
        # framed Binary Companion protocol. Its idle parser recognizes this
        # line and temporarily returns the same port to the text terminal.
        $SerialPort.WriteLine("+++MESHCORE-TERM-START")
    }
    catch {
        return $false
    }

    $terminalBannerSeen = $false
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $buffer = New-Object System.Text.StringBuilder
        while ($sw.ElapsedMilliseconds -lt [Math]::Max(1, $TotalMs)) {
            try { $chunk = $SerialPort.ReadExisting() } catch { $chunk = "" }
            if ($chunk) {
                [void]$buffer.Append($chunk)
                if ($buffer.ToString() -match '(?i)MeshCore\s+(?:Full\s+)?Companion\s+Terminal') {
                    $terminalBannerSeen = $true
                    return $true
                }
            }
            Start-Sleep -Milliseconds 10
        }

        return $false
    }
    finally {
        # Once START was accepted by the serial API, always balance it with
        # STOP unless the caller saw the banner and therefore owns cleanup.
        # A lost banner/read error must not leave a Full Companion in terminal
        # mode merely because inventory could not confirm the handoff.
        if (-not $terminalBannerSeen) {
            Exit-MeshCoreTerminalAfterProbe -SerialPort $SerialPort
        }
    }
}

function Exit-MeshCoreTerminalAfterProbe {
    param([Parameter(Mandatory=$true)]$SerialPort)

    if (-not $SerialPort -or -not $SerialPort.IsOpen) { return }
    try {
        $SerialPort.WriteLine("+++MESHCORE-TERM-STOP")
        Start-Sleep -Milliseconds 100
        try { $SerialPort.DiscardInBuffer() } catch { }
    }
    catch { }
}

function getMeshCore {
    param(
        [Parameter(Mandatory=$true)][string]$ComPort,
        [int[]]$Bauds = @(115200),
        [int]$CmdTimeoutMs = 500
    )

    # Native ESP32 USB-Serial/JTAG uses DTR/RTS for hardware reset/download
    # control, not an application session. Asserting them during inventory
    # can strand a running V4 in ROM after close/reopen. Keep normal nRF52
    # CDC session signalling and USB-UART behavior unchanged.
    $probeControlLines = $true
    $probeIdentity = Get-UsbComPortIdentity -ComPort $ComPort
    if ($probeIdentity -and
        $probeIdentity.ParentInstanceId -match '^USB\\VID_303A&PID_1001(?:\\|&)' -and
        $probeIdentity.BusReportedDescription -eq 'USB JTAG/serial debug unit') {
        $probeControlLines = $false
    }

    foreach ($baud in $Bauds) {
        $sp = $null
        $enteredTerminalForProbe = $false
        try {
            Write-Progress -Id 41 -Activity "Probing serial" -Status "$ComPort @ $baud" -PercentComplete 0

            $sp = Open-SerialPort -ComPort $ComPort -Baud $baud -ReadTimeoutMs 1000 -WriteTimeoutMs 1000 -Dtr $probeControlLines -Rts $probeControlLines
			$VersionCmdTimeoutMs = [Math]::Max($CmdTimeoutMs, 1500)
			$companionInfo = Get-MeshCoreCompanionInfo -SerialPort $sp -TotalMs $VersionCmdTimeoutMs
			if ($companionInfo) {
				Write-Verbose ("MeshCore Companion probe: hw='{0}' version='{1}' protocol={2}" -f `
					$companionInfo.Board, $companionInfo.Version, $companionInfo.Protocol)
				Write-Progress -Id 41 -Activity "Probing serial" -Completed
				return [pscustomobject]@{
					Success      = $true
					ComPort      = $ComPort
					Baud         = $baud
					Project      = "MeshCore"
					ExtraInfo    = "Baud: $baud"
					HWName       = $companionInfo.Board
					HWNameShort  = $companionInfo.Board
					FWVersion    = $companionInfo.Version
				}
			}
			
			$null = Invoke-SerialCommandWithRetry -MaxAttempts 1 -SerialPort $sp -Command "board" -TotalMs $CmdTimeoutMs -ProgressId 42 -Activity "Serial" # clear buffer
			
			$hw = Get-UsableSerialResponse `
				-Text (Invoke-SerialCommandWithRetry -MaxAttempts 3 -SerialPort $sp -Command "board" -TotalMs $CmdTimeoutMs -ProgressId 42 -Activity "Serial") `
				-Kind Board
			if ([string]::IsNullOrWhiteSpace($hw)) {
				$enteredTerminalForProbe = Enter-MeshCoreTerminalForProbe `
					-SerialPort $sp `
					-TotalMs ([Math]::Max(1200, $CmdTimeoutMs))
				if ($enteredTerminalForProbe) {
					$hw = Get-UsableSerialResponse `
						-Text (Invoke-SerialCommandWithRetry -MaxAttempts 3 -SerialPort $sp -Command "board" -TotalMs $CmdTimeoutMs -ProgressId 42 -Activity "Serial") `
						-Kind Board
				}
			}
			if ([string]::IsNullOrWhiteSpace($hw)) {
				Write-Verbose ("MeshCore probe: no usable board response on {0} @ {1}; skipping remaining serial queries for this probe." -f $ComPort, $baud)
				continue
			}
			$name = Get-UsableSerialResponse `
				-Text (Invoke-SerialCommandWithRetry -MaxAttempts 1 -SerialPort $sp -Command "get name" -TotalMs $CmdTimeoutMs -ProgressId 42 -Activity "Serial") `
				-Kind Name
			$ver = Get-UsableSerialResponse `
				-Text (Invoke-SerialCommandWithRetry -MaxAttempts 1 -SerialPort $sp -Command "ver" -TotalMs $VersionCmdTimeoutMs -ProgressId 42 -Activity "Serial") `
				-Kind Version -MaxLength 120
				
			$version = Get-UsableSerialResponse `
				-Text (Invoke-SerialCommandWithRetry -MaxAttempts 1 -SerialPort $sp -Command "version" -TotalMs $VersionCmdTimeoutMs -ProgressId 42 -Activity "Serial") `
				-Kind Version -MaxLength 120
			$fwVersion = if ($ver) { $ver } elseif ($version) { $version } else { "" }
				
			Write-Verbose ("MeshCore probe: hw='{0}' name='{1}' ver='{2}' version='{3}' chosen='{4}'" -f $hw, $name, $ver, $version, $fwVersion)

			if ($name) {
				$extrainfo = "$name Baud: $baud"
			}
			elseif ($hw -or $fwVersion) {
				$extrainfo = "Baud: $baud"
			}

            if ($hw -or $fwVersion) {
                Write-Progress -Id 41 -Activity "Probing serial" -Completed
                return [pscustomobject]@{
                    Success      = $true
                    ComPort      = $ComPort
                    Baud         = $baud
					Project      = "MeshCore"
					ExtraInfo    = $extrainfo
					HWName       = $hw
                    HWNameShort  = $hw
                    FWVersion    = $fwVersion
                }
            }
        } catch {
            # try next baud
        } finally {
			if ($enteredTerminalForProbe -and $sp -and $sp.IsOpen) {
				Exit-MeshCoreTerminalAfterProbe -SerialPort $sp
			}
            if ($sp -and $sp.IsOpen) { $sp.Close() }
        }
    }

    Write-Progress -Id 41 -Activity "Probing serial" -Completed
    return [pscustomobject]@{
        Success     = $false
        ComPort     = $ComPort
        Baud        = 0
		Project     = "MeshCore"
		Name        = ""
		HWName      = ""
        HWNameShort = ""
        FWVersion   = ""
    }
}

# Function to get and display the USB devices
function getUsbComDevices {
    [CmdletBinding()]
    param(
        [switch] $SkipInfo = $false
    )
	if (-not $SkipInfo) { Wait-FirmwareToolUpdates }

    $usbComDevices = @()
    $comDevices = @(getallUSBCom)
	$identities = @{}
	if (-not $SkipInfo -and (Test-IsWindowsHost)) {
		foreach ($device in $comDevices) {
			if ($device.PnpDevice) { $identities[$device.drive_letter] = Get-UsbComPortIdentity -ComPort $device.drive_letter -PnpDevice $device.PnpDevice }
			else { $identities[$device.drive_letter] = Get-UsbComPortIdentity -ComPort $device.drive_letter }
		}
	}
	# Probe primary interfaces first, even if a sibling logging COM number is
	# lower, so confirmed output-only siblings need no protocol queries.
	$comDevices = @($comDevices | Sort-Object { if ((Get-UsbIdentityInterfaceNumber -Identity $identities[$_.drive_letter]) -eq '02') { 1 } else { 0 } })
	$probeResults = @{}
	if (-not $SkipInfo) {
		$null = Get-FirmwareProbeOrder -UsbIdentity $null # Load order hints once, before cloning workers.
		Write-Progress -Status 'Checking USB devices in parallel' -Activity 'Identifying firmware'
		try {
			# First identify primaries, then omit confirmed output-only logging
			# siblings. Unknown secondary interfaces still get a real probe.
			foreach ($phase in @(0, 1)) {
				$pending = @()
				foreach ($device in $comDevices) {
					$identity = $identities[$device.drive_letter]
					$isSecondary = (Get-UsbIdentityInterfaceNumber -Identity $identity) -eq '02'
					if (($phase -eq 0 -and $isSecondary) -or ($phase -eq 1 -and -not $isSecondary)) { continue }
					$primary = @()
					if ($isSecondary -and $identity) {
						$primary = @($comDevices | Where-Object {
							$primaryIdentity = $identities[$_.drive_letter]
							$primaryInfo = $probeResults[$_.drive_letter]
							$primaryIdentity -and $primaryInfo.Success -and $primaryInfo.Project -eq 'MeshCore' -and
							(Get-UsbIdentityInterfaceNumber -Identity $primaryIdentity) -eq '00' -and
							(Test-UsbComPortIdentityMatch -Expected $identity -Actual $primaryIdentity)
						})
					}
					if ($primary.Count -eq 1) {
						$primaryPort = $primary[0].drive_letter
						$primaryInfo = $probeResults[$primaryPort]
						$probeResults[$device.drive_letter] = [pscustomobject]@{
							Success = $true; Project = 'MeshCore'; HWName = $primaryInfo.HWName
							FWVersion = $primaryInfo.FWVersion; ProbeState = 'logging'
							ExtraInfo = "USB logging interface 02; flashing uses $primaryPort"
						}
					}
					else { $pending += [pscustomobject]@{ ComPort = $device.drive_letter; UsbIdentity = $identity } }
				}
				while ($pending.Count) {
					$batch = @(); $deferred = @()
					foreach ($device in $pending) {
						# Two interfaces of one physical radio must never compete
						# for its parser, even when neither is a known logging port.
						$siblings = @($batch | Where-Object {
							$device.UsbIdentity -and $_.UsbIdentity -and
							(Test-UsbComPortIdentityMatch -Expected $device.UsbIdentity -Actual $_.UsbIdentity)
						})
						if ($siblings.Count) { $deferred += $device } else { $batch += $device }
					}
					$batchResults = Invoke-UsbNodeProbes -Devices $batch -QuickOnly
					foreach ($port in $batchResults.Keys) { $probeResults[$port] = $batchResults[$port] }
					$pending = $deferred
				}
			}
		}
		finally { Write-Progress -Activity 'Identifying firmware' -Completed }
	}

    foreach ($d in $comDevices) {
        $deviceInfo = $null
		$usbIdentity = $null
		$usbIdentity = $identities[$d.drive_letter]

        if (-not $SkipInfo) {
			$deviceInfo = $probeResults[$d.drive_letter]
			if ($deviceInfo.Success) { Save-FirmwareProbeHint -UsbIdentity $usbIdentity -Project $deviceInfo.Project }

            # optional debug print only (does not affect returned rows)
            #Write-Host ($deviceInfo | ConvertTo-Json -Compress)
        }
        else {
            # define a consistent "no info" object
            $deviceInfo = [pscustomobject]@{
                Success     = $false
                ComPort     = $d.drive_letter
                Project     = ""
                Name        = ""
                HWName      = ""
                HWNameShort = ""
                FWVersion   = ""
            }
        }

        if (-not $deviceInfo.Success) {
            $usbComDevices += [pscustomobject]@{
                ComPort         = $d.drive_letter
                DeviceName      = $d.device_name
                Project         = $(if ($SkipInfo) { $d.friendly_name } elseif ($deviceInfo.ProbeState -eq 'dfu') { 'DFU' } else { 'Unknown' })
                FirmwareVersion = $d.firmware_revision
                ExtraInfo       = [string]$deviceInfo.ExtraInfo
				UsbIdentity     = $usbIdentity
				ProbeState      = $deviceInfo.ProbeState
            }
        }
        else {
            $usbComDevices += [pscustomobject]@{
                ComPort         = $d.drive_letter
                DeviceName      = $(if ([string]::IsNullOrWhiteSpace($deviceInfo.HWName)) { $d.device_name } else { $deviceInfo.HWName })
                Project         = $deviceInfo.Project
                FirmwareVersion = $(if ([string]::IsNullOrWhiteSpace($deviceInfo.FWVersion)) { $d.firmware_revision } else { $deviceInfo.FWVersion })
                ExtraInfo       = $deviceInfo.ExtraInfo
				UsbIdentity     = $usbIdentity
				ProbeState      = $deviceInfo.ProbeState
            }
        }
    }

	if (-not $SkipInfo) {
		# nRF52 Full Companion's optional interface 02 intentionally ignores
		# input, so it cannot answer the board/name/version terminal probe. Link
		# it to the identity-matched interface 00 row instead of presenting an
		# unexplained generic VID/PID device.
		foreach ($loggingRow in @($usbComDevices)) {
			if ((Get-UsbIdentityInterfaceNumber -Identity $loggingRow.UsbIdentity) -ne '02') { continue }

			$primaryRows = @($usbComDevices | Where-Object {
				(Get-UsbIdentityInterfaceNumber -Identity $_.UsbIdentity) -eq '00' -and
				(Test-UsbComPortIdentityMatch -Expected $loggingRow.UsbIdentity -Actual $_.UsbIdentity) -and
				$_.Project -eq 'MeshCore'
			})
			if ($primaryRows.Count -ne 1) { continue }

			$primaryRow = $primaryRows[0]
			$loggingRow.DeviceName = $primaryRow.DeviceName
			$loggingRow.Project = 'MeshCore'
			$loggingRow.FirmwareVersion = $primaryRow.FirmwareVersion
			$loggingRow.ExtraInfo = "USB logging interface 02; flashing uses $($primaryRow.ComPort)"
		}
	}

    return $usbComDevices
}

function getUSBComPort() {
	[CmdletBinding()]
    param(
        [switch] $SkipInfo = $false
    )
	
	$selectedComPort = 0 
	$spinnerFrames = @('|', '/', '-', '\')
	$spinnerIndex = 0
	$waitingForDevice = $false
	$lastStatusWidth = 0
	# Run in a loop until we get valid $comDevices
	do {
		if ($SkipInfo) {
			$usbComDevices = getUsbComDevices -SkipInfo
		}
		else {
			$usbComDevices = getUsbComDevices
		}
		# No tool is running while waiting for a device or a COM-port choice.
		Exit-FirmwareToolUse
		$usbComDevices = $usbComDevices | Sort-Object @{ Expression = { [int](($_.ComPort -replace '^[^\d]*','')) } }
		#Write-Host $usbComDevices

		# If there are no USB COM devices, display an error and loop again
		if ($usbComDevices.Count -eq 0) {
			$waitingForDevice = $true
			$status = "{0} No valid COM devices found. Please check the connection." -f $spinnerFrames[$spinnerIndex]
			$spinnerIndex = ($spinnerIndex + 1) % $spinnerFrames.Count
			$padding = if ($lastStatusWidth -gt $status.Length) { ' ' * ($lastStatusWidth - $status.Length) } else { '' }
			Write-Host -NoNewline "`r$status$padding" -ForegroundColor Red
			$lastStatusWidth = $status.Length
			Start-Sleep -Milliseconds 200
		} else {
			if ($waitingForDevice) {
				Write-Host -NoNewline ("`r" + (' ' * $lastStatusWidth) + "`r")
				$waitingForDevice = $false
				$lastStatusWidth = 0
			}
			$availableComPorts = $usbComDevices | Select-Object -ExpandProperty ComPort
			if ($availableComPorts.Count -eq 1) {
				$FirmwareVersion = $usbComDevices | Select-Object -ExpandProperty FirmwareVersion
				$hwModelSlug = $usbComDevices | Select-Object -ExpandProperty DeviceName
				$selectedComPort = $usbComDevices | Select-Object -ExpandProperty ComPort
				$selectedNodeProject = $usbComDevices | Select-Object -ExpandProperty Project
			}
			else {
				# If we found valid COM devices, let the user select one
				$tableOutput = $usbComDevices | Format-Table -Property ComPort, DeviceName, Project, FirmwareVersion, ExtraInfo | Out-String
				# Remove lines that are empty or only contain spaces
				$tableOutput = $tableOutput -split "`n" | Where-Object { $_.Trim() -ne "" } | Out-String
				
				Write-Host ""
				Write-Host $tableOutput
				$selectedComPort = selectUSBCom -availableComPorts $availableComPorts
				
				# now filter out the single object whose ComPort matches
				$device = $usbComDevices |
					Where-Object { $_.ComPort -eq $selectedComPort }

				# and pull out the fields you care about
				$hwModelSlug     = $device.DeviceName
				$FirmwareVersion = $device.FirmwareVersion
				$selectedNodeProject = $device.Project

				
				
			}
		}

	} while ($usbComDevices.Count -eq 0 -and $selectedComPort -eq 0)  # Continue looping until we have at least one valid COM device

	# Do not make every silent/legacy device delay the initial inventory. Only
	# the chosen unknown port gets the full CLI / terminal compatibility path.
	if (-not $SkipInfo) {
		$selectedDevice = $usbComDevices | Where-Object { $_.ComPort -eq $selectedComPort } | Select-Object -First 1
		if ($selectedDevice.Project -eq 'Unknown' -and $selectedDevice.ProbeState -eq 'unknown') {
			Wait-FirmwareToolUpdates
			try {
				Write-Host "Checking older firmware on selected port $selectedComPort..."
				$info = Get-UsbNodeInfo -ComPort $selectedComPort -UsbIdentity $selectedDevice.UsbIdentity
				if ($info.Success) {
					$selectedDevice.Project = $info.Project
					if ($info.HWName) { $selectedDevice.DeviceName = $info.HWName }
					if ($info.FWVersion) { $selectedDevice.FirmwareVersion = $info.FWVersion }
					$selectedDevice.ExtraInfo = $info.ExtraInfo
					$selectedDevice.ProbeState = 'identified'
					Save-FirmwareProbeHint -UsbIdentity $selectedDevice.UsbIdentity -Project $info.Project
					$hwModelSlug = $selectedDevice.DeviceName
					$FirmwareVersion = $selectedDevice.FirmwareVersion
					$selectedNodeProject = $selectedDevice.Project
				}
			}
			finally { Exit-FirmwareToolUse }
		}
	}
	return $selectedComPort, $hwModelSlug, $FirmwareVersion, $usbComDevices, $selectedNodeProject
}

function Test-UsbComPortPresent {
    param(
        [Parameter(Mandatory = $true)][string]$ComPort
    )

    if ([string]::IsNullOrWhiteSpace($ComPort) -or $ComPort -eq "NA") {
        return $false
    }

    try {
        $ports = @(getUsbComDevices -SkipInfo | Select-Object -ExpandProperty ComPort)
        return ($ports -contains $ComPort)
    }
    catch {
        return $false
    }
}

function Read-HostWithConnectionMonitor {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [string]$MonitorComPort = "",
        [int]$CheckIntervalMs = 2000
    )

    if ([string]::IsNullOrWhiteSpace($MonitorComPort) -or
        $MonitorComPort -eq "NA" -or
        [Console]::IsInputRedirected) {
        return [pscustomobject]@{
            Connected = $true
            Text      = (Read-Host $Prompt)
        }
    }

    $buffer = New-Object System.Text.StringBuilder
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Host -NoNewline ("{0}: " -f $Prompt)

    while ($true) {
        while ([Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            switch ($key.Key) {
                'Enter' {
                    Write-Host ""
                    return [pscustomobject]@{
                        Connected = $true
                        Text      = $buffer.ToString()
                    }
                }
                'Backspace' {
                    if ($buffer.Length -gt 0) {
                        $buffer.Length--
                        Write-Host -NoNewline "`b `b"
                    }
                }
                default {
                    if (-not [char]::IsControl($key.KeyChar)) {
                        [void]$buffer.Append($key.KeyChar)
                        Write-Host -NoNewline $key.KeyChar
                    }
                }
            }
        }

        if ($watch.ElapsedMilliseconds -ge $CheckIntervalMs) {
            if (-not (Test-UsbComPortPresent -ComPort $MonitorComPort)) {
                Write-Host ""
                return [pscustomobject]@{
                    Connected = $false
                    Text      = $buffer.ToString()
                }
            }
            $watch.Restart()
        }

        Start-Sleep -Milliseconds 50
    }
}

function Select-FlashTarget {
    param(
        [string]$MonitorComPort = "",
        [int]$CheckIntervalMs = 2000
    )

    while ($true) {
        Write-Host ""
        Write-Host "What do you want to flash to?"
        Write-Host "  1) MeshCore"
        Write-Host "  2) Meshtastic"
        # Write-Host "  3) Reticulum"
		Write-DetectedMeshCoreIdentity

        $response = Read-HostWithConnectionMonitor -Prompt "Enter choice (1-2)" -MonitorComPort $MonitorComPort -CheckIntervalMs $CheckIntervalMs
        if (-not $response.Connected) {
            return $null
        }

        $choice = $response.Text

        switch ($choice.Trim()) {
            "1" { return "MeshCore" }
            "2" { return "Meshtastic" }
            # "3" { return "Reticulum" }
            default {
                Write-Host "Invalid selection. Please enter 1 or 2." -ForegroundColor Yellow
            }
        }
    }
}

# Check for an active internet connection.
function CheckInternet {
    $domain = [uri]$GITHUB_API_URL
    $domain = $domain.Host
    try {
        # Ping the domain to check for internet connection.
        if (Test-Connection -ComputerName $domain -Count 1 -Quiet) {
            return $true
        } else {
            return $false
        }
    } catch {
        return $false
    }
}

# Update the GitHub release cache if needed.
function UpdateReleases {
    if (-not (CheckInternet)) {
		Write-Progress -Activity "No internet connection; using cached release data if available."
		Return
	}
	if ((Test-Path $RELEASES_FILE) -and (Get-Date).AddSeconds(-$CACHE_TIMEOUT_SECONDS) -lt (Get-Item $RELEASES_FILE).LastWriteTime) {
		Write-Progress -Activity "Using cached release data (up to date within the last 6 hours)."
		return
	}
	
	# Create the firmware directory if it doesn't exist
	if (-not (Test-Path $FIRMWARE_ROOT)) {
		New-Item -ItemType Directory -Path $FIRMWARE_ROOT | Out-Null
	}

	# Ensure the directory for $RELEASES_FILE exists
	$releasesDir = [System.IO.Path]::GetDirectoryName($RELEASES_FILE)
	if (-not (Test-Path $releasesDir)) {
		New-Item -ItemType Directory -Path $releasesDir | Out-Null
	}

	Write-Progress -Activity "Updating release cache from GitHub..."
	# Download into a temp file first
	$tmpFile = [System.IO.Path]::GetTempFileName()
	try {
		Invoke-WebRequest -Uri $GITHUB_API_URL -OutFile $tmpFile -ErrorAction Stop
	} catch {
		Write-Host "Failed to download release data."
		Remove-Item $tmpFile
		return
	}

	# Check if the downloaded file is valid JSON
	try {
		$jsonContent = Get-Content $tmpFile | ConvertFrom-Json
	} catch {
		Write-Host "Downloaded file is not valid JSON. Aborting."
		Remove-Item $tmpFile
		return
	}

	# Filter out "download_count" keys from the JSON.
	$filteredTmp = [System.IO.Path]::GetTempFileName()
	$jsonContent | ConvertTo-Json -Depth 10 | ForEach-Object { 
		$_ -replace '"download_count":\s*\d+,', ''
	} | Set-Content -Path $filteredTmp

	# Use the filtered JSON for further processing.
	if (-not (Test-Path $RELEASES_FILE)) {
		Move-Item $filteredTmp $RELEASES_FILE
		Remove-Item $tmpFile
	} else {
		# Compare the MD5 hashes of the cached file and the newly filtered file.
		$oldMd5 = Get-FileMd5Hash -Path $RELEASES_FILE
		$newMd5 = Get-FileMd5Hash -Path $filteredTmp
		if ($oldMd5 -ne $newMd5) {
			Write-Progress -Activity "Release data changed. Updating cache and removing cached version lists. $oldMd5 $newMd5"
			Remove-Item $RELEASES_FILE -ErrorAction Ignore | Out-Null
			Move-Item $filteredTmp $RELEASES_FILE
			Remove-Item $VERSIONS_TAGS_FILE, $VERSIONS_LABELS_FILE -ErrorAction Ignore | Out-Null
		} else {
			Write-Progress -Activity "Release data is unchanged. $oldMd5 $newMd5"
			
			# Update the LastWriteTime of the RELEASES_FILE to the current time
			Set-ItemProperty -Path $RELEASES_FILE -Name LastWriteTime -Value (Get-Date)
			
			Remove-Item $filteredTmp
		}
		Remove-Item $tmpFile
	}
}

function MT_UpdateHardwareList {
    # Check if the file exists and if it's older than 6 hours
    if (-not (Test-Path $HARDWARE_LIST) -or ((Get-Date) - (Get-Item $HARDWARE_LIST).LastWriteTime).TotalMinutes -gt 360) {
        Write-Progress -Activity "Downloading resources.ts from GitHub..."
        
        # Create the directory if it doesn't exist
        $directory = [System.IO.Path]::GetDirectoryName($HARDWARE_LIST)
        if (-not (Test-Path $directory)) {
            New-Item -Path $directory -ItemType Directory
        }

        # Download the file
        Invoke-WebRequest -Uri $MT_WEB_HARDWARE_LIST_URL -OutFile $HARDWARE_LIST
    }
	Write-Progress -Activity " " -Status " " -Completed
}



# Function to build the release menu and save version tags and labels.
function BuildReleaseMenuData {
    $tmpfile = New-TemporaryFile

    $ReleasesJson = Get-Content -Path "$RELEASES_FILE" -Raw
    $ReleasesJson = $ReleasesJson -replace '[^\x00-\x7F]', '' # Remove non-ASCII characters.

    # Parse the JSON manually
    $jsonData = $ReleasesJson | ConvertFrom-Json

    # Loop through each release to build the entries.
    foreach ($release in $jsonData) {
        $tag = $release.tag_name
        $prerelease = $release.prerelease
        $draft = $release.draft
        $body = $release.body
        $created_at = $release.created_at

        $suffix = ""
        $date = $created_at

        if ($tag -match "[Aa]lpha") {
            $suffix = "$suffix (alpha)"
        } elseif ($tag -match "[Bb]eta") {
            $suffix = "$suffix (beta)"
        } elseif ($tag -match "[Rr][Cc]") {
            $suffix = "$suffix (rc)"
        }

        if ($draft -eq $true) {
            $suffix = "$suffix (draft)"
        } elseif ($prerelease -eq $true) {
            $suffix = "$suffix (pre-release)"
        }

        $tag = $tag.Substring(1)  # Remove the 'v' from the version tag
        $label = "{0,-14} {1}" -f $tag, $suffix

        if ($body -match '[WARN]') {
            $label = "! $label"
        } elseif ($body -match 'Known issue') {
			$label = "! $label"
		} elseif ($body -match 'Revocation') {
			$label = "! $label"
		}
		else {
            $label = "  $label"
        }

        # Write the entry to the temporary file.
        "$date`t$tag`t$label" | Out-File -Append -FilePath $tmpfile
    }

    # Check if any subdirectory name in FIRMWARE_ROOT (skip "downloads") is not in the tag_names from above.
    Get-ChildItem -Path $FIRMWARE_ROOT -Directory | ForEach-Object {
        $folder = $_
        if ($folder.PSIsContainer -and $folder.Name -ne "downloads" -and $folder.Name -ne "winpython") {
            $folderName = $folder.Name.ToLower()

            if ($folderName -match "^v") {
                $folderName = $folderName.Substring(1)
            }

            $found = $false
            $content = Get-Content -Path $tmpfile
            foreach ($line in $content) {
                if ($line -match $folderName) {
                    $found = $true
                    break
                }
            }

            if (-not $found) {
                $firstFile = Get-ChildItem -Path $folder.FullName -File -Filter "firmware-*" | Select-Object -First 1
                if ($firstFile) {
                    $mtime = (Get-Date (Get-Item $firstFile.FullName).LastWriteTime -UFormat "%Y-%m-%dT%H:%M:%SZ")
                } else {
                    $mtime = (Get-Date (Get-Item $folder.FullName).LastWriteTime -UFormat "%Y-%m-%dT%H:%M:%SZ")
                }

                $label = "! $folderName $mtime (nightly)"
                "$mtime`t$folderName`t$label" | Out-File -Append -FilePath $tmpfile
            }
        }
    }

    # Sort all entries by date in descending order (newest first)
    $sortedEntries = Get-Content -Path $tmpfile | Sort-Object -Descending

    # Build arrays from the sorted entries.
    $versionsTags = @()
    $versionsLabels = @()

    foreach ($entry in $sortedEntries) {
        $fields = $entry -split "`t"
        $versionsTags += $fields[1]
        $versionsLabels += $fields[2]
    }

    # Save the arrays for later use.
    $versionsTags | Out-File -FilePath $VERSIONS_TAGS_FILE
    $versionsLabels | Out-File -FilePath $VERSIONS_LABELS_FILE
}




function SelectRelease {
    param([string] $VersionArg)
	
	Write-Progress -Activity " " -Status " " -Completed

    # load the cached lists
    $versionsTags   = Get-Content $VERSIONS_TAGS_FILE
    $versionsLabels = Get-Content $VERSIONS_LABELS_FILE
    $count          = $versionsLabels.Count
    if ($count -eq 0) { throw "No releases cached." }

    # find first stable index
    $latestStableIndex = 0
    for ($i = 0; $i -lt $count; $i++) {
        if ($versionsLabels[$i] -notlike '! *' -and $versionsLabels[$i] -notlike '* (pre-release)*') {
            $latestStableIndex = $i
            break
        }
    }

    if ($VersionArg) {
        $chosen = $versionsTags.FindIndex({ $_ -like "*$VersionArg*" })
        if ($chosen -lt 0) { throw "No matching release for '$VersionArg'" }
    }
    else {
        # layout maths
        $termWidth      = $Host.UI.RawUI.WindowSize.Width
        $maxLabelLength = ($versionsLabels | Measure-Object Length -Maximum).Maximum
        $indexWidth     = $count.ToString().Length
        $colLabelWidth  = $maxLabelLength + 2
        $colWidth       = $indexWidth + 2 + $colLabelWidth + 8
        $numPerRow      = [Math]::Max(1, [int]($termWidth / $colWidth))

        # 1) BUILD the array of PSCustomObject{text, color}
        $formatted = for ($i = 0; $i -lt $count; $i++) {
            $label = $versionsLabels[$i].Trim()
            $text  = "{0:D$indexWidth}) {1,-$colLabelWidth}" -f ($i+1), $label

            # pick a color
            if ($label -match '[Nn]ightly') {
                $color = 'Red'
            }
            elseif ($i -eq $latestStableIndex) {
                $color = 'Cyan'
            }
            elseif ($label -match '\(pre-release\)' -and -not $script:PreColored) {
                $script:PreColored = $true
                $color = 'Yellow'
            }
            elseif ($label -notmatch '\(pre-release\)' -and -not $script:StableColored) {
                $script:StableColored = $true
                $color = 'Green'
            }
            else {
                $color = 'White'
            }

            [PSCustomObject]@{ Text = $text; Color = $color }
        }

		# 2) reverse in-place (oldest -> newest)
		[Array]::Reverse($formatted)

		# 3) print in rows unchanged
		$row = 0
        foreach ($item in $formatted) {
            Write-Host -NoNewline $item.Text -ForegroundColor $item.Color
            $row++
            if ($row % $numPerRow -eq 0) { Write-Host }
        }
        if ($row % $numPerRow -ne 0) { Write-Host }

		# 4) prompt
		do {
			$sel = Read-Host -Prompt "Enter number of your selection (1-$count)"
			$sel = $sel.TrimStart('0')
			$sel = [int]$sel

			$tag = ''
			try {
				$tag = $versionsLabels[$sel-1].Trim().TrimStart('!').Trim()
				if ($tag -match '^\S+') {
					$tag = $matches[0].Trim()
				}
			}
			catch {$tag = ''}
		} until (-not ([string]::IsNullOrEmpty($tag)))
    }

    # save & return
	Write-Host "Picked $tag"
    $tag | Out-File -Encoding ascii -NoNewline $CHOSEN_TAG_FILE
    return $tag
}




function DownloadAssets {
    <#
    .SYNOPSIS
      Download all firmware-* assets for the chosen release (skipping any "debug" builds).
    #>

    # 1) Read & parse the cached release JSON
    $jsonRaw = Get-Content -Path $RELEASES_FILE -Raw
    $jsonRaw = $jsonRaw -replace '[^\x00-\x7F]', ''
    try {
        $allReleases = $jsonRaw | ConvertFrom-Json
    } catch {
        Throw "Failed to parse JSON from '$RELEASES_FILE': $_"
    }

    # 2) Determine the chosen tag
    $chosenTag = (Get-Content -Path $CHOSEN_TAG_FILE -Raw).Trim()
    if (-not $chosenTag) {
        Throw "No chosen tag found in '$CHOSEN_TAG_FILE'."
    }
    $downloadPattern = "-$chosenTag"

    # 3) Find the release object
    $release = $allReleases |
        Where-Object { $_.tag_name.TrimStart('v') -eq $chosenTag } |
        Select-Object -First 1
    if (-not $release) {
        Throw "Release with tag '$chosenTag' not found."
    }

    # 4) Filter its assets
    $assets = $release.assets |
        Where-Object { $_.name -match '^firmware-' -and $_.name -notmatch 'debug' }
    if (-not $assets) {
        Throw "No firmware assets found for release '$chosenTag'."
    }

    # 5) Prepare download dir & remove stale temps
    if (-not (Test-Path $DOWNLOAD_DIR)) {
        New-Item -Path $DOWNLOAD_DIR -ItemType Directory | Out-Null
    }
    Get-ChildItem -Path $DOWNLOAD_DIR -Filter '*.tmp*' -File |
        Remove-Item -Force

    # 6) Download loop
    $hadExisting = $false
    foreach ($asset in $assets) {
        $name = $asset.name
        $url  = $asset.browser_download_url
        $dest = Join-Path $DOWNLOAD_DIR $name

        if (Test-Path $dest) {
			Write-Progress -Activity "Already have $name"
            $hadExisting = $true
            continue
        }

        if ($hadExisting) { Write-Host ""; $hadExisting = $false }

        $tmpFile = Join-Path $DOWNLOAD_DIR ("{0}.tmp" -f ([Guid]::NewGuid()))
        try {
            Write-Progress -Activity "$url"
            Invoke-WebRequest -Uri $url -OutFile $tmpFile -UseBasicParsing -ErrorAction Stop
            Move-Item -Path $tmpFile -Destination $dest -Force
        } catch {
            Write-Host "Failed to download $name" -ForegroundColor Red
            Remove-Item -Path $tmpFile -ErrorAction SilentlyContinue
        }
    }

    # 7) Save the pattern marker
	Write-Progress -Activity " " -Status " " -Completed
}



function UnzipAssets {
    param(
        [string] $ReleasesFile  = $RELEASES_FILE,
        [string] $ChosenTagFile = $CHOSEN_TAG_FILE,
        [string] $DownloadDir   = $DOWNLOAD_DIR,
        [string] $FirmwareRoot  = $FIRMWARE_ROOT
    )

    # 1) Read chosen tag
    $chosenTag = (Get-Content -Path $ChosenTagFile -Raw).Trim()
    if (-not $chosenTag) {
        Throw "No chosen tag found in '$ChosenTagFile'."
    }

    # 2) Load & parse all releases
    $jsonRaw = Get-Content -Path $ReleasesFile -Raw
    $jsonRaw = $jsonRaw -replace '[^\x00-\x7F]', ''
    try {
        $allReleases = $jsonRaw | ConvertFrom-Json
    } catch {
        Throw "Failed to parse JSON from '$ReleasesFile': $_"
    }

    # 3) Locate the release object by tag (strip leading 'v')
    $release = $allReleases |
        Where-Object { $_.tag_name.TrimStart('v') -eq $chosenTag } |
        Select-Object -First 1
    if (-not $release) {
        Throw "Release '$chosenTag' not found in JSON."
    }

    # 4) Filter for firmware-... zip assets (exclude debug)
    $assets = $release.assets |
        Where-Object { 
            $_.name -match '^firmware-' -and 
            $_.name -notmatch 'debug'
        }
    if (-not $assets) {
        Throw "No matching firmware assets found for release '$chosenTag'."
    }

    # 5) Unzip each asset to <FirmwareRoot>\<tag>\<product>\...
    foreach ($asset in $assets) {
        $name      = $asset.name
        $localFile = Join-Path $DownloadDir $name

        if ($name -match '^firmware-([^-\s]+)-.+\.zip$') {
            $product   = $Matches[1]
            $targetDir = Join-Path $FirmwareRoot "$chosenTag\$product"

            # ensure folder exists
            New-Item -Path $targetDir -ItemType Directory -Force | Out-Null

            # if empty, unzip
            $hasFiles = Get-ChildItem -Path $targetDir -File -Recurse -ErrorAction SilentlyContinue
            if (-not $hasFiles) {
                Write-Progress -Activity "$name"
                Expand-Archive -Path $localFile -DestinationPath $targetDir -Force
            }
            else {
				Write-Progress -Activity "Skipping $name - target folder already populated."
            }
        }
        else {
            Write-Host "Asset '$name' does not match expected naming convention; skipping."
        }
    }
		Write-Progress -Activity " " -Status " " -Completed
} 






function GetHardwareInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Slug,
        [Parameter(Mandatory)]
        [string] $ListPath,
		[string] $SelectedFirmwareFile,
		[string] $selectedComPort,
		[string] $HWNameFile,
		[string] $Version
    )

    if (-not (Test-Path $ListPath)) {
        Throw "Hardware list not found at path: $ListPath"
    }
	
	# normalize the lookup slug
    $normSlug = NormalizeString $Slug

    # Load & parse JSON
    $hardwareList = Get-Content -Path $ListPath -Raw | ConvertFrom-Json

    # Find matching entry
    foreach ($entry in $HardwareList) {
        # build a list of normalized candidate keys for this entry
        $candidates = @(
            NormalizeString $entry.hwModelSlug
            NormalizeString $entry.platformioTarget
            NormalizeString $entry.displayName
        )

        if ($candidates -contains $normSlug) {
            break
        }
    }

    if (-not $entry) {
        Throw "No hardware entry found for slug '$Slug'"
    }

    # Determine if those optional properties actually exist, otherwise default to $false
    $requiresDfu     = if ($entry.PSObject.Properties.Name -contains 'requiresDfu')     { $entry.requiresDfu     } else { $false }
    $hasInkHud       = if ($entry.PSObject.Properties.Name -contains 'hasInkHud')       { $entry.hasInkHud       } else { $false }
    $hasMui          = if ($entry.PSObject.Properties.Name -contains 'hasMui')          { $entry.hasMui          } else { $false }
	$partitionScheme = if ($entry.PSObject.Properties.Name -contains 'partitionScheme') { $entry.partitionScheme } else { "4MB" }

    # Build and return a PSCustomObject
    return [PSCustomObject]@{
        Slug         = $entry.hwModelSlug
        Architecture = $entry.architecture
        DisplayName  = $entry.displayName
        RequiresDfu  = $requiresDfu
        HasInkHud    = $hasInkHud
		HasMui       = $hasMui
		FirmwareFile = $SelectedFirmwareFile
		ComPort      = $selectedComPort
		HWNameFile   = $HWNameFile
		Version      = $Version
		FlashSize    = $partitionScheme
    }
}



function MakeConfigBackup {
	[CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $HWNameShort,

        [Parameter(Mandatory)]
        $selectedComPort
    )
	Wait-FirmwareToolUpdates
	
	Write-Host "Making a config backup"

	# Generate the backup config name
	$backupConfigName = "$ScriptPath\mt.config_backup.${HWNameShort}.${selectedComPort}.$([System.DateTime]::Now.ToString('yyyyMMddHHmmss')).yaml"

	# Start the loop for backup process
	while ($true) {
		try {
			# Run the meshtastic command and redirect output to the backup config file
			Write-Host "Running -m meshtastic meshtastic --port $selectedComPort --export-config > $backupConfigName"
			# Start the Meshtastic process and redirect both stdout and stderr to the backup config file
			$process = Start-Process -FilePath "$pythonCommand" -ArgumentList " -m meshtastic --port $selectedComPort --export-config" -PassThru -Wait -NoNewWindow -RedirectStandardOutput "$backupConfigName" -RedirectStandardError "$backupConfigName.error"

			# Check if the file has been created and output the file size
			if (Test-Path "$backupConfigName") {
				$fileSize = (Get-Item "$backupConfigName").Length
				if ("$fileSize" -gt 0) {
					if (-not (Test-Path "$backupConfigName.error") -or ((Get-Item "$backupConfigName.error").length -eq 0)) {
						Write-Host "Backup configuration created: $backupConfigName. $fileSize bytes"
						if (Test-Path "$backupConfigName.error") {
							Remove-Item "$backupConfigName.error" -Force | out-null
						}
						break
					}
					else {
						$content = Get-Content "$backupConfigName.error" -Raw
						Write-Host "Error from meshtastic:"
						Write-Host $content
					}
				}
			}
			Write-Host "Failed to create backup configuration."
			$response = Read-Host "Press Enter to try again or type 'skip' to skip the creation"
			if ($response -eq "skip") {
				Write-Host "Skipping config backup."
				break
			}
			Start-Sleep -Seconds 1
		} catch {
			# If there's an error, print the warning message
			Write-Host "Error caught: $($_.Exception.Message)"
			Write-Host "Warning: Timed out waiting for connection completion. Config backup not done." -ForegroundColor Red

			# Prompt the user for input to either try again or skip
			$response = Read-Host "Press Enter to try again or type 'skip' to skip the creation"

			if ($response -eq "skip") {
				Write-Host "Skipping config backup."
				break
			}
			
			# Wait for 1 second before retrying
			Start-Sleep -Seconds 1
		}
	}
	
}

function GetFirmwareFiles($HWNameShort) {
	$ChosenTagFile = $CHOSEN_TAG_FILE
	$FirmwareRoot  = $FIRMWARE_ROOT
	$HWNameShortNorm = $HWNameShort | NormalizeString

	$chosenTag = (Get-Content -Path $CHOSEN_TAG_FILE -Raw).Trim()
	$FolderPath = "$FirmwareRoot\$chosenTag"

    if (-not (Test-Path $FolderPath)) {
        throw "Folder not found: $FolderPath"
    }

    $matching = Get-ChildItem -Path $FolderPath -File -Recurse | Where-Object {
        # must start with firmware-, then some name, then -<digit> (the version), and end in .bin/.uf2/.zip
        $_.Name -match '^firmware-.+?.(?:bin|uf2|zip)$' -and  $_.Name -notmatch '-ota\.'
      } |
      ForEach-Object {
        # capture everything after firmware- up to the dash before the version
        if ($_.Name -match "^firmware-(.+?)-$chosenTag.*") {
			$match = $matches[1]
            $normalized = $match | NormalizeString
			if ($HWNameShortNorm -like "*$normalized*" -or $normalized -like "*$HWNameShortNorm*") {
                [PSCustomObject]@{
                    BaseName = $match
                    FullName = $_.FullName
                    NameLen  = $_.Name.Length
                }
			}
        }
      } | Sort-Object NameLen

	$best = $matching | Select-Object -First 1 
	if ($best) {
		$HWNameShortNorm = $best.BaseName | NormalizeString
		$matchingDeep = Get-ChildItem -Path $FolderPath -File -Recurse | Where-Object {
			# must start with firmware-, then some name, then -<digit> (the version), and end in .bin/.uf2/.zip
			$_.Name -match '^firmware-.+?.(?:bin|uf2|zip)$' -and  $_.Name -notmatch '-ota\.'
		  } |
		  ForEach-Object {
			# capture everything after firmware- up to the dash before the version
			if ($_.Name -match "^firmware-(.+?)-$chosenTag.*") {
				$match = $matches[1]
				$normalized = $match | NormalizeString
				if ($HWNameShortNorm -like "*$normalized*" -or $normalized -like "*$HWNameShortNorm*") {
					[PSCustomObject]@{
						BaseName = $match
						FullName = $_.FullName
						NameLen  = $_.Name.Length
					}
				}
			}
		  } | Sort-Object NameLen
	} 

	# write all the full paths to your output file
	$matchingDeep | Select-Object -ExpandProperty FullName | Set-Content -Path $MATCHING_FILES_FILE
	
	$best = $matchingDeep | Sort-Object NameLen | Select-Object -First 1 
	if ($best) {
		return $best.BaseName
	} else {
		if ($HWNameShortNorm -ne "timedout") {
			Write-Warning "No matching firmware file found $HWNameShortNorm"
		}
	}
}

function SelectMatchingFile {
    param(
        [string]$MatchingFilesFile = $MATCHING_FILES_FILE
    )

    # Read all candidate full paths
    $fullPaths = Get-Content -Path $MatchingFilesFile | Where-Object { $_.Trim() -ne '' }
    if ($fullPaths.Count -eq 0) {
        Write-Host "No matching files found in '$MatchingFilesFile'." -ForegroundColor Red
        return $null
    }

    # If only one, auto-select it (display just the filename)
    if ($fullPaths.Count -eq 1) {
        $leaf = Split-Path -Path $fullPaths[0] -Leaf
        Write-Host "Only one firmware file found: $fullPaths" -ForegroundColor Yellow
        return $fullPaths
    }

    $fullPaths = $fullPaths | Sort-Object

    # Otherwise, show menu of filenames
    Write-Host "Select a firmware file to use:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $fullPaths.Count; $i++) {
        $leaf = Split-Path -Path $fullPaths[$i] -Leaf

        # Determine if the file is "recommended"
        $recommended = $false
        if (
            ($leaf -like '*-tft-*' -and $leaf -like '*-update*') -or
            ($leaf -like '*-inkhud-*' -and $leaf -like '*-update*') -or
            ($leaf -like '*-inkhud-*' -and $leaf -like '*.uf2')
        ) {
            $recommended = $true
        }

        $display = ("{0,2}) {1}" -f ($i + 1), $leaf)
        if ($recommended) {
            $display += " <- Recommended"
        }

        Write-Host $display
    }

    # Prompt until valid selection
    do {
        $sel = Read-Host -Prompt ("Enter the number of your choice (1-{0})" -f $fullPaths.Count)
    } until (
        ($sel -as [int]) -and 
        $sel -ge 1 -and 
        $sel -le $fullPaths.Count
    )

    # Return the full path corresponding to the chosen index
    return $fullPaths[$sel - 1]
}

function Resolve-MeshtasticNrf52FirmwareFile {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	if ($hw.Project -ne "Meshtastic" -or $hw.Architecture -notlike 'nrf52*') {
		return $hw.FirmwareFile
	}

	$currentFile = [string]$hw.FirmwareFile
	if ([string]::IsNullOrWhiteSpace($currentFile)) {
		return $currentFile
	}
	$currentLower = $currentFile.ToLowerInvariant()
	if ($currentLower.EndsWith('.uf2') -or $currentLower.EndsWith('.hex')) {
		return $currentFile
	}
	if (-not $currentLower.EndsWith('.zip')) {
		return $currentFile
	}

	$folder = Split-Path -Path $currentFile -Parent
	$leaf = Split-Path -Path $currentFile -Leaf
	$candidates = @()

	if ($leaf -match '(?i)-ota\.zip$') {
		$candidates += ($leaf -replace '(?i)-ota\.zip$', '.uf2')
		$candidates += ($leaf -replace '(?i)-ota\.zip$', '.hex')
	}

	foreach ($candidateLeaf in ($candidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)) {
		$candidatePath = Join-Path $folder $candidateLeaf
		if (Test-Path $candidatePath) {
			Write-Host "Using board firmware image: $candidatePath"
			return $candidatePath
		}
	}

	return $currentFile
}

function Resolve-MeshtasticNrf52ReferencePackage {
	param(
		[Parameter(Mandatory)][string]$FirmwarePath
	)

	$firmwareLower = $FirmwarePath.ToLowerInvariant()
	if ($firmwareLower.EndsWith('.zip')) {
		return $FirmwarePath
	}

	$folder = Split-Path -Path $FirmwarePath -Parent
	$leaf = Split-Path -Path $FirmwarePath -Leaf
	$candidates = @()
	if ($leaf -match '(?i)\.(uf2|hex)$') {
		$candidates += ($leaf -replace '(?i)\.(uf2|hex)$', '-ota.zip')
	}

	foreach ($candidateLeaf in ($candidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)) {
		$candidatePath = Join-Path $folder $candidateLeaf
		if (Test-Path $candidatePath) {
			return $candidatePath
		}
	}

	throw "Could not find a matching Meshtastic OTA package for metadata: $FirmwarePath"
}

function New-IntelHexRecord {
	param(
		[int]$RecordType,
		[int]$Address,
		[byte[]]$Data = @()
	)

	$bytes = @($Data)
	$length = $bytes.Count
	$sum = $length + (($Address -shr 8) -band 0xFF) + ($Address -band 0xFF) + ($RecordType -band 0xFF)
	$payload = New-Object System.Text.StringBuilder
	foreach ($b in $bytes) {
		[void]$payload.AppendFormat('{0:X2}', $b)
		$sum += $b
	}

	$checksum = (0x100 - ($sum % 0x100)) % 0x100
	return (":{0:X2}{1:X4}{2:X2}{3}{4:X2}" -f $length, $Address, $RecordType, $payload.ToString(), $checksum)
}

function Convert-Uf2ToIntelHex {
	param(
		[Parameter(Mandatory)][string]$Uf2Path,
		[Parameter(Mandatory)][string]$HexPath
	)

	$uf2Bytes = [System.IO.File]::ReadAllBytes($Uf2Path)
	$magicStart0 = [Convert]::ToUInt32('0A324655', 16)
	$magicStart1 = [Convert]::ToUInt32('9E5D5157', 16)
	$magicEnd = [Convert]::ToUInt32('0AB16F30', 16)
	$payloadBlocks = @{}

	for ($offset = 0; $offset -le ($uf2Bytes.Length - 512); $offset += 512) {
		$start0 = [BitConverter]::ToUInt32($uf2Bytes, $offset)
		$start1 = [BitConverter]::ToUInt32($uf2Bytes, $offset + 4)
		$endMagic = [BitConverter]::ToUInt32($uf2Bytes, $offset + 508)
		if ($start0 -ne $magicStart0 -or $start1 -ne $magicStart1 -or $endMagic -ne $magicEnd) {
			continue
		}

		$targetAddress = [BitConverter]::ToUInt32($uf2Bytes, $offset + 12)
		$payloadSize = [BitConverter]::ToUInt32($uf2Bytes, $offset + 16)
		if ($payloadSize -le 0 -or $payloadSize -gt 476) {
			continue
		}

		$payload = New-Object byte[] $payloadSize
		[Array]::Copy($uf2Bytes, $offset + 32, $payload, 0, $payloadSize)
		$payloadBlocks[[uint32]$targetAddress] = $payload
	}

	if ($payloadBlocks.Count -eq 0) {
		throw "No UF2 payload blocks were found in $Uf2Path"
	}

	$hexLines = New-Object 'System.Collections.Generic.List[string]'
	$currentUpper = -1
	$addresses = @($payloadBlocks.Keys | Sort-Object { [uint32]$_ })

	foreach ($addressKey in $addresses) {
		[uint32]$baseAddress = [uint32]$addressKey
		$payload = [byte[]]$payloadBlocks[$addressKey]
		for ($i = 0; $i -lt $payload.Length; $i += 16) {
			$chunkLength = [Math]::Min(16, $payload.Length - $i)
			$chunk = New-Object byte[] $chunkLength
			[Array]::Copy($payload, $i, $chunk, 0, $chunkLength)

			[uint32]$chunkAddress = $baseAddress + [uint32]$i
			$upper = [int](($chunkAddress -shr 16) -band 0xFFFF)
			if ($upper -ne $currentUpper) {
				$upperBytes = [byte[]]@(
					[byte](($upper -shr 8) -band 0xFF),
					[byte]($upper -band 0xFF)
				)
				$hexLines.Add((New-IntelHexRecord -RecordType 4 -Address 0 -Data $upperBytes))
				$currentUpper = $upper
			}

			$hexLines.Add((New-IntelHexRecord -RecordType 0 -Address ([int]($chunkAddress -band 0xFFFF)) -Data $chunk))
		}
	}

	$hexLines.Add(':00000001FF')
	[System.IO.File]::WriteAllLines($HexPath, $hexLines, [System.Text.Encoding]::ASCII)
	return $HexPath
}

function Get-MeshtasticNrf52OtaPackageMetadata {
	param(
		[Parameter(Mandatory)][string]$PackageFile
	)

	Add-Type -AssemblyName System.IO.Compression.FileSystem
	$archive = [System.IO.Compression.ZipFile]::OpenRead($PackageFile)
	try {
		$manifestEntry = $archive.Entries | Where-Object { $_.FullName -ieq 'manifest.json' } | Select-Object -First 1
		if (-not $manifestEntry) {
			throw "manifest.json was not found in $PackageFile"
		}

		$reader = New-Object System.IO.StreamReader($manifestEntry.Open())
		try {
			$manifestText = $reader.ReadToEnd()
		}
		finally {
			$reader.Dispose()
		}
	}
	finally {
		$archive.Dispose()
	}

	$manifestJson = $manifestText | ConvertFrom-Json
	$initPacketData = $manifestJson.manifest.application.init_packet_data
	if (-not $initPacketData) {
		throw "Could not read init_packet_data from $PackageFile"
	}

	return [pscustomobject]@{
		ApplicationVersion = [uint32]$initPacketData.application_version
		DeviceRevision     = [int]$initPacketData.device_revision
		DeviceType         = [int]$initPacketData.device_type
		SoftDeviceReq      = @($initPacketData.softdevice_req | ForEach-Object { [int]$_ })
	}
}

function Get-MeshtasticNrf52FlashAction {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	$fwType = ([string]$hw.FWType).Trim().ToLowerInvariant()
	switch ($fwType) {
		'flash-wipe'   { return 'flash-wipe' }
		'flash-update' { return 'flash-update' }
	}

	$displayName = if (-not [string]::IsNullOrWhiteSpace([string]$hw.DisplayName)) { $hw.DisplayName } else { $hw.HWNameFile }
	$sel = Prompt-Menu `
		-Title "Choose firmware action for $displayName on $($hw.ComPort):" `
		-Options @("flash-update       (write only)", "flash-wipe + flash (erase, then write)") `
		-Prompt "Choice"

	if ($sel.Index -eq 2) {
		return 'flash-wipe'
	}
	return 'flash-update'
}

function Get-MeshtasticNrf52EraseUf2Candidates {
	param(
		[Parameter(Mandatory)][string]$FolderPath
	)

	$candidates = @(
		Get-ChildItem -Path $FolderPath -File -Filter 'Meshtastic_nRF52_factory_erase_v3_S140_*.uf2' -ErrorAction SilentlyContinue |
			ForEach-Object {
				$versionText = '0.0'
				if ($_.BaseName -match 'S140_([0-9.]+)$') {
					$versionText = $matches[1]
				}
				[pscustomobject]@{
					FilePath = $_.FullName
					Version  = [version]$versionText
				}
			} |
			Sort-Object Version -Descending
	)

	if ($candidates.Count -eq 0) {
		throw "No Meshtastic nRF52 erase UF2 files were found in $FolderPath"
	}

	return $candidates
}

function Resolve-MeshtasticNrf52ErasePackage {
	param(
		[Parameter(Mandatory)][string]$EraseUf2Path,
		[Parameter(Mandatory)][string]$ReferenceFile
	)

	$referencePackage = Resolve-MeshtasticNrf52ReferencePackage -FirmwarePath $ReferenceFile
	$otaMetadata = Get-MeshtasticNrf52OtaPackageMetadata -PackageFile $ReferencePackage
	$folder = Split-Path -Path $EraseUf2Path -Parent
	$baseName = [System.IO.Path]::GetFileNameWithoutExtension($EraseUf2Path)
	$hexPath = Join-Path $folder ($baseName + '.serial-dfu.hex')
	$zipPath = Join-Path $folder ($baseName + '.serial-dfu.zip')

	$needsRebuild = -not (Test-Path $zipPath)
	if (-not $needsRebuild) {
		$zipTime = (Get-Item $zipPath).LastWriteTimeUtc
		$needsRebuild = $zipTime -lt (Get-Item $EraseUf2Path).LastWriteTimeUtc -or
			$zipTime -lt (Get-Item $ReferencePackage).LastWriteTimeUtc
	}

	if (-not $needsRebuild) {
		return $zipPath
	}

	Write-Host "Generating Meshtastic nRF52 erase DFU package from $EraseUf2Path"
	$null = Convert-Uf2ToIntelHex -Uf2Path $EraseUf2Path -HexPath $hexPath

	$softDeviceReqArg = (@($otaMetadata.SoftDeviceReq | ForEach-Object { '0x{0:X}' -f $_ }) -join ',')
	if ([string]::IsNullOrWhiteSpace($softDeviceReqArg)) {
		throw "No SoftDevice requirement was found in $ReferencePackage"
	}

	$nrfutilCommand = Get-NrfutilCommand
	$genPkgArgs = @(
		'dfu', 'genpkg',
		'--application', $hexPath,
		'--application-version', ('0x{0:X}' -f [uint32]$otaMetadata.ApplicationVersion),
		'--dev-revision', [string]$otaMetadata.DeviceRevision,
		'--dev-type', [string]$otaMetadata.DeviceType,
		'--sd-req', $softDeviceReqArg,
		$zipPath
	)
	$args = @($nrfutilCommand.PrefixArgs + $genPkgArgs)

	$genPkgOutput = @(& $nrfutilCommand.FilePath @args 2>&1)
	$genPkgExitCode = $LASTEXITCODE
	if ($genPkgExitCode -ne 0 -or -not (Test-Path $zipPath)) {
		$summary = (($genPkgOutput | ForEach-Object { ([string]$_).Trim() }) | Where-Object { $_ } | Select-Object -Last 6) -join ' | '
		if ([string]::IsNullOrWhiteSpace($summary)) {
			$summary = 'No additional diagnostic output.'
		}
		throw "Failed to generate Meshtastic nRF52 erase DFU package: $zipPath. ExitCode=$genPkgExitCode. $summary"
	}
	Write-Host "Created erase DFU package $zipPath"

	return $zipPath
}

function Resolve-MeshtasticNrf52AppPackage {
	param(
		[Parameter(Mandatory)][string]$FirmwareFile
	)

	$firmwareLower = $FirmwareFile.ToLowerInvariant()
	if ($firmwareLower.EndsWith('.zip')) {
		return $FirmwareFile
	}

	$referencePackage = Resolve-MeshtasticNrf52ReferencePackage -FirmwarePath $FirmwareFile
	$otaMetadata = Get-MeshtasticNrf52OtaPackageMetadata -PackageFile $referencePackage
	$folder = Split-Path -Path $FirmwareFile -Parent
	$baseName = [System.IO.Path]::GetFileNameWithoutExtension($FirmwareFile)
	$hexPath = Join-Path $folder ($baseName + '.serial-dfu.hex')
	$zipPath = Join-Path $folder ($baseName + '.serial-dfu.zip')

	$needsRebuild = -not (Test-Path $zipPath)
	if (-not $needsRebuild) {
		$zipTime = (Get-Item $zipPath).LastWriteTimeUtc
		$needsRebuild = $zipTime -lt (Get-Item $FirmwareFile).LastWriteTimeUtc -or
			$zipTime -lt (Get-Item $referencePackage).LastWriteTimeUtc
	}

	if (-not $needsRebuild) {
		return $zipPath
	}

	Write-Host "Generating Meshtastic nRF52 app DFU package from $FirmwareFile"
	$packageInputFile = $FirmwareFile
	if ($firmwareLower.EndsWith('.uf2')) {
		$null = Convert-Uf2ToIntelHex -Uf2Path $FirmwareFile -HexPath $hexPath
		$packageInputFile = $hexPath
	}

	$softDeviceReqArg = (@($otaMetadata.SoftDeviceReq | ForEach-Object { '0x{0:X}' -f $_ }) -join ',')
	if ([string]::IsNullOrWhiteSpace($softDeviceReqArg)) {
		throw "No SoftDevice requirement was found in $referencePackage"
	}

	$nrfutilCommand = Get-NrfutilCommand
	$genPkgArgs = @(
		'dfu', 'genpkg',
		'--application', $packageInputFile,
		'--application-version', ('0x{0:X}' -f [uint32]$otaMetadata.ApplicationVersion),
		'--dev-revision', [string]$otaMetadata.DeviceRevision,
		'--dev-type', [string]$otaMetadata.DeviceType,
		'--sd-req', $softDeviceReqArg,
		$zipPath
	)
	$args = @($nrfutilCommand.PrefixArgs + $genPkgArgs)

	$genPkgOutput = @(& $nrfutilCommand.FilePath @args 2>&1)
	$genPkgExitCode = $LASTEXITCODE
	if ($genPkgExitCode -ne 0 -or -not (Test-Path $zipPath)) {
		$summary = (($genPkgOutput | ForEach-Object { ([string]$_).Trim() }) | Where-Object { $_ } | Select-Object -Last 6) -join ' | '
		if ([string]::IsNullOrWhiteSpace($summary)) {
			$summary = 'No additional diagnostic output.'
		}
		throw "Failed to generate Meshtastic nRF52 app DFU package: $zipPath. ExitCode=$genPkgExitCode. $summary"
	}
	Write-Host "Created app DFU package $zipPath"

	return $zipPath
}

function GetModelFromNode {
    $mounted = @()
    foreach ($vol in Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=2") {
        $drive = $vol.DeviceID    # e.g. "E:"
        $infoFile = Join-Path $drive 'INFO_UF2.TXT'
        if ((Test-Path -LiteralPath $infoFile -PathType Leaf) -and (Get-Item -LiteralPath $infoFile).Length -le 4096) {
            foreach ($line in Get-Content $infoFile -ErrorAction SilentlyContinue) {
                if ($line -match '^Model: ([A-Za-z0-9 ._()+/-]{1,128})$') {
                    $mounted += [pscustomobject]@{ Model = $matches[1].Trim(); Drive = $drive }
                    break
                }
            }
        }
    }
    if (!$mounted.Count) { return @($null, $null) }
    $index = 0
    if ($mounted.Count -gt 1) {
        $labels = @($mounted | ForEach-Object { "$($_.Drive)  $($_.Model)" })
        $index = (Prompt-Menu -Title 'Select the physical UF2 drive' -Options $labels).Index - 1
    }
    return @($mounted[$index].Model, $mounted[$index].Drive)
}

function Get-MountedDfuPort {
    param([string]$Drive)
    $partitions = @(Get-CimAssociatedInstance -InputObject (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$Drive'") -Association Win32_LogicalDiskToPartition)
    if ($partitions.Count -ne 1) { throw "Cannot identify the partition for $Drive" }
    $disks = @(Get-CimAssociatedInstance -InputObject $partitions[0] -Association Win32_DiskDriveToDiskPartition)
    if ($disks.Count -ne 1) { throw "Cannot identify the disk for $Drive" }
    $parent = Resolve-UsbParentInstanceId -InitialInstanceId $disks[0].PNPDeviceID -ParentResolver {
        param($id)
        $props = Get-UsbPnpProperties -InstanceId $id -KeyNames @('DEVPKEY_Device_Parent')
        return [string]$props['DEVPKEY_Device_Parent']
    }
    $ports = @(foreach ($port in Get-AvailableComPorts) {
        $identity = Get-UsbComPortIdentity -ComPort $port
        if ($parent -and $identity -and $identity.ParentInstanceId -eq $parent -and (Test-UsbIdentityIsNrf52Dfu $identity)) {
            [pscustomobject]@{ ComPort = $port; Identity = $identity }
        }
    })
    if ($ports.Count -ne 1) { throw "Could not match $Drive to exactly one nRF52 serial DFU port. Reconnect the radio and try again." }
    return $ports[0]
}

function Get-MountedFirmwareHint {
    param($Hw, $Catalog, $Devices)
    $selected = Get-MountedDfuPort $Hw.DfuDrive
    $parent = $selected.Identity.ParentInstanceId
    if ($parent -ne $Hw.UsbIdentity.ParentInstanceId) { throw 'Selected UF2 radio changed.' }
    if ($parent -notmatch '^USB\\VID_([0-9a-f]{4})&PID_([0-9a-f]{4})\\') { return }
    $info = Join-Path $Hw.DfuDrive 'INFO_UF2.TXT'
    try {
        $hint = Invoke-RadioCli -Arguments @('hint', $info, $Catalog, $matches[1], $matches[2])
        $index = [array]::IndexOf($Devices, [string]$hint)
        if ($index -ge 0) {
            Write-Host 'Installed bootloader match. Check the physical board before choosing.'
            return [pscustomobject]@{ Match = $hint; MatchIdx = $index + 1 }
        }
    } catch { Write-Host 'No unique installed bootloader match. Choose the board manually.' }
}



function SelectHardware {
    param(
        [string] $HardwareListFile = $HARDWARE_LIST
    )

    if (-not (Test-Path $HardwareListFile)) {
        Throw "Hardware list file not found: $HardwareListFile"
    }

    # Load and parse the JSON
    $hardware = Get-Content $HardwareListFile -Raw | ConvertFrom-Json

    # Sort by displayName
    $sorted = $hardware | Sort-Object displayName

    # Show a numbered menu
    for ($i = 0; $i -lt $sorted.Count; $i++) {
        $num = $i + 1
        Write-Host ("[{0}] {1}" -f $num, $sorted[$i].displayName)
    }

    # Prompt until we get a valid selection
    do {
        $sel = Read-Host "Enter the number of your choice (1-$($sorted.Count))"
    } until ($sel -as [int] -and $sel -ge 1 -and $sel -le $sorted.Count)

    $chosen = $sorted[$sel - 1]

    # Return the slug
    return $chosen.hwModelSlug
}


function UpdateBleOta {
    param(
        [string] $selectedFile
    )
	
	$RepoApiUrl = $REPO_API_URL
	$FirmwareRoot = $FIRMWARE_ROOT
	$BleOtaFile = $BLEOTA_FILE
	$CacheTimeoutSeconds = $CACHE_TIMEOUT_SECONDS
	

    if (-not (CheckInternet)) {
		Write-Host "Offline - using local BLE-OTA binaries if present."
		return
	}
	
	# Ensure firmware root exists
	New-Item -Path $FirmwareRoot -ItemType Directory -Force | Out-Null

	$needUpdate = -not (Test-Path $BleOtaFile) -or
				  ((Get-Date) -gt ((Get-Item $BleOtaFile).LastWriteTime.AddSeconds($CacheTimeoutSeconds)))

	if ($needUpdate) {
		Write-Host "Checking if Bluetooth-OTA bin files need updating..."

		$tmp = [IO.Path]::GetTempFileName()
		try {
			Invoke-RestMethod -Uri $RepoApiUrl -OutFile $tmp -ErrorAction Stop
		} catch {
			Write-Warning "Failed to download release data."
			Remove-Item $tmp -ErrorAction SilentlyContinue
			return
		}

		# Validate JSON
		try {
			(Get-Content $tmp -Raw) | ConvertFrom-Json | Out-Null
		} catch {
			Write-Warning "Downloaded file is not valid JSON. Aborting."
			Remove-Item $tmp -ErrorAction SilentlyContinue
			return
		}

		if (-not (Test-Path $BleOtaFile)) {
			Move-Item $tmp $BleOtaFile
		} else {
			$oldHash = Get-FileMd5Hash -Path $BleOtaFile
			$newHash = Get-FileMd5Hash -Path $tmp
			if ($oldHash -ne $newHash) {
				Write-Host "Release data changed. Updating cache."
				Move-Item $tmp $BleOtaFile -Force
			} else {
				# just bump the timestamp
				(Get-Item $BleOtaFile).LastWriteTime = Get-Date
				Remove-Item $tmp -ErrorAction SilentlyContinue
			}
		}
	}

	# Load the directory listing
	$dirs = (Get-Content $BleOtaFile -Raw) | ConvertFrom-Json

	# find up to 3 firmware* dirs, newest first
	$folders = $dirs |
		Where-Object { $_.type -eq 'dir' -and $_.name.StartsWith('firmware') } |
		Sort-Object name -Descending |
		Select-Object -First 3 -ExpandProperty name

	$found = $null
	$attempt = 0
	foreach ($f in $folders) {
		$attempt++
		$url = "$RepoApiUrl/$f"
		Write-Host "Attempt $attempt - Checking folder '$f'..."
		$contents = Invoke-RestMethod -Uri $url
		$fileUrls = $contents |
			Where-Object { $_.type -eq 'file' -and $_.name.StartsWith('bleota') } |
			Select-Object -ExpandProperty download_url
		if ($fileUrls) {
			$found = $f
			break
		}
	}

	if (-not $found) {
		Throw "No 'bleota*' files found in the first 3 firmware folders."
	}

	# Figure out where to put them (same folder as the selected firmware file)
	$destFolder = Split-Path $selectedFile -Parent

	# Download any missing bleota files
	$contents = Invoke-RestMethod -Uri "$RepoApiUrl/$found"
	$fileUrls = $contents |
		Where-Object { $_.type -eq 'file' -and $_.name.StartsWith('bleota') } |
		Select-Object -ExpandProperty download_url

	foreach ($u in $fileUrls) {
		$fn = Split-Path $u -Leaf
		$dst = Join-Path $destFolder $fn
		if (-not (Test-Path $dst)) {
			Write-Host "Downloading $fn"
			Invoke-RestMethod -Uri $u -OutFile $dst
		}
	}

    Write-Host ""
}




function ApplyPatch() {
	param(
        [string] $selectedFile
    )
	
	$destFolder = Split-Path $selectedFile -Parent
	$patchPath = "$destFolder\fix.patch"

@'
diff --git a/device-install.bat b/device-install.bat
index 3ffca0b..e80233a 100644
--- a/device-install.bat
+++ b/device-install.bat
@@ -170,12 +170,34 @@ IF %BIGDB16% EQU 1 CALL :LOG_MESSAGE INFO "BigDB 16mb partition selected."
 SET "BASENAME=!FILENAME:firmware-=!"
 CALL :LOG_MESSAGE DEBUG "Computed firmware basename: !BASENAME!"
 
+REM Extract the folder containing that file
+for %%F in ("%FILENAME%") do set "FWFOLDER=%%~dpF"
+
+REM Trim off any trailing backslash
+if "!FWFOLDER:~-1!"=="\" set "FWFOLDER=!FWFOLDER:~0,-1!"
+
+REM Pull just the folder name (e.g. "esp32s3")
+for %%D in ("!FWFOLDER!") do set "PLATFORM=%%~nD"
+CALL :LOG_MESSAGE DEBUG "platform folder is !PLATFORM!"
+
+REM If PLATFORM ends in "s3", pick the s3 OTA image
+if /I "!PLATFORM:~-2!"=="s3" (
+    set "OTA_FILENAME=bleota-s3.bin"
+    goto :OTA_DONE
+)
+
+REM If PLATFORM ends in "c3", pick the c3 OTA image
+if /I "!PLATFORM:~-2!"=="c3" (
+    set "OTA_FILENAME=bleota-c3.bin"
+    goto :OTA_DONE
+)
+
 @REM Account for S3 and C3 board's different OTA partition.
 FOR %%a IN (%S3%) DO (
     IF NOT "!FILENAME:%%a=!"=="!FILENAME!" (
         @REM We are working with any of %S3%.
         SET "OTA_FILENAME=bleota-s3.bin"
-        GOTO :end_loop_s3
+        GOTO :OTA_DONE
     )
 )
 
@@ -183,14 +205,13 @@ FOR %%a IN (%C3%) DO (
     IF NOT "!FILENAME:%%a=!"=="!FILENAME!" (
         @REM We are working with any of %C3%.
         SET "OTA_FILENAME=bleota-c3.bin"
-        GOTO :end_loop_c3
+        GOTO :OTA_DONE
     )
 )
 
 @REM Everything else
 SET "OTA_FILENAME=bleota.bin"
-:end_loop_s3
-:end_loop_c3
+:OTA_DONE
 CALL :LOG_MESSAGE DEBUG "Set OTA_FILENAME to: !OTA_FILENAME!"
 
 @REM Check if (--web) is enabled and prefix BASENAME with "littlefswebui-" else "littlefs-".

'@ | Set-Content -Encoding utf8 -NoNewline $patchPath
	
	Push-Location  $destFolder
	run_cmd "python -m patch -p1 fix.patch"
	Pop-Location
}



function GetHW() {
	# Find nodes
	$result = GetModelFromNode
	$DFU_node = $result[0]
	$Drive = $result[1]
	$HWNameShort = ""
	$HWNameFile = ""
	$SelectedFirmwareFile = ""
	$FirmwareVersion = ""
	$hwModelSlug = ""
	$selectedNodeProject = ""
	$detectedNodeProject = ""
	$selectedUsbIdentity = $null
	if ($DFU_node) {
		$HWNameShort = $DFU_node
		$hwModelSlug = $HWNameShort
		Write-Host "Found Device in DFU update state $HWNameShort"
		$selectedComPort = "NA"

	}
	else {
		while ($true) {
			# Get node info
			$result = getUSBComPort
			$selectedComPort     = $result[0]
			$hwModelSlug         = $result[1]
			$FirmwareVersion     = $result[2]
			$usbComDevices       = $result[3]
			$selectedNodeProject = $result[4]
			$detectedNodeProject = $selectedNodeProject
			if (Test-IsWindowsHost) {
				# Capture physical identity immediately after the user selects the
				# radio. A COM number alone may later be reused while firmware menus
				# and downloads are still in progress.
				$selectedUsbIdentity = Get-UsbComPortIdentity -ComPort $selectedComPort
				if ($null -eq $selectedUsbIdentity) {
					Write-Warning "Could not capture the physical USB identity for $selectedComPort. USB flashing will fail closed."
				}
			}
			if ($detectedNodeProject -eq "MeshCore") {
				$script:DetectedMeshCoreBoard = $hwModelSlug
				$script:DetectedMeshCoreVersion = $FirmwareVersion
			} else {
				$script:DetectedMeshCoreBoard = ""
				$script:DetectedMeshCoreVersion = ""
			}

			Write-Host "$selectedComPort. Device: $hwModelSlug. Firmware: $FirmwareVersion."
			Start-FirmwareToolUpdates
			$selectedNodeProject = Select-FlashTarget -MonitorComPort $selectedComPort -CheckIntervalMs 2000
			if ($selectedNodeProject) {
				break
			}

			Write-Host "Connection to $selectedComPort was lost. Returning to device wait..." -ForegroundColor Yellow
		}
	}
	if ($DFU_node) {
		Write-Host "$selectedComPort. Device: $hwModelSlug. Firmware: $FirmwareVersion."
		Start-FirmwareToolUpdates
		$selectedNodeProject = Select-FlashTarget
	}
	if ($detectedNodeProject -eq "MeshCore") {
		$script:DetectedMeshCoreBoard = $hwModelSlug
		$script:DetectedMeshCoreVersion = $FirmwareVersion
	} else {
		$script:DetectedMeshCoreBoard = ""
		$script:DetectedMeshCoreVersion = ""
	}
	Write-Host "Selected target: $selectedNodeProject" -ForegroundColor Green

	SetProjectVars $selectedNodeProject
	if ($selectedNodeProject -eq 'MeshCore' -and $selectedComPort -ne 'NA') {
		$backupOnlyChoice = Read-Host 'Back up this MeshCore node only (no firmware selection or flash)? [y/N]'
		if (([string]$backupOnlyChoice).Trim() -match '^(?i:y(?:es)?)$') {
			Write-Progress -Activity ' ' -Status ' ' -Completed
			return [pscustomobject]@{
				ComPort = $selectedComPort
				HWNameFile = $hwModelSlug
				Role = 'auto'
				Architecture = ''
				Project = 'MeshCore'
				UsbIdentity = $selectedUsbIdentity
				BackupOnly = $true
			}
		}
	}

	if ($selectedNodeProject -eq "Meshtastic") {
		MT_UpdateHardwareList
		UpdateReleases
		BuildReleaseMenuData

		$tag = SelectRelease
		DownloadAssets
		UnzipAssets
		if (-not $HWNameFile) {
			if ($HWNameShort) {
				$HWNameFile = $HWNameShort
			}
			else {
				$HWNameFile = SelectHardware
			}
		}
		$null = GetFirmwareFiles $HWNameFile
		$SelectedFirmwareFile = SelectMatchingFile
		$hw = GetHardwareInfo -Slug $HWNameFile -ListPath $HARDWARE_LIST -SelectedFirmwareFile $SelectedFirmwareFile -selectedComPort $selectedComPort -HWNameFile $HWNameFile -Version $FirmwareVersion
		$hw | Add-Member -NotePropertyName Project -NotePropertyValue "Meshtastic" -Force
		$hw | Add-Member -NotePropertyName DetectedProject -NotePropertyValue $detectedNodeProject -Force
		$hw | Add-Member -NotePropertyName UsbIdentity -NotePropertyValue $selectedUsbIdentity -Force
		$hw.FirmwareFile = Resolve-MeshtasticNrf52FirmwareFile -hw $hw



		Write-Host "Selected hardware:   $($hw.DisplayName)"
		Write-Host "  Architecture:      $($hw.Architecture)"
		Write-Host "  Requires DFU:      $($hw.RequiresDfu)"
		Write-Host "  Has Ink HUD:       $($hw.HasInkHud)"
		Write-Host "  Has Meshtastic UI: $($hw.HasMui)"
		Write-Host "  New Firmware:      $($hw.FirmwareFile)"
		Write-Host "  COM Port:          $($hw.ComPort)"
		
		if ($hw.ComPort -ne "NA" -and $hw.Version -ne "--" -and $detectedNodeProject -eq "Meshtastic") {
			MakeConfigBackup $hw.HWNameFile $hw.ComPort
		}
		elseif ($hw.ComPort -ne "NA" -and $hw.Version -ne "--") {
			$detectedLabel = if ([string]::IsNullOrWhiteSpace($detectedNodeProject)) { "non-Meshtastic firmware" } else { $detectedNodeProject }
			Write-Host "Skipping Meshtastic config backup because the current device appears to be $detectedLabel." -ForegroundColor Yellow
		}
		
	}
	if ($selectedNodeProject -eq "MeshCore") {
		if ($DFU_node) {
			$mountedPort = Get-MountedDfuPort $Drive
			$selectedComPort = $mountedPort.ComPort
			$selectedUsbIdentity = $mountedPort.Identity
			Write-Host "Matched $Drive to $selectedComPort on the same USB device."
		}
		$hw = [PSCustomObject]@{
			ComPort         = $selectedComPort
			DfuDrive        = $Drive
			HWNameFile      = $hwModelSlug
			UsbIdentity     = $selectedUsbIdentity
			DetectedBoard   = $script:DetectedMeshCoreBoard
			DetectedVersion = $script:DetectedMeshCoreVersion
		}
		$null = ChooseMeshCoreFirmware $hw
		
		$script:Device 			= Read-TextFileIfExists $SELECTED_DEVICE_FILE
		$script:Role 			= Read-TextFileIfExists $SELECTED_ROLE_FILE
		$script:Architecture 	= Read-TextFileIfExists $ARCHITECTURE_FILE
		$script:EraseUrl 		= Read-TextFileIfExists $ERASE_URL_FILE
		$script:Version 		= Read-TextFileIfExists $SELECTED_VERSION_FILE
		$script:FWType    		= Read-TextFileIfExists $SELECTED_TYPE_FILE
		$script:URL     		= Read-TextFileIfExists $SELECTED_URL_FILE
		$firmwareDownloadDir = if ($script:Version -eq "custom") {
			Join-Path $DOWNLOAD_DIR "custom"
		}
		else {
			$DOWNLOAD_DIR
		}
		$script:DownloadedFirmwareFile = Resolve-MeshCoreFirmwareFile -SelectedReference $URL -DownloadDir $firmwareDownloadDir
		
		$hw = [PSCustomObject]@{
			ComPort      	= $selectedComPort
			HWNameFile   	= $Device
			Role            = $Role
			Architecture 	= $Architecture
			EraseUrl 		= $EraseUrl
			Version 		= $Version
			FWType			= $FWType
			URL				= $URL
			FirmwareFile	= $DownloadedFirmwareFile
			Project			= "MeshCore"
			UsbIdentity	= $selectedUsbIdentity
		}

		Write-Host "Selected hardware:   $($hw.HWNameFile)"
		Write-Host "  Architecture:      $($hw.Architecture)"
		Write-Host "  Flash type:        $($hw.FWType)"
		Write-Host "  Firmware source:   $($hw.URL)"
		Write-Host "  New Firmware:      $($hw.FirmwareFile)"
		Write-Host "  COM Port:          $($hw.ComPort)"
	}
	

	Write-Progress -Activity " " -Status " " -Completed
	return $hw
}

# Update the release cache if needed.
function UpdateMTAllCaches {
    # 1) GitHub releases (normalized)
    $null = UpdateJsonCache `
        -Url $GITHUB_API_URL `
        -OutFile $GITHUB_FILE `
        -Normalize $NormalizeGitHubReleases `
        -OnChangeDelete @($VERSIONS_TAGS_FILE, $VERSIONS_LABELS_FILE)

    # 2) flasher config.json, with the Mesh America proxy as fallback
    $configOk = UpdateJsonCache `
        -Url @($MC_CONFIG_URL, $MC_CONFIG_FALLBACK_URL) `
        -OutFile $DEFAULT_CONFIG_FILE `
        -Validate { param($obj) $null -ne $obj.device -and @($obj.device).Count -gt 0 }

    # 3) flasher releases, with the Mesh America proxy as fallback
    $null = UpdateJsonCache `
        -Url @($MC_RELEASE_URL, $MC_RELEASE_FALLBACK_URL) `
        -OutFile $RELEASES_FILE `
        -Validate { param($obj) @($obj).Count -gt 0 } `
        -OnChangeDelete @($VERSIONS_TAGS_FILE, $VERSIONS_LABELS_FILE)

    return $configOk
}

function Load-JsonFile {
    param([Parameter(Mandatory=$true)][string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    $raw = Get-Content -Path $Path -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    return ($raw | ConvertFrom-Json)
}

function Save-TextFile {
    param([Parameter(Mandatory=$true)][string]$Path,
          [string]$Value)
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -Path $Path -Value $Value -Encoding UTF8
}

function Read-TextFileIfExists {
    param([Parameter(Mandatory=$true)][string]$Path)
    if (Test-Path $Path) { return (Get-Content -Path $Path -Raw).Trim() }
    return ""
}

function Resolve-MeshCoreFirmwareSource {
    param(
        [Parameter(Mandatory=$true)][string]$SelectedReference
    )

    $trimmed = $SelectedReference.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw "No MeshCore firmware source was selected."
    }

    if (Test-Path -LiteralPath $trimmed) {
        return [pscustomobject]@{
            Kind  = "local"
            Value = (Resolve-Path -LiteralPath $trimmed).Path
        }
    }

    if ($trimmed -match '^\s*https?://') {
        return [pscustomobject]@{
            Kind  = "url"
            Value = $trimmed
        }
    }

    if ($trimmed.StartsWith('/releases/download/')) {
        return [pscustomobject]@{
            Kind  = "url"
            Value = "https://github.com/$REPO_OWNER/$REPO_NAME$trimmed"
        }
    }

    if ($trimmed.StartsWith('/firmware/')) {
        return [pscustomobject]@{
            Kind  = "url"
            Value = "https://flasher.meshcore.io$trimmed"
        }
    }

    if ($trimmed.StartsWith('firmware/')) {
        return [pscustomobject]@{
            Kind  = "url"
            Value = "https://flasher.meshcore.io/$trimmed"
        }
    }

    if ($trimmed -match '^[A-Za-z]:[\\/]' -or $trimmed.StartsWith('\\')) {
        throw "Local firmware file not found: $trimmed"
    }

    return [pscustomobject]@{
        Kind  = "url"
        Value = "https://flasher.meshcore.io/firmware/$trimmed"
    }
}

function Resolve-MeshCoreFirmwareFile {
    param(
        [Parameter(Mandatory=$true)][string]$SelectedReference,
        [string]$DownloadDir = $DOWNLOAD_DIR,
        [string]$CacheFile = $DOWNLOADED_FILE_FILE
    )

    $source = Resolve-MeshCoreFirmwareSource -SelectedReference $SelectedReference
    if ($source.Kind -eq "local") {
        Save-TextFile -Path $CacheFile -Value $source.Value
        return $source.Value
    }

    if (-not (Test-Path $DownloadDir)) {
        New-Item -ItemType Directory -Path $DownloadDir -Force | Out-Null
    }

    $cleanName = Get-CleanNameForExtensionCheck $source.Value
    $leafName = ""
    if ($source.Kind -eq "url") {
        try {
            $uri = [uri]$source.Value
            $leafName = Split-Path -Leaf $uri.AbsolutePath
        }
        catch {
            $leafName = ""
        }
    }

    if ([string]::IsNullOrWhiteSpace($leafName)) {
        $leafName = [System.IO.Path]::GetFileName($cleanName)
    }
    if ([string]::IsNullOrWhiteSpace($leafName) -and ($cleanName -match '([^/\\\?#]+)$')) {
        $leafName = $matches[1]
    }
    if ([string]::IsNullOrWhiteSpace($leafName)) {
        throw "Could not determine firmware filename from source: $($source.Value)"
    }

    $localFile = Join-Path $DownloadDir $leafName
    if ((Test-Path $localFile) -and ((Get-Item $localFile).Length -gt 0)) {
        Save-TextFile -Path $CacheFile -Value $localFile
        return $localFile
    }

    $cachedFile = Read-TextFileIfExists $CacheFile
    $cachedDirectoryMatches = $false
    if (-not [string]::IsNullOrWhiteSpace($cachedFile)) {
        $cachedDirectory = Split-Path -Path $cachedFile -Parent
        if (-not [string]::IsNullOrWhiteSpace($cachedDirectory)) {
            $cachedDirectoryMatches = ([System.IO.Path]::GetFullPath($cachedDirectory) -eq [System.IO.Path]::GetFullPath($DownloadDir))
        }
    }
    if ((-not [string]::IsNullOrWhiteSpace($cachedFile)) -and
        (Test-Path $cachedFile) -and
        $cachedDirectoryMatches -and
        ((Split-Path -Path $cachedFile -Leaf) -eq $leafName) -and
        ((Get-Item $cachedFile).Length -gt 0)) {
        Save-TextFile -Path $CacheFile -Value $cachedFile
        return $cachedFile
    }

    $tmpFile = Join-Path $DownloadDir ("{0}.tmp" -f ([Guid]::NewGuid()))
    try {
        Write-Host "Downloading firmware: $($source.Value)"
        Invoke-WebRequest -Uri $source.Value -OutFile $tmpFile -UseBasicParsing -Headers @{ 'User-Agent' = 'mcfirmware' } -ErrorAction Stop
        if ((Get-Item $tmpFile).Length -le 0) {
            throw "Downloaded firmware file is empty: $($source.Value)"
        }
        Move-Item -Path $tmpFile -Destination $localFile -Force
        Save-TextFile -Path $CacheFile -Value $localFile
        return $localFile
    }
    catch {
        throw "Failed to download firmware from $($source.Value): $($_.Exception.Message)"
    }
    finally {
        if (Test-Path $tmpFile) {
            Remove-Item -Path $tmpFile -Force -ErrorAction Ignore
        }
    }
}


function Prompt-Menu {
    param(
        [Parameter(Mandatory=$true)][string]$Title,
        [Parameter(Mandatory=$true)][string[]]$Options,
        [string]$Prompt = "Choice",
        [int]$DefaultIndex = -1,
        [switch]$AllowFreeText
    )

    while ($true) {
        Write-Host ""
        Write-Host $Title
        for ($i = 0; $i -lt $Options.Count; $i++) {
            "{0,3}) {1}" -f ($i + 1), $Options[$i] | Write-Host
        }

        $p = $Prompt
        if ($DefaultIndex -ge 1 -and $DefaultIndex -le $Options.Count) {
            $p = "$Prompt (Enter = $DefaultIndex)"
        }
        $ans = Read-Host $p

        if ([string]::IsNullOrWhiteSpace($ans) -and $DefaultIndex -ge 1) {
            return [pscustomobject]@{ IsIndex = $true; Index = $DefaultIndex; Text = "" }
        }

        if ($ans -match '^[0-9]+$') {
            $n = [int]$ans
            if ($n -ge 1 -and $n -le $Options.Count) {
                return [pscustomobject]@{ IsIndex = $true; Index = $n; Text = "" }
            }
            Write-Host "Invalid selection."
            continue
        }

        if ($AllowFreeText) {
            return [pscustomobject]@{ IsIndex = $false; Index = -1; Text = $ans }
        }

        Write-Host "Invalid selection."
    }
}

function Get-CleanNameForExtensionCheck {
    param([Parameter(Mandatory=$true)][string]$RawValue)
    if ([string]::IsNullOrWhiteSpace($RawValue)) { return "" }
    # Strip query/fragment: everything after ? or #
    return (($RawValue.Trim()) -split '[\?#]', 2)[0].Trim()
}

function Get-LeafNameForSelection {
    param([Parameter(Mandatory=$true)][string]$RawValue)

    $clean = Get-CleanNameForExtensionCheck -RawValue $RawValue
    if ([string]::IsNullOrWhiteSpace($clean)) { return "" }

    $uri = $null
    if ([uri]::TryCreate($clean, [System.UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -match '^(?i)https?$') {
        $leaf = Split-Path -Leaf $uri.AbsolutePath
        if (-not [string]::IsNullOrWhiteSpace($leaf)) {
            return $leaf
        }
    }

    $leaf = [System.IO.Path]::GetFileName($clean)
    if ([string]::IsNullOrWhiteSpace($leaf) -and ($clean -match '([^/\\]+)$')) {
        $leaf = $matches[1]
    }

    return $leaf
}

# -----------------------------
# Device matching helpers (port name -> likely device)
# -----------------------------

function Normalize-Id {
    param([string]$s)
    if ($null -eq $s) { return "" }
    $t = $s.ToLowerInvariant()
    $t = [regex]::Replace($t, '[^0-9a-z]+', '_')
    $t = [regex]::Replace($t, '_{2,}', '_')
    $t = $t.Trim('_')
    return $t
}

function Contains-Word {
    param([string]$hay, [string]$needle)
    if ([string]::IsNullOrWhiteSpace($needle)) { return $false }
    $h = Normalize-Id $hay
    $n = Normalize-Id $needle
    if ([string]::IsNullOrWhiteSpace($h) -or [string]::IsNullOrWhiteSpace($n)) { return $false }
    return [regex]::IsMatch($h, "(^|_)$([regex]::Escape($n))(_|$)")
}

function Is-GoodTail {
    param([string]$tail)
    if ([string]::IsNullOrWhiteSpace($tail)) { return $false }
    $t = Normalize-Id $tail
    if ($t.Length -lt 3) { return $false }
    $bad = @(
        "esp32","nrf52","usb","serial","uart","ttl",
        "cp210","cp2102","cp210x","ch340","ftdi",
        "sx1262","sx126x","sx1276","sx127x"
    )
    return ($bad -notcontains $t)
}

function Pick-MatchingDevice {
    param(
        [Parameter(Mandatory=$true)][string]$UsbString,
        [Parameter(Mandatory=$true)][string[]]$Devices,
        [AllowEmptyString()][string]$VENDORLIST = 'elecrow|heltec|lilygo|seeed|seed|studio|rak|wireless|wisblock|wismesh|raspberry|pi|pico|waveshare|promicro|uniteng|sensecap|wio|xiao',
        [AllowEmptyString()][string]$RADIOLIST = 'sx1262|sx126x|sx1276|sx127x'
    )

    $usbSlug = Normalize-Id $UsbString

    for ($i = 0; $i -lt $Devices.Count; $i++) {
        $name = $Devices[$i]
        $base = Normalize-Id $name

        $core = $base
        if (-not [string]::IsNullOrWhiteSpace($VENDORLIST)) {
            $core = [regex]::Replace($core, "\b($VENDORLIST)\b_?", "")
        }
        $core = [regex]::Replace($core, "_{2,}", "_").Trim("_")

        if (-not [string]::IsNullOrWhiteSpace($RADIOLIST)) {
            $core = [regex]::Replace($core, "(^|_)($RADIOLIST)(_|$)", '$1$3')
        }
        $core = [regex]::Replace($core, "_{2,}", "_").Trim("_")

        if ([string]::IsNullOrWhiteSpace($core)) { $core = $base }

        $toks = @()
        if (-not [string]::IsNullOrWhiteSpace($core)) { $toks = $core.Split("_") }
        $n = $toks.Count

        $cand3 = ""
        $cand2 = ""
        $cand1 = ""

        if ($n -ge 3) { $cand3 = "{0}_{1}_{2}" -f $toks[$n-3], $toks[$n-2], $toks[$n-1] }
        if ($n -ge 2) { $cand2 = "{0}_{1}"     -f $toks[$n-2], $toks[$n-1] }
        if ($n -ge 1) { $cand1 = $toks[$n-1] }

        if ((Is-GoodTail $cand3) -and (Contains-Word $usbSlug $cand3)) { return [pscustomobject]@{ Match=$name; MatchIdx=$i+1 } }
        if ((Is-GoodTail $cand2) -and (Contains-Word $usbSlug $cand2)) { return [pscustomobject]@{ Match=$name; MatchIdx=$i+1 } }
        if ((Is-GoodTail $cand1) -and (Contains-Word $usbSlug $cand1)) { return [pscustomobject]@{ Match=$name; MatchIdx=$i+1 } }
        if (Contains-Word $usbSlug $base)                             { return [pscustomobject]@{ Match=$name; MatchIdx=$i+1 } }
    }

    # Optional alias
    if ($usbSlug -like "*station_g2*") {
        return [pscustomobject]@{ Match="UnitEng Station G2"; MatchIdx=31 }
    }

    return $null
}

# -----------------------------
# Custom firmware selection
# -----------------------------

function Get-LatestCustomFirmwareFile {
    param([Parameter(Mandatory=$true)][string]$RequiredExtension)

    $customDir = Join-Path $DOWNLOAD_DIR "custom"
    if (-not (Test-Path -LiteralPath $customDir -PathType Container)) {
        return $null
    }

    return @(
        Get-ChildItem -LiteralPath $customDir -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name.EndsWith($RequiredExtension, [System.StringComparison]::OrdinalIgnoreCase) } |
            Sort-Object LastWriteTimeUtc, FullName -Descending
    ) | Select-Object -First 1
}

function Choose-CustomFirmwareFile {
    # Uses globals: $ARCHITECTURE, $ROLE, sets: $CHOSEN_FILE, $VERSION
	$archLc = ([string]$ARCHITECTURE).ToLowerInvariant()
    $requiredExt = ".zip"
    $extra = ""

    if ($archLc -eq "esp32") {
        $requiredExt = ".bin"
        $extra = "The merged files will do a full erase"
    }

    Write-Host "Rule: ARCHITECTURE='$ARCHITECTURE' requires files ending with $requiredExt $extra"

    $roleLc = ([string]$ROLE).ToLowerInvariant()
    switch -Wildcard ($roleLc) {
        "companion*" {
            Write-Host " https://files.brazio.org/meshcore/nightly/companion/"
            Write-Host " https://analyzer.letsmesh.net/observer/onboard?type=companion"
            Write-Host " https://cloud.weyhmueller.org/s/meshcore-stuff?dir=/WiFi+Companion+Patcher"
        }
        "repeater*" {
            Write-Host " https://files.brazio.org/meshcore/nightly/repeater/"
            Write-Host " https://analyzer.letsmesh.net/observer/onboard?type=repeater"
            Write-Host " https://github.com/IoTThinks/EasySkyMesh/releases/tag/PowerSaving10"
        }
        "room*" {
            Write-Host " https://files.brazio.org/meshcore/nightly/room-server/"
            Write-Host " https://analyzer.letsmesh.net/observer/onboard?type=room"
        }
    }

    $customDir = Join-Path $DOWNLOAD_DIR "custom"
    $latestCustomFirmware = Get-LatestCustomFirmwareFile -RequiredExtension $requiredExt
    Write-Host "Custom folder: $customDir"
    if ($null -ne $latestCustomFirmware) {
        Write-Host "  latest) $($latestCustomFirmware.Name)"
        Write-Host "          $($latestCustomFirmware.FullName)"
    }
    else {
        Write-Host "  No custom firmware files ending with $requiredExt found."
    }

    while ($true) {
        $input = Read-Host "Enter full filename, url, or latest [latest]"
        if ([string]::IsNullOrWhiteSpace($input)) {
            $input = "latest"
        }

        if ($input.Trim().Equals("latest", [System.StringComparison]::OrdinalIgnoreCase)) {
            $latestCustomFirmware = Get-LatestCustomFirmwareFile -RequiredExtension $requiredExt
            if ($null -eq $latestCustomFirmware) {
                Write-Host "ERROR: No custom firmware files ending with $requiredExt found in $customDir"
                continue
            }
            $input = $latestCustomFirmware.FullName
            Write-Host "Selected latest custom firmware: $input"
        }

        $leafName = Get-LeafNameForSelection $input
        $isValid = $false
        if ($requiredExt -eq ".bin") {
            $isValid = ((Get-EspFileNameMode -Name $leafName) -ne 'unknown')
        } else {
            $isValid = ($leafName.ToLowerInvariant().EndsWith($requiredExt))
        }
        if (-not $isValid) {
            Write-Host "ERROR: Selection must end with $requiredExt"
            continue
        }

        $script:CHOSEN_FILE = $input
        $script:VERSION     = "custom"
        return $true
    }
}

# -----------------------------
# Filter: show only newest two branches (X.Y)
# -----------------------------

function Filter-LastTwoBranches {
    param([Parameter(Mandatory=$true)][string[]]$In)

    # Clean
    $clean = $In | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -ne "" }
    if (-not $clean -or $clean.Count -eq 0) { return @() }

    # Extract X.Y branches (unique, sorted desc)
	$branches = foreach ($s in $clean) {
		$match = [regex]::Match($s, '[Vv]?([0-9]+)\.([0-9]+)')
		if ($match.Success) {
			"{0}.{1}" -f $match.Groups[1].Value, $match.Groups[2].Value
		}
	}

	# Unique + sorted desc
	$branches = $branches |
		Where-Object { $_ } |
		Sort-Object {
			$p = $_.Split('.')
			([int]$p[0] * 100000) + [int]$p[1]
		} -Descending |
		Select-Object -Unique


    if (-not $branches -or $branches.Count -eq 0) { return @() }
    $choose = $branches | Select-Object -First 2
    if ($choose.Count -eq 0) { return @() }

    # Filter original strings that start with one of chosen branches (allow V prefix)
    $escaped = $choose | ForEach-Object { [regex]::Escape($_) }
	$re = "(?:^|[^0-9])[Vv]?(?:{0})(?:\.|$)" -f ($escaped -join "|")

    $out = $clean | Where-Object { $_ -match $re } | Sort-Object {
        # Best-effort version sort: take leading digits/dots after optional V
		$m = [regex]::Match($_, '[Vv]?([0-9]+(\.[0-9]+)*)')
        if ($m.Success) { [version]($m.Groups[1].Value) } else { [version]"0.0" }
    } -Descending | Select-Object -Unique

    return @($out)
}

# -----------------------------
# Version selection fallback using /releases endpoint
# -----------------------------

function Choose-VersionFromReleases {
    param(
        [Parameter(Mandatory=$true)][string]$Device,
        [Parameter(Mandatory=$true)][string]$Role,
        [Parameter(Mandatory=$true)][string]$Architecture,
        [Parameter()][AllowEmptyString()][string]$EraseUrl,
        [Parameter(Mandatory=$true)][string]$Title
    )

    $releases = Load-JsonFile $RELEASES_FILE
    if (-not $releases) { throw "ERROR: could not load releases cache: $RELEASES_FILE" }

    $script:VERSION = Read-TextFileIfExists $SELECTED_VERSION_FILE
    $script:TYPE    = Read-TextFileIfExists $SELECTED_TYPE_FILE
    if (-not $script:CHOSEN_FILE) { $script:CHOSEN_FILE = "" }

    if ([string]::IsNullOrWhiteSpace($script:VERSION)) {
        $versions = $releases | ForEach-Object { $_.version } | Where-Object { $_ } | Sort-Object -Unique -Descending
        if (-not $versions -or $versions.Count -eq 0) { throw "ERROR: no versions in /releases endpoint" }

        if ($versions.Count -eq 1) {
            $script:VERSION = $versions[0]
            Write-Host "Auto-selected version from fallback: $($script:VERSION)"
        } else {
            $versionsShow = Filter-LastTwoBranches -In $versions
            $menu = @($versionsShow + @("Keymind Cascade", "Keymind Cascade Logging", "Custom"))

            while ([string]::IsNullOrWhiteSpace($script:VERSION)) {
                $archLc = ([string]$Architecture).ToLowerInvariant()
                $requiredExt = if ($archLc -eq "esp32") { ".bin" } else { ".zip" }

                $sel = Prompt-Menu -Title "[3] Select version:" -Options $menu -Prompt "Choice" -AllowFreeText
                if ($sel.IsIndex) {
                    $choice = $menu[$sel.Index - 1]
					if ($choice -eq "Keymind Cascade" -or $choice -eq "Keymind Cascade Logging") {
						$variant = if ($choice -eq "Keymind Cascade Logging") { "logging" } else { "cascade" }
						$providerPath = Get-KeymindProviderConfigPath -Variant $variant
						if ([string]::IsNullOrWhiteSpace($providerPath)) {
							Write-Host "Keymind provider selection failed; please choose again."
							continue
						}
						$global:CONFIG_FILE = $providerPath
						Save-TextFile $CONFIG_SOURCE_FILE $providerPath
						Remove-Item $SELECTED_DEVICE_FILE, $ARCHITECTURE_FILE, $ERASE_URL_FILE, `
								$SELECTED_ROLE_FILE, $SELECTED_TITLE_FILE, $SELECTED_SUBTITLE_FILE, $SELECTED_VERSION_FILE, $SELECTED_TYPE_FILE, `
							$SELECTED_URL_FILE -Force -ErrorAction Ignore
						$script:CHOSEN_FILE = ""
						ChooseMeshCoreFirmware
						return
					} elseif ($choice -eq "Custom") {
                        if (Choose-CustomFirmwareFile) { break }
                        Write-Host "Custom selection failed; please choose again."
                        continue
                    } else {
                        $script:VERSION = $choice
                        break
                    }
                } else {
                    # Free text URL/path
                    $input = $sel.Text
                    $leafName = Get-LeafNameForSelection $input
                    $isValid = $false
                    if ($requiredExt -eq ".bin") {
                        $isValid = ((Get-EspFileNameMode -Name $leafName) -ne 'unknown')
                    } else {
                        $isValid = ($leafName.ToLowerInvariant().EndsWith($requiredExt))
                    }
                    if (-not $isValid) {
                        Write-Host "ERROR: Selection must end with $requiredExt"
                        continue
                    }
                    $script:CHOSEN_FILE = $input
                    $script:VERSION     = "custom"
                    break
                }
            }
        }
    }

    # Auto-select TYPE based on chosen file name extension (if custom)
    $candidate = if (-not [string]::IsNullOrWhiteSpace($script:CHOSEN_FILE)) { $script:CHOSEN_FILE } else { $script:VERSION }
    if (-not [string]::IsNullOrWhiteSpace($candidate)) {
        $clean = Get-CleanNameForExtensionCheck $candidate
        $name  = [System.IO.Path]::GetFileName($clean)
        $nameMode = Get-EspFileNameMode -Name $name
        if ($nameMode -eq 'install') {
            $script:TYPE = "flash-wipe"
            Write-Host "Auto-selected type: flash-wipe"
        } elseif ($nameMode -eq 'update') {
            $script:TYPE = "flash-update"
            Write-Host "Auto-selected type: flash-update"
        } elseif ($clean.ToLowerInvariant().EndsWith(".zip")) {
            # leave TYPE empty so normal selection logic can run
            $script:TYPE = ""
        }
    }

    # If still need TYPE and this is not custom, derive from config file keys
    if ([string]::IsNullOrWhiteSpace($script:TYPE)) {
        $config = Load-JsonFile $CONFIG_FILE
        if (-not $config) { throw "ERROR: could not load config: $CONFIG_FILE" }

        $types = @()
        $dev = $config.device | Where-Object { $_.name -eq $Device } | Select-Object -First 1
        if ($dev) {
            $fw = $dev.firmware | Where-Object { $_.role -eq $Role }
            foreach ($f in $fw) {
                $keys = @()
                if ($f.github -and $f.github.files) {
                    $keys = $f.github.files.PSObject.Properties.Name
                }
                $types += $keys
            }
        }
        $types = $types | Where-Object { $_ } | Sort-Object -Unique

        if ($types.Count -eq 1) {
            $script:TYPE = $types[0]
            Write-Host "Auto-selected type: $($script:TYPE)"
        } elseif ($types.Count -eq 2 -and ($types -contains "flash") -and ($types -contains "download")) {
            $script:TYPE = "flash"
            Write-Host "Auto-selected type: flash"
        } else {
            $sel = Prompt-Menu -Title "[4] Select type:" -Options $types -Prompt "Choice"
            $script:TYPE = $types[$sel.Index - 1]
        }
    }

    # Select URL (if not already custom)
    if ([string]::IsNullOrWhiteSpace($script:CHOSEN_FILE)) {
        $config = Load-JsonFile $CONFIG_FILE
        if (-not $config) { throw "ERROR: could not load config: $CONFIG_FILE" }

        $dev = $config.device | Where-Object { $_.name -eq $Device } | Select-Object -First 1
        $regex = ""

        if ($dev) {
            $fw = $dev.firmware | Where-Object { $_.role -eq $Role -and ($Title -eq "" -or $_.title -eq $Title) } | Select-Object -First 1
            if (-not $fw) { $fw = $dev.firmware | Where-Object { $_.role -eq $Role } | Select-Object -First 1 }
            if ($fw -and $fw.github -and $fw.github.files) {
                $regex = $fw.github.files.$($script:TYPE)
            }
        }

        $roleAlt = $Role
        if ($Role -eq "companionBle" -or $Role -eq "companionUsb") { $roleAlt = "companion" }

        $match = $releases | Where-Object { $_.version -eq $script:VERSION -and $_.type -eq $roleAlt } | Select-Object -First 1
        if ($match -and $match.files) {
            $file = $match.files | Where-Object { $_.name -match $regex } | Select-Object -First 1
            if ($file) { $script:CHOSEN_FILE = $file.url }
        }
    }

    # Persist selections
    Save-TextFile $SELECTED_DEVICE_FILE  $Device
    Save-TextFile $SELECTED_ROLE_FILE    $Role
    Save-TextFile $ARCHITECTURE_FILE     $Architecture
    Save-TextFile $ERASE_URL_FILE        $EraseUrl
    Save-TextFile $SELECTED_VERSION_FILE $script:VERSION
    Save-TextFile $SELECTED_TYPE_FILE    $script:TYPE
    Save-TextFile $SELECTED_URL_FILE     $script:CHOSEN_FILE
}


function UpdateJsonCache {
    param(
        [Parameter(Mandatory=$true)][string[]]$Url,
        [Parameter(Mandatory=$true)][string]$OutFile,
        [int]$TimeoutSec = 20,
        [scriptblock]$Normalize = $null,
        [scriptblock]$Validate = $null,
        [string[]]$OnChangeDelete = @()
    )

    if (Test-Path $OutFile) {
        $ageSec = ((Get-Date) - (Get-Item $OutFile).LastWriteTime).TotalSeconds
        if ($ageSec -lt $CACHE_TIMEOUT_SECONDS) {
            try {
                $cachedObj = Get-Content -Path $OutFile -Raw | ConvertFrom-Json
                if (-not $Validate -or [bool](& $Validate $cachedObj)) {
                    Write-Host "Using cached (fresh): $OutFile"
                    return $true
                }
            } catch {
                Write-Host "Cached JSON is invalid; refreshing: $OutFile"
            }
        }
    }

    $dir = [System.IO.Path]::GetDirectoryName($OutFile)
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $headers = @{
        "User-Agent" = "mcfirmware"
        "Accept"     = "application/json"
    }

    $tmp = [System.IO.Path]::GetTempFileName()
    $lastError = ""
    foreach ($candidateUrl in $Url) {
        Write-Host "Updating cache: $candidateUrl"
        try {
            Invoke-WebRequest -Uri $candidateUrl -Headers $headers -TimeoutSec $TimeoutSec -OutFile $tmp -ErrorAction Stop

            $obj = Get-Content -Path $tmp -Raw | ConvertFrom-Json
            if ($Validate -and -not [bool](& $Validate $obj)) {
                throw "Downloaded JSON did not have the expected structure."
            }

            if ($Normalize) {
                & $Normalize $obj
            }

            $json = $obj | ConvertTo-Json -Depth 50
            Set-Content -Path $tmp -Value $json -Encoding UTF8

            if (-not (Test-Path $OutFile)) {
                Move-Item -Path $tmp -Destination $OutFile -Force
                return $true
            }

            $oldMd5 = Get-FileMd5Hash -Path $OutFile
            $newMd5 = Get-FileMd5Hash -Path $tmp

            if ($oldMd5 -ne $newMd5) {
                Write-Host "Cache changed: $OutFile"
                Move-Item -Path $tmp -Destination $OutFile -Force
                if ($OnChangeDelete.Count -gt 0) {
                    Remove-Item -Path $OnChangeDelete -ErrorAction Ignore
                }
            } else {
                Write-Host "Cache unchanged: $OutFile"
                (Get-Item $OutFile).LastWriteTime = Get-Date
                Remove-Item -Path $tmp -Force -ErrorAction Ignore
            }
            return $true
        } catch {
            $lastError = $_.Exception.Message
            Write-Host "Cache update failed for $candidateUrl : $lastError"
            Remove-Item -Path $tmp -Force -ErrorAction Ignore
            $tmp = [System.IO.Path]::GetTempFileName()
        }
    }

    try {
        if (Test-Path $OutFile) {
            $cachedObj = Get-Content -Path $OutFile -Raw | ConvertFrom-Json
            if (-not $Validate -or [bool](& $Validate $cachedObj)) {
                Write-Host "All JSON sources failed; using cached: $OutFile"
                return $true
            }
        }
    } catch {
        $lastError = $_.Exception.Message
    } finally {
        Remove-Item -Path $tmp -Force -ErrorAction Ignore
    }

    Write-Host "All JSON sources failed and no valid cache is available: $OutFile ($lastError)"
    return $false
}

function Resolve-KeymindProviderUrl {
    param([Parameter(Mandatory=$true)][ValidateSet("cascade", "logging")][string]$Variant)

    if ($Variant -eq "logging") {
        $fallbackUrl = $KEYMIND_CASCADE_LOGGING_FALLBACK_URL
        $pathPattern = '^mesh-america/keymind-cascade-logging-v[0-9][^/]*-provider\.json$'
    } else {
        $fallbackUrl = $KEYMIND_CASCADE_FALLBACK_URL
        $pathPattern = '^mesh-america/keymind-cascade-v[0-9][^/]*-provider\.json$'
    }

    $fallbackPath = $fallbackUrl.Substring($KEYMIND_RAW_BASE_URL.Length + 1)
    $paths = @($fallbackPath)
    try {
        $headers = @{ "User-Agent" = "mcfirmware"; "Accept" = "application/vnd.github+json" }
        $tree = Invoke-RestMethod -Uri $KEYMIND_GITHUB_TREE_URL -Headers $headers -TimeoutSec 20 -ErrorAction Stop
        $paths += @($tree.tree | ForEach-Object { $_.path } | Where-Object { $_ -match $pathPattern })
    } catch {
        Write-Host "Could not check GitHub for a newer Keymind provider; using the hardcoded fallback if needed."
    }

    $latestPath = $paths |
        Where-Object { $_ } |
        Sort-Object {
            $match = [regex]::Match($_, '-v([0-9]+(?:\.[0-9]+){1,3})')
            if ($match.Success) { [version]$match.Groups[1].Value } else { [version]"0.0" }
        } -Descending |
        Select-Object -First 1

    if ([string]::IsNullOrWhiteSpace($latestPath)) {
        return $fallbackUrl
    }
    return "$KEYMIND_RAW_BASE_URL/$latestPath"
}

function Get-KeymindProviderConfigPath {
    param([Parameter(Mandatory=$true)][ValidateSet("cascade", "logging")][string]$Variant)

    $providerUrl = Resolve-KeymindProviderUrl -Variant $Variant
    $fallbackUrl = if ($Variant -eq "logging") {
        $KEYMIND_CASCADE_LOGGING_FALLBACK_URL
    } else {
        $KEYMIND_CASCADE_FALLBACK_URL
    }
    $providerDir = Join-Path $DOWNLOAD_DIR "providers"
    $providerFile = Join-Path $providerDir ([System.IO.Path]::GetFileName(([uri]$providerUrl).AbsolutePath))

    Write-Host "Using Keymind provider manifest: $providerUrl"
    $ok = UpdateJsonCache `
        -Url @($providerUrl, $fallbackUrl) `
        -OutFile $providerFile `
        -Validate { param($obj) $null -ne $obj.device -and @($obj.device).Count -gt 0 }
    if (-not $ok) { return "" }
    return $providerFile
}

function ChooseMeshCoreFirmware {
	param(
        [Parameter(Mandatory = $false)]
        [psobject]$Hw
    )
	if ($Hw) {
        if ($Hw.PSObject.Properties['ComPort'] -and -not [string]::IsNullOrWhiteSpace($Hw.ComPort)) {
            $script:COM_PORT = $Hw.ComPort
        }

        if ($Hw.PSObject.Properties['HWNameFile'] -and -not [string]::IsNullOrWhiteSpace($Hw.HWNameFile)) {
            $script:DEVICE = $Hw.HWNameFile
        }

		if ($Hw.PSObject.Properties['DetectedBoard'] -and -not [string]::IsNullOrWhiteSpace($Hw.DetectedBoard)) {
			$script:DetectedMeshCoreBoard = $Hw.DetectedBoard
		}
		if ($Hw.PSObject.Properties['DetectedVersion'] -and -not [string]::IsNullOrWhiteSpace($Hw.DetectedVersion)) {
			$script:DetectedMeshCoreVersion = $Hw.DetectedVersion
		}
    }
	
	$global:CONFIG_FILE = $DEFAULT_CONFIG_FILE
	$configAvailable = $false
	if (Test-Path $CONFIG_SOURCE_FILE) {
		$savedConfigFile = Read-TextFileIfExists $CONFIG_SOURCE_FILE
		if (-not [string]::IsNullOrWhiteSpace($savedConfigFile)) {
			try {
				$savedConfig = Load-JsonFile $savedConfigFile
				if ($savedConfig -and @($savedConfig.device).Count -gt 0) {
					$global:CONFIG_FILE = $savedConfigFile
					$configAvailable = $true
				}
			} catch {
				$configAvailable = $false
			}
		}
	}
	if (-not $configAvailable) {
		Remove-Item $CONFIG_SOURCE_FILE -Force -ErrorAction Ignore
		$configAvailable = [bool](UpdateMTAllCaches)
	}
	$config = if ($configAvailable) { Load-JsonFile $CONFIG_FILE } else { $null }
	
    $script:DEVICE       = Read-TextFileIfExists $SELECTED_DEVICE_FILE
    $script:ARCHITECTURE = Read-TextFileIfExists $ARCHITECTURE_FILE
	    $script:ERASE_URL    = Read-TextFileIfExists $ERASE_URL_FILE
	    $script:ROLE         = Read-TextFileIfExists $SELECTED_ROLE_FILE
	    $script:TITLE        = Read-TextFileIfExists $SELECTED_TITLE_FILE
	    $script:SUBTITLE     = Read-TextFileIfExists $SELECTED_SUBTITLE_FILE
	    $script:VERSION      = Read-TextFileIfExists $SELECTED_VERSION_FILE
    $script:TYPE         = Read-TextFileIfExists $SELECTED_TYPE_FILE
    $mounted = $Hw -and $Hw.PSObject.Properties['DfuDrive'] -and $Hw.DfuDrive
    if ($mounted) {
        # A prior session may belong to a different board, role or architecture.
        $script:DEVICE = $script:ARCHITECTURE = $script:ERASE_URL = $script:ROLE = ''
        $script:TITLE = $script:SUBTITLE = $script:VERSION = $script:TYPE = $script:CHOSEN_FILE = ''
    }
	#$script:devicePortName = Read-TextFileIfExists $DEVICE_PORT_NAME_FILE
	#$script:deviceName     = Read-TextFileIfExists $DEVICE_PORT_FILE
	
    if (-not $script:CHOSEN_FILE) { $script:CHOSEN_FILE = "" }

	if (-not $configAvailable -and [string]::IsNullOrWhiteSpace($script:DEVICE)) {
		Write-Host "MeshCore and Mesh America flasher configs are unavailable."
		$sourceMenu = @("Keymind Cascade", "Keymind Cascade Logging", "Custom")
		while (-not $configAvailable -and [string]::IsNullOrWhiteSpace($script:DEVICE)) {
			$sourceSelection = Prompt-Menu -Title "Select a firmware source:" -Options $sourceMenu -Prompt "Choice"
			$selectedSource = $sourceMenu[$sourceSelection.Index - 1]
			if ($selectedSource -eq "Custom") {
				$script:DEVICE = "CustomFirmware"
				continue
			}
			$providerVariant = if ($selectedSource -eq "Keymind Cascade Logging") { "logging" } else { "cascade" }

			$providerPath = Get-KeymindProviderConfigPath -Variant $providerVariant
			if (-not [string]::IsNullOrWhiteSpace($providerPath)) {
				$global:CONFIG_FILE = $providerPath
				Save-TextFile $CONFIG_SOURCE_FILE $providerPath
				$config = Load-JsonFile $providerPath
				$configAvailable = $true
			}
		}
	}

    # Step 1: Device
    if ([string]::IsNullOrWhiteSpace($script:DEVICE)) {
        $devices = @($config.device | ForEach-Object { $_.name } | Where-Object { $_ } | Sort-Object -Unique)
        if ($devices.Count -eq 0) { throw "ERROR: no .device[].name entries found in $CONFIG_FILE" }

        if ($devices.Count -eq 1 -and !$mounted) {
            $script:DEVICE = $devices[0]
            Write-Host "Auto-selected device: $($script:DEVICE)"
        } else {

			$devicePortName = $script:DetectedMeshCoreBoard
			$deviceName = $script:COM_PORT
            $match = $null
            if ($mounted) {
                $match = Get-MountedFirmwareHint $Hw $CONFIG_FILE $devices
            } elseif (-not [string]::IsNullOrWhiteSpace($devicePortName)) {
                $match = Pick-MatchingDevice -UsbString $devicePortName -Devices $devices
            }

            while ([string]::IsNullOrWhiteSpace($script:DEVICE)) {
                Write-Host ""
                Write-Host "[1] Select device (0 = Auto-detect):"
                Write-Host "  0) Auto-detect"
                for ($i = 0; $i -lt $devices.Count; $i++) {
                    "  {0}) {1}" -f ($i + 1), $devices[$i] | Write-Host
                }
				$keymindIndex = $devices.Count + 1
				$keymindLoggingIndex = $devices.Count + 2
				$customIndex = $devices.Count + 3
				Write-Host ("  {0}) Keymind Cascade" -f $keymindIndex)
				Write-Host ("  {0}) Keymind Cascade Logging" -f $keymindLoggingIndex)
                Write-Host ("  {0}) Custom" -f $customIndex)
                Write-Host ""
				Write-DetectedMeshCoreIdentity

                if ($match) {
                    $choice = Read-Host ("Choice (Detected {0} on {1}, Enter will pick {2})" -f $match.Match, $deviceName, $match.MatchIdx)
                    if ([string]::IsNullOrWhiteSpace($choice)) { $choice = [string]$match.MatchIdx }
                } else {
                    if ($devicePortName -or $deviceName) { Write-Host "$devicePortName -> $deviceName" }
                    $choice = Read-Host "Choice"
                }

                if ($choice -eq "0") {
                    Write-Host "Auto-detection requested."
                    if ($mounted) {
                        $match = Get-MountedFirmwareHint $Hw $CONFIG_FILE $devices
                        continue
                    }
                    $devicePortName = $script:DetectedMeshCoreBoard
                    $match = $null
                    if (-not [string]::IsNullOrWhiteSpace($devicePortName)) {
                        $match = Pick-MatchingDevice -UsbString $devicePortName -Devices $devices
                    }
                    continue
                }

                if ($choice -match '^[1-9][0-9]*$') {
                    $n = [int]$choice
                    if ($n -ge 1 -and $n -le $devices.Count) {
                        $script:DEVICE = $devices[$n - 1]
                        break
                    }
					if ($n -eq $keymindIndex -or $n -eq $keymindLoggingIndex) {
						$variant = if ($n -eq $keymindLoggingIndex) { "logging" } else { "cascade" }
						$providerPath = Get-KeymindProviderConfigPath -Variant $variant
						if (-not [string]::IsNullOrWhiteSpace($providerPath)) {
							$global:CONFIG_FILE = $providerPath
							Save-TextFile $CONFIG_SOURCE_FILE $providerPath
							$config = Load-JsonFile $providerPath
							$devices = @($config.device | ForEach-Object { $_.name } | Where-Object { $_ } | Sort-Object -Unique)
							$match = $null
							$providerLabel = if ($variant -eq "logging") { "Keymind Cascade Logging" } else { "Keymind Cascade" }
							Write-Host "Loaded $providerLabel provider devices."
						}
						continue
					}
                    if ($n -eq $customIndex) {
                        $script:DEVICE = "CustomFirmware"
                        break
                    }
                }

                Write-Host "Invalid selection."
            }
        }
    }

    # Custom firmware branch
    if ($script:DEVICE -eq "CustomFirmware") {
        Write-Host "Custom firmware selected."
        Write-Host "Is this an ESP32 or NRF52 device?"
        Write-Host "  1) esp32"
        Write-Host "  2) nrf52"

        while ($true) {
            $ans = Read-Host "Choice (1/2)"
            if ($ans -eq "1") { $script:ARCHITECTURE = "esp32"; break }
            if ($ans -eq "2") { $script:ARCHITECTURE = "nrf52"; break }
            Write-Host "Please enter 1 or 2."
        }

        Write-Host "You selected: $($script:ARCHITECTURE)"
        while ([string]::IsNullOrWhiteSpace($script:CHOSEN_FILE)) {
            Start-Sleep -Milliseconds 100
            $script:ROLE = "custom"
            if (Choose-CustomFirmwareFile) {
                $script:ROLE    = "custom"
                $script:VERSION = "custom"
                $script:TYPE    = "custom"
                break
            }
            Write-Host "Custom selection failed; please choose again."
        }
    }

    # Step 2: Architecture and erase URL
    $devObj = $config.device | Where-Object { $_.name -eq $script:DEVICE } | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($script:ARCHITECTURE) -and $devObj) {
        $script:ARCHITECTURE = $devObj.type
    }

    $script:ERASE_URL = ""
    if ($devObj -and $devObj.erase) {
        $script:ERASE_URL = "https://flasher.meshcore.io/firmware/$($devObj.erase)"
    }

    # Step 3: Role
    if ([string]::IsNullOrWhiteSpace($script:ROLE)) {
		$script:TITLE = ""
		$script:SUBTITLE = ""
        $roles  = @()
        $titles = @()
		$subtitles = @()
        $labels = @()

        foreach ($fw in @($devObj.firmware)) {
            if (-not $fw.role) { continue }
            $role  = [string]$fw.role
            $title = [string]$fw.title
            if ([string]::IsNullOrWhiteSpace($title) -or $title -eq "null") {
                switch ($role) {
                    "companionBle" { $title = "Companion radio" }
                    "companionUsb" { $title = "Companion radio" }
                    "repeater"     { $title = "Repeater" }
                    "roomServer"   { $title = "Room Server" }
                    default        { $title = $role }
                }
            }
            $roles  += $role
            $titles += $title
			$subtitles += [string]$fw.subTitle
        }

		# Preserve provider variants that share a role and title but have distinct subtitles.
        $pairs = @()
        for ($i = 0; $i -lt $roles.Count; $i++) {
			$pairs += [pscustomobject]@{ Role=$roles[$i]; Title=$titles[$i]; Subtitle=$subtitles[$i] }
        }
		$pairs = $pairs | Sort-Object Role, Title, Subtitle -Unique

        $roles  = @($pairs | ForEach-Object { $_.Role })
        $titles = @($pairs | ForEach-Object { $_.Title })
		$subtitles = @($pairs | ForEach-Object { $_.Subtitle })

        if ($roles.Count -eq 0) { throw "ERROR: no firmware roles found for device $($script:DEVICE)" }

        for ($i = 0; $i -lt $roles.Count; $i++) {
            $suffix = ""
            switch ($roles[$i]) {
                "companionBle" { $suffix = " (BLE) Phone" }
                "companionUsb" { $suffix = " (USB) Computer" }
            }
			$label = $titles[$i] + $suffix
			if (-not [string]::IsNullOrWhiteSpace($subtitles[$i])) {
				$label += " - $($subtitles[$i])"
			}
			$labels += $label
        }

        if ($roles.Count -eq 1) {
            $script:ROLE  = $roles[0]
            $script:TITLE = $titles[0]
			$script:SUBTITLE = $subtitles[0]
            Write-Host "Auto-selected role: $($script:ROLE) ($($labels[0]))"
        } else {
            $sel = Prompt-Menu -Title "[2] Select role for $($script:DEVICE):" -Options $labels -Prompt "Choice"
            $idx = $sel.Index - 1
            $script:ROLE  = $roles[$idx]
            $script:TITLE = $titles[$idx]
			$script:SUBTITLE = $subtitles[$idx]
            Write-Host "Selected role: $($script:ROLE) ($($labels[$idx]))"
        }

        switch ($script:ROLE) {
            "companionBle" { $script:TRANSPORT = "ble" }
            "companionUsb" { $script:TRANSPORT = "usb" }
            default        { $script:TRANSPORT = "" }
        }
    }

    # Step 4: Version
    if ([string]::IsNullOrWhiteSpace($script:VERSION)) {
        # Try version keys from config
        $fwMatch = @($devObj.firmware | Where-Object { $_.role -eq $script:ROLE })
        $verKeys = @()
        foreach ($fw in $fwMatch) {
            if ($script:TITLE -and $fw.title -and $fw.title -ne $script:TITLE) { continue }
			if ([string]$fw.subTitle -ne [string]$script:SUBTITLE) { continue }
            if ($fw.version) {
                $verKeys += $fw.version.PSObject.Properties.Name
            }
        }
        $verKeys = $verKeys | Where-Object { $_ } | Sort-Object -Unique -Descending

        if (-not $verKeys -or $verKeys.Count -eq 0) {
            Choose-VersionFromReleases -Device $script:DEVICE -Role $script:ROLE -Architecture $script:ARCHITECTURE -EraseUrl $script:ERASE_URL -Title $script:TITLE
			return
        }

        if ($verKeys.Count -eq 1) {
            $script:VERSION = $verKeys[0]
            Write-Host "Auto-selected version: $($script:VERSION)"
        } else {
            $show = Filter-LastTwoBranches -In $verKeys
            $sel = Prompt-Menu -Title "[3] Select version:" -Options $show -Prompt "Choice"
            $script:VERSION = $show[$sel.Index - 1]
        }
    }

    # Step 5: Type
    if ([string]::IsNullOrWhiteSpace($script:TYPE)) {
        $types = @()
        foreach ($fw in @($devObj.firmware | Where-Object { $_.role -eq $script:ROLE })) {
            if ($script:TITLE -and $fw.title -and $fw.title -ne $script:TITLE) { continue }
			if ([string]$fw.subTitle -ne [string]$script:SUBTITLE) { continue }
            $v = $fw.version.$($script:VERSION)
            if ($v -and $v.files) {
                $types += @($v.files | ForEach-Object { $_.type })
            }
        }
        $types = $types | Where-Object { $_ } | Sort-Object -Unique

        if ($types.Count -eq 0) { throw "ERROR: no file types found for $($script:DEVICE) / $($script:ROLE) / $($script:VERSION)" }

        if ($types.Count -eq 1) {
            $script:TYPE = $types[0]
            Write-Host "Auto-selected type: $($script:TYPE)"
        } elseif ($types.Count -eq 2 -and ($types -contains "flash") -and ($types -contains "download")) {
            $script:TYPE = "flash"
            Write-Host "Auto-selected type: flash"
        } else {
            $sel = Prompt-Menu -Title "[4] Select type:" -Options $types -Prompt "Choice"
            $script:TYPE = $types[$sel.Index - 1]
        }
    }

    # Step 6: Filename
    if ([string]::IsNullOrWhiteSpace($script:CHOSEN_FILE)) {
        $chosenName = ""
        foreach ($fw in @($devObj.firmware | Where-Object { $_.role -eq $script:ROLE })) {
            if ($script:TITLE -and $fw.title -and $fw.title -ne $script:TITLE) { continue }
			if ([string]$fw.subTitle -ne [string]$script:SUBTITLE) { continue }
            $v = $fw.version.$($script:VERSION)
            if ($v -and $v.files) {
                $m = $v.files | Where-Object { $_.type -eq $script:TYPE } | Select-Object -First 1
                if ($m) {
                    $chosenName = if (-not [string]::IsNullOrWhiteSpace([string]$m.url)) { [string]$m.url } else { [string]$m.name }
                    break
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($chosenName)) { throw "ERROR: could not select a firmware filename" }

        $script:CHOSEN_FILE = $chosenName
		if ($chosenName -match '^\s*https?://' -or $chosenName.StartsWith('/') -or $chosenName.StartsWith('firmware/')) {
			Save-TextFile $SELECTED_URL_FILE $chosenName
		} else {
			Save-TextFile $SELECTED_URL_FILE ("firmware/$chosenName")
		}
    } else {
        Save-TextFile $SELECTED_URL_FILE $script:CHOSEN_FILE
    }

    # Persist selection files
    Save-TextFile $SELECTED_DEVICE_FILE  $script:DEVICE
    Save-TextFile $ARCHITECTURE_FILE     $script:ARCHITECTURE
    Save-TextFile $ERASE_URL_FILE        $script:ERASE_URL
    Save-TextFile $SELECTED_ROLE_FILE    $script:ROLE
	Save-TextFile $SELECTED_TITLE_FILE   $script:TITLE
	Save-TextFile $SELECTED_SUBTITLE_FILE $script:SUBTITLE
    Save-TextFile $SELECTED_VERSION_FILE $script:VERSION
    Save-TextFile $SELECTED_TYPE_FILE    $script:TYPE
}


function Get-EspRuntimeStorageLayout {
	param([Parameter(Mandatory)][string]$ComPort)
	$serialPort = [System.IO.Ports.SerialPort]::new($ComPort, 115200,
		[System.IO.Ports.Parity]::None, 8, [System.IO.Ports.StopBits]::One)
	$serialPort.DtrEnable = $false
	$serialPort.RtsEnable = $false
	$serialPort.ReadTimeout = 200
	$serialPort.WriteTimeout = 1000
	try {
		$serialPort.Open()
		Start-Sleep -Milliseconds 250
		$serialPort.DiscardInBuffer()
		$serialPort.Write("get storage.layout`r")
		$reply = ''
		$deadline = [DateTime]::UtcNow.AddSeconds(3)
		while ([DateTime]::UtcNow -lt $deadline) {
			$reply += $serialPort.ReadExisting()
			$match = [regex]::Match($reply, 'int:esp32=[0-9]+K[^\r\n]*;[^\r\n]*')
			if ($match.Success) { return $match.Value.Trim() }
			Start-Sleep -Milliseconds 100
		}
		return ''
	}
	finally {
		if ($serialPort.IsOpen) { $serialPort.Close() }
		$serialPort.Dispose()
	}
}

function New-Esp32ApplicationVerificationTimer {
	# A monotonic clock keeps a system-time correction from shortening or
	# extending the first-boot wait, and lets hardware-free tests advance time.
	return [System.Diagnostics.Stopwatch]::StartNew()
}

function Complete-Esp32FlashSession {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity,
		[switch]$SkipApplicationVerification,
		[switch]$PartitionBridgeBoot,
		[ValidateRange(1, 600)][int]$ApplicationVerificationTimeoutSec = 120
	)

	$lastPort = $ComPort
	$sessionProperty = $UsbIdentity.PSObject.Properties['Esp32RomSessionActive']
	if ($null -ne $sessionProperty -and $sessionProperty.Value -eq $true) {
		# A missing CLI reply or fixed USB/JTAG descriptor is not ROM evidence.
		# Only an uninterrupted, explicitly retained ROM session may be queried.
		try {
			$lastPort = Resolve-EspUsbComPort -PreferredComPort $lastPort `
				-UsbIdentity $UsbIdentity -Purpose 'ESP32 verified ROM session finish'
			$actualIdentity = Get-UsbComPortIdentity -ComPort $lastPort
			if ($null -eq $actualIdentity -or
				-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $actualIdentity) -or
				[string]$UsbIdentity.Esp32RomSessionStamp -ne
					(Get-Esp32RomSessionStamp -ComPort $lastPort -UsbIdentity $actualIdentity)) {
				throw 'The selected ESP32 ROM session changed; refusing bootloader commands. Application boot is unverified.'
			}
			if ([string]$UsbIdentity.Esp32ChipMac -notmatch '^[0-9A-Fa-f]{12}$') {
				throw 'No previously verified ESP32 chip MAC is bound; refusing the final reset. Application boot is unverified.'
			}
			$esptool = get_esptool_cmd
			$lastPort = Assert-Esp32RomChipIdentity -ComPort $lastPort `
				-UsbIdentity $UsbIdentity -EspToolCommand $esptool -Purpose 'ESP32 final reset'
			$mode = Get-EspUsbBootloaderStrategy -UsbIdentity $actualIdentity
			if ($UsbIdentity.Esp32ChipType -eq 'ESP32-S3' -and $mode -in @('tinyusb', 'usb-jtag')) {
				Assert-Esp32FinishCapability -UsbIdentity $UsbIdentity
				Write-Host "Clearing the verified ESP32-S3 download flag and requesting a watchdog reset on $lastPort."
				$resetCommand = "$esptool --baud 115200 --port $lastPort --before $script:ESPTOOL_NO_RESET --after $script:ESPTOOL_WATCHDOG_RESET $script:ESPTOOL_WRITE_MEM 0x6000812c 0x0 0x1"
			} elseif ($mode -eq 'uart') {
				Write-Host "Requesting a hardware reset of the verified ESP32 UART session on $lastPort."
				$resetCommand = "$esptool --baud 115200 --port $lastPort --before $script:ESPTOOL_DEFAULT_RESET --after $script:ESPTOOL_HARD_RESET run"
			} else {
				throw 'No qualified final reset is available for this retained ESP32 ROM session. Application boot is unverified.'
			}
			# Invalidate before issuing any reset: even an error can mean that it
			# was accepted. Never retry SLIP against the possible application.
			$UsbIdentity.Esp32RomSessionActive = $false
			$resetExitCode = run_cmd $resetCommand -Stream
			if ($resetExitCode -ne 0) {
				throw "ESP32 final reset failed on $lastPort (exit $resetExitCode). Application boot is unverified; no bootloader retry was sent."
			}
		} catch {
			throw "ESP32 final reset was not confirmed. Application boot is unverified; no bootloader retry was sent. $($_.Exception.Message)"
		} finally {
			$UsbIdentity.Esp32RomSessionActive = $false
		}
	}

	if ($PartitionBridgeBoot) {
		if (-not $SkipApplicationVerification) { throw 'Partition bridge boot must use its separate verified handoff check.' }
		# The reviewed bridge disables native USB during partition writes.
		# Disappearance is expected, not completion; the caller will verify
		# the physical table AND the NVS restoration record before proceeding.
		Write-Host 'Partition bridge reset requested. Keep power connected while it migrates and restores settings.'
		return $lastPort
	}
	if ($SkipApplicationVerification) {
		$lastPort = Resolve-EspUsbComPort -PreferredComPort $lastPort `
			-UsbIdentity $UsbIdentity -TimeoutMs 12000 -Purpose 'ESP32 USB identity after reset request'
		$actualIdentity = Get-UsbComPortIdentity -ComPort $lastPort
		if ($null -eq $actualIdentity -or
			-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $actualIdentity)) {
			throw 'The selected ESP32 USB identity changed after the reset request. Application boot is unverified.'
		}
		Write-Host "Matched the selected ESP32 USB identity on $lastPort. Application boot is unverified until its CLI answers."
		return $lastPort
	}

	# First boot after an erase can initialize storage and generate/persist
	# identity before serving the CLI. A fixed retry count can expire while
	# a healthy application is still starting. Wait without resetting it.
	$verificationTimer = New-Esp32ApplicationVerificationTimer
	$verificationTimeoutMs = [long]$ApplicationVerificationTimeoutSec * 1000
	$nextWaitingNoticeMs = 10000
	while ($verificationTimer.ElapsedMilliseconds -lt $verificationTimeoutMs) {
		try {
			$lastPort = Resolve-EspUsbComPort -PreferredComPort $lastPort `
				-UsbIdentity $UsbIdentity -TimeoutMs 2000 `
				-Purpose 'ESP32 application reboot verification'
			$actualIdentity = Get-UsbComPortIdentity -ComPort $lastPort
			if ($null -eq $actualIdentity -or
				-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $actualIdentity)) {
				throw 'The selected ESP32 USB identity changed during application verification.'
			}
			$layout = Get-EspRuntimeStorageLayout -ComPort $lastPort
			if ($layout) {
				# A longer wait must not let a re-enumeration or COM-port swap
				# turn another device's response into success for this radio.
				$replyIdentity = Get-UsbComPortIdentity -ComPort $lastPort
				if ($null -eq $replyIdentity -or
					-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $replyIdentity)) {
					throw 'The selected ESP32 USB identity changed while reading its application reply.'
				}
				Write-Host "ESP32 application returned on $lastPort`: $layout"
				return $lastPort
			}
		}
		catch {
			# Native USB can disappear briefly between ROM and application modes.
		}

		$elapsedMs = $verificationTimer.ElapsedMilliseconds
		if ($elapsedMs -ge $verificationTimeoutMs) { break }
		if ($elapsedMs -ge $nextWaitingNoticeMs) {
			Write-Host ("Waiting for the selected ESP32 application ({0}/{1} seconds). First boot can take longer; no reset or reflash will be sent." -f
				[int]($elapsedMs / 1000), $ApplicationVerificationTimeoutSec)
			$nextWaitingNoticeMs = $elapsedMs + 15000
		}
		Start-Sleep -Milliseconds ([int][Math]::Min(500, $verificationTimeoutMs - $elapsedMs))
	}
	throw "ESP32 firmware was written, but its application did not answer on the selected USB device within $ApplicationVerificationTimeoutSec seconds after reset. Application boot is unverified; no bootloader retry was sent. Check its boot log before reporting this flash as successful."
}

function Get-PartitionExpansionToolIdentity {
	param([Parameter(Mandatory=$true)][string]$Path)
	$info = Get-Item -LiteralPath $Path -ErrorAction Stop
	if ($info.PSIsContainer -or $info.Length -le 0 -or $info.Length -gt (2 * $MESHCORE_PARTITION_TOOL_MAX_BYTES)) {
		throw 'The partition-expansion helper has an invalid file size.'
	}
	# A byte-preserving single-byte encoding lets CRLF normalize without changing
	# non-ASCII bytes. No Python code is run to validate another Python program.
	$encoding = [Text.Encoding]::GetEncoding(28591)
	[byte[]]$bytes = $encoding.GetBytes($encoding.GetString([IO.File]::ReadAllBytes($info.FullName)).Replace("`r`n", "`n"))
	if ($bytes.Length -le 0 -or $bytes.Length -gt $MESHCORE_PARTITION_TOOL_MAX_BYTES) {
		throw 'The partition-expansion helper exceeds its supported normalized size.'
	}
	$algorithm = [Security.Cryptography.SHA256]::Create()
	try { $hash = [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
	finally { $algorithm.Dispose() }
	return [pscustomobject]@{ Sha256 = $hash; Bytes = $bytes.Length }
}

function Read-PartitionExpansionToolManifest {
	param([Parameter(Mandatory=$true)][string]$Path)
	$info = Get-Item -LiteralPath $Path -ErrorAction Stop
	if ($info.PSIsContainer -or $info.Length -le 0 -or $info.Length -gt 4096) {
		throw 'The bundled partition-expansion manifest has an invalid size.'
	}
	try {
		$encoding = New-Object Text.UTF8Encoding($false, $true)
		$text = $encoding.GetString([IO.File]::ReadAllBytes($info.FullName))
		# This deliberately small flat schema needs no escaped keys/strings or
		# nested JSON. Reject duplicates before ConvertFrom-Json can discard them.
		$pair = '"[A-Za-z_][A-Za-z_0-9]*"\s*:\s*(?:"[^"\\\x00-\x1f]*"|[0-9]+|true|false|null)'
		if ($text -notmatch ('\A\s*\{\s*' + $pair + '(?:\s*,\s*' + $pair + ')*\s*\}\s*\z')) { throw 'invalid JSON shape' }
		$keys = @([regex]::Matches($text, '"([A-Za-z_][A-Za-z_0-9]*)"\s*:') | ForEach-Object { $_.Groups[1].Value })
		$expected = @('schema', 'helper', 'api_version', 'plan_format', 'sha256', 'bytes')
		if ($keys.Count -ne $expected.Count -or @($keys | Sort-Object -Unique).Count -ne $expected.Count -or
			@($keys | Where-Object { $expected -cnotcontains $_ }).Count) { throw 'unexpected or duplicate fields' }
		$manifest = $text | ConvertFrom-Json -ErrorAction Stop
		if ($manifest.schema -isnot [string] -or $manifest.schema -cne 'org.meshfirmware.partition-helper/v1' -or
			$manifest.helper -isnot [string] -or $manifest.helper -cne 'meshcore_partition_expansion.py' -or
			$manifest.sha256 -isnot [string] -or $manifest.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
			($manifest.bytes -isnot [int] -and $manifest.bytes -isnot [long]) -or
			$manifest.bytes -le 0 -or $manifest.bytes -gt $MESHCORE_PARTITION_TOOL_MAX_BYTES) { throw 'invalid schema, helper, size or SHA-256' }
		if (($manifest.api_version -isnot [int] -and $manifest.api_version -isnot [long]) -or
			$manifest.api_version -ne $MESHCORE_PARTITION_TOOL_API_VERSION -or
			$manifest.plan_format -isnot [string] -or $manifest.plan_format -cne $MESHCORE_PARTITION_TOOL_PLAN_FORMAT) {
			throw 'unsupported API or plan format; update the flasher and helper together'
		}
		return $manifest
	} catch { throw "The bundled partition-expansion manifest is invalid or incompatible: $($_.Exception.Message)" }
}

function Test-PartitionExpansionTool {
	param([string]$Path, [string]$Sha256 = $MESHCORE_PARTITION_TOOL_SHA256, [long]$Bytes = 0)
	if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
	try { $identity = Get-PartitionExpansionToolIdentity -Path $Path }
	catch { return $false }
	return $identity.Sha256 -ceq $Sha256 -and ($Bytes -eq 0 -or $identity.Bytes -eq $Bytes)
}

function Resolve-PartitionExpansionTool {
	Wait-FirmwareToolUpdates
	$bundled = Join-Path $ScriptPath 'tools\meshcore_partition_expansion.py'
	$manifestPath = Join-Path (Split-Path $bundled -Parent) $MESHCORE_PARTITION_TOOL_MANIFEST
	$cache = Join-Path $ScriptPath '.tmp\meshcore_partition_expansion.py'
	if (Test-Path -LiteralPath $manifestPath) {
		$manifest = Read-PartitionExpansionToolManifest -Path $manifestPath
		if (-not (Test-Path -LiteralPath $bundled -PathType Leaf)) {
			throw 'The bundled partition-expansion helper is missing beside its manifest; update the complete checkout.'
		}
		if (-not (Test-PartitionExpansionTool -Path $bundled -Sha256 $manifest.sha256 -Bytes $manifest.bytes)) {
			throw 'The bundled partition-expansion helper does not match its manifest; update both together.'
		}
		return $bundled
	}
	# Standalone and pre-manifest scripts use only this immutable known fallback.
	# A newer trusted checkout instead carries its own API-compatible manifest.
	if (Test-Path -LiteralPath $bundled) {
		if (Test-PartitionExpansionTool -Path $bundled) { return $bundled }
		throw 'The bundled partition-expansion helper has no matching manifest; update the complete checkout.'
	}
	if (Test-PartitionExpansionTool -Path $cache) { return $cache }
	New-Item -ItemType Directory -Path (Split-Path $cache -Parent) -Force | Out-Null
	$partial = "$cache.$PID.$([guid]::NewGuid().ToString('N')).partial"
	try {
		Invoke-WebRequest -Uri $MESHCORE_PARTITION_TOOL_URL -OutFile $partial -UseBasicParsing -TimeoutSec 30
		if (-not (Test-PartitionExpansionTool -Path $partial)) {
			throw 'The downloaded partition-expansion helper failed its checksum check.'
		}
		Move-Item -LiteralPath $partial -Destination $cache -Force
		return $cache
	}
	finally { if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force } }
}

function Invoke-PartitionExpansionTool {
	param([string[]]$Arguments)
	$tool = Resolve-PartitionExpansionTool
	$previousPreference = $ErrorActionPreference
	try {
		$ErrorActionPreference = 'Continue'
		$output = (& $pythonCommand $tool @Arguments 2>&1 | Out-String)
		$exitCode = $LASTEXITCODE
	}
	finally { $ErrorActionPreference = $previousPreference }
	try { $result = $output | ConvertFrom-Json -ErrorAction Stop }
	catch { throw 'The partition-expansion helper did not return a valid result. No unchecked firmware write is permitted.' }
	if ($exitCode -ne 0 -or -not $result.ok) { throw "Partition expansion stopped: $($result.error)" }
	return $result
}

function Read-EspPartitionSnapshot {
	param([string]$ComPort, [psobject]$UsbIdentity, [string]$EspToolCommand,
		[string]$Offset, [int]$Length, [string]$Path)
	$port = Assert-Esp32RomChipIdentity -ComPort $ComPort -UsbIdentity $UsbIdentity `
		-EspToolCommand $EspToolCommand -Purpose 'ESP32 partition migration read-only proof'
	$before = Get-Esp32RomBeforeMode -UsbIdentity $UsbIdentity
	$null = run_cmd "$EspToolCommand --baud 115200 --port $port --before $before --after $script:ESPTOOL_NO_RESET $script:ESPTOOL_READ_FLASH $Offset $Length `"$Path`""
	if (-not (Test-Path -LiteralPath $Path) -or (Get-Item -LiteralPath $Path).Length -ne $Length) {
		throw "ESP32 read at $Offset did not return exactly $Length bytes; refusing the update."
	}
}

function Get-EspOtadataSnapshot {
	param([string]$PartitionTable, [string]$ComPort, [psobject]$UsbIdentity,
		[string]$EspToolCommand, [string]$Path)
	$bytes = [System.IO.File]::ReadAllBytes($PartitionTable)
	if ($bytes.Length -ne 4096) { throw 'A complete physical partition table is required.' }
	$otaEntries = @()
	for ($offset = 0; $offset -lt $bytes.Length; $offset += 32) {
		if ($bytes[$offset] -eq 0xff -and $bytes[$offset + 1] -eq 0xff) { break }
		if ($bytes[$offset] -ne 0xaa -or $bytes[$offset + 1] -ne 0x50) { continue }
		if ($bytes[$offset + 2] -eq 1 -and $bytes[$offset + 3] -eq 0) {
			$otaEntries += [pscustomobject]@{
				Offset = [BitConverter]::ToUInt32($bytes, $offset + 4)
				Size = [BitConverter]::ToUInt32($bytes, $offset + 8)
			}
		}
	}
	if (-not $otaEntries.Count) { return $null }
	if ($otaEntries.Count -ne 1 -or $otaEntries[0].Size -lt 8192) { throw 'The OTA metadata geometry is ambiguous or incomplete.' }
	Read-EspPartitionSnapshot -ComPort $ComPort -UsbIdentity $UsbIdentity -EspToolCommand $EspToolCommand `
		-Offset ('0x{0:x}' -f $otaEntries[0].Offset) -Length 8192 -Path $Path
	return $Path
}

function Get-EspNvsSnapshot {
	param([string]$PartitionTable, [string]$ComPort, [psobject]$UsbIdentity,
		[string]$EspToolCommand, [string]$Path)
	$bytes = [System.IO.File]::ReadAllBytes($PartitionTable)
	if ($bytes.Length -ne 4096) { throw 'A complete physical partition table is required.' }
	$entries = @()
	for ($offset = 0; $offset -lt $bytes.Length; $offset += 32) {
		if ($bytes[$offset] -eq 0xff -and $bytes[$offset + 1] -eq 0xff) { break }
		if ($bytes[$offset] -ne 0xaa -or $bytes[$offset + 1] -ne 0x50) { continue }
		if ($bytes[$offset + 2] -eq 1 -and $bytes[$offset + 3] -eq 2) {
			$entries += [pscustomobject]@{
				Offset = [BitConverter]::ToUInt32($bytes, $offset + 4)
				Size = [BitConverter]::ToUInt32($bytes, $offset + 8)
			}
		}
	}
	if (-not $entries.Count) { return $null }
	if ($entries.Count -ne 1 -or $entries[0].Offset -lt 4096 -or $entries[0].Offset % 4096 -ne 0 -or
		$entries[0].Size -lt 4096 -or $entries[0].Size -gt 1048576 -or $entries[0].Size % 4096 -ne 0) {
		throw 'The primary NVS geometry is ambiguous or invalid.'
	}
	Read-EspPartitionSnapshot -ComPort $ComPort -UsbIdentity $UsbIdentity -EspToolCommand $EspToolCommand `
		-Offset ('0x{0:x}' -f $entries[0].Offset) -Length ([int]$entries[0].Size) -Path $Path
	return $Path
}

function Wait-EspPartitionBridgeRom {
	param([string]$ComPort, [psobject]$UsbIdentity, [string]$EspToolCommand,
		[int]$TimeoutSeconds = 180)
	# Never reset a bridge merely because a timer elapsed or a USB descriptor
	# is present. It returns itself to ROM after restoring data (or refusing a
	# migration). Only a no-reset ROM reply on this physical device is evidence.
	$UsbIdentity.Esp32RomSessionActive = $false
	$deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
	$lastNotice = [DateTime]::MinValue
	do {
		if (([DateTime]::UtcNow - $lastNotice).TotalSeconds -ge 30) {
			Write-Host 'Waiting for the USB migration bridge to return itself to download mode; keep power connected. No BOOT-button press is needed.'
			$lastNotice = [DateTime]::UtcNow
		}
		$candidate = $null
		try { $candidate = Resolve-EspUsbComPort -PreferredComPort $ComPort -UsbIdentity $UsbIdentity -TimeoutMs 0 -Purpose 'Automatic USB migration return' }
		catch { }
		if ($candidate) {
			$actual = Get-UsbComPortIdentity -ComPort $candidate
			if ($null -eq $actual -or -not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $actual)) {
				throw 'The physical USB device changed during migration; refusing the final firmware.'
			}
			$mode = Get-EspUsbBootloaderStrategy -UsbIdentity $actual
			if ($mode -in @('usb-jtag', 'uart')) {
				$mac = $null
				try { $mac = Get-EspRomMac -ComPort $candidate -EspToolCommand $EspToolCommand -Before $script:ESPTOOL_NO_RESET -UsbIdentity $UsbIdentity }
				catch { }
				if ($mac) {
					Set-Esp32VerifiedChipMac -Mac $mac -ComPort $candidate -UsbIdentity $UsbIdentity
					# Also verify that the endpoint did not change during the query.
					return (Assert-Esp32RomChipIdentity -ComPort $candidate -UsbIdentity $UsbIdentity -EspToolCommand $EspToolCommand -Purpose 'USB migration ROM return verification')
				}
			}
		}
		Start-Sleep -Seconds 2
	} while ([DateTime]::UtcNow -lt $deadline)
	throw 'The USB migration bridge did not return a verified ROM response in time. The final firmware was not written; retain its recovery record and keep power connected.'
}

function Invoke-EspPartitionExpansion {
	param([Parameter(Mandatory)][psobject]$Hardware)
	$identity = $Hardware.UsbIdentity
	$esptool = get_esptool_cmd
	$port = Enter-Esp32Bootloader -ComPort $Hardware.ComPort -UsbIdentity $identity -EspToolCommand $esptool
	$Hardware.ComPort = $port
	$originalMac = [string]$identity.Esp32ChipMac
	if ($originalMac -notmatch '^[0-9a-fA-F]{12}$') { throw 'Partition expansion requires the verified original chip MAC.' }
	$cacheDir = Join-Path $ScriptPath ('.tmp\partition-expansion\' + $originalMac.ToUpperInvariant())
	New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
	$temporaryPath = Join-Path ([System.IO.Path]::GetTempPath()) ('meshfirmware-partition-' + [guid]::NewGuid().ToString('N'))
	$tempDir = (New-Item -ItemType Directory -Path $temporaryPath -ErrorAction Stop).FullName
	try {
		$oldTable = Join-Path $tempDir 'before-partitions.bin'
		$flashIdFile = Join-Path $tempDir 'flash-id.txt'
		$otaFile = Join-Path $tempDir 'otadata.bin'
		Read-EspPartitionSnapshot -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool `
			-Offset '0x8000' -Length 4096 -Path $oldTable
		$port = Assert-Esp32RomChipIdentity -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool -Purpose 'ESP32 physical flash capacity'
		$before = Get-Esp32RomBeforeMode -UsbIdentity $identity
		$flashId = run_cmd "$esptool --baud 115200 --port $port --before $before --after $script:ESPTOOL_NO_RESET $script:ESPTOOL_FLASH_ID"
		[System.IO.File]::WriteAllText($flashIdFile, [string]$flashId)
		$ota = Get-EspOtadataSnapshot -PartitionTable $oldTable -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool -Path $otaFile
		$sourceNvs = Get-EspNvsSnapshot -PartitionTable $oldTable -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool -Path (Join-Path $tempDir 'source-nvs.bin')
		$arguments = @('plan', '--firmware', $Hardware.FirmwareFile, '--partition-table', $oldTable,
			'--flash-id-output', $flashIdFile, '--output-dir', $cacheDir, '--device-mac', $originalMac)
		if ($ota) { $arguments += @('--otadata', $ota) }
		if ($sourceNvs) { $arguments += @('--nvs', $sourceNvs) }
		if ($env:MESHFIRMWARE_PARTITION_PACKAGE) { $arguments += @('--package', $env:MESHFIRMWARE_PARTITION_PACKAGE) }
		$usbSet = if ($env:MESHFIRMWARE_USB_MIGRATION_SET) { $env:MESHFIRMWARE_USB_MIGRATION_SET } else { Join-Path $ScriptPath 'tools\meshcore-usb-partition-bridges.zip' }
		if ($env:MESHFIRMWARE_USB_MIGRATION_SET -or (Test-Path -LiteralPath $usbSet)) { $arguments += @('--usb-set', $usbSet) }
		$plan = Invoke-PartitionExpansionTool -Arguments $arguments
		if ([string]$plan.firmware_sha256 -notmatch '^[0-9a-f]{64}$') { throw 'No verified final-image checksum was returned.' }
		$Hardware | Add-Member -NotePropertyName EspUpdateFirmwareSha256 -NotePropertyValue $plan.firmware_sha256 -Force
		if (-not $plan.needed) {
			$offsets = @($plan.app_offsets | ForEach-Object { '0x{0:x}' -f [int64]$_ })
			if (-not $offsets.Count) { throw 'No verified app write offsets were returned.' }
			$Hardware | Add-Member -NotePropertyName EspUpdateOffsets -NotePropertyValue ([string[]]$offsets) -Force
			Write-Host 'The selected image fits the physical app partitions; no expansion firmware is needed.'
			return $false
		}
		if ($plan.usb_safe -ne $true -or
			(-not $plan.automatic_rom_return -and -not ($plan.chip -eq 0 -and $plan.uart_completion_status -eq $true))) {
			throw 'This is not a verified USB-safe automatic-return bridge; refusing an update that could require physical BOOT access.'
		}
		if (-not $plan.resume) {
			if ($plan.chip -eq 0) { $null = Invoke-PartitionExpansionTool -Arguments @('preflight-uart') }
			Write-Warning 'This update needs an intermediate partition-expansion firmware. It preserves supported identity/settings, not logs or every optional file. Keep power stable; interruption while replacing the table may require USB recovery.'
			$answer = Read-Host 'Run the verified partition expansion, then the selected firmware? [y/N]'
			if ($answer.Trim() -notmatch '^(?i:y|yes)$') { throw 'Partition expansion cancelled. The selected firmware was not written.' }
			if ((Get-FileHash -LiteralPath $plan.bridge_file -Algorithm SHA256).Hash.ToLowerInvariant() -ne $plan.bridge_sha256) {
				throw 'The partition bridge changed after verification; refusing to write it.'
			}
			if ((Get-FileHash -LiteralPath $Hardware.FirmwareFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $plan.firmware_sha256) {
				throw 'The selected firmware changed after verification.'
			}
			$null = Invoke-PartitionExpansionTool -Arguments @('begin', '--plan', $plan.plan_file)
			$port = Assert-Esp32RomChipIdentity -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool -Purpose 'Verified intermediate partition bridge write'
			$before = Get-Esp32RomBeforeMode -UsbIdentity $identity
			$after = Get-Esp32WriteAfterMode -UsbIdentity $identity
			$pairs = (@($plan.app_offsets) | ForEach-Object { ('0x{0:x} "{1}"' -f [int64]$_, $plan.bridge_file) }) -join ' '
			if (-not $pairs) { throw 'No verified intermediate app slots were returned.' }
			if ($after -ne $script:ESPTOOL_NO_RESET) { $identity.Esp32RomSessionActive = $false }
			$exitCode = run_cmd "$esptool --baud 115200 --port $port --before $before --after $after $script:ESPTOOL_WRITE_FLASH $pairs" -Stream
			if ($exitCode -ne 0) { throw 'The intermediate partition firmware write failed; the final firmware was not written.' }
			$null = Complete-Esp32FlashSession -ComPort $port -UsbIdentity $identity -SkipApplicationVerification -PartitionBridgeBoot
			if ($plan.chip -eq 0) {
				$port = Resolve-EspUsbComPort -PreferredComPort $port -UsbIdentity $identity -Purpose 'USB-UART migration completion'
				if ((Get-EspUsbBootloaderStrategy -UsbIdentity $identity) -ne 'uart') { throw 'Classic ESP32 migration requires its verified USB-UART transport.' }
				Write-Host 'Waiting for the USB-UART bridge to finish migration before requesting download mode; keep power connected.'
				$null = Invoke-PartitionExpansionTool -Arguments @('wait-uart', '--port', $port, '--device-mac', $originalMac)
				$port = Enter-Esp32Bootloader -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool
			}
			else { $port = Wait-EspPartitionBridgeRom -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool }
			if ([string]$identity.Esp32ChipMac -ne $originalMac) { throw 'The ESP32 chip changed during partition expansion.' }
		}
		$Hardware.ComPort = $port
		$newTable = Join-Path $tempDir 'after-partitions.bin'
		$nvsFile = Join-Path $tempDir 'nvs.bin'
		Read-EspPartitionSnapshot -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool -Offset '0x8000' -Length 4096 -Path $newTable
		Read-EspPartitionSnapshot -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool `
			-Offset ('0x{0:x}' -f [int64]$plan.nvs_offset) -Length ([int]$plan.nvs_size) -Path $nvsFile
		Read-EspPartitionSnapshot -ComPort $port -UsbIdentity $identity -EspToolCommand $esptool `
			-Offset ('0x{0:x}' -f [int64]$plan.ota_offset) -Length ([int]$plan.ota_size) -Path $otaFile
		$proof = Invoke-PartitionExpansionTool -Arguments @('verify', '--plan', $plan.plan_file,
			'--partition-table', $newTable, '--nvs', $nvsFile, '--otadata', $otaFile)
		$offsets = @($proof.app_offsets | ForEach-Object { '0x{0:x}' -f [int64]$_ })
		if (-not $offsets.Count) { throw 'Expansion proof returned no checked app offsets.' }
		$Hardware | Add-Member -NotePropertyName EspUpdateOffsets -NotePropertyValue ([string[]]$offsets) -Force
		Write-Host 'Expanded partitions and completed identity/settings restoration verified. Continuing with the selected firmware.'
		return $true
	}
	finally {
		# NVS can contain private staging data. Keep only public plan/artifact
		# hashes in the cache, and delete our exact temporary snapshots.
		foreach ($name in @('before-partitions.bin', 'after-partitions.bin', 'flash-id.txt', 'nvs.bin', 'source-nvs.bin', 'otadata.bin')) {
			$path = Join-Path $tempDir $name
			if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
		}
		Remove-Item -LiteralPath $tempDir -Force
	}
}

function flashESP32() {
    param(
        [Parameter(Mandatory)][pscustomobject]$hw      # must expose Architecture, SelectedFirmwareFile, selectedComPort/Drive
    )

	$strategy = Get-EspFlashStrategy -Path $hw.FirmwareFile

	if ($strategy.ClassifiedMode -eq 'data') {
		Write-Warning "Selected file looks like a data image, not a firmware image: $($strategy.Path)"
		Write-Warning "Classification: $($strategy.Classification)"
		return $false
	}

	if ($strategy.ClassifiedMode -eq 'unknown') {
		Write-Warning "Could not confidently classify ESP image layout for $($strategy.Path)"
		Write-Warning "Falling back to filename-based mode: $($strategy.SelectedMode)"
	}
	elseif ($strategy.ClassifiedMode -ne $strategy.FileNameMode) {
		Write-Warning "Filename suggests '$($strategy.FileNameMode)' but image layout looks like '$($strategy.ClassifiedMode)'. Using '$($strategy.SelectedMode)'."
	}

	if ($hw.Project -eq 'MeshCore') {
		$usbIdentity = Get-SelectedUsbIdentityForFlash -Hardware $hw
		# Keep one session object across the nested install/update functions.
		$hw | Add-Member -NotePropertyName UsbIdentity -NotePropertyValue $usbIdentity -Force
		$hw.ComPort = Resolve-EspUsbComPort -PreferredComPort $hw.ComPort `
			-UsbIdentity $usbIdentity -Purpose 'MeshCore USB backup'
		$storageLayout = Get-EspRuntimeStorageLayout -ComPort $hw.ComPort
		if ($storageLayout) {
			Write-Host "ESP32 running partition layout (read-only): $storageLayout"
		}
		if ($strategy.SelectedMode -eq 'update') {
			if (-not $storageLayout) {
				Write-Host 'Running storage layout unavailable; the physical table and OTA metadata must pass ROM checks before any app write.'
			}
			$appSlots = @([regex]::Matches([string]$storageLayout,
				'(?:app[0-9]+|ota_[0-9]+|factory)(\*)?@(0x[0-9a-fA-F]+)\+([0-9]+)K') |
				ForEach-Object { [pscustomobject]@{
					Active = $_.Groups[1].Success
					Offset = $_.Groups[2].Value
					Size = [int64]$_.Groups[3].Value * 1024
				} })
			if ($appSlots.Count) {
				$smallestApp = ($appSlots | Measure-Object -Property Size -Minimum).Minimum
				$appBytes = (Get-Item -LiteralPath $hw.FirmwareFile).Length
				Write-Host "ESP32 image: $appBytes bytes; smallest reported app slot: $smallestApp bytes."
				if ($appBytes -gt $smallestApp) {
					Write-Host 'The update needs more space. A verified matching partition-expansion bridge will be checked before offering any write.'
				}
			}
		}
		$action = if ($strategy.SelectedMode -eq 'install') { 'flash-wipe' } else { 'flash-update' }
		$null = Request-MeshCoreUsbBackupBeforeFlash -Hardware $hw -ComPort $hw.ComPort `
			-UsbIdentity $usbIdentity -Action $action
		if (-not (Confirm-MeshCoreFlash -Hardware $hw -Action $action)) { return $false }
		if ($strategy.SelectedMode -eq 'update') {
			# Always inspect the physical table, including an interrupted bridge
			# handoff. Runtime silence or newly enlarged slots cannot bypass its
			# saved-settings completion proof on a resumed update.
			$null = Invoke-EspPartitionExpansion -Hardware $hw
		}
	}

	$written = if ($strategy.SelectedMode -eq 'install') {
		installFlashViaEspTool $hw
	} else {
		updateFlashViaEspTool $hw
	}
	if (-not $written) { return $false }
	if ($hw.Project -eq 'MeshCore') {
		$hw.ComPort = Complete-Esp32FlashSession -ComPort $hw.ComPort -UsbIdentity $usbIdentity
	}
	return $true
}

function updateFlashViaEspTool {
	param(
        [Parameter(Mandatory)][pscustomobject]$hw 
    )
	
	$SelectedFirmwareFile = $hw.FirmwareFile
	$selectedComPort = $hw.ComPort
	$usbIdentity = Get-SelectedUsbIdentityForFlash -Hardware $hw
	$selectedComPort = Resolve-EspUsbComPort `
		-PreferredComPort $selectedComPort `
		-UsbIdentity $usbIdentity `
		-TimeoutMs 5000 `
		-Purpose "ESP32 firmware update"
	$fi = Get-Item $hw.FirmwareFile
	$baseName = $fi.Name
	if ($hw.PSObject.Properties['EspUpdateFirmwareSha256'] -and
		(Get-FileHash -LiteralPath $SelectedFirmwareFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hw.EspUpdateFirmwareSha256) {
		throw 'The selected firmware changed after the physical partition check; refusing the update.'
	}

	
	$destFolder = Split-Path $SelectedFirmwareFile -Parent
	Push-Location  $destFolder
	

	$ESPTOOL_CMD = get_esptool_cmd
	$WriteFlashCommand = $script:ESPTOOL_WRITE_FLASH
		
	
	Write-Host ""
	Write-Host ""
	Write-Host ""


	$selectedComPortPart2 = Enter-Esp32Bootloader -ComPort $selectedComPort `
		-UsbIdentity $usbIdentity -EspToolCommand $ESPTOOL_CMD
	$updateOffsets = if ($hw.PSObject.Properties['EspUpdateOffsets']) {
		@($hw.EspUpdateOffsets)
	} else { @('0x10000') }
	$writePairs = ($updateOffsets | ForEach-Object { "$_ `"$SelectedFirmwareFile`"" }) -join ' '
	$selectedComPortPart2 = Assert-Esp32RomChipIdentity -ComPort $selectedComPortPart2 `
		-UsbIdentity $usbIdentity -EspToolCommand $ESPTOOL_CMD -Purpose 'ESP32 application write'
	$beforeMode = Get-Esp32RomBeforeMode -UsbIdentity $usbIdentity
	$afterMode = Get-Esp32WriteAfterMode -UsbIdentity $usbIdentity
	if ($afterMode -ne $script:ESPTOOL_NO_RESET) {
		$usbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
	}
	Write-Host "Flashing $SelectedFirmwareFile to app slot(s): $($updateOffsets -join ', ')."
	$writeCommand = "$ESPTOOL_CMD --baud 115200 --port $selectedComPortPart2 --before $beforeMode --after $afterMode $WriteFlashCommand $writePairs"
	Write-Host $writeCommand
	Write-Host ""
	try {
		if ($hw.PSObject.Properties['EspUpdateFirmwareSha256'] -and
			(Get-FileHash -LiteralPath $SelectedFirmwareFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hw.EspUpdateFirmwareSha256) {
			throw 'The selected firmware changed before the verified app write.'
		}
		$writeExitCode = run_cmd $writeCommand -Stream
	} catch {
		$usbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
		Pop-Location
		throw
	}
	if ($writeExitCode -ne 0) {
		$usbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
		throw "ESP32 application firmware write failed on $selectedComPortPart2 with exit code $writeExitCode."
	}
	if ($afterMode -eq $script:ESPTOOL_NO_RESET) {
		$hw.ComPort = Complete-Esp32FlashSession -ComPort $selectedComPortPart2 `
			-UsbIdentity $usbIdentity -SkipApplicationVerification
	}

	
	Write-Host ""
	Pop-Location
	return $true
}

function Get-FirstExistingLocalFileName {
	param(
		[Parameter(Mandatory)][string]$Folder,
		[string[]]$Candidates
	)

	foreach ($candidate in $Candidates) {
		if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
		if (Test-Path (Join-Path $Folder $candidate)) {
			return $candidate
		}
	}

	return ""
}

function Resolve-EspUsbComPort {
	param(
		[string]$PreferredComPort = "",
		[AllowNull()][psobject]$UsbIdentity = $null,
		[int]$TimeoutMs = 5000,
		[string]$Purpose = "ESP32 flashing"
	)

	if ($null -eq $UsbIdentity) {
		throw "The physical USB identity for the selected ESP32 was not captured. Refusing to use an unbound COM port for $Purpose."
	}

	$timeoutSec = [int][Math]::Ceiling([Math]::Max(0, $TimeoutMs) / 1000.0)
	return (Resolve-LiveUsbComPort `
		-PreferredComPort $PreferredComPort `
		-Purpose $Purpose `
		-UsbIdentity $UsbIdentity `
		-IdentityTimeoutSec $timeoutSec)
}

function Get-EspUsbBootloaderStrategy {
	param([Parameter(Mandatory)][psobject]$UsbIdentity)

	# TinyUSB applications and the fixed-function USB/JTAG controller can both
	# report 303A:1001. Only their product descriptor distinguishes the reset
	# protocols; VID/PID is never a physical identity or a reset-mode verdict.
	$descriptionProperty = $UsbIdentity.PSObject.Properties['BusReportedDescription']
	$description = if ($null -ne $descriptionProperty) { [string]$descriptionProperty.Value } else { '' }
	$interfaceDescription = $UsbIdentity.PSObject.Properties['InterfaceReportedDescription']
	if ($null -ne $interfaceDescription) { $description += ' ' + [string]$interfaceDescription.Value }
	if ($description -match '(?i)TinyUSB') { return 'tinyusb' }
	if ($description -match '(?i)\b(?:Espressif\s+)?USB[ -]JTAG[/ -](?:serial|debug)|\bUSB\s+Serial[/ -]JTAG\b') {
		return 'usb-jtag'
	}
	if ($description -match '(?i)\bCP210[0-9x]*[a-z]*\b|\bCH(?:340|341|343|910[0-9]*)[a-z]*\b|\bFT(?:232|2232|4232|231)[a-z]*\b|\bFTDI\b') {
		return 'uart'
	}
	return 'unknown'
}

function Get-Esp32RomBeforeMode {
	param([Parameter(Mandatory)][psobject]$UsbIdentity)
	$mode = Get-EspUsbBootloaderStrategy -UsbIdentity $UsbIdentity
	if ($mode -eq 'uart') {
		# Reopening a UART bridge can change DTR/RTS and leave download mode.
		# Its qualified hardware reset must run in every new esptool process.
		return $script:ESPTOOL_DEFAULT_RESET
	}
	if ($mode -in @('tinyusb', 'usb-jtag')) { return $script:ESPTOOL_NO_RESET }
	throw 'The selected ESP32 USB protocol is unknown. Refusing a ROM query or flash without a qualified transport.'
}

function Get-Esp32RomSessionStamp {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity
	)
	# Bind the uninterrupted ROM endpoint, not just its reusable VID/PID label.
	return (ConvertTo-Json -Compress -InputObject @(
		$ComPort.ToUpperInvariant(), [string]$UsbIdentity.ParentInstanceId,
		[string]$UsbIdentity.LocationPath, [string]$UsbIdentity.SerialNumber,
		(Get-UsbIdentityInterfaceNumber -Identity $UsbIdentity)))
}

function Assert-Esp32FinishCapability {
	param([Parameter(Mandatory)][psobject]$UsbIdentity)
	if ($UsbIdentity.Esp32ChipType -eq 'ESP32-S3' -and
		$UsbIdentity.Esp32RomTransport -in @('tinyusb', 'usb-jtag') -and
		($script:ESPTOOL_WRITE_MEM -ne 'write-mem' -or
			$script:ESPTOOL_WATCHDOG_RESET -ne 'watchdog-reset')) {
		$version = if ($script:ESPTOOL_VERSION) { $script:ESPTOOL_VERSION.Trim() } else { 'unknown' }
		$python = if ($script:ESPTOOL_PYTHON_COMMAND) { $script:ESPTOOL_PYTHON_COMMAND } else { $pythonCommand }
		# Only probe the runtime on this failure path: normal flashing and startup
		# do not pay for another Python process, and legacy UART stays supported.
		$pythonVersion = 'unknown'
		$pythonTooOld = $false
		$previousErrorPreference = $ErrorActionPreference
		try {
			if (-not [string]::IsNullOrWhiteSpace([string]$python)) {
				$null = Get-Command $python -ErrorAction Stop
				$ErrorActionPreference = 'Continue'
				$PSNativeCommandUseErrorActionPreference = $false
				$global:LASTEXITCODE = -1
				$runtimeOutput = @(& $python --version 2>&1 | ForEach-Object {
					if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { [string]$_ }
				})
				if ($LASTEXITCODE -eq 0 -and ($runtimeOutput -join "`n") -match '(?im)^\s*Python\s+((\d+)\.(\d+)(?:\.[^\s]+)?)\s*$') {
					$pythonVersion = $matches[1]
					$pythonTooOld = [int]$matches[2] -lt 3 -or ([int]$matches[2] -eq 3 -and [int]$matches[3] -lt 10)
				}
			}
		}
		catch { } # A failed diagnostic must not hide the original capability failure.
		finally { $ErrorActionPreference = $previousErrorPreference }
		if ($pythonTooOld) {
			$guidance = "Python $pythonVersion is too old for esptool 5. Upgrade Python to 3.10 or newer from https://www.python.org/downloads/windows/. Make the newer Python active on PATH, close and reopen the command window, then restart firmware.cmd. Upgrading esptool alone cannot fix this interpreter."
		}
		else {
			$guidance = "Upgrade esptool in this interpreter with: `"$python`" -m pip install --upgrade `"esptool>=5`"."
			if ($pythonVersion -eq 'unknown') {
				$guidance = "Could not detect the selected Python version. esptool 5 requires Python 3.10 or newer; if yours is older, upgrade Python, make it active on PATH, reopen the command window, and restart firmware.cmd. Otherwise, $guidance"
			}
		}
		throw "Native USB ESP32-S3 flashing requires esptool 5 or newer for its safe watchdog reset. Selected version: $version. Python $pythonVersion ('$python'). $guidance No flash erase or write was performed."
	}
}

function Get-Esp32WriteAfterMode {
	param([Parameter(Mandatory)][psobject]$UsbIdentity)
	Assert-Esp32FinishCapability -UsbIdentity $UsbIdentity
	if ($UsbIdentity.Esp32RomSessionActive -eq $true -and
		$UsbIdentity.Esp32ChipType -eq 'ESP32-S3' -and
		$UsbIdentity.Esp32RomTransport -in @('tinyusb', 'usb-jtag')) {
		return $script:ESPTOOL_NO_RESET
	}
	return $script:ESPTOOL_HARD_RESET
}

function New-EspUsbTouchSerialPort {
	param([Parameter(Mandatory)][string]$ComPort)
	$serialPort = [System.IO.Ports.SerialPort]::new($ComPort, 1200,
		[System.IO.Ports.Parity]::None, 8, [System.IO.Ports.StopBits]::One)
	$serialPort.Handshake = [System.IO.Ports.Handshake]::None
	$serialPort.DtrEnable = $false
	$serialPort.RtsEnable = $false
	$serialPort.ReadTimeout = 300
	$serialPort.WriteTimeout = 300
	return $serialPort
}

function Invoke-EspTinyUsbTouch1200 {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity
	)

	# Do not reuse the nRF52 touch: it asserts both control lines. TinyUSB
	# handles SET_LINE_CODING(1200) in software, whereas USB/JTAG uses a
	# different hardware DTR/RTS sequence. A disconnect may make Open fail
	# after the reset was accepted; only a verified ROM reply proves success.
	$serialPort = New-EspUsbTouchSerialPort -ComPort $ComPort
	try {
		# Constructing a SerialPort does not open it. Validate the selected USB
		# identity at the last possible point before Open sends line coding.
		$null = Assert-UsbComPortIdentityFor1200Touch -ComPort $ComPort `
			-ExpectedIdentity $UsbIdentity -Stage 'ESP32 TinyUSB 1200-baud handoff'
		try {
			$serialPort.Open()
			Start-Sleep -Milliseconds 150
		}
		catch {
			Write-Warning 'TinyUSB handoff did not complete normally; checking the same device for a ROM response.'
		}
	}
	finally {
		# Losing the native port while closing is another expected consequence
		# of the handoff. The following ROM/MAC check remains authoritative.
		try { if ($serialPort.IsOpen) { $serialPort.Close() } } catch {}
		try { $serialPort.Dispose() } catch {}
	}
}

function Get-EspRomMac {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][string]$EspToolCommand,
		[Parameter(Mandatory)][string]$Before,
		[AllowNull()][psobject]$UsbIdentity = $null
	)
	# Captured stdout is returned only when the native process exits zero.
	# Never accept an early MAC line from an esptool command that later fails.
	$output = run_cmd "$EspToolCommand --baud 115200 --port $ComPort --before $Before --after $script:ESPTOOL_NO_RESET $script:ESPTOOL_READ_MAC"
	if ([string]$output -match '(?i)\b(?:A fatal error occurred|Fatal error):') {
		throw "ESP32 ROM MAC query reported a fatal error on $ComPort; refusing an unchecked flash."
	}
	$macs = @([regex]::Matches([string]$output, '(?im)^\s*MAC:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s*$') |
		ForEach-Object { $_.Groups[1].Value.Replace(':', '').ToUpperInvariant() } |
		Select-Object -Unique)
	if ($macs.Count -ne 1) {
		throw "ESP32 ROM did not report exactly one chip MAC on $ComPort; refusing an unchecked flash."
	}
	if ($null -ne $UsbIdentity) {
		$chipType = if ([string]$output -match '(?im)^\s*(?:Chip(?:\s+type)?\s*(?:is|:)|Connected to)\s+ESP32-S3\b') { 'ESP32-S3' } else { 'other' }
		$UsbIdentity | Add-Member -NotePropertyName Esp32ChipType -NotePropertyValue $chipType -Force
	}
	return [string]$macs[0]
}

function Set-Esp32VerifiedChipMac {
	param(
		[Parameter(Mandatory)][string]$Mac,
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity
	)
	$macProperty = $UsbIdentity.PSObject.Properties['Esp32ChipMac']
	$expectedMac = if ($null -ne $macProperty) { [string]$macProperty.Value } else { '' }
	if ([string]::IsNullOrWhiteSpace($expectedMac)) {
		# Native S3 CDC descriptors express the chip MAC with or without colons.
		# A UART bridge's own USB serial is not the ESP32 chip MAC.
		$mode = Get-EspUsbBootloaderStrategy -UsbIdentity $UsbIdentity
		$serialMac = ([string]$UsbIdentity.SerialNumber -replace '[:\-]', '').ToUpperInvariant()
		if ($mode -in @('tinyusb', 'usb-jtag') -and $serialMac -match '^[0-9A-F]{12}$') {
			$expectedMac = $serialMac
		}
	}
	if (-not [string]::IsNullOrWhiteSpace($expectedMac) -and $Mac -ne $expectedMac) {
		throw "ESP32 ROM chip MAC changed on $ComPort; refusing to flash a different radio."
	}
	$UsbIdentity | Add-Member -NotePropertyName Esp32ChipMac -NotePropertyValue $Mac -Force
}

function Assert-Esp32RomChipIdentity {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity,
		[Parameter(Mandatory)][string]$EspToolCommand,
		[string]$Purpose = 'ESP32 ROM identity verification'
	)
	$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
	$livePort = Resolve-EspUsbComPort -PreferredComPort $ComPort `
		-UsbIdentity $UsbIdentity -TimeoutMs 12000 -Purpose $Purpose
	$actualIdentity = Get-UsbComPortIdentity -ComPort $livePort
	if ($null -eq $actualIdentity -or
		-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $actualIdentity)) {
		throw "The selected ESP32 USB identity could not be verified on $livePort. Refusing $Purpose."
	}
	# The USB interface number may change between TinyUSB and ROM (S2 OTG
	# versus S3 JTAG). Keep the physical identity gate and require ROM/MAC;
	# do not require the application's interface number in the bootloader.
	$beforeMode = Get-Esp32RomBeforeMode -UsbIdentity $UsbIdentity
	$mac = Get-EspRomMac -ComPort $livePort -EspToolCommand $EspToolCommand `
		-Before $beforeMode -UsbIdentity $UsbIdentity
	Set-Esp32VerifiedChipMac -Mac $mac -ComPort $livePort -UsbIdentity $UsbIdentity
	$confirmedIdentity = Get-UsbComPortIdentity -ComPort $livePort
	if ($null -eq $confirmedIdentity -or
		-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $confirmedIdentity) -or
		(Get-Esp32RomSessionStamp -ComPort $livePort -UsbIdentity $actualIdentity) -ne
			(Get-Esp32RomSessionStamp -ComPort $livePort -UsbIdentity $confirmedIdentity)) {
		throw "The selected ESP32 USB endpoint changed after its MAC query. Refusing $Purpose."
	}
	$transport = Get-EspUsbBootloaderStrategy -UsbIdentity $confirmedIdentity
	if ($transport -eq 'unknown') {
		throw 'The selected ESP32 ROM USB transport is unknown. Refusing erase, write, or reset without a qualified transport.'
	}
	$UsbIdentity | Add-Member -NotePropertyName Esp32RomTransport -NotePropertyValue $transport -Force
	$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionStamp `
		-NotePropertyValue (Get-Esp32RomSessionStamp -ComPort $livePort -UsbIdentity $confirmedIdentity) -Force
	$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $true -Force
	return $livePort
}

function Enter-Esp32Bootloader {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity,
		[Parameter(Mandatory)][string]$EspToolCommand
	)
	# Explicit entry is the only way to start a new trusted ROM session.
	$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
	$livePort = Resolve-EspUsbComPort -PreferredComPort $ComPort `
		-UsbIdentity $UsbIdentity -TimeoutMs 5000 -Purpose 'ESP32 bootloader handoff'
	$actualIdentity = Assert-UsbComPortIdentityFor1200Touch -ComPort $livePort `
		-ExpectedIdentity $UsbIdentity -Stage 'ESP32 bootloader handoff'
	$mode = Get-EspUsbBootloaderStrategy -UsbIdentity $actualIdentity
	switch ($mode) {
		'tinyusb' {
			Write-Host "Entering the selected ESP32 TinyUSB bootloader at 1200 baud on $livePort."
			Invoke-EspTinyUsbTouch1200 -ComPort $livePort -UsbIdentity $actualIdentity
			Start-Sleep -Milliseconds 1500
		}
		'usb-jtag' {
			Write-Host "Entering the selected ESP32 USB/JTAG bootloader on $livePort."
			try {
				$resetMac = Get-EspRomMac -ComPort $livePort -EspToolCommand $EspToolCommand `
					-Before $script:ESPTOOL_USB_RESET
				Set-Esp32VerifiedChipMac -Mac $resetMac -ComPort $livePort -UsbIdentity $UsbIdentity
			}
			catch {
				if ($_.Exception.Message -notmatch '(?i)Native command failed|No serial data received|Failed to connect|device attached to the system is not|could not open port') { throw }
				# The reset may already have succeeded before the old COM number
				# disappeared. Re-resolve only the selected physical USB identity,
				# then require a no-reset ROM/MAC reply below before any write.
				Write-Warning 'USB/JTAG handoff lost its serial transport; checking the same device for a ROM response.'
			}
		}
		'uart' {
			Write-Host "Entering the selected ESP32 bootloader through its UART bridge on $livePort."
			$resetMac = Get-EspRomMac -ComPort $livePort -EspToolCommand $EspToolCommand `
				-Before $script:ESPTOOL_DEFAULT_RESET
			Set-Esp32VerifiedChipMac -Mac $resetMac -ComPort $livePort -UsbIdentity $UsbIdentity
		}
		default {
			# A raw SLIP probe also writes bytes to an application port. Do not
			# send it when the product/interface descriptors identify no mode.
			throw 'The selected ESP32 USB protocol is unknown. Refusing to reset or send bootloader commands to an unqualified application port.'
		}
	}
	$livePort = Assert-Esp32RomChipIdentity -ComPort $livePort -UsbIdentity $UsbIdentity `
		-EspToolCommand $EspToolCommand -Purpose 'ESP32 ROM verification after handoff'
	Assert-Esp32FinishCapability -UsbIdentity $UsbIdentity
	return $livePort
}

function Get-EspFileNameMode {
	param(
		[Parameter(Mandatory)][string]$Name
	)

	$lower = $Name.ToLowerInvariant()
	if ($lower -match '(?:\.factory|-merged|freshinstall(?:[-_.]|$)).*\.bin$' -or
		$lower -match '(?:^|[-_.])freshinstall(?:[-_.]|$)') {
		return 'install'
	}

	if ($lower -match '(?:^|[-_.])(upgrade|update)(?:[-_.]|$)' -and $lower.EndsWith('.bin')) {
		return 'update'
	}

	if ($lower.EndsWith('.bin')) {
		return 'update'
	}

	return 'unknown'
}

function Get-EspBinClassification {
	param(
		[Parameter(Mandatory)][string]$Path
	)

	if (-not (Test-Path $Path)) {
		throw "Cannot classify missing file: $Path"
	}

	$fs = [System.IO.File]::OpenRead($Path)
	try {
		function Read-HexAtOffset {
			param(
				[System.IO.FileStream]$Stream,
				[long]$Offset,
				[int]$Length
			)

			$buf = New-Object byte[] $Length
			$Stream.Seek($Offset, [System.IO.SeekOrigin]::Begin) | Out-Null
			$read = $Stream.Read($buf, 0, $Length)
			if ($read -le 0) { return "" }
			return (($buf[0..($read - 1)] | ForEach-Object { '{0:x2}' -f $_ }) -join '')
		}

		$b0 = Read-HexAtOffset -Stream $fs -Offset 0x0 -Length 1
		$b1000 = Read-HexAtOffset -Stream $fs -Offset 0x1000 -Length 1
		$b8000 = Read-HexAtOffset -Stream $fs -Offset 0x8000 -Length 2
		$b10000 = Read-HexAtOffset -Stream $fs -Offset 0x10000 -Length 1

		$result = "AMBIGUOUS"
		if ($b8000 -eq 'aa50' -and $b10000 -eq 'e9' -and ($b0 -eq 'e9' -or $b1000 -eq 'e9' -or $b1000 -eq 'cc' -or $b1000 -eq 'ff')) {
			$result = "LIKELY_MERGED"
		}
		elseif ($b0 -eq 'e9' -and $b8000 -ne 'aa50' -and $b10000 -eq 'e9') {
			$result = "MULTI_IMAGE_NO_PARTITION_TABLE"
		}
		elseif ($b0 -eq 'e9' -and $b8000 -ne 'aa50' -and $b10000 -ne 'e9') {
			$result = "LIKELY_SINGLE"
		}
		elseif ($b0 -eq '01' -and $b1000 -eq '02' -and $b8000 -eq 'ffff' -and $b10000 -eq 'ff') {
			$result = "DATA_IMAGE"
		}
		elseif ($b0 -ne 'e9' -and $b1000 -ne 'e9' -and $b8000 -ne 'aa50' -and $b10000 -ne 'e9') {
			$result = "NON_ESP_OR_UNKNOWN"
		}

		return [pscustomobject]@{
			Path           = $Path
			B0             = $b0
			B1000          = $b1000
			B8000          = $b8000
			B10000         = $b10000
			Classification = $result
		}
	}
	finally {
		$fs.Dispose()
	}
}

function Get-EspFlashStrategy {
	param(
		[Parameter(Mandatory)][string]$Path
	)

	$class = Get-EspBinClassification -Path $Path
	$baseName = Split-Path -Path $Path -Leaf
	$fileNameMode = Get-EspFileNameMode -Name $baseName

	$classifiedMode = switch ($class.Classification) {
		'LIKELY_MERGED' { 'install' }
		'MULTI_IMAGE_NO_PARTITION_TABLE' { 'update' }
		'LIKELY_SINGLE' { 'update' }
		'DATA_IMAGE' { 'data' }
		'NON_ESP_OR_UNKNOWN' { 'unknown' }
		default { 'unknown' }
	}

	$selectedMode = if ($classifiedMode -in @('install', 'update')) { $classifiedMode } else { $fileNameMode }

	return [pscustomobject]@{
		Path           = $Path
		FileNameMode   = $fileNameMode
		ClassifiedMode = $classifiedMode
		SelectedMode   = $selectedMode
		Classification = $class.Classification
		Markers        = $class
	}
}

function Install-SimpleMergedEspImage {
	param(
        [Parameter(Mandatory)][string]$ImagePath,
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity
    )

	$destFolder = Split-Path $ImagePath -Parent
	Push-Location $destFolder
	try {
		if (-not (Test-Path $ImagePath)) {
			throw "File does not exist: $ImagePath"
		}

		$ESPTOOL_CMD = get_esptool_cmd
		$EraseFlashCommand = $script:ESPTOOL_ERASE_FLASH
		$WriteFlashCommand = $script:ESPTOOL_WRITE_FLASH
		$ComPort = Resolve-EspUsbComPort `
			-PreferredComPort $ComPort `
			-UsbIdentity $UsbIdentity `
			-TimeoutMs 5000 `
			-Purpose "ESP32 full-install reset"

		Write-Host ""
		Write-Host ""
		Write-Host ""
		$selectedComPortPart2 = Enter-Esp32Bootloader -ComPort $ComPort `
			-UsbIdentity $UsbIdentity -EspToolCommand $ESPTOOL_CMD

		$selectedComPortPart2 = Assert-Esp32RomChipIdentity -ComPort $selectedComPortPart2 `
			-UsbIdentity $UsbIdentity -EspToolCommand $ESPTOOL_CMD -Purpose 'ESP32 flash erase'
		$beforeMode = Get-Esp32RomBeforeMode -UsbIdentity $UsbIdentity
		Write-Host "Erasing the flash."
		$eraseCommand = "$ESPTOOL_CMD --baud 115200 --port $selectedComPortPart2 --before $beforeMode --after $script:ESPTOOL_NO_RESET $EraseFlashCommand"
		Write-Host $eraseCommand
		$eraseExitCode = run_cmd $eraseCommand -Stream
		if ($eraseExitCode -ne 0) {
			throw "ESP32 flash erase failed on $selectedComPortPart2 with exit code $eraseExitCode. Firmware was not written."
		}
		$selectedComPortPart2 = Assert-Esp32RomChipIdentity -ComPort $selectedComPortPart2 `
			-UsbIdentity $UsbIdentity -EspToolCommand $ESPTOOL_CMD -Purpose 'ESP32 merged-image write after erase'
		$beforeMode = Get-Esp32RomBeforeMode -UsbIdentity $UsbIdentity
		$afterMode = Get-Esp32WriteAfterMode -UsbIdentity $UsbIdentity
		if ($afterMode -ne $script:ESPTOOL_NO_RESET) {
			$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
		}

		Write-Host ""
		Write-Host "Flashing $ImagePath at 0x00. Write merged firmware image."
		$writeCommand = "$ESPTOOL_CMD --baud 115200 --port $selectedComPortPart2 --before $beforeMode --after $afterMode $WriteFlashCommand 0x00 `"$ImagePath`""
		Write-Host $writeCommand
		Write-Host ""
		try { $writeExitCode = run_cmd $writeCommand -Stream } catch {
			$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
			throw
		}
		if ($writeExitCode -ne 0) {
			$UsbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
			throw "ESP32 merged-image write failed on $selectedComPortPart2 with exit code $writeExitCode."
		}
		if ($afterMode -eq $script:ESPTOOL_NO_RESET) {
			$null = Complete-Esp32FlashSession -ComPort $selectedComPortPart2 `
				-UsbIdentity $UsbIdentity -SkipApplicationVerification
		}

		Write-Host ""
		return $true
	}
	finally {
		Pop-Location
	}
}

function installFlashViaEspTool {
	param(
        [Parameter(Mandatory)][pscustomobject]$hw 
    )
	
	$SelectedFirmwareFile = $hw.FirmwareFile
	$selectedComPort = $hw.ComPort
	$usbIdentity = Get-SelectedUsbIdentityForFlash -Hardware $hw
	$selectedComPort = Resolve-EspUsbComPort `
		-PreferredComPort $selectedComPort `
		-UsbIdentity $usbIdentity `
		-TimeoutMs 5000 `
		-Purpose "ESP32 full install"
	$fi = Get-Item $SelectedFirmwareFile
	$baseName = $fi.Name
	$destFolder = Split-Path $SelectedFirmwareFile -Parent

	# Support both modern metadata-driven images and legacy bleota-based layouts.
	$progName = $baseName -replace '\.factory\.bin$', '' -replace '\.bin$', ''
	$metadataFile = Join-Path $destFolder "$progName.mt.json"
	$metadata = $null
	if (Test-Path $metadataFile) {
		try {
			$metadata = Get-Content -Path $metadataFile -Raw | ConvertFrom-Json
		}
		catch {
			Write-Warning "Could not parse metadata file: $metadataFile"
			Write-Warning $_.Exception.Message
			Write-Warning "Falling back to legacy OTA naming."
		}
	}

	$installImage = $SelectedFirmwareFile
	if ($baseName -notlike '*.factory.bin') {
		$factoryCandidate = Join-Path $destFolder "$progName.factory.bin"
		if (Test-Path $factoryCandidate) {
			$installImage = $factoryCandidate
		}
	}

	$OTA_OFFSET = '0x260000'
	$SPIFFS_OFFSET = '0x300000'
	if ($hw.FlashSize -eq '8MB') {
		$OTA_OFFSET = '0x340000'
		$SPIFFS_OFFSET = '0x670000'
	}
	elseif ($hw.FlashSize -eq '16MB') {
		$OTA_OFFSET = '0x650000'
		$SPIFFS_OFFSET = '0xc90000'
	}

	if ($metadata) {
		$metaOtaOffset = (($metadata.part | Where-Object { $_.subtype -eq 'ota_1' } | Select-Object -First 1).offset)
		if ($metaOtaOffset) { $OTA_OFFSET = $metaOtaOffset }

		$metaSpiffsOffset = (($metadata.part | Where-Object { $_.subtype -eq 'spiffs' } | Select-Object -First 1).offset)
		if ($metaSpiffsOffset) { $SPIFFS_OFFSET = $metaSpiffsOffset }
	}

	$otaCandidates = @()
	if ($metadata) {
		$otaCandidates += @($metadata.files | Where-Object { $_.part_name -eq 'app1' -or $_.name -match '^mt-.*-ota\.bin$' } | Select-Object -ExpandProperty name)
		if ($metadata.mcu) {
			$otaCandidates += "mt-$($metadata.mcu)-ota.bin"
		}
	}
	$archMcu = ($hw.Architecture -replace '[^A-Za-z0-9]', '').ToLower()
	if ($archMcu) {
		$otaCandidates += "mt-$archMcu-ota.bin"
	}
	if ($hw.Architecture -like '*-s3') {
		$otaCandidates += 'bleota-s3.bin'
	}
	if ($hw.Architecture -like '*-c3') {
		$otaCandidates += 'bleota-c3.bin'
	}
	$otaCandidates += 'bleota.bin'

	$existingOtaFile = Get-FirstExistingLocalFileName -Folder $destFolder -Candidates $otaCandidates

	$spiffsCandidates = @()
	if ($metadata) {
		$spiffsCandidates += @($metadata.files | Where-Object { $_.part_name -eq 'spiffs' } | Select-Object -ExpandProperty name)
	}
	$spiffsCandidates += "littlefs-$($progName -replace '^firmware-', '').bin"

	$existingSpiffsFile = Get-FirstExistingLocalFileName -Folder $destFolder -Candidates $spiffsCandidates

	$useCompanionImages = ($null -ne $metadata) -or
		(-not [string]::IsNullOrWhiteSpace($existingOtaFile)) -or
		(-not [string]::IsNullOrWhiteSpace($existingSpiffsFile))
	if (-not $useCompanionImages) {
		return (Install-SimpleMergedEspImage `
			-ImagePath $installImage `
			-ComPort $selectedComPort `
			-UsbIdentity $usbIdentity)
	}

	$OTA_FILENAME = $existingOtaFile
	if (-not $OTA_FILENAME) {
		$OTA_FILENAME = $otaCandidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1
	}

	$SPIFFS_FILENAME = $existingSpiffsFile
	if (-not $SPIFFS_FILENAME) {
		$SPIFFS_FILENAME = $spiffsCandidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1
	}

	$webUiCandidate = $SPIFFS_FILENAME -replace '^littlefs-', 'littlefswebui-'
	if ($baseName -notlike '*-update*' -and $SelectedFirmwareFile -notlike '*-tft-*' -and (Test-Path (Join-Path $destFolder $webUiCandidate))) {
		$choice = Read-Host "`nFlash the Web UI as well?  [Y]es / [N]o (default N)"

		if ($choice -match '^[Yy]') {
			$SPIFFS_FILENAME = $webUiCandidate
		}
	}
	#Write-Host "OTA_OFFSET set to:        $OTA_OFFSET"
	#Write-Host "OTA_FILENAME set to:      $OTA_FILENAME"
	#Write-Host "SPIFFS_OFFSET set to:     $SPIFFS_OFFSET"
	#Write-Host "SPIFFS_FILENAME set to:   $SPIFFS_FILENAME"
	
	Push-Location  $destFolder
	
	foreach ($file in @($installImage, $OTA_FILENAME, $SPIFFS_FILENAME)) {
		if (-not (Test-Path $file)) {
			Write-Warning "File does not exist: $file"
			Write-Warning "Terminating."
			Return $false
		}
	}


	$ESPTOOL_CMD = get_esptool_cmd
	$EraseFlashCommand = $script:ESPTOOL_ERASE_FLASH
	$WriteFlashCommand = $script:ESPTOOL_WRITE_FLASH
		
	
	Write-Host ""
	Write-Host ""
	Write-Host ""
	$selectedComPortPart2 = Enter-Esp32Bootloader -ComPort $selectedComPort `
		-UsbIdentity $usbIdentity -EspToolCommand $ESPTOOL_CMD
	$selectedComPortPart2 = Assert-Esp32RomChipIdentity -ComPort $selectedComPortPart2 `
		-UsbIdentity $usbIdentity -EspToolCommand $ESPTOOL_CMD -Purpose 'ESP32 flash erase'
	$beforeMode = Get-Esp32RomBeforeMode -UsbIdentity $usbIdentity
	Write-Host "Erasing the flash."
	$eraseCommand = "$ESPTOOL_CMD --baud 115200 --port $selectedComPortPart2 --before $beforeMode --after $script:ESPTOOL_NO_RESET $EraseFlashCommand"
	Write-Host $eraseCommand
	$eraseExitCode = run_cmd $eraseCommand -Stream
	if ($eraseExitCode -ne 0) {
		throw "ESP32 flash erase failed on $selectedComPortPart2 with exit code $eraseExitCode. Firmware was not written."
	}
	$selectedComPortPart2 = Assert-Esp32RomChipIdentity -ComPort $selectedComPortPart2 `
		-UsbIdentity $usbIdentity -EspToolCommand $ESPTOOL_CMD -Purpose 'ESP32 companion-image write after erase'
	$beforeMode = Get-Esp32RomBeforeMode -UsbIdentity $usbIdentity
	$afterMode = Get-Esp32WriteAfterMode -UsbIdentity $usbIdentity
	if ($afterMode -ne $script:ESPTOOL_NO_RESET) {
		$usbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
	}
	Write-Host ""
	$installLeaf = Split-Path -Leaf $installImage
	$otaLeaf = Split-Path -Leaf $OTA_FILENAME
	$spiffsLeaf = Split-Path -Leaf $SPIFFS_FILENAME
	Write-Host "Flashing install, OTA, and filesystem images in one esptool session."
	Write-Host "Image map:"
	Write-Host "  0x00000000 -> $installLeaf"
	Write-Host "  $OTA_OFFSET -> $otaLeaf"
	Write-Host "  $SPIFFS_OFFSET -> $spiffsLeaf"
	$combinedWriteCommand = "$ESPTOOL_CMD --baud 115200 --port $selectedComPortPart2 --before $beforeMode --after $afterMode $WriteFlashCommand 0x00 `"$installLeaf`" $OTA_OFFSET `"$otaLeaf`" $SPIFFS_OFFSET `"$spiffsLeaf`""
	Write-Host $combinedWriteCommand
	Write-Host ""
	try { $writeExitCode = run_cmd $combinedWriteCommand -Stream } catch {
		$usbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
		throw
	}
	if ($writeExitCode -ne 0) {
		$usbIdentity | Add-Member -NotePropertyName Esp32RomSessionActive -NotePropertyValue $false -Force
		throw "ESP32 install-image write failed on $selectedComPortPart2 with exit code $writeExitCode."
	}
	if ($afterMode -eq $script:ESPTOOL_NO_RESET) {
		$hw.ComPort = Complete-Esp32FlashSession -ComPort $selectedComPortPart2 `
			-UsbIdentity $usbIdentity -SkipApplicationVerification
	}
	
	
	Write-Host ""
	Pop-Location
	return $true
}


function flashNotESP32mt {
	param(
		[string] $SelectedFirmwareFile,
		[string] $selectedComPort
    )
	
	if ($selectedComPort -ne "NA") {
		Read-Host "Press Enter to put node into Device Firmware Update (DFU) mode via $pythonCommand -m meshtastic --port $selectedComPort --enter-dfu"
		
		$before = Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Name
		
		$result = runMeshtasticCommand $selectedComPort "--enter-dfu"
		Write-Progress -Activity " " -Status " " -Completed
		$meshtasticOutput = $result[0]
		$meshtasticError  = $result[1]
		Write-Host $meshtasticOutput
		Write-Host $meshtasticError
		
		$endTime = (Get-Date).AddSeconds(15)
		while ((Get-Date) -lt $endTime -and -not $newDrive) {
			Start-Sleep -Seconds 1
			$after = Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Name
			# any name in $after that wasn't in $before?
			$newDrive = $after | Where-Object { $_ -notin $before }
		}
	}
	else {
		$newDrive = $Drive
	}

	if ($newDrive) {
		if (-not $newDrive.ToString().EndsWith(':')) {
			$newDrive += ':'
		}
		Write-Host "DFU mount is drive `"$newDrive`""
		$dest = Join-Path -Path $newDrive -ChildPath (Split-Path $SelectedFirmwareFile -Leaf)
		# Read-Host "Press Enter Copy the Firmware to $dest"
		Copy-Item -Path $SelectedFirmwareFile -Destination $dest -Force -ErrorAction Stop

		Write-Host "Done." -ForegroundColor Green
	} else {
		Write-Warning "Timed out waiting for DFU drive (no new PSDrive after $timeout seconds)"
	}
}

function Get-NrfutilExecutable {
	$cmd = Get-Command adafruit-nrfutil -ErrorAction SilentlyContinue
	if ($cmd) {
		return $cmd.Source
	}

	try {
		$scriptsDir = (& $pythonCommand -c "import sysconfig; print(sysconfig.get_path('scripts'))" 2>$null | Out-String).Trim()
		if (-not [string]::IsNullOrWhiteSpace($scriptsDir)) {
			foreach ($candidate in @("adafruit-nrfutil.exe", "adafruit-nrfutil")) {
				$fullPath = Join-Path $scriptsDir $candidate
				if (Test-Path $fullPath) {
					return $fullPath
				}
			}
		}
	}
	catch {
	}

	throw "adafruit-nrfutil was not found. Install it with $pythonCommand -m pip install adafruit-nrfutil"
}

function Get-NrfutilCommand {
	Wait-FirmwareToolUpdates
	$directExe = Get-Command adafruit-nrfutil -ErrorAction SilentlyContinue
	if ($directExe) {
		return [pscustomobject]@{
			FilePath    = $directExe.Source
			PrefixArgs  = @()
			DisplayBase = $directExe.Source
		}
	}

	$pipxCmd = Get-Command pipx -ErrorAction SilentlyContinue
	if ($pipxCmd) {
		return [pscustomobject]@{
			FilePath    = $pipxCmd.Source
			PrefixArgs  = @('run', 'adafruit-nrfutil')
			DisplayBase = 'pipx run adafruit-nrfutil'
		}
	}

	try {
		& $pythonCommand -m pipx --version *> $null
		if ($LASTEXITCODE -eq 0) {
			return [pscustomobject]@{
				FilePath    = $pythonCommand
				PrefixArgs  = @('-m', 'pipx', 'run', 'adafruit-nrfutil')
				DisplayBase = "$pythonCommand -m pipx run adafruit-nrfutil"
			}
		}
	}
	catch {
	}

	$exe = Get-NrfutilExecutable
	return [pscustomobject]@{
		FilePath    = $exe
		PrefixArgs  = @()
		DisplayBase = $exe
	}
}

function Get-MeshCoreDeviceConfigEntry {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	$config = Load-JsonFile $CONFIG_FILE
	if (-not $config) {
		return $null
	}

	$candidateNames = @(
		([string]$hw.HWNameFile).Trim(),
		([string]$hw.Device).Trim()
	) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique

	foreach ($dev in @($config.device)) {
		$name = ([string]$dev.name).Trim()
		if ([string]::IsNullOrWhiteSpace($name)) { continue }
		if ($candidateNames -contains $name) {
			return $dev
		}
	}

	return $null
}

function Get-MeshCoreBootloaderHintText {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	$dev = Get-MeshCoreDeviceConfigEntry -hw $hw
	if (-not $dev) {
		return ""
	}

	$bootloaders = @($dev.bootloader | ForEach-Object { ([string]$_).Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	if ($bootloaders.Count -eq 0) {
		return ""
	}

	# A XIAO application can run on the standard and Sense modules. The
	# application model and its catalog entry do not identify the installed
	# bootloader, and recommending the first URL can suggest the wrong image.
	if (@($bootloaders | Where-Object { $_ -match '(?i)xiao[_-]nrf52840[_-]ble' }).Count -gt 0) {
		return 'COM port returned but did not enter serial DFU. This device may need an OTAFIX bootloader. Check the physical module and installed bootloader identity before selecting the XIAO or XIAO Sense image; the application model alone does not distinguish them.'
	}

	$preferred = @($bootloaders | Where-Object { $_ -match '(?i)\.uf2$' } | Select-Object -First 1)
	if ($preferred.Count -eq 0) {
		$preferred = @($bootloaders | Where-Object { $_ -match '(?i)\.zip$' } | Select-Object -First 1)
	}
	if ($preferred.Count -eq 0) {
		$preferred = @($bootloaders | Select-Object -First 1)
	}

	return "COM port returned but did not enter serial DFU. This device may need the OTAFIX bootloader first. Recommended bootloader file: $($preferred[0])"
}

function Get-MeshCoreNrf52FlashAction {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	$fwType = ([string]$hw.FWType).Trim().ToLowerInvariant()
	switch ($fwType) {
		'flash-wipe'   { return 'flash-wipe' }
		'flash-update' { return 'flash-update' }
	}

	$baseName = Split-Path -Path $hw.FirmwareFile -Leaf
	$lower = $baseName.ToLowerInvariant()
	if ($lower -match '(?:^|[-_.])(freshinstall|factory|wipe)(?:[-_.]|$)') {
		return 'flash-wipe'
	}
	if ($lower -match '(?:^|[-_.])(upgrade|update)(?:[-_.]|$)') {
		return 'flash-update'
	}

	$sel = Prompt-Menu `
		-Title "Choose firmware action for $($hw.HWNameFile) on $($hw.ComPort):" `
		-Options @("flash-update       (write only)", "flash-wipe + flash (erase, then write)", "backup only         (do not flash)") `
		-Prompt "Choice"

	if ($sel.Index -eq 3) {
		return 'backup-only'
	}
	if ($sel.Index -eq 2) {
		return 'flash-wipe'
	}
	return 'flash-update'
}

function Select-MeshCoreEraseUrl {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	if (-not [string]::IsNullOrWhiteSpace([string]$hw.EraseUrl)) {
		return [string]$hw.EraseUrl
	}

	$config = Load-JsonFile $CONFIG_FILE
	if (-not $config) {
		throw "ERROR: could not load config: $CONFIG_FILE"
	}

	$pairs = @()
	foreach ($dev in @($config.device)) {
		$erase = [string]$dev.erase
		$name = [string]$dev.name
		if ([string]::IsNullOrWhiteSpace($erase) -or [string]::IsNullOrWhiteSpace($name)) { continue }
		$pairs += [pscustomobject]@{
			Device = $name
			Erase  = $erase
		}
	}
	$pairs = @($pairs | Sort-Object Device, Erase -Unique)
	if ($pairs.Count -eq 0) {
		throw "No erase packages were found in $CONFIG_FILE"
	}

	$options = @($pairs | ForEach-Object { "{0}    {1}" -f $_.Device, $_.Erase })
	$sel = Prompt-Menu -Title "Select erase package:" -Options $options -Prompt "Choice"
	$eraseValue = [string]$pairs[$sel.Index - 1].Erase
	if ($eraseValue -match '^\s*https?://') {
		return $eraseValue
	}
	return "https://flasher.meshcore.io/firmware/$eraseValue"
}

function Get-AvailableComPorts {
	$ports = [System.IO.Ports.SerialPort]::GetPortNames()
	return @($ports | Sort-Object { [int](($_ -replace '^[^\d]*','')) })
}

function Test-IsWindowsHost {
	return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

function Resolve-UsbParentInstanceId {
	param(
		[Parameter(Mandatory)][string]$InitialInstanceId,
		[Parameter(Mandatory)][scriptblock]$ParentResolver
	)

	$currentInstanceId = $InitialInstanceId
	for ($depth = 0; $depth -lt 6; $depth++) {
		if ($currentInstanceId -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\' -and
			$currentInstanceId -notmatch '&MI_[0-9A-F]{2}') {
			return $currentInstanceId
		}

		$parentInstanceId = [string](& $ParentResolver $currentInstanceId)
		if ([string]::IsNullOrWhiteSpace($parentInstanceId)) { break }
		$currentInstanceId = $parentInstanceId
	}

	return ""
}

function Get-UsbInterfaceNumberFromInstanceId {
	param([string]$InstanceId)

	if ([string]$InstanceId -match '(?i)&MI_([0-9A-F]{2})(?:\\|$)') {
		return ([string]$matches[1]).ToUpperInvariant()
	}
	return ""
}

function Get-UsbIdentityInterfaceNumber {
	param([psobject]$Identity)

	if ($null -eq $Identity) { return "" }
	$property = $Identity.PSObject.Properties['InterfaceNumber']
	if ($null -eq $property) { return "" }
	return ([string]$property.Value).ToUpperInvariant()
}

function Get-UsbPnpProperties {
	param([string]$InstanceId, [string[]]$KeyNames, [psobject]$CimDevice)
	# This is the same Windows getter used by Get-PnpDeviceProperty, but
	# batching keys avoids repeated per-property wrapper queries.
	try {
		$device = if ($CimDevice -is [Microsoft.Management.Infrastructure.CimInstance]) { $CimDevice } else {
			New-CimInstance -ClassName Win32_PnPEntity -Property @{ DeviceID = $InstanceId } -Key DeviceID -ClientOnly -ErrorAction Stop
		}
		$result = Invoke-CimMethod -InputObject $device -MethodName GetDeviceProperties `
			-Arguments @{ devicePropertyKeys = [string[]]$KeyNames } -ErrorAction Stop
		if ([int]$result.ReturnValue -ne 0) { throw "Device properties getter failed: $($result.ReturnValue)" }
		$properties = @{}
		foreach ($property in @($result.deviceProperties)) { $properties[[string]$property.KeyName] = $property.Data }
		return $properties
	}
	catch {
		# Older providers retain the existing property-query path. Neither
		# path changes a device or weakens physical-identity verification.
		$properties = @{}
		$firstError = $null
		foreach ($key in $KeyNames) {
			try { $properties[$key] = (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $key -ErrorAction Stop).Data }
			catch { if (-not $firstError) { $firstError = $_ } }
		}
		if (-not $properties.Count -and $firstError) { throw $firstError }
		return $properties
	}
}

function Get-UsbComPortIdentity {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[psobject]$PnpDevice
	)

	if (-not (Test-IsWindowsHost)) {
		return $null
	}

	$normalizedPort = $ComPort.Trim().ToUpperInvariant()
	if ($normalizedPort -notmatch '^COM\d+$') {
		return $null
	}

	try {
		if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
			Import-Module CimCmdlets -ErrorAction Stop | Out-Null
		}
		$escapedPort = [regex]::Escape($normalizedPort)
		$portDevice = if ($PnpDevice) { $PnpDevice } else { Get-CimInstance Win32_PnPEntity -ErrorAction Stop }
		$portDevice = $portDevice |
			Where-Object {
				$_.Name -match ("\({0}\)$" -f $escapedPort) -and
				$_.Present -ne $false -and
				($null -eq $_.ConfigManagerErrorCode -or [int]$_.ConfigManagerErrorCode -eq 0)
			} |
			Select-Object -First 1
		if ($null -eq $portDevice -or [string]::IsNullOrWhiteSpace([string]$portDevice.PNPDeviceID)) {
			return $null
		}

		$portInstanceId = [string]$portDevice.PNPDeviceID
		$interfaceNumber = Get-UsbInterfaceNumberFromInstanceId -InstanceId $portInstanceId
		$portProperties = Get-UsbPnpProperties -InstanceId $portInstanceId -CimDevice $portDevice `
			-KeyNames @('DEVPKEY_Device_Parent', 'DEVPKEY_Device_BusReportedDeviceDesc')
		$usbParentInstanceId = Resolve-UsbParentInstanceId `
			-InitialInstanceId $portInstanceId `
			-ParentResolver {
				param($instanceId)
				if ($instanceId -eq $portInstanceId) { return [string]$portProperties['DEVPKEY_Device_Parent'] }
				$properties = Get-UsbPnpProperties -InstanceId $instanceId -KeyNames @('DEVPKEY_Device_Parent')
				return [string]$properties['DEVPKEY_Device_Parent']
			}

		if ([string]::IsNullOrWhiteSpace($usbParentInstanceId)) {
			return $null
		}

		$serialNumber = ""
		if ($usbParentInstanceId -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\(.+)$') {
			$candidateSerial = [string]$matches[1]
			# Windows synthesizes instance suffixes containing '&' for USB devices
			# without a serial descriptor. Those are not stable across USB modes.
			if ($candidateSerial -notmatch '&') {
				$serialNumber = $candidateSerial
			}
		}

		$locationPath = ""
		$parentProperties = @{}
		try {
			$parentProperties = Get-UsbPnpProperties -InstanceId $usbParentInstanceId `
				-KeyNames @('DEVPKEY_Device_LocationPaths', 'DEVPKEY_Device_BusReportedDeviceDesc')
			$locationData = $parentProperties['DEVPKEY_Device_LocationPaths']
			$firstLocation = @($locationData) | Select-Object -First 1
			$locationPath = if ($null -ne $firstLocation) { [string]$firstLocation } else { '' }
		}
		catch {
			$locationPath = ""
		}

		$busReportedDescription = ""
		$busReportedDescription = [string]$parentProperties['DEVPKEY_Device_BusReportedDeviceDesc']
		$interfaceReportedDescription = [string]$portProperties['DEVPKEY_Device_BusReportedDeviceDesc']

		if ([string]::IsNullOrWhiteSpace($serialNumber) -and [string]::IsNullOrWhiteSpace($locationPath)) {
			return $null
		}

		return [pscustomobject]@{
			SerialNumber          = $serialNumber
			LocationPath          = $locationPath
			ParentInstanceId      = $usbParentInstanceId
			BusReportedDescription = $busReportedDescription
			InterfaceReportedDescription = $interfaceReportedDescription
			InterfaceNumber       = $interfaceNumber
		}
	}
	catch {
		return $null
	}
}

function Get-Nrf52BootloaderInfoForUsbParent {
	param([Parameter(Mandatory)][string]$UsbParent)

	$infoFiles = @(foreach ($disk in Get-CimInstance -ClassName Win32_DiskDrive -Filter "InterfaceType='USB'" -ErrorAction Stop) {
		if (-not $disk.PNPDeviceID) { continue }
		$diskParent = Resolve-UsbParentInstanceId -InitialInstanceId $disk.PNPDeviceID -ParentResolver {
			param($instanceId)
			$properties = Get-UsbPnpProperties -InstanceId $instanceId -KeyNames @('DEVPKEY_Device_Parent')
			return [string]$properties['DEVPKEY_Device_Parent']
		}
		if ($diskParent -ne $UsbParent) { continue }
		foreach ($partition in Get-CimAssociatedInstance -InputObject $disk -Association Win32_DiskDriveToDiskPartition -ErrorAction Stop) {
			foreach ($volume in Get-CimAssociatedInstance -InputObject $partition -Association Win32_LogicalDiskToPartition -ErrorAction Stop) {
				if ($volume.DeviceID -notmatch '^[A-Z]:$') { continue }
				$path = '{0}\INFO_UF2.TXT' -f $volume.DeviceID
				if ([System.IO.File]::Exists($path)) { $path }
			}
		}
	})
	if ($infoFiles.Count -ne 1) { return }
	$reader = [System.IO.File]::OpenText($infoFiles[0])
	try {
		$buffer = New-Object char[] 8193
		$count = $reader.ReadBlock($buffer, 0, $buffer.Length)
		if ($count -lt $buffer.Length) { return [string]::new($buffer, 0, $count) }
	}
	finally { $reader.Dispose() }
}

function Get-Nrf52ApplicationSoftDeviceWarning {
	param([string]$PackageFile, [string]$BootloaderInfo)

	$fields = [regex]::Matches($BootloaderInfo, '(?im)^SoftDevice:[ \t]*([^\r\n]*)')
	if ($fields.Count -ne 1 -or $fields[0].Groups[1].Value.Trim() -notmatch '^S140[ \t]+(0x[0-9a-f]{1,4}|[0-9]{1,5}|6\.1\.1|7\.[23]\.0)$') { return }
	$installed = $matches[1]
	$fwid = switch -Regex ($installed) {
		'^6\.1\.1$' { 0x00B6; break }
		'^7\.2\.0$' { 0x0100; break }
		'^7\.3\.0$' { 0x0123; break }
		'^0x' { [Convert]::ToInt32($installed.Substring(2), 16); break }
		default { [int]$installed }
	}
	if ($fwid -le 0 -or $fwid -ge 0xFFFE) { return }

	Add-Type -AssemblyName System.IO.Compression.FileSystem
	$archive = [System.IO.Compression.ZipFile]::OpenRead($PackageFile)
	try {
		$manifest = $archive.GetEntry('manifest.json')
		if (-not $manifest -or $manifest.Length -gt 65536) { return }
		$reader = New-Object System.IO.StreamReader($manifest.Open())
		try { $package = $reader.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop }
		finally { $reader.Dispose() }
		$datName = [string]$package.manifest.application.dat_file
		if (-not $datName) { return }
		$dat = $archive.GetEntry($datName)
		if (-not $dat -or $dat.Length -lt 12 -or $dat.Length -gt 76) { return }
		$reader = New-Object System.IO.BinaryReader($dat.Open())
		try { $packet = $reader.ReadBytes([int]$dat.Length) }
		finally { $reader.Dispose() }
		if ($packet.Length -ne $dat.Length) { return }
		$count = [BitConverter]::ToUInt16($packet, 8)
		if ($count -eq 0 -or $packet.Length -ne (12 + 2 * $count)) { return }
		$required = @(for ($i = 0; $i -lt $count; $i++) { [BitConverter]::ToUInt16($packet, (10 + 2 * $i)) })
		if ($required -contains $fwid -or $required -contains 0xFFFE) { return }
		$ids = ($required | ForEach-Object { '0x{0:X4}' -f $_ }) -join ', '
		return ('SoftDevice mismatch for {0}: INFO_UF2.TXT reports S140 {1} (FWID 0x{2:X4}), but the DFU package lists {3}. The radio may reject the transfer or fail to boot.' -f (Split-Path -Path $PackageFile -Leaf), $installed, $fwid, $ids)
	}
	finally { $archive.Dispose() }
}

function Confirm-Nrf52ApplicationLayout {
	param([string]$PackageFile, [string]$UsbParent)

	$layoutWarning = $null
	try {
		$info = Get-Nrf52BootloaderInfoForUsbParent -UsbParent $UsbParent
		if ($info) { $layoutWarning = Get-Nrf52ApplicationSoftDeviceWarning -PackageFile $PackageFile -BootloaderInfo $info }
	}
	catch { Write-Verbose 'SoftDevice could not be checked. No layout assumption was made.' }
	if (-not $layoutWarning) { return $true }
	Write-Warning $layoutWarning
	return ((Read-Host 'Continue anyway without bypassing checks on the radio? [y/N]') -match '^y(?:es)?$')
}

function Test-UsbIdentityIsNrf52Dfu {
	param([Parameter(Mandatory)][psobject]$Identity)

	$description = [string]$Identity.BusReportedDescription
	if ($description -match '(?i)(?:^|[_ -])(DFU|UF2)(?:$|[_ -])') {
		return $true
	}

	# Adafruit nRF52 bootloaders use the 0x00xx PID range, while their
	# application firmware uses 0x80xx. This is a mode hint only; physical
	# identity was already verified independently above.
	$parentInstanceId = [string]$Identity.ParentInstanceId
	if ($parentInstanceId -match '(?i)^USB\\VID_239A&PID_00[0-9A-F]{2}\\') {
		return $true
	}

	# Seeed's CDC-only XIAO, XIAO Sense, T1000-E and Wio Tracker L1 bootloaders use plain
	# product names without DFU/UF2 suffixes. These are exact bootloader IDs,
	# matching mcfirmware.sh; their 0x80xx application IDs remain excluded.
	return ($parentInstanceId -match '(?i)^USB\\VID_2886&PID_(0044|0045|0057|0064|0065|1667)\\')
}

function Assert-UsbIdentityIsNrf52Dfu {
	param(
		[Parameter(Mandatory)][psobject]$Identity,
		[Parameter(Mandatory)][string]$ComPort
	)

	if (-not (Test-UsbIdentityIsNrf52Dfu -Identity $Identity)) {
		throw "$ComPort is the selected USB device, but it is not confirmed to be in nRF52 DFU mode. Refusing a no-touch DFU upload."
	}
}

function Test-UsbComPortIdentityMatch {
	param(
		[Parameter(Mandatory)][psobject]$Expected,
		[Parameter(Mandatory)][psobject]$Actual
	)

	$expectedSerial = [string]$Expected.SerialNumber
	$actualSerial = [string]$Actual.SerialNumber
	if (-not [string]::IsNullOrWhiteSpace($expectedSerial) -and
		-not [string]::IsNullOrWhiteSpace($actualSerial)) {
		# Two explicitly reported but different serial numbers are an identity
		# conflict. Do not override that conflict with a matching USB location;
		# doing so could flash a different radio swapped into the same socket.
		if ($expectedSerial.Equals($actualSerial, [System.StringComparison]::OrdinalIgnoreCase)) {
			return $true
		}
		# ESP32-S3 application CDC uses a bare chip MAC while its ROM USB/JTAG
		# descriptor writes the same MAC with colons. Keep requiring all 12 digits.
		$expectedMac = $expectedSerial -replace '[:\-]', ''
		$actualMac = $actualSerial -replace '[:\-]', ''
		return ($expectedMac -match '^[0-9a-fA-F]{12}$' -and
			$actualMac -match '^[0-9a-fA-F]{12}$' -and
			$expectedMac.Equals($actualMac, [System.StringComparison]::OrdinalIgnoreCase))
	}

	$expectedLocation = [string]$Expected.LocationPath
	$actualLocation = [string]$Actual.LocationPath
	if (-not [string]::IsNullOrWhiteSpace($expectedLocation) -and
		-not [string]::IsNullOrWhiteSpace($actualLocation)) {
		return $expectedLocation.Equals($actualLocation, [System.StringComparison]::OrdinalIgnoreCase)
	}

	return $false
}

function Get-SelectedUsbIdentityForFlash {
	param(
		[Parameter(Mandatory)][psobject]$Hardware
	)

	if (-not (Test-IsWindowsHost)) {
		return $null
	}

	$selectedComPort = [string]$Hardware.ComPort
	$capturedProperty = $Hardware.PSObject.Properties['UsbIdentity']
	$capturedIdentity = if ($null -ne $capturedProperty) { $capturedProperty.Value } else { $null }
	$currentIdentity = Get-UsbComPortIdentity -ComPort $selectedComPort

	if ($null -ne $capturedProperty) {
		if ($null -eq $capturedIdentity) {
			throw "The physical USB identity for $selectedComPort was not captured when the radio was selected. Refusing to substitute a different radio."
		}

		# A missing old COM number is allowed: Resolve-LiveUsbComPort will locate
		# the captured physical identity on its new runtime/DFU COM number. If the
		# old number exists, however, it must not have been reused by another node.
		if ($null -ne $currentIdentity -and
			-not (Test-UsbComPortIdentityMatch -Expected $capturedIdentity -Actual $currentIdentity)) {
			$expectedText = Get-UsbIdentityDisplayText -Identity $capturedIdentity
			$actualText = Get-UsbIdentityDisplayText -Identity $currentIdentity
			throw "$selectedComPort was reused by $actualText after selecting $expectedText. Refusing to flash a different radio."
		}

		return $capturedIdentity
	}

	# Backward-compatible path for callers that construct a hardware object
	# directly instead of going through GetHW. It is still bound to the exact
	# requested COM port and never falls back to a different port first.
	if ($null -eq $currentIdentity) {
		throw "Could not determine the physical USB identity for $selectedComPort. Refusing to substitute a different radio."
	}
	return $currentIdentity
}

function Set-HardwareUsbComPortSelection {
	param(
		[Parameter(Mandatory)][pscustomobject]$Hardware,
		[Parameter(Mandatory)][string]$ComPort
	)

	$normalizedPort = $ComPort.Trim().ToUpperInvariant()
	if ($normalizedPort -notmatch '^COM\d+$') {
		throw "Invalid USB COM port '$ComPort'. Enter a value such as COM7."
	}

	# Resolve the complete new selection before changing either field. Keeping a
	# previous identity beside a newly typed COM number could otherwise relocate
	# a retry back to the old radio when the new port is absent.
	$newIdentity = Get-UsbComPortIdentity -ComPort $normalizedPort
	if ($null -eq $newIdentity) {
		throw "Could not capture a physical USB identity for $normalizedPort. The existing radio selection was not changed."
	}

	if ($null -eq $Hardware.PSObject.Properties['ComPort'] -or
		$null -eq $Hardware.PSObject.Properties['UsbIdentity']) {
		throw "The hardware selection cannot store both COM port and USB identity. The existing radio selection was not changed."
	}

	$Hardware.ComPort = $normalizedPort
	$Hardware.UsbIdentity = $newIdentity
	# A backup is bound to the physical USB radio selected when it was made.
	# Never carry it across an explicit COM-port change, even when the new node
	# happens to use the same board model.
	foreach ($propertyName in @('MeshCoreBackupPath', 'MeshCoreBackupUsbIdentity')) {
		$property = $Hardware.PSObject.Properties[$propertyName]
		if ($null -ne $property) {
			$property.Value = $null
		}
	}
	return $newIdentity
}

function Test-ShouldRetryNrfutilSerialPort {
	param(
		[bool]$TouchWasRequested,
		[bool]$SerialOpenFailure
	)

	return ($TouchWasRequested -and $SerialOpenFailure)
}

function Get-UsbIdentityDisplayText {
	param([Parameter(Mandatory)][psobject]$Identity)

	if (-not [string]::IsNullOrWhiteSpace([string]$Identity.SerialNumber)) {
		return "USB serial $($Identity.SerialNumber)"
	}
	if (-not [string]::IsNullOrWhiteSpace([string]$Identity.LocationPath)) {
		return "USB location $($Identity.LocationPath)"
	}
	return "unknown USB identity"
}

function Resolve-UsbComPortForIdentity {
	param(
		[Parameter(Mandatory)][psobject]$Identity,
		[string]$PreferredComPort = "",
		[int]$TimeoutSec = 0,
		[int]$PollIntervalMs = 200
	)

	$deadline = (Get-Date).AddSeconds([Math]::Max(0, $TimeoutSec))
	do {
		$matchingDevices = @()
		foreach ($candidatePort in @(Get-AvailableComPorts)) {
			$candidateIdentity = Get-UsbComPortIdentity -ComPort $candidatePort
			if ($null -ne $candidateIdentity -and
				(Test-UsbComPortIdentityMatch -Expected $Identity -Actual $candidateIdentity)) {
				$matchingDevices += [pscustomobject]@{
					ComPort = [string]$candidatePort
					Identity = $candidateIdentity
				}
			}
		}

		$matchingDevices = @($matchingDevices | Sort-Object ComPort -Unique)
		if ($matchingDevices.Count -gt 1) {
			$expectedInterface = Get-UsbIdentityInterfaceNumber -Identity $Identity

			$interfaceMatches = @()
			if (-not [string]::IsNullOrWhiteSpace($expectedInterface)) {
				$interfaceMatches = @($matchingDevices | Where-Object {
					$candidateInterface = Get-UsbIdentityInterfaceNumber -Identity $_.Identity
					$expectedInterface.Equals($candidateInterface, [System.StringComparison]::OrdinalIgnoreCase)
				})
			}
			else {
				# A captured DFU identity has no composite interface number. If it
				# later returns with both Full Companion ports, interface 00 is the
				# control/flash port and interface 02 is output-only logging.
				$interfaceMatches = @($matchingDevices | Where-Object {
					(Get-UsbIdentityInterfaceNumber -Identity $_.Identity) -eq '00'
				})
			}

			if ($interfaceMatches.Count -gt 0) {
				$matchingDevices = $interfaceMatches
			}
		}

		$matchingPorts = @($matchingDevices | Select-Object -ExpandProperty ComPort -Unique)
		if (-not [string]::IsNullOrWhiteSpace($PreferredComPort) -and $matchingPorts -contains $PreferredComPort) {
			return $PreferredComPort
		}
		if ($matchingPorts.Count -eq 1) {
			return [string]$matchingPorts[0]
		}
		if ($matchingPorts.Count -gt 1) {
			$identityText = Get-UsbIdentityDisplayText -Identity $Identity
			throw "Multiple COM ports matched $identityText`: $($matchingPorts -join ', ')"
		}

		if ((Get-Date) -ge $deadline) { break }
		Start-Sleep -Milliseconds ([Math]::Max(1, $PollIntervalMs))
	} while ($true)

	return ""
}

function Resolve-Nrf52PrimaryUsbSelection {
	param(
		[Parameter(Mandatory)][string]$SelectedComPort,
		[psobject]$UsbIdentity = $null,
		[int]$TimeoutSec = 3,
		[int]$PollIntervalMs = 200
	)

	if (-not (Test-IsWindowsHost) -or $null -eq $UsbIdentity -or
		(Get-UsbIdentityInterfaceNumber -Identity $UsbIdentity) -ne '02') {
		return [pscustomobject]@{
			ComPort = $SelectedComPort
			UsbIdentity = $UsbIdentity
		}
	}

	$deadline = (Get-Date).AddSeconds([Math]::Max(0, $TimeoutSec))
	do {
		$primaryMatches = @()
		foreach ($candidatePort in @(Get-AvailableComPorts)) {
			$candidateIdentity = Get-UsbComPortIdentity -ComPort $candidatePort
			if ($null -eq $candidateIdentity -or
				(Get-UsbIdentityInterfaceNumber -Identity $candidateIdentity) -ne '00' -or
				-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $candidateIdentity)) {
				continue
			}
			$primaryMatches += [pscustomobject]@{
				ComPort = [string]$candidatePort
				UsbIdentity = $candidateIdentity
			}
		}

		$primaryMatches = @($primaryMatches | Sort-Object ComPort -Unique)
		if ($primaryMatches.Count -eq 1) {
			$primary = $primaryMatches[0]
			Write-Host "$SelectedComPort is USB logging interface 02; using primary interface 00 on $($primary.ComPort) for nRF52 flashing."
			return $primary
		}
		if ($primaryMatches.Count -gt 1) {
			$ports = @($primaryMatches | Select-Object -ExpandProperty ComPort)
			throw "Multiple primary interface 00 COM ports matched the radio selected on logging interface 02 $SelectedComPort`: $($ports -join ', '). Refusing nRF52 flashing."
		}

		if ((Get-Date) -ge $deadline) { break }
		Start-Sleep -Milliseconds ([Math]::Max(1, $PollIntervalMs))
	} while ($true)

	$identityText = Get-UsbIdentityDisplayText -Identity $UsbIdentity
	throw "$SelectedComPort is USB logging interface 02 for $identityText, but its primary interface 00 did not enumerate. Refusing to issue a 1200-baud touch on the logging port."
}

function Resolve-LiveUsbComPort {
	param(
		[string]$PreferredComPort = "",
		[string]$Purpose = "operation",
		[psobject]$UsbIdentity = $null,
		[int]$IdentityTimeoutSec = 0
	)

	if ($null -ne $UsbIdentity) {
		$identityText = Get-UsbIdentityDisplayText -Identity $UsbIdentity
		$matchedComPort = Resolve-UsbComPortForIdentity -Identity $UsbIdentity -PreferredComPort $PreferredComPort -TimeoutSec $IdentityTimeoutSec
		if ([string]::IsNullOrWhiteSpace($matchedComPort)) {
			throw "$identityText did not enumerate a COM port while preparing for $Purpose. Refusing to use a different USB radio."
		}
		if (-not [string]::IsNullOrWhiteSpace($PreferredComPort) -and $matchedComPort -ne $PreferredComPort) {
			Write-Host "Detected $identityText on $matchedComPort instead of stale port $PreferredComPort."
		}
		return $matchedComPort
	}

	$activeComPorts = @(Get-AvailableComPorts)
	if ($activeComPorts.Count -eq 0) {
		throw "No valid USB COM devices found while preparing for $Purpose."
	}

	$usbComDevices = @(
		getUsbComDevices -SkipInfo |
			Where-Object { $activeComPorts -contains $_.ComPort } |
			Where-Object { -not [string]::IsNullOrWhiteSpace($_.ComPort) } |
			Sort-Object @{ Expression = { [int](($_.ComPort -replace '^[^\d]*','')) } }
	)

	if ($usbComDevices.Count -eq 0) {
		$ignoredPorts = $activeComPorts -join ', '
		$preferredText = if ([string]::IsNullOrWhiteSpace($PreferredComPort)) {
			"The selected USB device is not currently enumerated."
		}
		else {
			"The selected USB device on $PreferredComPort is not currently enumerated."
		}
		throw "$preferredText Active non-USB COM ports were ignored: $ignoredPorts. Reconnect the node and retry $Purpose."
	}

	$availableComPorts = @($usbComDevices | Select-Object -ExpandProperty ComPort -Unique)
	if (-not [string]::IsNullOrWhiteSpace($PreferredComPort) -and ($availableComPorts -contains $PreferredComPort)) {
		return $PreferredComPort
	}

	if ($usbComDevices.Count -eq 1) {
		$detectedComPort = [string]$usbComDevices[0].ComPort
		if (-not [string]::IsNullOrWhiteSpace($PreferredComPort) -and $detectedComPort -ne $PreferredComPort) {
			Write-Host "Using live USB COM port $detectedComPort instead of stale port $PreferredComPort."
		}
		return $detectedComPort
	}

	Write-Host ""
	Write-Host ("Current USB COM devices for {0}:" -f $Purpose)
	$tableOutput = $usbComDevices | Format-Table -Property ComPort, DeviceName, Project, FirmwareVersion, ExtraInfo | Out-String
	$tableOutput = $tableOutput -split "`n" | Where-Object { $_.Trim() -ne "" } | Out-String
	Write-Host $tableOutput

	if (-not [string]::IsNullOrWhiteSpace($PreferredComPort)) {
		Write-Warning "Previously selected port $PreferredComPort is no longer present."
	}

	return (selectUSBCom -availableComPorts $availableComPorts)
}

function Resolve-NrfutilFallbackComPort {
	param(
		[string[]]$BeforePorts,
		[string]$OriginalComPort,
		[int]$TimeoutSec = 12,
		[psobject]$UsbIdentity = $null
	)

	$before = @($BeforePorts | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	$deadline = (Get-Date).AddSeconds($TimeoutSec)
	while ((Get-Date) -lt $deadline) {
		$current = @(Get-AvailableComPorts)
		if ($null -ne $UsbIdentity) {
			$matchingPort = Resolve-UsbComPortForIdentity -Identity $UsbIdentity -PreferredComPort $OriginalComPort
			if (-not [string]::IsNullOrWhiteSpace($matchingPort)) {
				return $matchingPort
			}
			Start-Sleep -Milliseconds 200
			continue
		}

		$newPorts = @($current | Where-Object { $_ -notin $before })
		if ($newPorts.Count -eq 1) {
			return $newPorts[0]
		}
		if ($newPorts.Count -gt 1) {
			return ($newPorts | Sort-Object { [int](($_ -replace '^[^\d]*','')) } | Select-Object -Last 1)
		}
		Start-Sleep -Milliseconds 200
	}

	return ""
}

function Invoke-PythonSerialTouch1200 {
	param(
		[Parameter(Mandatory)][string]$ComPort
	)
	Wait-FirmwareToolUpdates

	if ([string]::IsNullOrWhiteSpace($pythonCommand)) {
		throw "Python is not available for the 1200-baud fallback touch."
	}

	$pythonScript = @'
import sys
import time

try:
    import serial
except Exception as exc:
    print(f"Error: pyserial is not installed: {exc}")
    sys.exit(1)

DFU_TOUCH_BAUD = 1200
SERIAL_PORT_OPEN_WAIT_TIME = 0.1
TOUCH_RESET_WAIT_TIME = 1.5

port_name = sys.argv[1]
print(f"--- Attempting to force DFU mode on {port_name} ---")

try:
    print(f"Opening {port_name} at {DFU_TOUCH_BAUD} baud...")
    with serial.Serial(port_name, baudrate=DFU_TOUCH_BAUD) as ser:
        print("Port opened successfully.")
        time.sleep(SERIAL_PORT_OPEN_WAIT_TIME)
        print("Closing port...")
    print("Port closed.")
except serial.SerialException as exc:
    print(f"\nError: Could not access serial port '{port_name}'.")
    print(f"Details: {exc}")
    print("Please check the following:")
    print("  - The device is connected.")
    print("  - The port name is correct.")
    print("  - You have the necessary permissions to access the port.")
    print("  - No other program (like a Serial Monitor) is using the port.")
    sys.exit(1)

print(f"Waiting {TOUCH_RESET_WAIT_TIME} seconds for the device to enumerate in DFU mode...")
time.sleep(TOUCH_RESET_WAIT_TIME)

print("\n--- Operation complete. The device should now be in DFU mode. ---")
'@

	# Windows PowerShell 5.1 strips quotes from multiline native-command
	# arguments. Encode the source so Python receives it without alteration.
	$pythonScriptBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pythonScript))
	& $pythonCommand -c 'import base64,sys;exec(base64.b64decode(sys.argv.pop(1)))' $pythonScriptBase64 $ComPort
	return $LASTEXITCODE
}

function Wait-Nrf52DfuTransitionAfterFailedTouch {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[string[]]$BeforePorts = @(),
		[psobject]$UsbIdentity = $null,
		[int]$TimeoutMs = 2000,
		[int]$PollIntervalMs = 100
	)

	$before = @($BeforePorts | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	$deadline = (Get-Date).AddMilliseconds([Math]::Max(0, $TimeoutMs))
	do {
		$current = @(Get-AvailableComPorts)
		if ($current -notcontains $ComPort) {
			return $true
		}

		# Windows can retain the old COM devnode briefly after the close which
		# triggered reset, even though the selected radio has already appeared on
		# its new DFU port. Look only at newly enumerated ports so a pre-existing
		# second CDC interface from the same Full Companion is not mistaken for a
		# transition.
		if ($null -ne $UsbIdentity) {
			foreach ($candidatePort in @($current | Where-Object {
					$_ -ne $ComPort -and $_ -notin $before
			})) {
				$candidateIdentity = Get-UsbComPortIdentity -ComPort $candidatePort
				if ($null -ne $candidateIdentity -and
					(Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $candidateIdentity)) {
					return $true
				}
			}
		}

		if ((Get-Date) -ge $deadline) { break }
		Start-Sleep -Milliseconds ([Math]::Max(1, $PollIntervalMs))
	} while ($true)

	return $false
}

function Assert-UsbComPortIdentityFor1200Touch {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$ExpectedIdentity,
		[string]$Stage = "1200-baud touch"
	)

	$actualIdentity = Get-UsbComPortIdentity -ComPort $ComPort
	if ($null -eq $actualIdentity) {
		$expectedText = Get-UsbIdentityDisplayText -Identity $ExpectedIdentity
		throw "Could not revalidate $ComPort as $expectedText immediately before $Stage. Refusing to touch an unverified COM port."
	}

	$identityMatches = Test-UsbComPortIdentityMatch -Expected $ExpectedIdentity -Actual $actualIdentity
	$expectedInterface = Get-UsbIdentityInterfaceNumber -Identity $ExpectedIdentity
	$actualInterface = Get-UsbIdentityInterfaceNumber -Identity $actualIdentity
	$interfaceMatches = [string]::IsNullOrWhiteSpace($expectedInterface) -or
		$expectedInterface.Equals($actualInterface, [System.StringComparison]::OrdinalIgnoreCase)
	if (-not $identityMatches -or -not $interfaceMatches) {
		$expectedText = Get-UsbIdentityDisplayText -Identity $ExpectedIdentity
		$actualText = Get-UsbIdentityDisplayText -Identity $actualIdentity
		if (-not $interfaceMatches) {
			$actualText = "$actualText interface $actualInterface"
			$expectedText = "$expectedText interface $expectedInterface"
		}
		throw "$ComPort now belongs to $actualText, not the selected $expectedText. Refusing $Stage."
	}

	return $actualIdentity
}

function New-Nrf52TouchSerialPort {
	param([Parameter(Mandatory)][string]$ComPort)
	return New-Object System.IO.Ports.SerialPort $ComPort, 1200, "None", 8, "One"
}

function Touch-ComPort1200 {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[psobject]$UsbIdentity = $null
	)

	$portsBeforeTouch = @(Get-AvailableComPorts)
	$openAttempted = $false
	$serialDisposed = $false
	try {
		$sp = New-Nrf52TouchSerialPort -ComPort $ComPort
		$sp.ReadTimeout = 300
		$sp.WriteTimeout = 300
		$sp.Handshake = [System.IO.Ports.Handshake]::None
		$sp.DtrEnable = $true
		$sp.RtsEnable = $false
		try {
			# Revalidate the original identity immediately before the one Open.
			# A failed Open may already have delivered a reset request.
			if ($null -ne $UsbIdentity) {
				$null = Assert-UsbComPortIdentityFor1200Touch `
					-ComPort $ComPort `
					-ExpectedIdentity $UsbIdentity `
					-Stage "direct 1200-baud touch"
			}
			$openAttempted = $true
			$sp.Open()
			Start-Sleep -Milliseconds 150
			if ($null -ne $UsbIdentity) {
				$null = Assert-UsbComPortIdentityFor1200Touch `
					-ComPort $ComPort `
					-ExpectedIdentity $UsbIdentity `
					-Stage "direct DTR-low touch"
			}
			$sp.DtrEnable = $false
		}
		finally {
			try {
				if ($sp -and $sp.IsOpen) { $sp.Close() }
			}
			finally {
				if ($sp) {
					$sp.Dispose()
					$serialDisposed = $true
				}
			}
		}
	}
	catch {
		if (-not $openAttempted -or -not $serialDisposed) {
			# Construction/configuration or original identity failed before Open.
			# An uncertain handle cleanup also stops before DFU or another backend.
			throw
		}
		$transitionObserved = Wait-Nrf52DfuTransitionAfterFailedTouch `
			-ComPort $ComPort `
			-BeforePorts $portsBeforeTouch `
			-UsbIdentity $UsbIdentity
		if ($transitionObserved) {
			Write-Host "Observed a USB transition after the single touch on $ComPort; DFU is still unverified."
		}
		else {
			Write-Warning "The single 1200-baud touch on $ComPort was not acknowledged; waiting for the same radio's DFU port without another touch."
		}
	}

	Start-Sleep -Milliseconds 1500
}

function Resolve-Nrf52DfuComPort {
	param(
		[string]$PreferredComPort,
		[string]$TouchComPort = "",
		[int]$TimeoutSec = 45,
		[psobject]$UsbIdentity = $null
	)

	$before = @(Get-AvailableComPorts)
	$requestedTouch = -not [string]::IsNullOrWhiteSpace($TouchComPort)
	$sawTouchPortDisappear = $false
	$lastObservedPorts = $before
	if ($requestedTouch -and ($before -contains $TouchComPort)) {
		Write-Host "Putting device into DFU mode via 1200 baud touch on $TouchComPort"
		Touch-ComPort1200 -ComPort $TouchComPort -UsbIdentity $UsbIdentity
	}
	elseif ($requestedTouch) {
		Write-Warning "Runtime COM port $TouchComPort was not present before DFU touch; watching for DFU port anyway."
	}

	$deadline = (Get-Date).AddSeconds($TimeoutSec)
	while ((Get-Date) -lt $deadline) {
		$current = @(Get-AvailableComPorts)
		$lastObservedPorts = $current
		if ($requestedTouch -and ($current -notcontains $TouchComPort)) {
			$sawTouchPortDisappear = $true
		}

		if ($null -ne $UsbIdentity) {
			$matchingPorts = @()
			foreach ($candidatePort in $current) {
				$candidateIdentity = Get-UsbComPortIdentity -ComPort $candidatePort
				if ($null -eq $candidateIdentity -or
					-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $candidateIdentity)) {
					continue
				}

				if (-not $requestedTouch) {
					$matchingPorts += $candidatePort
					continue
				}
				if (-not (Test-UsbIdentityIsNrf52Dfu -Identity $candidateIdentity)) {
					# A dual-CDC Full Companion exposes a pre-existing interface 02
					# which shares the selected radio's serial/location. It is a
					# plaintext logging port, not evidence that DFU completed.
					continue
				}

				$parentChanged = -not [string]::IsNullOrWhiteSpace([string]$UsbIdentity.ParentInstanceId) -and
					-not ([string]$UsbIdentity.ParentInstanceId).Equals([string]$candidateIdentity.ParentInstanceId, [System.StringComparison]::OrdinalIgnoreCase)
				if ($candidatePort -ne $TouchComPort -or $sawTouchPortDisappear -or $parentChanged) {
					$matchingPorts += $candidatePort
				}
			}

			$matchingPorts = @($matchingPorts | Select-Object -Unique)
			if (-not [string]::IsNullOrWhiteSpace($PreferredComPort) -and $matchingPorts -contains $PreferredComPort) {
				return $PreferredComPort
			}
			if ($matchingPorts.Count -eq 1) {
				return [string]$matchingPorts[0]
			}
			if ($matchingPorts.Count -gt 1) {
				$identityText = Get-UsbIdentityDisplayText -Identity $UsbIdentity
				throw "Multiple DFU COM ports matched ${identityText}: $($matchingPorts -join ', ')"
			}

			Start-Sleep -Milliseconds 300
			continue
		}

		$newPorts = @($current | Where-Object { $_ -notin $before })

		if ($newPorts.Count -eq 1) {
			return $newPorts[0]
		}
		if ($newPorts.Count -gt 1) {
			return ($newPorts | Sort-Object { [int](($_ -replace '^[^\d]*','')) } | Select-Object -Last 1)
		}

		if ($requestedTouch) {
			if ($sawTouchPortDisappear -and ($current -contains $TouchComPort)) {
				return $TouchComPort
			}
		}
		else {
			if (-not [string]::IsNullOrWhiteSpace($PreferredComPort) -and ($current -contains $PreferredComPort)) {
				return $PreferredComPort
			}
			if ([string]::IsNullOrWhiteSpace($PreferredComPort) -and $current.Count -eq 1) {
				return $current[0]
			}
		}

		Start-Sleep -Milliseconds 300
	}

	if ($requestedTouch) {
		$current = @(Get-AvailableComPorts)
		$lastObservedPorts = $current
		if ($null -ne $UsbIdentity) {
			$matchingPort = Resolve-UsbComPortForIdentity -Identity $UsbIdentity -PreferredComPort $TouchComPort
			if (-not [string]::IsNullOrWhiteSpace($matchingPort)) {
				Write-Warning "DFU transition was not observable; retrying the same USB device on $matchingPort."
				return $matchingPort
			}

			# Once a physical identity is known, never fall through to the legacy
			# COM-number-only retry below. The old number may already belong to a
			# different radio after the selected device re-enumerates.
			$observed = if ($lastObservedPorts.Count -gt 0) { $lastObservedPorts -join ', ' } else { '<none>' }
			Write-Warning "The selected USB identity was not found after DFU touch. Observed COM ports: $observed"
			return ""
		}
		if ($sawTouchPortDisappear -and ($current -contains $TouchComPort)) {
			return $TouchComPort
		}
		if ($current -contains $TouchComPort) {
			Write-Warning "DFU port did not enumerate on a new COM number; retrying on the original COM port $TouchComPort."
			return $TouchComPort
		}
	}

	$observed = if ($lastObservedPorts.Count -gt 0) { $lastObservedPorts -join ', ' } else { '<none>' }
	Write-Warning "Observed COM ports while waiting for DFU: $observed"
	return ""
}

function Get-NrfutilUploadSteps {
	param(
		[Parameter(Mandatory)][string]$PackageFile
	)

	try {
		Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
		$archive = [System.IO.Compression.ZipFile]::OpenRead($PackageFile)
		try {
			$totalSteps = 0
			foreach ($entry in $archive.Entries) {
				if ($entry.FullName -match '(?i)\.bin$') {
					$totalSteps += [int][Math]::Ceiling([double]$entry.Length / 512.0)
				}
			}
			return $totalSteps
		}
		finally {
			$archive.Dispose()
		}
	}
	catch {
		return 0
	}
}

function Invoke-NrfutilSerialDfu {
	param(
		[Parameter(Mandatory)][string]$PackageFile,
		[Parameter(Mandatory)][string]$ComPort,
		[int]$NrfutilTouchBaud = 0,
		[string]$TouchComPort = "",
		[int]$TimeoutSec = 45,
		[string]$ProgressActivity = "nRF52 DFU",
		[psobject]$UsbIdentity = $null,
		[string]$CheckApplicationLayout = ''
	)
	$previousDfuActive = $script:Nrf52DfuTransferActive
	$script:Nrf52DfuTransferActive = $true
	try {

	if (-not (Test-Path $PackageFile)) {
		throw "Package file does not exist: $PackageFile"
	}

	$nrfutilCommand = Get-NrfutilCommand
	$dfuComPort = $ComPort
	$touchWasRequested = ($NrfutilTouchBaud -gt 0)
	if (Test-IsWindowsHost) {
		$currentPortIdentity = Get-UsbComPortIdentity -ComPort $ComPort
		if ($null -eq $currentPortIdentity -and $null -ne $UsbIdentity) {
			$relocatedComPort = Resolve-UsbComPortForIdentity `
				-Identity $UsbIdentity `
				-PreferredComPort $ComPort `
				-TimeoutSec $TimeoutSec
			if (-not [string]::IsNullOrWhiteSpace($relocatedComPort)) {
				$ComPort = $relocatedComPort
				$dfuComPort = $relocatedComPort
				$currentPortIdentity = Get-UsbComPortIdentity -ComPort $relocatedComPort
			}
		}
		if ($null -eq $currentPortIdentity) {
			throw "Could not determine the physical USB identity for $ComPort. Refusing nRF52 DFU while another radio could be selected."
		}
		if ($null -eq $UsbIdentity) {
			$UsbIdentity = $currentPortIdentity
		}
		elseif (-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $currentPortIdentity)) {
			$identityText = Get-UsbIdentityDisplayText -Identity $UsbIdentity
			$currentIdentityText = Get-UsbIdentityDisplayText -Identity $currentPortIdentity
			throw "$ComPort belongs to $currentIdentityText, not the selected $identityText. Refusing nRF52 DFU."
		}
		if ((Get-UsbIdentityInterfaceNumber -Identity $currentPortIdentity) -eq '02') {
			$primarySelection = Resolve-Nrf52PrimaryUsbSelection `
				-SelectedComPort $ComPort `
				-UsbIdentity $currentPortIdentity
			$ComPort = $primarySelection.ComPort
			$dfuComPort = $primarySelection.ComPort
			$UsbIdentity = $primarySelection.UsbIdentity
			$currentPortIdentity = $primarySelection.UsbIdentity
		}

		$currentPortIsDfu = Test-UsbIdentityIsNrf52Dfu -Identity $currentPortIdentity
		if ($touchWasRequested -and $currentPortIsDfu) {
			Write-Host "$ComPort is already in nRF52 DFU mode; skipping the 1200-baud touch."
			$NrfutilTouchBaud = 0
		}
		elseif (-not $touchWasRequested) {
			Assert-UsbIdentityIsNrf52Dfu -Identity $currentPortIdentity -ComPort $ComPort
		}
	}

	$portsBeforeTouch = @()
	if ($NrfutilTouchBaud -gt 0) {
		$portsBeforeTouch = @(Get-AvailableComPorts)
		if ($portsBeforeTouch -notcontains $dfuComPort) {
			$observed = if ($portsBeforeTouch.Count -gt 0) { $portsBeforeTouch -join ', ' } else { '<none>' }
			throw "COM port $dfuComPort was not present before DFU upload. Observed ports: $observed"
		}
		if (Test-IsWindowsHost) {
			$resolvedDfuComPort = Resolve-Nrf52DfuComPort -PreferredComPort $dfuComPort -TouchComPort $dfuComPort -TimeoutSec $TimeoutSec -UsbIdentity $UsbIdentity
			if ([string]::IsNullOrWhiteSpace($resolvedDfuComPort)) {
				$observed = @(Get-AvailableComPorts)
				$observedText = if ($observed.Count -gt 0) { $observed -join ', ' } else { '<none>' }
				throw "Could not find a DFU serial port after 1200-baud touch on $dfuComPort. Observed ports: $observedText"
			}
			if ($resolvedDfuComPort -ne $dfuComPort) {
				Write-Host "Detected DFU COM port $resolvedDfuComPort after 1200-baud touch on $dfuComPort."
			}
			$dfuComPort = $resolvedDfuComPort
			$NrfutilTouchBaud = 0
		}
	}
	else {
		$dfuComPort = Resolve-Nrf52DfuComPort -PreferredComPort $ComPort -TouchComPort $TouchComPort -TimeoutSec $TimeoutSec -UsbIdentity $UsbIdentity
		if ([string]::IsNullOrWhiteSpace($dfuComPort)) {
			throw "Could not find a DFU serial port after requesting bootloader mode. Last known runtime port: $TouchComPort"
		}
	}

	if (Test-IsWindowsHost) {
		# Re-check immediately before spawning nrfutil. Enumeration can change
		# between the initial mode check and port resolution, especially after an
		# erase activation reset.
		$resolvedDfuIdentity = Get-UsbComPortIdentity -ComPort $dfuComPort
		if ($null -eq $resolvedDfuIdentity -or
			-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $resolvedDfuIdentity)) {
			throw "Could not verify that DFU COM port $dfuComPort belongs to the selected USB radio."
		}
		Assert-UsbIdentityIsNrf52Dfu -Identity $resolvedDfuIdentity -ComPort $dfuComPort
		if ($CheckApplicationLayout -and $resolvedDfuIdentity.ParentInstanceId) {
			if (-not (Confirm-Nrf52ApplicationLayout -PackageFile $CheckApplicationLayout -UsbParent $resolvedDfuIdentity.ParentInstanceId)) {
				throw 'Cancelled at the SoftDevice warning. No DFU transfer was started.'
			}
			$currentDfuIdentity = Get-UsbComPortIdentity -ComPort $dfuComPort
			if ($null -eq $currentDfuIdentity -or $currentDfuIdentity.ParentInstanceId -ne $resolvedDfuIdentity.ParentInstanceId -or
				-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $currentDfuIdentity)) {
				throw 'The DFU USB device changed during the SoftDevice check. No DFU transfer was started.'
			}
			Assert-UsbIdentityIsNrf52Dfu -Identity $currentDfuIdentity -ComPort $dfuComPort
		}
	}

	$dfuArgs = @(
		'dfu', 'serial',
		'--package', $PackageFile,
		'-p', $dfuComPort,
		'-b', '115200'
	)
	if ($NrfutilTouchBaud -gt 0) {
		$dfuArgs += @('--touch', [string]$NrfutilTouchBaud)
	}
	$args = @($nrfutilCommand.PrefixArgs + $dfuArgs)

	Write-Host "$($nrfutilCommand.DisplayBase) $($dfuArgs -join ' ')"
	$totalSteps = Get-NrfutilUploadSteps -PackageFile $PackageFile
	$progressId = 44
	# Nested stream callbacks share this object. Assigning scalar variables in
	# their child scopes would reset the count/cache for every received char.
	$nrfProgress = [pscustomobject]@{
		Status = "Opening DFU transport on $dfuComPort"
		HashCount = 0
		LastInlineText = ''
		LastInlineWidth = 0
		InlineVisible = $false
	}
	$outputBuffer = New-Object System.Text.StringBuilder
	$lineBuffer = New-Object System.Text.StringBuilder

	function ConvertTo-ProcessArgumentString {
		param([string[]]$Values)

		$quoted = foreach ($value in $Values) {
			if ($null -eq $value) { continue }

			$text = [string]$value
			if ($text -notmatch '[\s"]') {
				$text
				continue
			}

			$escaped = $text -replace '(\\*)"', '$1$1\"'
			$escaped = $escaped -replace '(\\+)$', '$1$1'
			'"{0}"' -f $escaped
		}

		return ($quoted -join ' ')
	}

	function Update-NrfutilInlineProgress {
		param([string]$Text)

		if ([string]::IsNullOrWhiteSpace($Text)) { return }
		if ($Text -eq $nrfProgress.LastInlineText) { return }

		$padding = if ($nrfProgress.LastInlineWidth -gt $Text.Length) { ' ' * ($nrfProgress.LastInlineWidth - $Text.Length) } else { '' }
		Write-Host -NoNewline ("`r{0}{1}" -f $Text, $padding)
		$nrfProgress.LastInlineText = $Text
		$nrfProgress.LastInlineWidth = $Text.Length
		$nrfProgress.InlineVisible = $true
	}

	function Clear-NrfutilInlineProgress {
		if (-not $nrfProgress.InlineVisible) { return }

		Write-Host -NoNewline ("`r" + (' ' * $nrfProgress.LastInlineWidth) + "`r")
		$nrfProgress.LastInlineText = ''
		$nrfProgress.LastInlineWidth = 0
		$nrfProgress.InlineVisible = $false
	}

	function Flush-NrfutilLine {
		param([string]$Line)

		if ($null -eq $Line) { return }
		$trimmed = $Line.Trim()
		if (-not $trimmed) { return }
		if ($trimmed -match '^[#\s]+$') { return }

		if ($trimmed -match '^Upgrading target on ') {
			$nrfProgress.Status = $trimmed
			if ($totalSteps -gt 0) {
				Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status -PercentComplete 0
				Update-NrfutilInlineProgress ("{0}: 0% (0/{1})" -f $progressActivity, $totalSteps)
			}
			else {
				Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status
				Update-NrfutilInlineProgress ("{0}: {1}" -f $progressActivity, $nrfProgress.Status)
			}
			return
		}

		if ($trimmed -match '^Activating new firmware') {
			$nrfProgress.Status = $trimmed
			if ($totalSteps -gt 0) {
				Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status -PercentComplete 99
				Update-NrfutilInlineProgress ("{0}: 99% ({1}/{2})" -f $progressActivity, [Math]::Min($nrfProgress.HashCount, $totalSteps), $totalSteps)
			}
			else {
				Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status
				Update-NrfutilInlineProgress ("{0}: {1}" -f $progressActivity, $nrfProgress.Status)
			}
			Clear-NrfutilInlineProgress
			Write-Host $trimmed
			return
		}

		if ($trimmed -match '^Device programmed\.') {
			$nrfProgress.Status = $trimmed
			if ($totalSteps -gt 0) {
				Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status -PercentComplete 100
				Update-NrfutilInlineProgress ("{0}: 100% ({1}/{2})" -f $progressActivity, $totalSteps, $totalSteps)
			}
			else {
				Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status
				Update-NrfutilInlineProgress ("{0}: {1}" -f $progressActivity, $nrfProgress.Status)
			}
			Clear-NrfutilInlineProgress
			Write-Host $trimmed
			return
		}

		Clear-NrfutilInlineProgress
		Write-Host $trimmed
	}

	function Add-NrfutilChars {
		param([string]$Chunk)

		if ([string]::IsNullOrEmpty($Chunk)) { return }
		[void]$outputBuffer.Append($Chunk)

		foreach ($ch in $Chunk.ToCharArray()) {
			switch ($ch) {
				"#" {
					$nrfProgress.HashCount++
					if ($totalSteps -gt 0) {
						$pct = [Math]::Min(99, [int](($nrfProgress.HashCount * 100) / [Math]::Max(1, $totalSteps)))
						Write-Progress -Id $progressId -Activity $progressActivity -Status "$($nrfProgress.Status) ($($nrfProgress.HashCount)/$totalSteps)" -PercentComplete $pct
						Update-NrfutilInlineProgress ("{0}: {1}% ({2}/{3})" -f $progressActivity, $pct, $nrfProgress.HashCount, $totalSteps)
					}
				}
				"`r" { }
				"`n" {
					$line = $lineBuffer.ToString()
					$lineBuffer.Clear() | Out-Null
					Flush-NrfutilLine $line
				}
				default {
					[void]$lineBuffer.Append($ch)
				}
			}
		}
	}

	$psi = New-Object System.Diagnostics.ProcessStartInfo
	$psi.FileName = $nrfutilCommand.FilePath
	$psi.UseShellExecute = $false
	$psi.RedirectStandardOutput = $true
	$psi.RedirectStandardError = $true
	$psi.CreateNoWindow = $true
	if ($psi.PSObject.Properties.Name -contains 'ArgumentList' -and $null -ne $psi.ArgumentList) {
		foreach ($arg in $args) {
			[void]$psi.ArgumentList.Add($arg)
		}
	}
	else {
		$psi.Arguments = ConvertTo-ProcessArgumentString -Values $args
	}

	$proc = New-Object System.Diagnostics.Process
	$proc.StartInfo = $psi

	Write-Progress -Id $progressId -Activity $progressActivity -Status $nrfProgress.Status -PercentComplete 0
	$null = $proc.Start()
	try {
		while (-not $proc.HasExited -or $proc.StandardOutput.Peek() -ge 0 -or $proc.StandardError.Peek() -ge 0) {
			$hadData = $false

			while ($proc.StandardOutput.Peek() -ge 0) {
				$chunk = [string][char]$proc.StandardOutput.Read()
				$hadData = $true
				Add-NrfutilChars $chunk
			}

			while ($proc.StandardError.Peek() -ge 0) {
				$chunk = [string][char]$proc.StandardError.Read()
				$hadData = $true
				Add-NrfutilChars $chunk
			}

			if (-not $hadData) {
				Start-Sleep -Milliseconds 25
			}
		}

		$proc.WaitForExit()
	}
	finally {
		Clear-NrfutilInlineProgress
		Write-Progress -Id $progressId -Activity $progressActivity -Completed
	}

	if ($lineBuffer.Length -gt 0) {
		Flush-NrfutilLine $lineBuffer.ToString()
		$lineBuffer.Clear() | Out-Null
	}

	$remainingStdOut = $proc.StandardOutput.ReadToEnd()
	if (-not [string]::IsNullOrEmpty($remainingStdOut)) {
		Add-NrfutilChars $remainingStdOut
	}
	$remainingStdErr = $proc.StandardError.ReadToEnd()
	if (-not [string]::IsNullOrEmpty($remainingStdErr)) {
		Add-NrfutilChars $remainingStdErr
	}
	if ($lineBuffer.Length -gt 0) {
		Flush-NrfutilLine $lineBuffer.ToString()
		$lineBuffer.Clear() | Out-Null
	}

	$outputText = $outputBuffer.ToString()
	$exitCode = $proc.ExitCode
	$sawDfuStart = $outputText -match '(?im)^Upgrading target on '
	$sawDeviceProgrammed = $outputText -match '(?im)^Device programmed\.'
	$serialOpenFailure = $outputText -match ('(?im)Serial port could not be opened on {0}\.' -f [regex]::Escape($dfuComPort))
	if (Test-ShouldRetryNrfutilSerialPort -TouchWasRequested $touchWasRequested -SerialOpenFailure $serialOpenFailure) {
		$fallbackComPort = Resolve-NrfutilFallbackComPort -BeforePorts $portsBeforeTouch -OriginalComPort $dfuComPort -TimeoutSec $TimeoutSec -UsbIdentity $UsbIdentity
		if (-not [string]::IsNullOrWhiteSpace($fallbackComPort) -and $fallbackComPort -ne $dfuComPort) {
			Write-Warning "nrfutil could not reopen $dfuComPort after 1200-baud touch; detected $fallbackComPort. Retrying on the new COM port."
			return (Invoke-NrfutilSerialDfu -PackageFile $PackageFile -ComPort $fallbackComPort -ProgressActivity $ProgressActivity -TimeoutSec $TimeoutSec -UsbIdentity $UsbIdentity)
		}
	}
	if ($exitCode -ne 0 -or
		$outputText -match '(?im)^Failed to upgrade target\.' -or
		$outputText -match '(?im)NordicSemiException' -or
		$outputText -match '(?im)^Traceback ' -or
		$outputText -match '(?im)Timed out waiting for acknowledgement from device\.' -or
		$outputText -match '(?im)No data received on serial port\.' -or
		-not $sawDfuStart -or
		-not $sawDeviceProgrammed) {
		$summary = (($outputText -split "\r?\n") | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Last 6) -join ' | '
		if ([string]::IsNullOrWhiteSpace($summary)) {
			$summary = 'No additional diagnostic output.'
		}
		throw "adafruit-nrfutil failed on $dfuComPort. ExitCode=$exitCode. $summary"
	}

	return [pscustomobject]@{
		Success = $true
		ComPort = $dfuComPort
		UsbIdentity = $UsbIdentity
	}
	}
	finally { $script:Nrf52DfuTransferActive = $previousDfuActive }
}

function flashMeshtasticNrf52 {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	$selectedFirmwareFile = Resolve-MeshtasticNrf52FirmwareFile -hw $hw
	$usbIdentity = Get-SelectedUsbIdentityForFlash -Hardware $hw
	$primarySelection = Resolve-Nrf52PrimaryUsbSelection -SelectedComPort $hw.ComPort -UsbIdentity $usbIdentity
	$usbIdentity = $primarySelection.UsbIdentity
	$selectedComPort = Resolve-LiveUsbComPort -PreferredComPort $primarySelection.ComPort -Purpose "Meshtastic nRF52 flash" -UsbIdentity $usbIdentity -IdentityTimeoutSec 45
	$hw.ComPort = $selectedComPort
	$hw.FirmwareFile = $selectedFirmwareFile
	$action = Get-MeshtasticNrf52FlashAction -hw $hw
	$hw | Add-Member -NotePropertyName FWType -NotePropertyValue $action -Force

	if (-not (Test-Path $selectedFirmwareFile)) {
		throw "Firmware file does not exist: $selectedFirmwareFile"
	}

	$meshtasticLeaf = (Split-Path -Path $selectedFirmwareFile -Leaf).ToLowerInvariant()
	if (-not ($meshtasticLeaf.EndsWith('.uf2') -or $meshtasticLeaf.EndsWith('.hex') -or $meshtasticLeaf.EndsWith('.zip'))) {
		throw "Meshtastic nRF52 flashing expects a .uf2, .hex, or .zip firmware image: $selectedFirmwareFile"
	}

	Write-Host "Running $action..."
	$runtimeComPort = $selectedComPort
	if ($action -eq 'flash-wipe') {
		$eraseCandidates = Get-MeshtasticNrf52EraseUf2Candidates -FolderPath (Split-Path -Path $selectedFirmwareFile -Parent)
		$eraseSucceeded = $false
		$lastEraseError = ""
		for ($i = 0; $i -lt $eraseCandidates.Count; $i++) {
			$candidate = $eraseCandidates[$i]
			$erasePackage = Resolve-MeshtasticNrf52ErasePackage -EraseUf2Path $candidate.FilePath -ReferenceFile $selectedFirmwareFile
			Write-Host "Erasing UF2 area using $erasePackage"
			Start-Sleep -Seconds 1
			try {
				$eraseResult = Invoke-NrfutilSerialDfu -PackageFile $erasePackage -ComPort $runtimeComPort -NrfutilTouchBaud 1200 -ProgressActivity "nRF52 Erase" -UsbIdentity $usbIdentity
				$runtimeComPort = $eraseResult.ComPort
				$eraseSucceeded = $true
				Write-Host "Erase done."
				Write-Host ""
				break
			}
			catch {
				$lastEraseError = $_.Exception.Message
				$canTryAlternate = ($i + 1) -lt $eraseCandidates.Count -and $lastEraseError -match 'Selected Bootloader version does not match|Please upgrade the Bootloader'
				if ($canTryAlternate) {
					Write-Warning "Erase package $(Split-Path -Path $candidate.FilePath -Leaf) did not match the current bootloader. Trying the alternate Meshtastic erase image."
					# The failed package negotiation may already have moved the selected
					# device from its runtime COM port into DFU on a new COM number.
					$runtimeComPort = Resolve-LiveUsbComPort `
						-PreferredComPort $runtimeComPort `
						-Purpose "alternate Meshtastic nRF52 erase" `
						-UsbIdentity $usbIdentity `
						-IdentityTimeoutSec 45
					continue
				}
				throw
			}
		}

		if (-not $eraseSucceeded) {
			throw $lastEraseError
		}
	}

	$runtimeComPort = Resolve-LiveUsbComPort -PreferredComPort $runtimeComPort -Purpose "Meshtastic nRF52 firmware flash" -UsbIdentity $usbIdentity -IdentityTimeoutSec 45
	$hw.ComPort = $runtimeComPort
	$appPackage = Resolve-MeshtasticNrf52AppPackage -FirmwareFile $selectedFirmwareFile
	Write-Host "Flashing firmware file $appPackage"
	Start-Sleep -Seconds 1
	# The erase payload normally leaves the node in DFU, but some bootloader or
	# erase combinations return to runtime first. Request a touch in both cases;
	# Invoke-NrfutilSerialDfu verifies the mode and skips it when already in DFU.
	$flashResult = Invoke-NrfutilSerialDfu -PackageFile $appPackage -ComPort $runtimeComPort -NrfutilTouchBaud 1200 -ProgressActivity "nRF52 Flash" -UsbIdentity $usbIdentity
	if ($flashResult.ComPort) {
		$hw.ComPort = $flashResult.ComPort
	}
	return $true
}

function Test-MeshCoreBackupToolVersion {
	param([Parameter(Mandatory)][string]$Path, [switch]$ThrowOnFailure)
	# Cache probes still return a boolean; required files opt into the precise
	# failure. Keep the hash gate before executing even the read-only version query.
	try {
		if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
			throw "Backup helper file not found: '$Path'."
		}
		try { $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
		catch { throw "Cannot read backup helper '$Path' for SHA-256 verification: $($_.Exception.Message)" }
		if ($actualHash -cne $MESHCORE_BACKUP_TOOL_SHA256) {
			throw "Backup helper SHA-256 mismatch for '$Path'. Expected $MESHCORE_BACKUP_TOOL_SHA256; found $actualHash. The helper was not executed. Update firmware.cmd and its tools together."
		}
		if ([string]::IsNullOrWhiteSpace([string]$pythonCommand)) {
			throw 'Python is not configured for the MeshCore backup helper (Python 3.10 or newer is required).'
		}
		try { $null = Get-Command $pythonCommand -ErrorAction Stop }
		catch { throw "Cannot launch backup Python '$pythonCommand': $($_.Exception.Message)" }
		$previousErrorPreference = $ErrorActionPreference
		try {
			# PS5 wraps native stderr in ErrorRecords, including harmless warnings.
			$ErrorActionPreference = 'Continue'
			$PSNativeCommandUseErrorActionPreference = $false
			$global:LASTEXITCODE = -1
			$output = @(& $pythonCommand $Path version 2>&1 | ForEach-Object {
				if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { [string]$_ }
			})
			$exitCode = $LASTEXITCODE
		}
		catch { throw "Backup helper could not run with Python '$pythonCommand': $($_.Exception.Message)" }
		finally { $ErrorActionPreference = $previousErrorPreference }
		$detail = ($output -join "`n").Trim()
		if ($exitCode -ne 0) {
			throw "Backup helper version query failed with Python '$pythonCommand' (exit $exitCode). Python 3.10 or newer is required. Output: $detail"
		}
		$jsonLines = @($output | Where-Object { $_.TrimStart().StartsWith('{') })
		if ($jsonLines.Count -ne 1) {
			throw "Backup helper returned no single JSON version report with Python '$pythonCommand'. Output: $detail"
		}
		try { $summary = $jsonLines[0] | ConvertFrom-Json -ErrorAction Stop }
		catch { throw "Backup helper returned invalid JSON with Python '$pythonCommand'. Output: $detail" }
		if ($summary.ok -ne $true) {
			throw "Backup helper version query did not report success with Python '$pythonCommand'. Output: $detail"
		}
		if ([string]$summary.tool_version -ne $MESHCORE_BACKUP_TOOL_VERSION) {
			throw "Backup helper version mismatch for '$Path': expected $MESHCORE_BACKUP_TOOL_VERSION; found '$($summary.tool_version)'."
		}
		if ([string]$summary.schema -ne 'org.meshfirmware.meshcore-backup/v1') {
			throw "Backup helper schema mismatch for '$Path': expected org.meshfirmware.meshcore-backup/v1; found '$($summary.schema)'."
		}
		return $true
	}
	catch {
		if ($ThrowOnFailure) { throw }
		return $false
	}
}

function Resolve-MeshCoreBackupTool {
	Wait-FirmwareToolUpdates
	$localTool = Join-Path $ScriptPath 'tools\meshcore_backup.py'
	if (Test-Path -LiteralPath $localTool -PathType Leaf) {
		try { $null = Test-MeshCoreBackupToolVersion -Path $localTool -ThrowOnFailure }
		catch { throw "Bundled MeshCore backup helper validation failed: $($_.Exception.Message)" }
		return $localTool
	}

	if ([string]::IsNullOrWhiteSpace([string]$FIRMWARE_ROOT)) {
		throw 'MeshCore backup tool is not present beside firmware.cmd and no firmware cache directory is configured.'
	}

	$toolDir = Join-Path $FIRMWARE_ROOT 'tools'
	$cachedTool = Join-Path $toolDir 'meshcore_backup.py'
	if (Test-Path -LiteralPath $cachedTool -PathType Leaf) {
		try {
			$null = Test-MeshCoreBackupToolVersion -Path $cachedTool -ThrowOnFailure
			return $cachedTool
		}
		catch { Write-Warning "Cached MeshCore backup helper rejected: $($_.Exception.Message)" }
	}

	New-Item -ItemType Directory -Path $toolDir -Force | Out-Null
	$partialTool = "$cachedTool.partial"
	try {
		Write-Host 'Downloading the MeshCore logical-backup helper...'
		Invoke-WebRequest -Uri $MESHCORE_BACKUP_TOOL_URL -OutFile $partialTool -UseBasicParsing -Headers @{ 'Cache-Control' = 'no-cache' }
		if (-not (Test-Path -LiteralPath $partialTool -PathType Leaf) -or (Get-Item -LiteralPath $partialTool).Length -lt 1024) {
			throw 'The downloaded backup helper is missing or unexpectedly small.'
		}
		try { $null = Test-MeshCoreBackupToolVersion -Path $partialTool -ThrowOnFailure }
		catch { throw "Downloaded MeshCore backup helper validation failed: $($_.Exception.Message)" }
		Move-Item -LiteralPath $partialTool -Destination $cachedTool -Force
	}
	finally {
		if (Test-Path -LiteralPath $partialTool) {
			Remove-Item -LiteralPath $partialTool -Force -ErrorAction SilentlyContinue
		}
	}

	return $cachedTool
}

function Ensure-MeshCoreBackupDependencies {
	param([Parameter(Mandatory)][string]$ToolPath)
	Wait-FirmwareToolUpdates

	if ([string]::IsNullOrWhiteSpace([string]$pythonCommand)) {
		throw 'Python is not available for the MeshCore USB backup.'
	}

	# Run a file, not quoted Python via -c: PS5 removes the embedded quotes.
	# Stream versions and pip diagnostics without treating native stderr as a
	# terminating PowerShell error or leaking text into the caller's result.
	$previousErrorAction = $ErrorActionPreference
	try {
		$ErrorActionPreference = 'Continue'
		$PSNativeCommandUseErrorActionPreference = $false
		$global:LASTEXITCODE = 10
		& $pythonCommand $ToolPath dependencies --install --text 2>&1 | ForEach-Object {
			# PS5 wraps even blank stderr lines in a RemoteException. Preserve
			# the actual message without displaying that misleading type name.
			$line = if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { [string]$_ }
			if (-not [string]::IsNullOrWhiteSpace($line)) { Write-Host $line }
		}
		$dependencyExitCode = $global:LASTEXITCODE
	}
	finally {
		$ErrorActionPreference = $previousErrorAction
	}
	if ($dependencyExitCode -ne 0) {
		throw "MeshCore USB backup dependency check/repair failed (exit $dependencyExitCode). See installed/supported versions and diagnostics above."
	}
}

function Get-MeshCoreBackupRoleHint {
	param([string]$Role)

	$normalized = ([string]$Role).Trim().ToLowerInvariant()
	switch -Wildcard ($normalized) {
		'companion*' { return 'companion' }
		'repeater*'  { return 'repeater' }
		'room*'      { return 'room-server' }
		'sensor*'    { return 'sensor' }
		'kiss*'      { return 'kiss' }
		default      { return 'auto' }
	}
}

function Get-MeshCoreBackupOutputPath {
	param(
		[string]$DeviceHint = '',
		[string]$ComPort = ''
	)

	# Keep user-controlled labels in a single filename beside firmware.cmd.
	# The unique UTC timestamp prevents a repeat backup from overwriting an
	# earlier archive for the same radio.
	$label = ($DeviceHint -replace '[<>:"/\\|?*\x00-\x1F]+', '-').Trim('. ')
	if ([string]::IsNullOrWhiteSpace($label)) { $label = 'unknown' }
	$portLabel = ($ComPort -replace '[^A-Za-z0-9_.-]+', '-').Trim('. ')
	if ([string]::IsNullOrWhiteSpace($portLabel)) { $portLabel = 'usb' }
	$timestamp = [System.DateTime]::UtcNow.ToString('yyyyMMddTHHmmss.fffffffZ')
	return (Join-Path -Path $ScriptPath -ChildPath "mc.config_backup.${label}.${portLabel}.${timestamp}.json")
}

function Invoke-MeshCoreBackupHelper {
	param(
		[Parameter(Mandatory)][string[]]$Arguments,
		[switch]$Quiet
	)

	$tool = Resolve-MeshCoreBackupTool
	Ensure-MeshCoreBackupDependencies -ToolPath $tool
	$output = @(& $pythonCommand $tool @Arguments 2>&1)
	$exitCode = $LASTEXITCODE
	$lines = @($output | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	if (-not $Quiet) {
		$lines | ForEach-Object { Write-Host $_ }
	}

	$summary = $null
	if ($lines.Count -gt 0) {
		try {
			$summary = $lines[-1] | ConvertFrom-Json -ErrorAction Stop
		}
		catch {
			$summary = $null
		}
	}

	return [pscustomobject]@{
		ExitCode = $exitCode
		Summary  = $summary
		Output   = $lines
	}
}

function Invoke-MeshCoreUsbBackup {
	param(
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity,
		[string]$DeviceHint = '',
		[string]$RoleHint = 'auto'
	)

	$actualIdentity = Get-UsbComPortIdentity -ComPort $ComPort
	if ($null -eq $actualIdentity -or
		-not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $actualIdentity)) {
		throw "Could not revalidate that $ComPort belongs to the selected USB radio before backup."
	}
	if ((Get-UsbIdentityInterfaceNumber -Identity $actualIdentity) -eq '02') {
		throw "$ComPort is the logging interface. MeshCore backup must use the primary interface 00."
	}

	$backupOutputPath = Get-MeshCoreBackupOutputPath -DeviceHint $DeviceHint -ComPort $ComPort
	$args = @(
		'backup', '--port', $ComPort,
		'--role-hint', (Get-MeshCoreBackupRoleHint -Role $RoleHint),
		'--output', $backupOutputPath
	)
	foreach ($pair in @(
		@('--usb-serial', [string]$actualIdentity.SerialNumber),
		@('--usb-location', [string]$actualIdentity.LocationPath),
		@('--usb-parent', [string]$actualIdentity.ParentInstanceId),
		@('--usb-interface', (Get-UsbIdentityInterfaceNumber -Identity $actualIdentity)),
		@('--device-hint', [string]$DeviceHint)
	)) {
		if (-not [string]::IsNullOrWhiteSpace([string]$pair[1])) {
			$args += @([string]$pair[0], [string]$pair[1])
		}
	}

	return Invoke-MeshCoreBackupHelper -Arguments $args
}

function Test-CachedMeshCoreUsbBackup {
	param(
		[Parameter(Mandatory)][pscustomobject]$Hardware,
		[Parameter(Mandatory)][psobject]$UsbIdentity,
		[switch]$RequireSafeForWipe,
		[switch]$Quiet
	)

	$pathProperty = $Hardware.PSObject.Properties['MeshCoreBackupPath']
	$identityProperty = $Hardware.PSObject.Properties['MeshCoreBackupUsbIdentity']
	if ($null -eq $pathProperty -or $null -eq $identityProperty -or
		[string]::IsNullOrWhiteSpace([string]$pathProperty.Value) -or
		$null -eq $identityProperty.Value -or
		-not (Test-Path -LiteralPath ([string]$pathProperty.Value) -PathType Leaf) -or
		-not (Test-UsbComPortIdentityMatch -Expected $identityProperty.Value -Actual $UsbIdentity)) {
		return $false
	}

	$verifyArgs = @('verify', '--input', [string]$pathProperty.Value)
	if ($RequireSafeForWipe) {
		$verifyArgs += '--require-safe-for-wipe'
	}
	$verification = Invoke-MeshCoreBackupHelper -Arguments $verifyArgs -Quiet
	if ($verification.ExitCode -ne 0 -or $null -eq $verification.Summary -or
		$verification.Summary.ok -ne $true) {
		if (-not $Quiet) {
			Write-Warning 'The cached MeshCore backup no longer passes integrity/completeness verification; a new backup is required.'
		}
		return $false
	}

	if (-not $Quiet) { Write-Host "Reusing verified MeshCore USB backup: $($pathProperty.Value)" -ForegroundColor Green }
	return $true
}

function Test-OtafixBootAppToolHash {
	param([Parameter(Mandatory)][string]$Path)
	if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
	$encoding = [Text.Encoding]::GetEncoding(28591)
	$bytes = $encoding.GetBytes($encoding.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n"))
	$algorithm = [Security.Cryptography.SHA256]::Create()
	try { $hash = [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
	finally { $algorithm.Dispose() }
	return ($hash -ceq $OTAFIX_BOOT_APP_TOOL_SHA256)
}

function Resolve-OtafixBootAppTool {
	Wait-FirmwareToolUpdates
	$localTool = Join-Path $ScriptPath 'tools\otafix_boot_app.py'
	if (Test-Path -LiteralPath $localTool -PathType Leaf) {
		if (-not (Test-OtafixBootAppToolHash -Path $localTool)) { throw 'The bundled application-start helper does not match firmware.cmd.' }
		return $localTool
	}
	$toolDir = Join-Path $FIRMWARE_ROOT 'tools'
	$cachedTool = Join-Path $toolDir 'otafix_boot_app.py'
	if (Test-OtafixBootAppToolHash -Path $cachedTool) { return $cachedTool }
	New-Item -ItemType Directory -Path $toolDir -Force | Out-Null
	$partialTool = "$cachedTool.partial"
	try {
		Invoke-WebRequest -Uri $OTAFIX_BOOT_APP_TOOL_URL -OutFile $partialTool -UseBasicParsing -Headers @{ 'Cache-Control' = 'no-cache' }
		if (-not (Test-OtafixBootAppToolHash -Path $partialTool)) { throw 'The downloaded application-start helper failed verification.' }
		Move-Item -LiteralPath $partialTool -Destination $cachedTool -Force
	}
	finally { if (Test-Path -LiteralPath $partialTool) { Remove-Item -LiteralPath $partialTool -Force -ErrorAction SilentlyContinue } }
	return $cachedTool
}

function Invoke-OtafixBootApplication {
	param([Parameter(Mandatory)][string]$ComPort, [Parameter(Mandatory)][psobject]$UsbIdentity)
	$tool = Resolve-OtafixBootAppTool
	$backupTool = Resolve-MeshCoreBackupTool
	Ensure-MeshCoreBackupDependencies -ToolPath $backupTool
	$bootAppArguments = @('--port', $ComPort, '--expected-serial', [string]$UsbIdentity.SerialNumber, '--wait-seconds', '15')
	# Windows PnP location paths and pyserial locations use different formats;
	# the reported hardware serial is the cross-mode identity on this platform.
	$output = @(& $pythonCommand $tool @bootAppArguments 2>&1)
	$exitCode = $LASTEXITCODE
	$lines = @($output | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	if ($exitCode -ne 0) { $lines | ForEach-Object { Write-Host $_ }; return $null }
	try { $summary = ($lines -join "`n") | ConvertFrom-Json -ErrorAction Stop }
	catch { throw 'The application-start helper did not return a valid result.' }
	$reportedPorts = @($summary.ports)
	if ($summary.port) { $reportedPorts = @([string]$summary.port) }
	if ($summary.ok -ne $true -or $summary.state -ne 'application' -or $reportedPorts.Count -lt 1 -or
		@($reportedPorts | Where-Object { [string]$_ -notmatch '^COM\d+$' }).Count -gt 0) {
		throw 'The application-start helper did not confirm the selected application port.'
	}
	return $summary
}

function Request-OtafixApplicationForBackup {
	param([Parameter(Mandatory)][string]$ComPort, [Parameter(Mandatory)][psobject]$UsbIdentity)
	if ($script:Nrf52DfuTransferActive -or $script:Nrf52RecoveryActive) { throw 'Finish the active nRF52 transfer or recovery before starting its application.' }
	Write-Host 'A running application is needed for backup. Compatible OTAFIX bootloaders can start it without flashing.'
	if ((Read-Host 'Ask this DFU bootloader to start its application for backup? [y/N]') -notmatch '^y(?:es)?$') { return '' }
	if ([string]::IsNullOrWhiteSpace([string]$UsbIdentity.SerialNumber)) {
		Write-Warning 'No USB serial was captured; no application-start command was sent.'; return ''
	}
	$currentIdentity = Get-UsbComPortIdentity -ComPort $ComPort
	if ($null -eq $currentIdentity -or -not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $currentIdentity) -or
		-not (Test-UsbIdentityIsNrf52Dfu -Identity $currentIdentity)) { throw 'The selected DFU USB identity changed before the start request.' }
	$result = Invoke-OtafixBootApplication -ComPort $ComPort -UsbIdentity $currentIdentity
	if ($null -eq $result) {
		Write-Warning 'Application start was not confirmed. Older bootloaders may need one physical RESET. No firmware was written.'; return ''
	}
	$appPort = [string]$result.port
	if ([string]::IsNullOrWhiteSpace($appPort)) {
		$appPort = Resolve-UsbComPortForIdentity -Identity $UsbIdentity -TimeoutSec 3
		if ([string]::IsNullOrWhiteSpace($appPort) -or @($result.ports) -notcontains $appPort) { throw 'The returned application ports could not identify one primary USB interface.' }
	}
	$appIdentity = Get-UsbComPortIdentity -ComPort $appPort
	if ($null -eq $appIdentity -or -not (Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $appIdentity)) {
		throw 'The returned application does not match the selected USB radio; backup was stopped.'
	}
	if (Test-UsbIdentityIsNrf52Dfu -Identity $appIdentity) { throw 'The returned USB port is still in DFU; no backup was attempted.' }
	$primary = Resolve-Nrf52PrimaryUsbSelection -SelectedComPort $appPort -UsbIdentity $appIdentity
	return [string]$primary.ComPort
}

function Request-MeshCoreUsbBackupBeforeFlash {
	param(
		[Parameter(Mandatory)][pscustomobject]$Hardware,
		[Parameter(Mandatory)][string]$ComPort,
		[Parameter(Mandatory)][psobject]$UsbIdentity,
		[Parameter(Mandatory)][ValidateSet('backup-only', 'flash-update', 'flash-wipe')][string]$Action
	)

	if (Test-CachedMeshCoreUsbBackup `
		-Hardware $Hardware `
		-UsbIdentity $UsbIdentity `
		-RequireSafeForWipe:($Action -eq 'flash-wipe')) {
		if ($Action -eq 'backup-only') {
			return [pscustomobject]@{
				Requested = $true
				Verified = $true
				SafeForWipe = (Test-CachedMeshCoreUsbBackup -Hardware $Hardware -UsbIdentity $UsbIdentity -RequireSafeForWipe -Quiet)
			}
		}
		return $true
	}

	# A DFU bootloader can accept firmware, but cannot answer the running
	# companion's logical-backup API. Identify the selected physical radio
	# before offering a backup that cannot succeed; leave flash consent intact.
	$currentIdentity = Get-UsbComPortIdentity -ComPort $ComPort
	if ($null -ne $currentIdentity -and
		(Test-UsbComPortIdentityMatch -Expected $UsbIdentity -Actual $currentIdentity) -and
		(Test-UsbIdentityIsNrf52Dfu -Identity $currentIdentity)) {
		$appPort = Request-OtafixApplicationForBackup -ComPort $ComPort -UsbIdentity $UsbIdentity
		if ([string]::IsNullOrWhiteSpace($appPort)) {
			Write-Warning "$ComPort is in nRF52 DFU mode. A logical backup requires the running firmware. Restart into the application and retry backup, or explicitly continue without one."
			$result = [pscustomobject]@{ Requested = $false; Verified = $false; SafeForWipe = $false; Unavailable = $true }
			if ($Action -eq 'backup-only') { return $result }
			return (Confirm-MeshCoreUsbBackupForAction -BackupResult $result -Action $Action)
		}
		$ComPort = $appPort
		$Hardware.ComPort = $appPort
		Write-Host 'The same radio returned in application mode. Taking a fresh settings backup next.'
	}

	Write-Host ''
	Write-Host 'The logical backup uses the existing MeshCore USB APIs (nRF52 and ESP32).'
	Write-Host 'It includes private identity and channel secrets when exposed by the current role and firmware.' -ForegroundColor Yellow
	Write-Host 'The archive is stored beside firmware.cmd as mc.config_backup.<device>.<port>.<timestamp>.json.' -ForegroundColor Yellow
	$backupPrompt = if ($Hardware.BackupOnly) {
		'Create and verify a logical USB backup now? [Y/n]'
	} else {
		'Create and verify a logical USB backup before flashing? [Y/n]'
	}
	do {
		$choice = Read-Host $backupPrompt
		$normalizedChoice = ([string]$choice).Trim()
		$validChoice = [string]::IsNullOrWhiteSpace($normalizedChoice) -or
			$normalizedChoice -match '^(?i:y(?:es)?|n(?:o)?)$'
		if (-not $validChoice) {
			Write-Host 'Please enter Y or N.' -ForegroundColor Yellow
		}
	} while (-not $validChoice)
	$makeBackup = [string]::IsNullOrWhiteSpace($normalizedChoice) -or
		$normalizedChoice -match '^(?i:y(?:es)?)$'
	$backup = $null
	$verifiedArchive = $false
	$wipeSafe = $false
	if ($makeBackup) {
		try {
			$backup = Invoke-MeshCoreUsbBackup `
				-ComPort $ComPort `
				-UsbIdentity $UsbIdentity `
				-DeviceHint ([string]$Hardware.HWNameFile) `
				-RoleHint ([string]$Hardware.Role)
		}
		catch {
			Write-Warning "MeshCore USB backup failed: $($_.Exception.Message)"
		}
	}

	if ($null -ne $backup -and $backup.ExitCode -in @(0, 31) -and $null -ne $backup.Summary -and
		$backup.Summary.ok -eq $true -and
		$null -ne $backup.Summary.PSObject.Properties['exit_code'] -and
		[int]$backup.Summary.exit_code -eq $backup.ExitCode) {
		$backupPath = [string]$backup.Summary.path
		if ([string]::IsNullOrWhiteSpace($backupPath)) {
			$backupPath = [string]$backup.Summary.archive
		}
		if (-not [string]::IsNullOrWhiteSpace($backupPath) -and (Test-Path -LiteralPath $backupPath -PathType Leaf)) {
			$verification = Invoke-MeshCoreBackupHelper `
				-Arguments @('verify', '--input', $backupPath) `
				-Quiet
			if ($verification.ExitCode -eq 0 -and $null -ne $verification.Summary -and
				$verification.Summary.ok -eq $true) {
				$Hardware | Add-Member -NotePropertyName MeshCoreBackupPath -NotePropertyValue $backupPath -Force
				$Hardware | Add-Member -NotePropertyName MeshCoreBackupUsbIdentity -NotePropertyValue $UsbIdentity -Force
				$verifiedArchive = $true
				Write-Host "Verified MeshCore logical backup: $backupPath" -ForegroundColor Green
				if ($Action -eq 'flash-update') {
					return $true
				}

				$safeVerification = Invoke-MeshCoreBackupHelper `
					-Arguments @('verify', '--input', $backupPath, '--require-safe-for-wipe') `
					-Quiet
				if ($safeVerification.ExitCode -eq 0 -and $null -ne $safeVerification.Summary -and
					$safeVerification.Summary.ok -eq $true) {
					$wipeSafe = $true
				}
			}
		}
		if (-not $verifiedArchive) {
			Write-Warning 'The backup helper reported an archive that could not be independently verified.'
		}
	}
	elseif ($null -ne $backup) {
		Write-Warning "MeshCore USB backup did not produce a usable archive (exit code $($backup.ExitCode))."
	}

	$result = [pscustomobject]@{ Requested = $makeBackup; Verified = $verifiedArchive; SafeForWipe = $wipeSafe }
	# Collect the snapshot before asking which flash action to take. Its result
	# is local to this attempt; it is not permission to erase or write firmware.
	if ($Action -eq 'backup-only') { return $result }
	return (Confirm-MeshCoreUsbBackupForAction -BackupResult $result -Action $Action)
}

function Confirm-MeshCoreUsbBackupForAction {
	param(
		[Parameter(Mandatory)][psobject]$BackupResult,
		[Parameter(Mandatory)][ValidateSet('flash-update', 'flash-wipe')][string]$Action
	)

	if ($BackupResult.Verified -and ($Action -eq 'flash-update' -or $BackupResult.SafeForWipe)) {
		return $true
	}
	if ($Action -eq 'flash-wipe') {
		if ($BackupResult.Verified) {
			Write-Warning 'The logical backup is verified, but the current MeshCore APIs do not expose all stored state and messages.'
		}
		Write-Warning 'A wipe will erase node identity and stored data without a full wipe-safe backup.'
		$override = Read-Host 'Type WIPE WITHOUT BACKUP to continue, or press Enter to abort'
		if ($override -cne 'WIPE WITHOUT BACKUP') {
			throw 'MeshCore flash-wipe aborted because no complete verified backup is available.'
		}
	}
	elseif ($BackupResult.Requested -or $BackupResult.Unavailable) {
		$continue = Read-Host 'Continue the write-only update without a complete backup? [y/N]'
		if ($continue.Trim() -notmatch '^y(?:es)?$') {
			throw 'MeshCore flash-update aborted because the requested backup did not complete.'
		}
	}

	return $false
}

function Confirm-MeshCoreFlash {
	param(
		[Parameter(Mandatory)][pscustomobject]$Hardware,
		[Parameter(Mandatory)][ValidateSet('flash-update', 'flash-wipe')][string]$Action
	)

	$choice = Read-Host "Run $Action for $($Hardware.HWNameFile) on $($Hardware.ComPort)? [y/N]"
	if (([string]$choice).Trim() -match '^(?i:y(?:es)?)$') { return $true }
	Write-Host 'Flash cancelled. Any backup already created has been kept.'
	return $false
}

function Get-MeshCoreBluetoothUsbNotice {
	param(
		[string]$Device,
		[string]$Role,
		[string]$FirmwareFile
	)

	# Advisory only. Current Keymind T1000-E BLE/Full companions inhibit BLE
	# for a USB host session. Stock, USB-only, and component packages do not
	# share that policy; neither a generic nRF52 identity nor a BLE radio name
	# is enough to tell the user to unplug after a successful transfer.
	if ($Device.Trim() -notin @('Seeed Studio SenseCAP T1000-E', 'Seeed Tracker T1000-E', 'T1000-E')) { return '' }
	if ($Role.Trim() -notin @('companionFull', 'companionBle', 'companion')) { return '' }
	$name = Split-Path -Path $FirmwareFile -Leaf
	# A reviewed application wrapper can embed a bootloader update. Remove
	# only its versioned marker, not a generic bootloader component filename.
	$applicationName = $name -replace '(?i)-with-bootloader-[0-9]+(?:\.[0-9]+){1,3}(?=-|\.zip$)', ''
	if ($name -notmatch '^t1000e_companion_radio_(?:full|ble)(?:-|\.)' -or
		$name -notmatch '(?i)keymind' -or $name -notmatch '(?i)\.zip$' -or
		$applicationName -match '(?i)(?:^|[_.\s-])(?:bootloader|softdevice|erase|formatter|recovery)(?:[_.\s-]|$)') { return '' }
	return 'Bluetooth (BLE) is paused while this T1000-E is connected to a computer by USB. Finish any USB verification first, then unplug USB to use Bluetooth. Bluetooth must be enabled in the radio''s settings.'
}

function flashMeshCoreNrf52 {
	param(
		[Parameter(Mandatory)][pscustomobject]$hw
	)

	$selectedFirmwareFile = $hw.FirmwareFile
	$usbIdentity = Get-SelectedUsbIdentityForFlash -Hardware $hw
	$primarySelection = Resolve-Nrf52PrimaryUsbSelection -SelectedComPort $hw.ComPort -UsbIdentity $usbIdentity
	$usbIdentity = $primarySelection.UsbIdentity
	$selectedComPort = Resolve-LiveUsbComPort -PreferredComPort $primarySelection.ComPort -Purpose "MeshCore nRF52 flash" -UsbIdentity $usbIdentity -IdentityTimeoutSec 45
	$hw.ComPort = $selectedComPort
	if (-not (Test-Path $selectedFirmwareFile)) {
		throw "Firmware file does not exist: $selectedFirmwareFile"
	}

	if ((Split-Path -Path $selectedFirmwareFile -Leaf).ToLowerInvariant().EndsWith('.zip') -eq $false) {
		throw "MeshCore nRF52 flashing expects a .zip package: $selectedFirmwareFile"
	}

	$runtimeComPort = $selectedComPort
	$bootloaderHint = Get-MeshCoreBootloaderHintText -hw $hw
	$backupResult = Request-MeshCoreUsbBackupBeforeFlash `
		-Hardware $hw `
		-ComPort $runtimeComPort `
		-UsbIdentity $usbIdentity `
		-Action 'backup-only'
	$runtimeComPort = $hw.ComPort
	$action = Get-MeshCoreNrf52FlashAction -hw $hw
	if ($action -eq 'backup-only') {
		if ($backupResult.Verified) {
			Write-Host "Backup-only complete: $($hw.MeshCoreBackupPath)" -ForegroundColor Green
		}
		else {
			Write-Warning 'No verified backup was created. No firmware was written.'
		}
		return 'backup-only'
	}
	$null = Confirm-MeshCoreUsbBackupForAction -BackupResult $backupResult -Action $action
	if (-not (Confirm-MeshCoreFlash -Hardware $hw -Action $action)) { return $false }
	Write-Host "Running $action..."

	if ($action -eq 'flash-wipe') {
		$eraseUrl = Select-MeshCoreEraseUrl -hw $hw
		$eraseFile = Resolve-MeshCoreFirmwareFile -SelectedReference $eraseUrl -CacheFile $ERASE_FILE_FILE
		Write-Host "Erasing UF2 area using $eraseFile"
		Start-Sleep -Seconds 1
		try {
			$eraseResult = Invoke-NrfutilSerialDfu -PackageFile $eraseFile -ComPort $runtimeComPort -NrfutilTouchBaud 1200 -ProgressActivity "nRF52 Erase" -UsbIdentity $usbIdentity -CheckApplicationLayout $selectedFirmwareFile
		}
		catch {
			$message = $_.Exception.Message
			if (($message -match 'No data received on serial port|Timed out waiting for acknowledgement from device|Serial port could not be opened on') -and
				-not [string]::IsNullOrWhiteSpace($bootloaderHint)) {
				throw "$message $bootloaderHint"
			}
			throw
		}
		$runtimeComPort = $eraseResult.ComPort
		Write-Host "Erase done."
		Write-Host ""
	}

	$runtimeComPort = Resolve-LiveUsbComPort -PreferredComPort $runtimeComPort -Purpose "MeshCore nRF52 firmware flash" -UsbIdentity $usbIdentity -IdentityTimeoutSec 45
	$hw.ComPort = $runtimeComPort
	Write-Host "Flashing firmware file $selectedFirmwareFile"
	Start-Sleep -Seconds 1
	try {
		# The erase payload normally leaves the node in DFU, but some bootloader or
		# erase combinations return to runtime first. Request a touch in both cases;
		# Invoke-NrfutilSerialDfu verifies the mode and skips it when already in DFU.
		$layoutCheck = if ($action -ne 'flash-wipe') { $selectedFirmwareFile } else { '' }
		$flashResult = Invoke-NrfutilSerialDfu -PackageFile $selectedFirmwareFile -ComPort $runtimeComPort -NrfutilTouchBaud 1200 -ProgressActivity "nRF52 Flash" -UsbIdentity $usbIdentity -CheckApplicationLayout $layoutCheck
	}
	catch {
		$message = $_.Exception.Message
		if (($message -match 'No data received on serial port|Timed out waiting for acknowledgement from device|Serial port could not be opened on') -and
			-not [string]::IsNullOrWhiteSpace($bootloaderHint)) {
			throw "$message $bootloaderHint"
		}
		throw
	}
	if ($flashResult.ComPort) {
		$hw.ComPort = $flashResult.ComPort
	}
	$bluetoothNotice = Get-MeshCoreBluetoothUsbNotice -Device ([string]$hw.HWNameFile) `
		-Role ([string]$hw.Role) -FirmwareFile $selectedFirmwareFile
	if ($bluetoothNotice) { Write-Host $bluetoothNotice -ForegroundColor Yellow }
	return $true
}

function Invoke-MeshCoreBackupOnly {
	param([Parameter(Mandatory)][pscustomobject]$hw)

	if ($null -eq $hw.UsbIdentity) {
		throw "Could not identify the selected USB radio on $($hw.ComPort); no backup was attempted."
	}
	$hw.ComPort = Resolve-LiveUsbComPort -PreferredComPort $hw.ComPort `
		-Purpose 'MeshCore backup only' -UsbIdentity $hw.UsbIdentity -IdentityTimeoutSec 45
	$result = Request-MeshCoreUsbBackupBeforeFlash -Hardware $hw -ComPort $hw.ComPort `
		-UsbIdentity $hw.UsbIdentity -Action 'backup-only'
	if ($result.Verified) {
		Write-Host "Backup-only complete: $($hw.MeshCoreBackupPath)" -ForegroundColor Green
	}
	else {
		Write-Warning 'No verified backup was created. No firmware was written.'
	}
	return 'backup-only'
}


function InvokeFlash {
    param(
        [Parameter(Mandatory)][pscustomobject]$hw      # must expose Architecture, SelectedFirmwareFile, selectedComPort/Drive
    )
	Wait-FirmwareToolUpdates
	Write-Progress -Activity " " -Status " " -Completed

	try {
		$result = $null
		if ($hw.Project -eq 'MeshCore' -and $hw.BackupOnly) {
			$result = Invoke-MeshCoreBackupOnly -hw $hw
		}
		elseif ($hw.Architecture -like '*esp32*') {
			$result = flashESP32 -hw $hw
		}
		elseif ($hw.Project -eq "Meshtastic" -and $hw.Architecture -like '*nrf52*') {
			$result = flashMeshtasticNrf52 -hw $hw
		}
		elseif ($hw.Project -eq "MeshCore" -and $hw.Architecture -like '*nrf52*') {
			$result = flashMeshCoreNrf52 -hw $hw
		}
		else {
			$result = flashNotESP32mt -SelectedFirmwareFile $hw.FirmwareFile -selectedComPort $hw.ComPort
		}

		if ($false -eq $result) {
			return $false
		}
		if ($result -eq 'backup-only') {
			return 'backup-only'
		}

		if ($hw.Architecture -like '*nrf52*') {
			Write-Host "nRF52 firmware transfer completed."
			if ($hw.Project -eq 'MeshCore' -and $hw.UsbIdentity.SerialNumber) {
				try { Invoke-RadioCli -Arguments @('verify-app', '--serial', $hw.UsbIdentity.SerialNumber) | Out-Host }
				catch { Write-Warning 'Application startup remains unconfirmed. Check the radio before retrying.' }
			} else { Write-Host 'Application startup has not been verified.' }
		}
		else {
			Write-Host "Flash completed."
		}
	}
	catch {
		$operation = if ($hw.BackupOnly) { 'Backup' } else { 'Flash' }
		Write-Warning "$operation failed: $_"
		return $false
	}
	finally {
		Cleanup-ScriptTempArtifacts -Quiet
	}
	Write-Host ""
	return ""
}


function Invoke-Esp32Recovery {
    # Only Python is needed here. Do not query a crashing application or prepare
    # unrelated flasher tools before entering the recovery engine.
    $python = Get-Command python -ErrorAction SilentlyContinue
    $recoveryPython = if ($python) { $python.Source } else { '' }
    if ($recoveryPython) {
        $null = & $recoveryPython --version 2>$null
        if ($LASTEXITCODE -ne 0) { $recoveryPython = '' }
    }
    if (-not $recoveryPython) {
        $recoveryPython = "$PORTABLE_PYTHON_DIR\python\python.exe"
        if (-not (Test-Path -LiteralPath $recoveryPython -PathType Leaf)) { GetPortablePython }
    }
    $bootstrap = @'
import hashlib, io, pathlib, subprocess, sys, tempfile, urllib.request, zipfile
URL = "https://github.com/mikecarper/meshfirmware/releases/download/esp32-recovery-v1.1/ESP32-USB-Recovery-v1.1.zip"
SHA256 = "5b33ec48a8d0712c9995f17d8b2eb4363b9173015c1d9bec86309d3ef3cfc41e"
try:
    if sys.version_info < (3, 10):
        raise RuntimeError("Recovery requires Python 3.10 or newer.")
    print("Downloading and checking the ESP32 recovery tools...", flush=True)
    request = urllib.request.Request(URL, headers={"User-Agent": "meshfirmware-esp32-recovery"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(20 * 1024 * 1024 + 1)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise RuntimeError("Recovery package checksum mismatch. No device was opened.")
    with tempfile.TemporaryDirectory(prefix="ESP32-Recovery-") as folder:
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            for entry in bundle.infolist():
                path = pathlib.PurePosixPath(entry.filename)
                if path.is_absolute() or ".." in path.parts or "\\" in entry.filename:
                    raise RuntimeError("Invalid recovery package path.")
            bundle.extractall(folder)
        arguments = sys.argv[1:]
        legacy = "--station" in arguments
        if legacy:
            arguments.remove("--station")
        entry = "station_recovery.py" if legacy else "esp32_recovery.py"
        script = pathlib.Path(folder) / "ESP32-Recovery/tools" / entry
        result = subprocess.call([sys.executable, str(script), *arguments])
    raise SystemExit(result)
except (Exception, KeyboardInterrupt) as error:
    print("Recovery could not finish: " + (str(error) or "cancelled"), file=sys.stderr)
    raise SystemExit(1)
'@
    # A file also avoids PowerShell 5.1's native -c quote stripping.
    $launcher = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($launcher, $bootstrap, (New-Object Text.UTF8Encoding($false)))
        & $recoveryPython $launcher --guided | Out-Host
        $status = $LASTEXITCODE
    }
    finally { Remove-Item -LiteralPath $launcher -Force -ErrorAction SilentlyContinue }
    return $status
}

function Invoke-RadioCli {
    param([string[]]$Arguments)
    # Keep stdin and stdout attached to the terminal for drive confirmation.
    $exe = (Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if ($exe) {
        $null = & $exe --version 2>$null
        if ($LASTEXITCODE -ne 0) { $exe = $null }
    }
    if (-not $exe) {
        $exe = Join-Path $PORTABLE_PYTHON_DIR 'python\python.exe'
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            $FIRMWARE_ROOT = Join-Path $ScriptPath 'meshcore-dev_MeshCore'
            GetPortablePython
        }
    }
    $launcher = @'
import concurrent.futures, hashlib, pathlib, runpy, sys, tempfile, urllib.request
base = 'https://raw.githubusercontent.com/mikecarper/meshfirmware/813e5d7ee017183397fa7662306128adfd3cde1b/tools/'
pins = {
    'radio_cli.py': '476891b86cdd78d4046430fcbf557ce07f3e1bdd00fefd10afa9ed0603366a03',
    'radio_usb.py': '29617b8ce9f13cb1afd3a77b3ef6676200ef8e047abe36c3e46883a92aa6cd33',
    'radio_ble.py': '27c97bb31f5dcf63e274eecd7b6472adb35a9d75053edb55c86b8263ca2e91b7',
    'radio_dfu.py': '81e61edb94de022588ca5c0a73a8397271629fa7365d0df1690a260be0a9cca0',
    'radio_hint.py': '386dd96c8ba0f8cccfb8a8b1ca6c19dcde99c5f4b44fb7ba1282d4abb50f691a',
    'otafix_uf2.py': '537510c70c7958e67309781ec2cb46ad45716c3a411090cb595bc78e07221246',
    'otafix_boot_app.py': 'c01f77f5feb595d495165d065db44dc225b1e6fcc967b8c5952e38ab9ceb4f2e',
    'meshcore_backup.py': '5183f5a250eb44380abb15801295a180dfe4d807b7705c54254a2d947db616f7',
    'meshcore_restore.py': 'a9afe04b321cfc34c3fedf03eaad094aec1b6ccf07bac62045dcb651e91265b9',
    'meshcore_usb_reset.py': '31d11f95f9155a51b66bb0f650b332f386cc5d74562d043969255a2900bc4656',
    'meshcore_serial_touch.py': 'b2309b4aa49d04c5a7bc54f11c5d2175b7e8cd938e2beddcaa119619e5c580e7',
}
local = pathlib.Path(sys.argv.pop(1)) / 'tools'
hint = sys.argv[1:2] == ['hint']
if hint:
    sys.argv.pop(1)
def fetch(name):
    path = local / name
    if path.is_file():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(base + name, timeout=30) as response:
            data = response.read(524289)
    data = data.replace(b'\r\n', b'\n')
    if hashlib.sha256(data).hexdigest() != pins[name]:
        sys.exit('Radio helper checksum mismatch: ' + name)
    return name, data
try:
    with tempfile.TemporaryDirectory(prefix='mesh-radio-') as folder:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            modules = ['radio_hint.py'] if hint else [n for n in pins if n != 'radio_hint.py']
            for name, data in pool.map(fetch, modules):
                (pathlib.Path(folder) / name).write_bytes(data)
        sys.path.insert(0, folder)
        script = 'radio_hint.py' if hint else 'radio_cli.py'
        runpy.run_path(str(pathlib.Path(folder) / script), run_name='__main__')
except OSError as error:
    sys.exit('Could not load the radio tools: ' + str(error))
'@
    & $exe -I -u -c $launcher $ScriptPath @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'The radio operation did not complete.' }
}

$operation = Prompt-Menu -Title 'Mesh firmware updater' -Options @(
    'Install/update firmware', 'Update bootloader', 'Backup/restore', 'Recovery and diagnostics'
) -DefaultIndex 1
if ($operation.Index -eq 4) {
    $recovery = Prompt-Menu -Title 'Recovery and diagnostics' -Options @(
        'nRF52 USB diagnostics and recovery', 'nRF52 Bluetooth diagnostics and recovery', 'Recover boot-looping ESP32'
    ) -DefaultIndex 1
    if ($recovery.Index -eq 3) {
        $recoveryStatus = Invoke-Esp32Recovery
        $scriptOver = $true
        Read-Host 'Press Enter to exit'
        exit $recoveryStatus
    }
    $transport = if ($recovery.Index -eq 1) { 'usb' } else { 'bluetooth' }
    $radioArgs = @('recover', '--transport', $transport)
} elseif ($operation.Index -eq 2) {
    $radioArgs = @('update')
} elseif ($operation.Index -eq 3) {
    $radioArgs = @('archives')
}
if ($operation.Index -ne 1) {
    $status = 0
    try { Invoke-RadioCli -Arguments $radioArgs }
    catch { Write-Warning $_; $status = 1 }
    $scriptOver = $true
    Read-Host 'Press Enter to exit'
    exit $status
}

# Get release info
try {
Cleanup-ScriptTempArtifacts -Quiet
check_requirements
$hw = GetHW

$again = $true
while ($again) {
	$x = InvokeFlash $hw
	if ($x -eq 'backup-only') { break }
	
	if ($hw.Architecture -like 'esp32*' -or $hw.Architecture -like 'nrf52*') {
		$choice = Read-Host "`nEverything OK?  [Y]es / [R]etry / change [C]OM port / [E]xit"
		switch ($choice.ToUpper()) {
			'Y' { $again = $false }
			'R' { }                             # loop again with same port
			'C' { 
				getallUSBCom | Write-Host

				$newComPort = Read-Host 'Enter new COM port (e.g. COM7)'
				try {
					$null = Set-HardwareUsbComPortSelection -Hardware $hw -ComPort $newComPort
				}
				catch {
					Write-Warning "COM-port selection failed: $_"
					Write-Warning "Aborting this retry so the previously selected radio is not flashed by mistake."
					$again = $false
				}
			}
			default { $again = $false }
		}
	}
	else {
		$choice = Read-Host "`nEverything OK?  [Y]es / [R]etry / change drive [D]letter / [E]xit"
		switch ($choice.ToUpper()) {
			'Y' { $again = $false }
			'R' { }                             # loop again with same drive
			'D' { 
				GetModelFromNode | Write-Host
						
				$hw.ComPort = Read-Host 'Enter new drive letter (e.g. E:)\'; 
			}
			default { $again = $false }
		}
	}
}

   
# Complete any updater even if a menu or device operation failed. Releasing
# the environment before the exit prompt lets another window use its tools.
}
finally {
	try { Wait-FirmwareToolUpdates }
	finally {
		Exit-FirmwareToolUse
		if ($script:FirmwareToolUseMutex) {
			$script:FirmwareToolUseMutex.Dispose()
			$script:FirmwareToolUseMutex = $null
		}
	}
}

# When the user finally hits Enter, the script will exit naturally.
$scriptOver = $true
Read-Host 'Press Enter to exit (via end of script)'
