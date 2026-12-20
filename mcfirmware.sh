#!/usr/bin/env bash
#
: <<'EOF'

# To run this file, copy this line below and run it.
cd ~ && wget -qO - https://raw.githubusercontent.com/mikecarper/meshfirmware/refs/heads/main/mcfirmware.sh | bash

#
EOF

# Strict errors.
# Trap errors and output file and line number.
set -euo pipefail

# Ensure we always restore on exit
cleanup() {
	local usb_autosuspend_end=""
	if [[ "${USB_AUTOSUSPEND_CHANGED:-0}" -eq 1 \
		&& -n "${USB_AUTOSUSPEND:-}" \
		&& -r /sys/module/usbcore/parameters/autosuspend ]]; then
		usb_autosuspend_end="$(cat /sys/module/usbcore/parameters/autosuspend 2>/dev/null || true)"
	fi
	if [[ -n "$usb_autosuspend_end" && "$usb_autosuspend_end" != "${USB_AUTOSUSPEND:-}" ]]; then
		echo "$USB_AUTOSUSPEND" | sudo tee /sys/module/usbcore/parameters/autosuspend >/dev/null
	fi
	if declare -F restore_port_after_bootloader_probe >/dev/null; then
		restore_port_after_bootloader_probe
	fi
	if declare -F restart_locked_services >/dev/null; then
		restart_locked_services
	fi
	if [[ -n "${FIRMWARE_ROOT:-}" && -d "$FIRMWARE_ROOT" ]]; then
		chmod -R a+rX "$FIRMWARE_ROOT" >/dev/null 2>&1 || true
	fi
	if [[ -n "${SUDO_KEEPALIVE_PID:-}" ]]; then
		kill "$SUDO_KEEPALIVE_PID" >/dev/null 2>&1 || true
	fi
	if [[ -n "${ESP32_MERGED_OTA_IMAGE:-}" \
		&& -f "${ESP32_MERGED_OTA_IMAGE:-}" ]]; then
		rm -f -- "$ESP32_MERGED_OTA_IMAGE"
	fi
	if declare -F remove_esp32_expansion_scratch >/dev/null; then
		remove_esp32_expansion_scratch
	fi
}
error_handler() {
  local lineno=$1
  echo "FAILED at ${BASH_SOURCE[0]}:${lineno}" >&2
  cleanup
  exit 1
}

trap 'error_handler $LINENO' ERR    # on any error
trap cleanup EXIT                   # on any exit (error or normal)

# If BASH_SOURCE[0] is not set, fall back to the current working directory.
if [ -z "${BASH_SOURCE+x}" ] || [ -z "${BASH_SOURCE[0]+x}" ]; then
	# The script is likely being run via a pipe, so there's no script file path
	PWD_SCRIPT="$(pwd)"
else
	PWD_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

# Recovery must be selected before sudo, tool upgrades, or application probes.
# Keep the bootstrap identical to firmware.cmd; its package hash covers every file.
run_esp32_recovery() {
    if ! command -v python3 >/dev/null 2>&1; then
        echo "Install Python 3.10 or newer to use ESP32 recovery." >&2
        return 1
    fi
    local bootstrap
    bootstrap="$(cat <<'PY_ESP32_RECOVERY'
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
PY_ESP32_RECOVERY
)"
    python3 -c "$bootstrap" --guided "$@" < /dev/tty
}

run_radio_cli() {
    local launcher
    if ! command -v python3 >/dev/null; then
        echo "Install Python 3 to use the radio tools." >&2
        return 1
    fi
    launcher="$(cat <<'PY_OTAFIX_UF2'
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
PY_OTAFIX_UF2
)"
    python3 -I -u -c "$launcher" "$PWD_SCRIPT" "$@"
}

esp32_recovery_early_menu() {
    local choice status action=''
    case "${1:-}" in
        --update-bootloader) action=update ;;
        --backup) action=backup ;;
        --restore) action=restore ;;
        --diagnostics) action=recover ;;
    esac
    if [[ -n "$action" ]]; then
        shift
        if run_radio_cli "$action" "$@"; then status=0; else status=$?; fi
        exit "$status"
    fi
    if [[ "${1:-}" == --recover-esp32 || "${1:-}" == --recover-station ]]; then
        local legacy="${1:-}"
        shift
        if [[ "$legacy" == --recover-station ]]; then set -- --station "$@"; fi
        if run_esp32_recovery "$@"; then status=0; else status=$?; fi
        exit "$status"
    fi
    while true; do
        printf '\nMesh firmware updater\n1) Install/update firmware (default)\n2) Update bootloader\n3) Backup/restore\n4) Recovery and diagnostics\n'
        read -r -p 'Choice [1]: ' choice < /dev/tty || return 1
        case "$choice" in
            ''|1) return 0 ;;
            2) set -- update ;;
            3) set -- archives ;;
            4)
                printf '\n1) nRF52 USB diagnostics and recovery\n2) nRF52 Bluetooth diagnostics and recovery\n3) Recover boot-looping ESP32\n0) Back\n'
                read -r -p 'Choice [1]: ' choice < /dev/tty || return 1
                case "$choice" in
                    ''|1) set -- recover --transport usb ;;
                    2) set -- recover --transport bluetooth ;;
                    3)
                        if run_esp32_recovery < /dev/tty; then status=0; else status=$?; fi
                        exit "$status" ;;
                    0) continue ;;
                    *) echo 'Choose a listed number.'; continue ;;
                esac
                ;;
            *) echo 'Choose 1, 2, 3 or 4.'; continue ;;
        esac
        if run_radio_cli "$@" < /dev/tty; then status=0; else status=$?; fi
        exit "$status"
    done
}

esp32_recovery_early_menu "$@"

# Global argument variables.
DEBUG_JQ="0"
PACKAGE_MANAGER=""
PACKAGE_METADATA_UPDATED=0

# Opt-in constrained mode for hosts where the current shell cannot reuse a
# sudo credential (for example, tty-scoped sudo tickets). This never weakens
# the identity-safe DFU checks: it only skips proactive startup privilege
# setup. Any later operation that actually needs privilege must refuse.
MCFIRMWARE_NO_SUDO="${MCFIRMWARE_NO_SUDO:-0}"
case "$MCFIRMWARE_NO_SUDO" in
	0|1) ;;
	*)
		echo "MCFIRMWARE_NO_SUDO must be 0 or 1." >&2
		exit 1
		;;
esac

no_sudo_mode() {
	[[ "${MCFIRMWARE_NO_SUDO:-0}" -eq 1 ]]
}

# Global variable to track the spinner index.
spinner_index=0
# Array holding the spinner characters.
spinner_chars=("-" "\\" "|" "/")
CACHE_TIMEOUT_SECONDS=$((6 * 3600)) # 6 hours
CURL_FETCH_MAX_TIME=10
CURL_FETCH_RETRIES=3
CURL_FETCH_RETRY_DELAY=1
MOUNT_FOLDER="/mnt/meshDeviceSD"
USB_AUTOSUSPEND=$(cat /sys/module/usbcore/parameters/autosuspend)
USB_AUTOSUSPEND_CHANGED=0
BASE_USER="${SUDO_USER:-$USER}"
SUDO_KEEPALIVE_PID=""
BOOTLOADER_PROBE_PORT=""
BOOTLOADER_PROBE_ACTIVE=0
NRF52_BOARD_GUARD_PASSED=0
ESP32_FLASH_EXPECTED_MAC=""
ESP32_MERGED_OTA_IMAGE=""
ESP32_PARTITION_EXPANSION_SCRATCH=""
FAST_IDENTITY_ATTEMPTED_PORT=""
DETECTED_NODE_BOARD=""
DETECTED_NODE_VERSION=""
ESPTOOL_PIPX_APP=""
ESPTOOL_VERSION_OUTPUT=""
# The Indicator's CH340 bridge has repeatedly dropped long reads above this
# rate.  Identity and partition reads are safety gates, so use the same
# board-qualified conservative rate as erase/write instead of risking a fast
# false failure before (or between) destructive operations.
ESP32_SAFE_BAUD=115200

restore_port_after_bootloader_probe() {
	local port="${BOOTLOADER_PROBE_PORT:-}"
	local verified_port=""
	local hard_reset="${HARDRESET:-hard-reset}"
	local no_reset="${NORESET:-no-reset}"
	local operation_before="${ESP32_OPERATION_BEFORE:-$no_reset}"
	local read_mac="${READMAC:-read-mac}"

	[[ "${BOOTLOADER_PROBE_ACTIVE:-0}" -eq 1 ]] || return 0
	[[ -n "$port" ]] || return 0

	if ! declare -F esp32_verified_destructive_port >/dev/null \
		|| ! verified_port="$(esp32_verified_destructive_port \
			"$port" "ESP32 cleanup reset")"; then
		echo "Skipping ESP32 cleanup reset because the selected USB identity could not be reverified." >&2
		BOOTLOADER_PROBE_ACTIVE=0
		BOOTLOADER_PROBE_PORT=""
		return 0
	fi
	port="$verified_port"
	echo "Attempting to return ${port} to normal runtime mode..." >&2
	if ! invoke_esptool_timeout 8s --port "$port" --before "$operation_before" \
		--after "$hard_reset" "$read_mac" >/dev/null 2>&1; then
		if verified_port="$(esp32_verified_destructive_port \
			"$port" "ESP32 cleanup hard reset")"; then
			invoke_esptool_timeout 8s --port "$verified_port" \
				--before "$operation_before" --after "$hard_reset" \
				run >/dev/null 2>&1 || true
		fi
	fi
	BOOTLOADER_PROBE_ACTIVE=0
	BOOTLOADER_PROBE_PORT=""
}

restart_locked_services() {
	local -a locked_services=()

	[[ -n "${LOCKEDSERVICE:-}" ]] || return 0
	[[ "${LOCKEDSERVICE:-}" != "None" ]] || return 0

	read -r -a locked_services <<< "$LOCKEDSERVICE"
	((${#locked_services[@]})) || return 0
	if no_sudo_mode; then
		echo "No-sudo mode cannot restart locked service(s): $LOCKEDSERVICE" >&2
		return 1
	fi

	echo "Starting service $LOCKEDSERVICE..."
	sudo systemctl start "${locked_services[@]}" || true
	LOCKEDSERVICE=""
}

ensure_sudo_session() {
	if no_sudo_mode; then
		echo "No-sudo mode refuses an operation that requires elevated access." >&2
		return 1
	fi
	if sudo -n true 2>/dev/null; then
		return 0
	fi

	echo "sudo access is required for package, USB, and serial-port operations."
	sudo -v
}

start_sudo_keepalive() {
	if no_sudo_mode; then
		echo "No-sudo mode cannot start a sudo keepalive." >&2
		return 1
	fi
	if [[ -n "${SUDO_KEEPALIVE_PID:-}" ]] && kill -0 "$SUDO_KEEPALIVE_PID" >/dev/null 2>&1; then
		return 0
	fi

	(
		while true; do
			sleep 50
			sudo -n true >/dev/null 2>&1 || exit 0
		done
	) &
	SUDO_KEEPALIVE_PID=$!
}

ensure_serial_group_access() {
	local serial_group=""

	if getent group dialout >/dev/null 2>&1; then
		serial_group="dialout"
	elif getent group uucp >/dev/null 2>&1; then
		serial_group="uucp"
	fi

	if [[ -z "$serial_group" ]]; then
		return 0
	fi

	if id -nG "$BASE_USER" | tr ' ' '\n' | grep -qx "$serial_group"; then
		return 0
	fi

	echo "Adding ${BASE_USER} to ${serial_group} for persistent serial-port access..."
	sudo usermod -aG "$serial_group" "$BASE_USER"
	echo "Group membership updated. Log out and back in for ${serial_group} access to apply."
}

initialize_privilege_mode() {
	if no_sudo_mode; then
		echo "MCFIRMWARE_NO_SUDO=1: leaving groups and USB autosuspend unchanged; privileged fallbacks will refuse."
		return 0
	fi
	ensure_sudo_session
	start_sudo_keepalive
	ensure_serial_group_access
}

configure_usb_autosuspend() {
	if no_sudo_mode || [[ "$USB_AUTOSUSPEND" -eq -1 ]]; then
		return 0
	fi
	# Only disable (-1) if it isn't already.
	echo "sudo needed to disable USB autosuspend and keep all USB ports active."
	USB_AUTOSUSPEND_CHANGED=1
	echo -1 | sudo tee /sys/module/usbcore/parameters/autosuspend >/dev/null
}

meshfirmware_enable_pi_usb_full_speed() {
	local cmdline="$1" current line_count tmp token
	local -a tokens=() updated=()

	line_count="$(awk 'NF { count++ } END { print count + 0 }' "$cmdline")"
	if [[ "$line_count" -ne 1 ]]; then
		echo "Refusing to edit ${cmdline}: expected exactly one non-empty line." >&2
		return 1
	fi

	current="$(awk 'NF { print; exit }' "$cmdline")"
	read -r -a tokens <<< "$current"
	for token in "${tokens[@]}"; do
		[[ "$token" == dwc_otg.speed=* ]] || updated+=("$token")
	done
	updated+=("dwc_otg.speed=1")

	tmp="$(mktemp)"
	printf '%s\n' "${updated[*]}" > "$tmp"
	if [[ ! -e "${cmdline}.meshfirmware-backup" ]]; then
		if ! sudo cp -a -- "$cmdline" "${cmdline}.meshfirmware-backup"; then
			rm -f -- "$tmp"
			return 1
		fi
	fi
	if ! sudo cp -- "$tmp" "$cmdline"; then
		rm -f -- "$tmp"
		return 1
	fi
	rm -f -- "$tmp"

	current="$(cat "$cmdline")"
	if [[ " $current " != *' dwc_otg.speed=1 '* ]]; then
		echo "Could not verify dwc_otg.speed=1 in ${cmdline}." >&2
		return 1
	fi
	sync
	echo "Saved ${cmdline}; original retained as ${cmdline}.meshfirmware-backup."
}

# Read mounted UF2 metadata only when its block device belongs to this USB device.
# Never mount storage or enter DFU just to make a speed recommendation.
meshfirmware_pi_usb_has_uf2() {
	local usb_device="$1" sys_root="$2" proc_root="$3"
	local mount_id parent_id dev_number mount_root mount_point mount_rest block_path info_file
	[[ -r "${proc_root}/self/mountinfo" ]] || return 1
	while read -r mount_id parent_id dev_number mount_root mount_point mount_rest; do
		block_path="$(readlink -f "${sys_root}/dev/block/${dev_number}" 2>/dev/null || true)"
		[[ "$block_path" == "$usb_device/"* ]] || continue
		# mountinfo escapes spaces, tabs, newlines and backslashes using octal.
		printf -v mount_point '%b' "$mount_point"
		info_file="${mount_point%/}/INFO_UF2.TXT"
		[[ -r "$info_file" ]] || continue
		if grep -Eiq '^UF2[[:space:]]+Bootloader' "$info_file" \
			&& grep -Eiq '^Board-ID:' "$info_file"; then
			return 0
		fi
	done < "${proc_root}/self/mountinfo"
	return 1
}

meshfirmware_classify_pi_usb_device() {
	local device="$1" sys_root="$2" proc_root="$3"
	local vendor product description device_class interface interface_class subclass driver
	local storage=0 network=0 serial=0 node=0 bootloader=0
	vendor="$(cat "${device}/idVendor" 2>/dev/null || true)"
	product="$(cat "${device}/idProduct" 2>/dev/null || true)"
	description="$(cat "${device}/manufacturer" "${device}/product" 2>/dev/null || true)"
	description="${description,,}"
	device_class="$(cat "${device}/bDeviceClass" 2>/dev/null || true)"
	if [[ "$device_class" == 09 ]]; then echo hub; return 0; fi
	[[ "$device_class" != 08 ]] || storage=1
	for interface in "${device}"/*:*; do
		[[ -d "$interface" ]] || continue
		interface_class="$(cat "${interface}/bInterfaceClass" 2>/dev/null || true)"
		subclass="$(cat "${interface}/bInterfaceSubClass" 2>/dev/null || true)"
		driver="$(readlink -f "${interface}/driver" 2>/dev/null || true)"
		[[ "$interface_class" != 08 ]] || storage=1
		if [[ "$interface_class" == 09 ]]; then echo hub; return 0; fi
		if [[ -d "${interface}/net" \
			|| ( "$interface_class" == 02 && "$subclass" =~ ^(06|0d|0e)$ ) ]]; then
			network=1
		fi
		if [[ "$interface_class" == 02 && "$subclass" == 02 ]]; then serial=1; fi
		case "${driver##*/}" in
			cdc_acm|cp210x|ch341|ftdi_sio|usbserial) serial=1 ;;
			cdc_ether|cdc_ncm|cdc_mbim|rndis_host|asix|ax88179_178a|r8152|smsc95xx|smsc75xx|lan78xx)
				network=1 ;;
		esac
	done
	# Generic UART bridges are candidates, not proof that mesh firmware is running.
	case "${vendor,,}:${product,,}" in
		10c4:ea60|1a86:7523|1a86:5523|1a86:55d4|1a86:55d3|0403:6001|0403:6015|303a:1001)
			serial=1 ;;
	esac
	case "$description" in
		*meshtastic*|*meshcore*|*heltec*|*lilygo*|*rakwireless*|*wisblock*|*rak46*|*t1000*|*t-echo*|*t-beam*|*t-deck*|*xiao*|*nrf52*|*feather*)
			node=1 ;;
	esac
	case "$description" in *uf2*|*bootloader*|*dfu*) bootloader=1 ;; esac
	# A networking or mass-storage interface takes priority over a serial sibling.
	if (( network )); then
		if (( storage )); then echo storage; else echo network; fi
		return 0
	fi
	# RAK/Feather UF2 and CDC-only bootloader IDs do not contain DFU in the name:
	# https://github.com/oltaco/Adafruit_nRF52_Bootloader_OTAFIX/blob/master/src/boards/wiscore_rak4631_board/board.h
	# Exact OTAFIX bootloader identities are intentionally listed rather than
	# accepting a vendor range: Seeed XIAO/T1000-E/Wio Tracker and Adafruit
	# 239a-family boards including ProMicro/Keepteen and T-Echo/ThinkNode.
	case "${vendor,,}:${product,,}" in
		2886:0044|2886:0045|2886:0057|2886:0064|2886:0065|2886:1667|239a:0029|239a:002a|239a:0071|239a:00b3|239a:00da) echo dfu; return 0 ;;
	esac
	if (( storage )); then
		if (( node && bootloader )) \
			|| meshfirmware_pi_usb_has_uf2 "$device" "$sys_root" "$proc_root"; then
			echo dfu
		else
			echo storage
		fi
	elif (( node && bootloader )); then
		echo dfu
	elif (( node )); then
		echo node
	elif (( serial )); then
		echo serial
	else
		echo other
	fi
}

meshfirmware_check_pi_usb_host_speed() {
	local sys_root="${MESHFIRMWARE_SYS_ROOT:-/sys}"
	local proc_root="${MESHFIRMWARE_PROC_ROOT:-/proc}"
	local boot_root="${MESHFIRMWARE_BOOT_ROOT:-/boot}"
	local tty_path="${MESHFIRMWARE_TTY:-/dev/tty}"
	local model="" model_file speed speed_file usb_root resolved_root
	local controller driver_path cmdline="" answer vendor_file product_file
	local dwc_host=0 terminus_hub=0 configured=0
	local device affected category label vendor product root
	local total=0 nodes=0 dfu=0 serial=0 network=0 storage=0 other=0 hubs=0 suggest_full_speed=0
	local speed_tier=3 speed_prompt="Apply the 12 Mbps Raspberry Pi USB mitigation now? [y/N] "
	local -a dwc_roots=() device_lines=()

	[[ "${MESHFIRMWARE_PI_USB_CHECK:-1}" != 0 ]] || return 0
	[[ "$(uname -s)" == Linux ]] || return 0
	for model_file in \
		"${proc_root}/device-tree/model" \
		"${sys_root}/firmware/devicetree/base/model"; do
		if [[ -r "$model_file" ]]; then
			model="$(tr -d '\000' < "$model_file")"
			break
		fi
	done
	[[ "$model" == *'Raspberry Pi'* ]] || return 0

	speed_file="${sys_root}/module/dwc_otg/parameters/speed"
	[[ -r "$speed_file" ]] || return 0
	for usb_root in "${sys_root}"/bus/usb/devices/usb*; do
		[[ -e "$usb_root" ]] || continue
		resolved_root="$(readlink -f "$usb_root" 2>/dev/null || true)"
		[[ -n "$resolved_root" ]] || continue
		controller="$(dirname "$resolved_root")"
		driver_path="$(readlink -f "${controller}/driver" 2>/dev/null || true)"
		if [[ "${driver_path##*/}" == dwc_otg ]]; then
			dwc_host=1
			dwc_roots+=("$resolved_root")
		fi
	done
	(( dwc_host )) || return 0

	# Count physical devices once, even when they expose several CDC/MSC interfaces.
	# Only devices below dwc_otg roots are affected by this setting.
	for vendor_file in "${sys_root}"/bus/usb/devices/*/idVendor; do
		[[ -r "$vendor_file" ]] || continue
		device="$(readlink -f "${vendor_file%/idVendor}" 2>/dev/null || true)"
		[[ -n "$device" ]] || continue
		affected=0
		for root in "${dwc_roots[@]}"; do
			[[ "$device" != "$root/"* ]] || affected=1
		done
		(( affected )) || continue
		vendor="$(cat "$vendor_file" 2>/dev/null || true)"
		product_file="${device}/idProduct"
		product="$(cat "$product_file" 2>/dev/null || true)"
		category="$(meshfirmware_classify_pi_usb_device "$device" "$sys_root" "$proc_root")"
		if [[ "$category" == hub ]]; then
			hubs=$((hubs + 1))
			[[ "${vendor,,}:${product,,}" != 1a40:0101 ]] || terminus_hub=1
			continue
		fi
		total=$((total + 1))
		case "$category" in
			node) nodes=$((nodes + 1)); label="node" ;;
			dfu) dfu=$((dfu + 1)); label="node/UF2 bootloader (DFU)" ;;
			serial) serial=$((serial + 1)); label="serial adapter (possible node)" ;;
			network) network=$((network + 1)); label="USB Ethernet / Wi-Fi adapter" ;;
			storage) storage=$((storage + 1)); label="USB storage / SD-card reader" ;;
			*) other=$((other + 1)); label="other/unknown device" ;;
		esac
		product="$(cat "${device}/product" 2>/dev/null || true)"
		product="${product//[$'\r\n\t']/ }"
		device_lines+=("  ${device##*/}: ${product:-unnamed USB device} [$label]")
	done
	if (( total > 0 && storage == 0 && other == 0 )); then
		suggest_full_speed=1
		speed_tier=1
		if (( network > 0 )); then
			speed_tier=2
			speed_prompt="Use USB 1.1 for light networking (12 Mbps shared bus cap)? [y/N] "
		fi
	fi

	speed="$(cat "$speed_file" 2>/dev/null || true)"
	if [[ "$speed" == 1 && "$suggest_full_speed" == 1 \
		&& "${MESHFIRMWARE_PI_USB_VERBOSE:-0}" != 1 ]]; then
		echo "Raspberry Pi USB safeguard active: dwc_otg.speed=1 (12 Mbps USB Full Speed); no change needed." >&2
		return 0
	fi
	echo >&2
	if [[ "$speed" == 1 ]]; then
		echo "Raspberry Pi USB safeguard active: dwc_otg.speed=1 (12 Mbps USB Full Speed)." >&2
	else
		echo "WARNING: ${model} is using the legacy dwc_otg USB host at its default high speed." >&2
		echo "Some Raspberry Pi hub/radio combinations can repeatedly reset the whole USB bus" >&2
		echo "or lock the host (often error -71/-110 or FIQ FSM timeout messages)." >&2
	fi
	if (( terminus_hub )); then
		echo "A Terminus 1a40:0101 hub, a topology seen with this failure, is connected." >&2
	fi
	echo "USB inventory: $total device(s) on dwc_otg; $nodes node(s), $dfu DFU/UF2, $serial serial candidate(s), $network network adapter(s), $storage storage, $other other/unknown; $hubs hub(s) excluded." >&2
	if (( total > 0 )); then printf '%s\n' "${device_lines[@]}" >&2; fi
	echo "USB speed scale: 1 = favor 1.1 | 2 = light networking / either speed | 3 = favor 2.0" >&2
	echo "Selected tier: $speed_tier/3" >&2
	if (( suggest_full_speed )); then
		if (( speed_tier == 2 )); then
			echo "Recommendation: USB 1.1 for light networking; USB 2.0 for higher throughput (middle tier)." >&2
			echo "Only network adapters and optional nodes were found. Traffic demand is not measured." >&2
			echo "The entire USB bus shares the 12 Mbps cap, including Ethernet/Wi-Fi traffic." >&2
		else
			echo "Recommendation: USB 1.1 / Full Speed (12 Mbps) for this node-only USB bus." >&2
			echo "dwc_otg.speed=1 caps the entire bus; radio serial links are usually already 12 Mbps." >&2
		fi
		if (( serial > 0 )); then
			echo "Serial adapters are possible nodes; confirm they serve nodes before changing speed." >&2
		fi
	else
		echo "Recommendation: USB 2.0 / High Speed (up to 480 Mbps)." >&2
		if (( storage > 0 || other > 0 )); then
			echo "Storage or unidentified devices share this bus; a 12 Mbps cap may slow them." >&2
		else
			echo "No node devices were identified; reconnect the nodes before considering a 12 Mbps cap." >&2
		fi
	fi

	for cmdline in "${boot_root}/firmware/cmdline.txt" "${boot_root}/cmdline.txt"; do
		[[ -f "$cmdline" ]] && break
		cmdline=""
	done
	if [[ -n "$cmdline" ]] \
		&& grep -Eq '(^|[[:space:]])dwc_otg\.speed=1([[:space:]]|$)' "$cmdline"; then
		configured=1
	fi
	if (( ! suggest_full_speed )); then
		if [[ "$speed" == 1 ]] || (( configured )); then
			echo "To allow USB 2.0 speeds, remove dwc_otg.speed=1 from ${cmdline:-the boot cmdline.txt} and reboot when convenient." >&2
		fi
		echo "No USB speed change or reboot is being offered for this device mix." >&2
		return 0
	fi
	[[ "$speed" != 1 ]] || return 0
	if [[ -z "$cmdline" ]]; then
		echo "No Raspberry Pi cmdline.txt was found, so no automatic change is available." >&2
		return 0
	fi
	if (( configured )); then
		echo "dwc_otg.speed=1 is saved in ${cmdline} but is not active yet." >&2
	fi
	if declare -F no_sudo_mode >/dev/null 2>&1 && no_sudo_mode; then
		echo "MCFIRMWARE_NO_SUDO=1: no boot configuration or reboot action was taken." >&2
		return 0
	fi

	if [[ ! -r "$tty_path" ]]; then
		echo "Run this script interactively to apply the mitigation and reboot." >&2
		return 0
	fi
	if (( ! configured )); then
		if ! read -r -p "$speed_prompt" answer < "$tty_path"; then
			return 0
		fi
		case "$answer" in
			[Yy]|[Yy][Ee][Ss]) ;;
			*) echo "USB speed was not changed."; return 0 ;;
		esac
		if ! sudo -n true 2>/dev/null; then
			echo "sudo access is required to update ${cmdline}."
			sudo -v
		fi
		meshfirmware_enable_pi_usb_full_speed "$cmdline"
	fi

	echo "A reboot is required before the USB speed change takes effect."
	if ! read -r -p "Reboot now? [y/N] " answer < "$tty_path"; then
		return 0
	fi
	case "$answer" in
		[Yy]|[Yy][Ee][Ss])
			echo "Rebooting to activate dwc_otg.speed=1..."
			if ! sudo systemctl reboot; then
				sudo reboot
			fi
			exit 0
			;;
		*) echo "Reboot later to activate dwc_otg.speed=1." ;;
	esac
}

initialize_privilege_mode
meshfirmware_check_pi_usb_host_speed

if [[ -n "${SUDO_USER:-}" ]]; then
	umask 022
fi

configure_usb_autosuspend

MIN_BYTES=$((50 * 1024))   # 50 KB in bytes
REPO_OWNER="meshcore-dev"
REPO_NAME="MeshCore"
RELEASE_INFO1_URL="https://flasher.meshcore.io/config.json"
RELEASE_INFO2_URL="https://flasher.meshcore.io/releases"
RELEASE_INFO1_FALLBACK_URL="https://apps.meshamerica.com/proxy/flasher/config.json"
RELEASE_INFO2_FALLBACK_URL="https://apps.meshamerica.com/proxy/flasher/releases"
KEYMIND_GITHUB_TREE_URL="https://api.github.com/repos/mikecarper/MeshCore/git/trees/keymindCascade?recursive=1"
KEYMIND_RAW_BASE_URL="https://raw.githubusercontent.com/mikecarper/MeshCore/keymindCascade"
KEYMIND_CASCADE_FALLBACK_URL="${KEYMIND_RAW_BASE_URL}/mesh-america/keymind-cascade-v1.16.0-provider.json"
KEYMIND_CASCADE_LOGGING_FALLBACK_URL="${KEYMIND_RAW_BASE_URL}/mesh-america/keymind-cascade-logging-v1.16.0-provider.json"
MESHCORE_BACKUP_TOOL_URL="https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/meshcore_backup.py"
MESHCORE_BACKUP_TOOL_VERSION="0.2.4"
MESHCORE_BACKUP_TOOL_SHA256="5183f5a250eb44380abb15801295a180dfe4d807b7705c54254a2d947db616f7"
OTAFIX_BOOT_APP_TOOL_URL="https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/otafix_boot_app.py"
OTAFIX_BOOT_APP_TOOL_SHA256="c01f77f5feb595d495165d065db44dc225b1e6fcc967b8c5952e38ab9ceb4f2e"
MESHCORE_USB_RESET_TOOL_URL="https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/meshcore_usb_reset.py"
MESHCORE_USB_RESET_TOOL_SHA256="31d11f95f9155a51b66bb0f650b332f386cc5d74562d043969255a2900bc4656"
MESHCORE_ESP32_BOOTLOADER_TOOL_URL="https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/meshcore_esp32_bootloader.py"
MESHCORE_ESP32_BOOTLOADER_TOOL_SHA256="da0b074ba01561917579cfcf5add75468a887d1dbf3bb21be8f7380cce32100d"
# Single-script distributions retain one reviewed, immutable fallback. A full
# checkout uses its generated sidecar, allowing compatible helper updates.
MESHCORE_PARTITION_EXPANSION_TOOL_URL="https://raw.githubusercontent.com/mikecarper/meshfirmware/e0c6ee2dce3ef5a80d3560577ab703a98900336d/tools/meshcore_partition_expansion.py"
MESHCORE_PARTITION_EXPANSION_TOOL_SHA256="f91b2102865ef6a7378dd6a072d83895d972b17826cd5f1981bd98d2a13f2f64"
MESHCORE_PARTITION_EXPANSION_TOOL_MANIFEST="meshcore_partition_expansion.json"
MESHCORE_PARTITION_EXPANSION_TOOL_API_VERSION=1
MESHCORE_PARTITION_EXPANSION_TOOL_PLAN_FORMAT="meshcore-usb-partition-expansion-v2"
MESHCORE_SERIAL_TOUCH_TOOL_URL="https://raw.githubusercontent.com/mikecarper/meshfirmware/main/tools/meshcore_serial_touch.py"
MESHCORE_SERIAL_TOUCH_TOOL_SHA256="b2309b4aa49d04c5a7bc54f11c5d2175b7e8cd938e2beddcaa119619e5c580e7"
USB_RESET_EXPECTED_IDENTITY=""
USB_RESET_FAILED=0
USB_RESET_RECOVERED_PORT=""
VENDORLIST="elecrow|heltec|lilygo|seeed|seed|studio|rak|wireless|wisblock|wismesh|raspberry|pi|pico|waveshare|promicro|uniteng|sensecap|wio|xiao"
RADIOLIST="sx1262|sx126x|sx1276|sx127x"
NORESET="no-reset"
DEFAULTRESET="default-reset"
USBRESET="usb-reset"
ESP32_OPERATION_BEFORE="$NORESET"
ESP32_SESSION_IS_S3=0
ESP32_NATIVE_ROM_READY=0
READMAC="read-mac"
FLASHID="flash-id"
READFLASH="read-flash"
WRITEFLASH="write-flash"
ERASEFLASH="erase-flash"
HARDRESET="hard-reset"
WATCHDOGRESET="watchdog-reset"
LOCKEDSERVICE=""
CHOSEN_FILE=""
BAUD="${3:-115200}"
DEFAULT_BAUDS=(57600 115200 38400 9600 19200 2400)
SERIAL_BAUD_CACHE=57600
SERIAL_IDLE_TIMEOUT=2.5 
SERIAL_TOTAL_TIMEOUT=7.5


# Settings for the repo
        GITHUB_API_URL="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases"
# Set Folders
         FIRMWARE_ROOT="${PWD_SCRIPT}/${REPO_OWNER}_${REPO_NAME}"
          DOWNLOAD_DIR="${FIRMWARE_ROOT}/downloads"
# Vars to get passed around and cached as files.
           CONFIG_FILE="${FIRMWARE_ROOT}/config.json"
   DEFAULT_CONFIG_FILE="$CONFIG_FILE"
    CONFIG_SOURCE_FILE="${FIRMWARE_ROOT}/00config_source.txt"
         RELEASES_FILE="${FIRMWARE_ROOT}/releases.json"
  SELECTED_DEVICE_FILE="${FIRMWARE_ROOT}/01device.txt"
     ARCHITECTURE_FILE="${FIRMWARE_ROOT}/02architecture.txt"
        ERASE_URL_FILE="${FIRMWARE_ROOT}/03erase.txt"
    SELECTED_ROLE_FILE="${FIRMWARE_ROOT}/04role.txt"
   SELECTED_TITLE_FILE="${FIRMWARE_ROOT}/04title.txt"
SELECTED_SUBTITLE_FILE="${FIRMWARE_ROOT}/04subtitle.txt"
 SELECTED_VERSION_FILE="${FIRMWARE_ROOT}/05version.txt"
    SELECTED_TYPE_FILE="${FIRMWARE_ROOT}/06type.txt"
     SELECTED_URL_FILE="${FIRMWARE_ROOT}/07selected_url.txt"
  DOWNLOADED_FILE_FILE="${FIRMWARE_ROOT}/08downloaded_file.txt"
      DEVICE_PORT_FILE="${FIRMWARE_ROOT}/09device_port_file.txt"
 DEVICE_PORT_NAME_FILE="${FIRMWARE_ROOT}/10device_port_name_file.txt"
AUTODETECT_DEVICE_FILE="${FIRMWARE_ROOT}/11autodetect_device_file.txt"
          ESPTOOL_FILE="${FIRMWARE_ROOT}/12esptool_file.txt"
       ERASE_FILE_FILE="${FIRMWARE_ROOT}/13erase_file.txt"




spinner() {
	# Print the spinner character (using \r to overwrite the same line)
	printf "\r%s" "${spinner_chars[spinner_index]}" >/dev/tty
	# Update the index, wrapping around to 0 when reaching the end of the array.
	spinner_index=$(((spinner_index + 1) % ${#spinner_chars[@]}))
}

classify_bin() {
	local f="$1"

	ensure_command xxd vim-common

	hex() {
		xxd -p -l "$2" -s "$1" "$f" 2>/dev/null | tr -d '\n'
	}

	byte_at() {
		hex "$1" 1
	}

	csv_escape() {
		local s="${1:-}"
		s=${s//\"/\"\"}
		printf '"%s"' "$s"
	}

	trim() {
		local s="${1:-}"
		s="${s#"${s%%[![:space:]]*}"}"
		s="${s%"${s##*[![:space:]]}"}"
		printf '%s' "$s"
	}

	looks_like_esp_image_at() {
		local off="$1"
		local magic segs mode

		magic=$(byte_at "$off")
		[[ "$magic" == "e9" ]] || return 1

		segs=$(byte_at $((off + 1)))
		mode=$(byte_at $((off + 2)))

		[[ -n "$segs" && -n "$mode" ]] || return 1

		local segs_dec=$((16#$segs))
		local mode_dec=$((16#$mode))

		(( segs_dec >= 1 && segs_dec <= 16 )) || return 1
		(( mode_dec >= 0 && mode_dec <= 3 )) || return 1

		return 0
	}

	parse_esptool_output() {
		local esptool_out="$1"

		detected_image_type=$(printf '%s\n' "$esptool_out" | sed -n 's/^Detected image type:[[:space:]]*//p' | head -n1)
		chip_id=$(printf '%s\n' "$esptool_out" | sed -n 's/^Chip ID:[[:space:]]*//p' | head -n1)
		project_name=$(printf '%s\n' "$esptool_out" | sed -n 's/^Project name:[[:space:]]*//p' | head -n1)
		app_version=$(printf '%s\n' "$esptool_out" | sed -n 's/^App version:[[:space:]]*//p' | head -n1)
		compile_time=$(printf '%s\n' "$esptool_out" | sed -n 's/^Compile time:[[:space:]]*//p' | head -n1)
		esp_idf=$(printf '%s\n' "$esptool_out" | sed -n 's/^ESP-IDF:[[:space:]]*//p' | head -n1)
		validation_hash=$(printf '%s\n' "$esptool_out" | sed -n 's/^Validation hash:[[:space:]]*//p' | sed 's/[[:space:]]*(valid).*//' | head -n1)

		detected_image_type=$(trim "$detected_image_type")
		chip_id=$(trim "$chip_id")
		project_name=$(trim "$project_name")
		app_version=$(trim "$app_version")
		compile_time=$(trim "$compile_time")
		esp_idf=$(trim "$esp_idf")
		validation_hash=$(trim "$validation_hash")
	}

	run_esptool_on_file() {
		local target="$1"
		pipx run --spec esptool python -m esptool image_info "$target" 2>/dev/null || true
	}

	run_esptool_on_offset_image() {
		local off="$1"
		local tmp

		tmp=$(mktemp)
		dd if="$f" of="$tmp" bs=1 skip="$off" status=none 2>/dev/null || true
		pipx run --spec esptool python -m esptool image_info "$tmp" 2>/dev/null || true
		rm -f "$tmp"
	}

	local b0 b1000 b8000 b10000 result
	local img0=0 img1000=0 img10000=0 img150000=0
	local size_bytes
	local esptool_out=""
	local detected_image_type=""
	local chip_id=""
	local project_name=""
	local app_version=""
	local compile_time=""
	local esp_idf=""
	local validation_hash=""

	b0=$(hex 0x0 1)
	b1000=$(hex 0x1000 1)
	b8000=$(hex 0x8000 2)
	b10000=$(hex 0x10000 1)
	size_bytes=$(stat -c '%s' "$f" 2>/dev/null || wc -c < "$f")

	looks_like_esp_image_at 0x0     && img0=1
	looks_like_esp_image_at 0x1000  && img1000=1
	looks_like_esp_image_at 0x10000 && img10000=1
	looks_like_esp_image_at 0x150000 && img150000=1

	if [[ "$b8000" == "aa50" && ( $img10000 -eq 1 || $img150000 -eq 1 ) ]]; then
		result="HAS_PARTITION_TABLE_AND_APP"
	elif [[ $img0 -eq 1 && "$b8000" != "aa50" && ( $img10000 -eq 1 || $img150000 -eq 1 ) ]]; then
		result="MULTI_IMAGE_NO_PARTITION_TABLE"
	elif [[ $img0 -eq 1 && "$b8000" != "aa50" && $img10000 -eq 0 ]]; then
		result="LIKELY_SINGLE"
	elif [[ "$b8000" == "ffff" && $img0 -eq 0 && $img1000 -eq 0 && $img10000 -eq 0 && $img150000 -eq 0 ]]; then
		result="DATA_IMAGE"
	elif [[ $img0 -eq 0 && $img1000 -eq 0 && "$b8000" != "aa50" && $img10000 -eq 0 && $img150000 -eq 0 ]]; then
		result="NON_ESP_OR_UNKNOWN"
	else
		result="AMBIGUOUS"
	fi

	if command -v pipx >/dev/null 2>&1; then
		case "$result" in
			LIKELY_SINGLE)
				if [[ $img0 -eq 1 ]]; then
					esptool_out=$(run_esptool_on_file "$f")
				fi
				;;
			MULTI_IMAGE_NO_PARTITION_TABLE)
				if [[ $img0 -eq 1 ]]; then
					esptool_out=$(run_esptool_on_file "$f")
				fi
				;;
			HAS_PARTITION_TABLE_AND_APP)
				if [[ $img10000 -eq 1 ]]; then
					esptool_out=$(run_esptool_on_offset_image 0x10000)
				elif [[ $img150000 -eq 1 ]]; then
					esptool_out=$(run_esptool_on_offset_image 0x150000)
				fi
				;;
		esac

		if [[ -n "$esptool_out" ]]; then
			parse_esptool_output "$esptool_out"
		fi
	fi

	csv_escape "$f"; printf ','
	csv_escape "${size_bytes:-}"; printf ','
	csv_escape "${b0:-}"; printf ','
	csv_escape "${b1000:-}"; printf ','
	csv_escape "${b8000:-}"; printf ','
	csv_escape "${b10000:-}"; printf ','
	csv_escape "$img0"; printf ','
	csv_escape "$img1000"; printf ','
	csv_escape "$img10000"; printf ','
	csv_escape "$result"; printf ','
	csv_escape "$detected_image_type"; printf ','
	csv_escape "$chip_id"; printf ','
	csv_escape "$project_name"; printf ','
	csv_escape "$app_version"; printf ','
	csv_escape "$compile_time"; printf ','
	csv_escape "$esp_idf"; printf ','
	csv_escape "$validation_hash"
	printf '\n'
}

esp_filename_layout_hint() {
	local file="$1"
	local name=""

	name="${file##*/}"
	shopt -s nocasematch
	case "$name" in
		*merged.bin|*cleanInstall.bin|*factory.bin)
			echo "merged"
			;;
		*.bin)
			echo "app-only"
			;;
		*)
			echo "unknown"
			;;
	esac
	shopt -u nocasematch
}

esp_firmware_layout() {
	local file="$1" classification="" result=""

	[[ -f "$file" ]] || {
		echo "unknown"
		return 1
	}

	classification="$(classify_bin "$file")"
	result=$(printf '%s\n' "$classification" | cut -d',' -f10 | sed 's/^"//; s/"$//')

	case "$result" in
		HAS_PARTITION_TABLE_AND_APP|MULTI_IMAGE_NO_PARTITION_TABLE)
			echo "merged"
			;;
		LIKELY_SINGLE)
			echo "app-only"
			;;
		*)
			echo "unknown"
			;;
	esac
}

esp32_image_flash_mode() {
	local file=$1 mode_byte=""

	[[ -f "$file" ]] || return 1
	mode_byte="$(od -An -tu1 -j2 -N1 -- "$file" 2>/dev/null | tr -d '[:space:]')"
	case "$mode_byte" in
		0) printf '%s\n' qio ;;
		1) printf '%s\n' qout ;;
		2) printf '%s\n' dio ;;
		3) printf '%s\n' dout ;;
		*) return 1 ;;
	esac
}

esp32_validate_image_for_device() {
	local device=$1 file=$2 layout=$3 flash_mode=""

	case "${device,,}" in
		*station*g2*) ;;
		*) return 0 ;;
	esac

	# Both a merged image's first-stage bootloader and an app-only image carry
	# the SPI flash mode in byte 2 of their ESP image header. Report the mode for
	# Station G2 images, but leave compatibility decisions to the user instead of
	# refusing an otherwise valid image.
	[[ "$layout" == "merged" || "$layout" == "app-only" ]] || return 0
	flash_mode="$(esp32_image_flash_mode "$file" 2>/dev/null || true)"
	if [[ "$flash_mode" == "dio" || "$flash_mode" == "qio" ]]; then
		echo "Station G2 image flash mode: ${flash_mode^^}."
	else
		echo "Warning: Station G2 image reports ${flash_mode:-an unreadable flash mode}; continuing at user request." >&2
	fi
	return 0
}

describe_flash_action() {
	local action="${1:-}"

	case "$action" in
		flash-wipe)   printf 'new install (erase + install)' ;;
		flash-update) printf 'update' ;;
		*)            printf 'unknown' ;;
	esac
}

expand_home_path() {
	local path="${1:-}" prefix=""

	if [[ "$path" == file://* ]]; then
		prefix="file://"
		path="${path#file://}"
	fi

	case "$path" in
		\~)
			path="$HOME"
			;;
		\~/*)
			path="${HOME}/${path:2}"
			;;
	esac

	printf '%s%s' "$prefix" "$path"
}

esp_merged_sibling_selection() {
	local selection="${1:-}" base suffix stem lower_stem

	[[ -n "$selection" ]] || return 1
	base="${selection%%[\?#]*}"
	suffix="${selection:${#base}}"
	[[ "${base,,}" == *.bin ]] || return 1
	stem="${base%.*}"
	lower_stem="${stem,,}"
	case "$lower_stem" in
		*-merged|*_merged|*cleaninstall|*factory|*freshinstall*) return 1 ;;
	esac
	printf '%s-merged.bin%s\n' "$stem" "$suffix"
}

esp_app_sibling_selection() {
	local selection="${1:-}" base suffix stem lower_stem app_stem

	[[ -n "$selection" ]] || return 1
	base="${selection%%[\?#]*}"
	suffix="${selection:${#base}}"
	[[ "${base,,}" == *.bin ]] || return 1
	stem="${base%.*}"
	lower_stem="${stem,,}"
	case "$lower_stem" in
		*-merged) app_stem="${stem:0:${#stem}-7}" ;;
		*_merged) app_stem="${stem:0:${#stem}-7}" ;;
		*) return 1 ;;
	esac
	[[ -n "$app_stem" ]] || return 1
	printf '%s.bin%s\n' "$app_stem" "$suffix"
}

firmware_selection_url() {
	local selection="${1:-}"

	[[ -n "$selection" ]] || return 1
	[[ "$selection" == file:///* ]] && selection="${selection#file://}"
	selection="$(expand_home_path "$selection")"
	case "$selection" in
		http://*|https://*) printf '%s\n' "$selection" ;;
		/firmware/*|/releases/*) printf 'https://flasher.meshcore.io%s\n' "$selection" ;;
		/*) printf '%s\n' "$selection" ;;
		*) printf 'https://flasher.meshcore.io/%s\n' "$selection" ;;
	esac
}

firmware_selection_exists() {
	local resolved=""

	resolved="$(firmware_selection_url "${1:-}" 2>/dev/null || true)"
	[[ -n "$resolved" ]] || return 1
	if [[ "$resolved" =~ ^https?:// ]]; then
		wget -q --spider --timeout=10 --tries=1 "$resolved"
	else
		[[ -f "$resolved" ]]
	fi
}

download_firmware_selection() {
	local selection="${1:-}" resolved=""

	resolved="$(firmware_selection_url "$selection")" || return 1
	URL_PATH="$selection"
	case "$resolved" in
		http://*|https://*)
			URL="$resolved"
			download_and_verify "$URL" "$DOWNLOADED_FILE_FILE" 1 "Firmware"
			;;
		*)
			if [[ ! -f "$resolved" ]]; then
				echo "Firmware file not found: $resolved" >&2
				return 1
			fi
			printf '%s\n' "$resolved" > "$DOWNLOADED_FILE_FILE"
			;;
	esac
}

detect_custom_firmware_type() {
	local selection="${1:-}" arch_lc="${2,,}" check="" name_lc=""

	[[ -n "$selection" ]] || return 0

	check="$selection"
	[[ "$check" == file:///* ]] && check="${check#file://}"
	check="${check%%[\?#]*}"
	name_lc="${check##*/}"
	name_lc="${name_lc,,}"

	if [[ "$arch_lc" == esp32* ]]; then
		case "$name_lc" in
			*merged.bin|*cleaninstall.bin|*factory.bin|*freshinstall*.bin|*install*.bin)
				printf '%s' "flash-wipe"
				return 0
				;;
			*update.bin|*upgrade.bin|*ota.bin)
				printf '%s' "flash-update"
				return 0
				;;
			*.bin)
				case "$(esp_filename_layout_hint "$name_lc" 2>/dev/null || true)" in
					merged)
						printf '%s' "flash-wipe"
						return 0
						;;
					app-only)
						printf '%s' "flash-update"
						return 0
						;;
				esac
				;;
		esac
	else
		case "$name_lc" in
			*.uf2|*.hex)
				printf '%s' "flash-wipe"
				return 0
				;;
			*-ota.zip|*update*.zip|*upgrade*.zip|*.zip)
				printf '%s' "flash-update"
				return 0
				;;
		esac
	fi
}

apply_custom_firmware_selection() {
	local selection="${1:-}" detected_type=""

	selection="$(expand_home_path "$selection")"
	CHOSEN_FILE="$selection"
	VERSION="custom"
	detected_type="$(detect_custom_firmware_type "$selection" "$ARCHITECTURE")"
	if [[ -n "$detected_type" ]]; then
		TYPE="$detected_type"
		echo "Auto-detected custom firmware as: $(describe_flash_action "$TYPE")"
	else
		echo "Could not determine install mode from the custom filename; the flash step will inspect it again."
	fi
}

latest_custom_firmware_file() {
	local required_ext="${1:-}" custom_dir latest

	custom_dir="${DOWNLOAD_DIR}/custom"
	[[ -d "$custom_dir" ]] || return 1

	if [[ -n "$required_ext" ]]; then
		latest="$(
			find "$custom_dir" -maxdepth 1 -type f -iname "*${required_ext}" -printf '%T@\t%p\n' 2>/dev/null \
				| sort -nr \
				| sed -n $'1{s/^[^\t]*\t//;p;}' \
				|| true
		)"
	else
		latest="$(
			find "$custom_dir" -maxdepth 1 -type f -printf '%T@\t%p\n' 2>/dev/null \
				| sort -nr \
				| sed -n $'1{s/^[^\t]*\t//;p;}' \
				|| true
		)"
	fi

	[[ -n "$latest" && -f "$latest" ]] || return 1
	printf '%s\n' "$latest"
}

format_human_age() {
	local age_seconds="${1:-0}" rounded_minutes days hours minutes
	local day_suffix="s" hour_suffix="s" minute_suffix="s"

	[[ "$age_seconds" =~ ^-?[0-9]+$ ]] || return 1
	(( age_seconds < 0 )) && age_seconds=0

	# Round to the nearest minute, with 30 seconds rounding up.
	rounded_minutes=$(( (age_seconds + 30) / 60 ))
	days=$(( rounded_minutes / 1440 ))
	hours=$(( (rounded_minutes % 1440) / 60 ))
	minutes=$(( rounded_minutes % 60 ))

	[[ "$days" -eq 1 ]] && day_suffix=""
	[[ "$hours" -eq 1 ]] && hour_suffix=""
	[[ "$minutes" -eq 1 ]] && minute_suffix=""

	if (( days > 0 )); then
		printf '%d day%s, %d hour%s, %d minute%s old' \
			"$days" "$day_suffix" "$hours" "$hour_suffix" "$minutes" "$minute_suffix"
	elif (( hours > 0 )); then
		printf '%d hour%s, %d minute%s old' \
			"$hours" "$hour_suffix" "$minutes" "$minute_suffix"
	else
		printf '%d minute%s old' "$minutes" "$minute_suffix"
	fi
}

custom_firmware_file_age() {
	local firmware_file="${1:-}" now modified

	[[ -f "$firmware_file" ]] || return 1
	now="$(date +%s)"
	modified="$(stat -c %Y -- "$firmware_file")"
	format_human_age "$(( now - modified ))"
}

print_latest_custom_firmware_option() {
	local required_ext="${1:-}" latest age age_label=""

	latest="$(latest_custom_firmware_file "$required_ext" || true)"
	if [[ -n "$latest" ]]; then
		age="$(custom_firmware_file_age "$latest" || true)"
		[[ -n "$age" ]] && age_label=" ($age)"
		echo "Custom folder: ${DOWNLOAD_DIR}/custom"
		echo "  latest) $(basename -- "$latest")${age_label}"
		echo "          $latest"
	else
		echo "Custom folder: ${DOWNLOAD_DIR}/custom"
		echo "  No custom firmware files ending with ${required_ext} found."
	fi
}

show_help() {
	echo "Usage: $(basename "$0") [OPTIONS]"
	echo ""
	echo "Options:"
	echo "  --version VERSION   Specify the version to use."
	echo "  --install           Set the operation to 'install'."
	echo "  --update            Set the operation to 'update'."
	echo "  --run               Automatically run the update script without prompting."
	echo "  -h, --help          Display this help message and exit."
	exit 0
}

# Parse command-line arguments.
parse_args() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
		-h | --help)
			show_help
			;;
		*)
			echo "Unknown option: $1"
			show_help
			;;
		esac
	done
}

# Check for an active internet connection.
check_internet() {
	local domain
	domain=$(echo "$GITHUB_API_URL" | sed -E 's|https?://([^/]+)/.*|\1|')
	if ping -c1 -W2 "$domain" >/dev/null 2>&1; then
		return 0
	else
		return 1
	fi
}

detect_package_manager() {
	if [[ -n "$PACKAGE_MANAGER" ]]; then
		return 0
	fi

	for PACKAGE_MANAGER in pacman dnf apt-get; do
		if command -v "$PACKAGE_MANAGER" >/dev/null 2>&1; then
			echo "Using ${PACKAGE_MANAGER} for system packages." >&2
			return 0
		fi
	done

	PACKAGE_MANAGER=""
	echo "No supported package manager found (pacman, dnf, or apt-get)." >&2
	return 1
}

package_name_for_manager() {
	local package_name="$1"

	case "${PACKAGE_MANAGER}:${package_name}" in
		pacman:python3) package_name="python" ;;
		pacman:pip) package_name="python-pip" ;;
		pacman:pipx) package_name="python-pipx" ;;
		pacman:vim-common) package_name="tinyxxd" ;;
		dnf:pip|apt-get:pip) package_name="python3-pip" ;;
	esac

	printf '%s\n' "$package_name"
}

apt_update_or_use_cached_metadata() {
	local answer=""
	local tty_path="${MESHFIRMWARE_TTY:-/dev/tty}"

	if sudo apt-get update; then
		PACKAGE_METADATA_UPDATED=1
		return 0
	fi

	echo >&2
	echo "apt-get update failed. Existing cached package indexes may still be usable." >&2
	echo "Continuing can install older packages, but package authentication will remain enabled." >&2
	if ! read -r -p "Continue using cached apt package indexes? [y/N] " answer < "$tty_path"; then
		echo "Unable to read a response; package installation cancelled." >&2
		return 1
	fi
	case "$answer" in
		y|Y|yes|YES|Yes)
			PACKAGE_METADATA_UPDATED=1
			echo "Continuing with cached apt package indexes." >&2
			return 0
			;;
		*)
			echo "Package installation cancelled." >&2
			return 1
			;;
	esac
}

install_packages() {
	if no_sudo_mode; then
		echo "No-sudo mode cannot install missing package(s): $*" >&2
		return 1
	fi
	detect_package_manager || return 1

	local package_name
	local -a packages=()
	for package_name in "$@"; do
		packages+=("$(package_name_for_manager "$package_name")")
	done

	case "$PACKAGE_MANAGER" in
		pacman)
			sudo pacman -S --needed --noconfirm "${packages[@]}"
			;;
		dnf)
			sudo dnf install -y "${packages[@]}"
			;;
		apt-get)
			if (( ! PACKAGE_METADATA_UPDATED )); then
				apt_update_or_use_cached_metadata || return 1
			fi
			sudo apt-get install -y "${packages[@]}"
			;;
	esac
}

ensure_command() {
	local command_name=$1
	shift || true

	if command -v "$command_name" >/dev/null 2>&1; then
		return 0
	fi
	if no_sudo_mode; then
		echo "Required command '$command_name' is missing; no-sudo mode refuses package installation." >&2
		return 1
	fi

	echo "Installing ${command_name}" >&2
	if [ "$#" -gt 0 ]; then
		install_packages "$@"
	else
		install_packages "$command_name"
	fi
}

ensure_pipx_uv_backend() {
	local resolved_backend="" uv_binary=""

	ensure_command pipx || return 1
	export PATH="${HOME}/.local/bin:${PATH}"
	hash -r

	uv_binary="$(pipx environment --value PIPX_UV_BINARY 2>/dev/null || true)"
	if [[ -n "$uv_binary" && -x "$uv_binary" ]]; then
		export PIPX_DEFAULT_BACKEND=uv
		resolved_backend="$(pipx environment --value PIPX_RESOLVED_BACKEND 2>/dev/null || true)"
		if [[ "$resolved_backend" == "uv" ]]; then
			return 0
		fi
	fi

	# uv does not publish binaries for every platform supported by pipx (notably
	# older 32-bit Raspberry Pi systems). pipx's pip backend remains fully
	# supported for every command this script uses, so lack of uv is not fatal.
	export PIPX_DEFAULT_BACKEND=pip
	echo "pipx uv backend is unavailable; using the standard pip backend."
	return 0
}

print_command() {
	local arg

	printf '  '
	for arg in "$@"; do
		printf '%q ' "$arg"
	done
	printf '\n'
}

choose_flash_execution_mode() {
	local target=$1
	local choice

	while true; do
		echo "Choose execution mode for ${target}:" >/dev/tty
		echo "  1) run commands" >/dev/tty
		echo "  2) echo commands only" >/dev/tty
		read -r -p "Selection [1/2, Enter=1]: " choice </dev/tty
		choice="${choice:-1}"
		case "$choice" in
			1|run|Run|RUN)
				printf '%s\n' "run"
				return 0
				;;
			2|echo|Echo|ECHO|dry-run|dryrun)
				printf '%s\n' "echo"
				return 0
				;;
			*)
				echo "Please enter 1 or 2." >/dev/tty
				;;
		esac
	done
}

meshcore_backup_role_hint() {
	local role="${1,,}"
	case "$role" in
		companion*) printf '%s\n' companion ;;
		repeater*)  printf '%s\n' repeater ;;
		room*)      printf '%s\n' room-server ;;
		sensor*)    printf '%s\n' sensor ;;
		kiss*)      printf '%s\n' kiss ;;
		*)          printf '%s\n' auto ;;
	esac
}

meshcore_backup_tool_version_matches() {
	local tool="$1"
	local output="" actual_hash=""
	[[ -f "$tool" ]] || return 1
	command -v python3 >/dev/null 2>&1 || return 1
	actual_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$tool" 2>/dev/null)" || return 1
	[[ "$actual_hash" == "$MESHCORE_BACKUP_TOOL_SHA256" ]] || return 1
	output="$(python3 "$tool" version 2>/dev/null)" || return 1
	grep -Fq -- '"ok": true' <<<"$output" \
		&& grep -Fq -- "\"tool_version\": \"${MESHCORE_BACKUP_TOOL_VERSION}\"" <<<"$output" \
		&& grep -Fq -- '"schema": "org.meshfirmware.meshcore-backup/v1"' <<<"$output"
}

resolve_meshcore_backup_tool() {
	local local_tool="${PWD_SCRIPT}/tools/meshcore_backup.py"
	local tool_dir="${FIRMWARE_ROOT}/tools"
	local cached_tool="${tool_dir}/meshcore_backup.py"
	local partial_tool="${cached_tool}.partial"

	if [[ -f "$local_tool" ]]; then
		if meshcore_backup_tool_version_matches "$local_tool"; then
			printf '%s\n' "$local_tool"
			return 0
		fi
		echo "The bundled MeshCore backup helper does not match required version ${MESHCORE_BACKUP_TOOL_VERSION}." >&2
		return 1
	fi
	if meshcore_backup_tool_version_matches "$cached_tool"; then
		printf '%s\n' "$cached_tool"
		return 0
	fi

	mkdir -p "$tool_dir"
	echo "Downloading the MeshCore logical-backup helper..." >&2
	if ! curl -fL --retry 2 --connect-timeout 10 -o "$partial_tool" "$MESHCORE_BACKUP_TOOL_URL"; then
		rm -f "$partial_tool"
		return 1
	fi
	if [[ ! -s "$partial_tool" ]] || (( $(wc -c < "$partial_tool") < 1024 )); then
		echo "The downloaded MeshCore backup helper is missing or unexpectedly small." >&2
		rm -f "$partial_tool"
		return 1
	fi
	if ! meshcore_backup_tool_version_matches "$partial_tool"; then
		echo "The downloaded MeshCore backup helper did not match required version ${MESHCORE_BACKUP_TOOL_VERSION}." >&2
		rm -f "$partial_tool"
		return 1
	fi
	mv -f "$partial_tool" "$cached_tool"
	printf '%s\n' "$cached_tool"
}

meshcore_usb_reset_tool_hash_matches() {
	local tool=$1 actual_hash=""
	[[ -f "$tool" ]] || return 1
	actual_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read().replace(b"\r\n", b"\n")).hexdigest())' "$tool" 2>/dev/null)" || return 1
	[[ "$actual_hash" == "$MESHCORE_USB_RESET_TOOL_SHA256" ]]
}

resolve_meshcore_usb_reset_tool() {
	local local_tool="${PWD_SCRIPT}/tools/meshcore_usb_reset.py"
	local tool_dir="${FIRMWARE_ROOT}/tools"
	local cached_tool="${tool_dir}/meshcore_usb_reset.py" partial_tool=""
	command -v python3 >/dev/null 2>&1 || {
		echo "USB connection recovery needs Python 3." >&2
		return 1
	}
	if [[ -f "$local_tool" ]]; then
		if meshcore_usb_reset_tool_hash_matches "$local_tool"; then
			printf '%s\n' "$local_tool"
			return 0
		fi
		echo "The bundled USB recovery helper does not match this script; refusing to run it." >&2
		return 1
	fi
	if meshcore_usb_reset_tool_hash_matches "$cached_tool"; then
		printf '%s\n' "$cached_tool"
		return 0
	fi
	mkdir -p "$tool_dir" || return 1
	partial_tool="$(mktemp "${cached_tool}.partial.XXXXXX")" || return 1
	echo "Downloading the USB connection recovery helper..." >&2
	if ! curl -fL --retry 2 --connect-timeout 10 --max-time 30 \
		-o "$partial_tool" "$MESHCORE_USB_RESET_TOOL_URL" \
		|| ! meshcore_usb_reset_tool_hash_matches "$partial_tool"; then
		echo "The USB recovery helper could not be downloaded and verified." >&2
		rm -f -- "$partial_tool"
		return 1
	fi
	if ! mv -f -- "$partial_tool" "$cached_tool"; then
		rm -f -- "$partial_tool"
		return 1
	fi
	printf '%s\n' "$cached_tool"
}

meshcore_serial_touch_tool_hash_matches() {
	local tool=$1 actual_hash=""
	[[ -f "$tool" ]] || return 1
	actual_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read().replace(b"\r\n", b"\n")).hexdigest())' "$tool" 2>/dev/null)" || return 1
	[[ "$actual_hash" == "$MESHCORE_SERIAL_TOUCH_TOOL_SHA256" ]]
}

resolve_meshcore_serial_touch_tool() {
	local local_tool="${PWD_SCRIPT}/tools/meshcore_serial_touch.py"
	local tool_dir="${FIRMWARE_ROOT}/tools"
	local cached_tool="${tool_dir}/meshcore_serial_touch.py" partial_tool="" identity_helper=""
	# The new helper shares the existing, pinned physical-identity/owner checks.
	identity_helper="$(resolve_meshcore_usb_reset_tool)" || return 1
	if [[ -f "$local_tool" ]]; then
		if meshcore_serial_touch_tool_hash_matches "$local_tool" \
			&& [[ "$(dirname "$identity_helper")" == "$(dirname "$local_tool")" ]]; then
			printf '%s\n' "$local_tool"
			return 0
		fi
		echo "The bundled serial-touch helpers do not match this script; refusing to run them." >&2
		return 1
	fi
	[[ "$(dirname "$identity_helper")" == "$tool_dir" ]] || {
		echo "Keep both USB helper files together with the flasher; refusing a mixed helper installation." >&2
		return 1
	}
	if meshcore_serial_touch_tool_hash_matches "$cached_tool"; then
		printf '%s\n' "$cached_tool"
		return 0
	fi
	mkdir -p "$tool_dir" || return 1
	partial_tool="$(mktemp "${cached_tool}.partial.XXXXXX")" || return 1
	if ! curl -fL --retry 2 --connect-timeout 10 --max-time 30 \
		-o "$partial_tool" "$MESHCORE_SERIAL_TOUCH_TOOL_URL" \
		|| ! meshcore_serial_touch_tool_hash_matches "$partial_tool"; then
		echo "The serial-touch helper could not be downloaded and verified." >&2
		rm -f -- "$partial_tool"
		return 1
	fi
	if ! mv -f -- "$partial_tool" "$cached_tool"; then
		rm -f -- "$partial_tool"
		return 1
	fi
	printf '%s\n' "$cached_tool"
}

meshcore_esp32_bootloader_tool_hash_matches() {
	local tool=$1 actual_hash=""
	[[ -f "$tool" ]] || return 1
	actual_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read().replace(b"\r\n", b"\n")).hexdigest())' "$tool" 2>/dev/null)" || return 1
	[[ "$actual_hash" == "$MESHCORE_ESP32_BOOTLOADER_TOOL_SHA256" ]]
}

meshcore_partition_expansion_tool_hash_matches() {
	local tool=$1 expected_hash=${2:-$MESHCORE_PARTITION_EXPANSION_TOOL_SHA256} expected_bytes=${3:-}
	[[ -f "$tool" ]] || return 1
	# Inspect bytes only: never import/run code before integrity validation.
	python3 - "$tool" "$expected_hash" "$expected_bytes" <<'PY'
import hashlib, pathlib, re, sys
path, expected, count = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
try:
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or path.stat().st_size > 524288:
        raise ValueError()
    data = path.read_bytes().replace(b"\r\n", b"\n")
    valid = (0 < len(data) <= 262144 and hashlib.sha256(data).hexdigest() == expected
             and (not count or len(data) == int(count)))
except (OSError, ValueError):
    valid = False
sys.exit(0 if valid else 1)
PY
}

meshcore_partition_expansion_manifest_values() {
	python3 - "$1" "$MESHCORE_PARTITION_EXPANSION_TOOL_API_VERSION" "$MESHCORE_PARTITION_EXPANSION_TOOL_PLAN_FORMAT" <<'PY'
import json, pathlib, re, sys
def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate metadata key")
        result[key] = value
    return result
try:
    path = pathlib.Path(sys.argv[1])
    if path.stat().st_size > 4096:
        raise ValueError("oversized manifest")
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    fields = {"schema", "helper", "api_version", "plan_format", "sha256", "bytes"}
    if (not isinstance(data, dict) or set(data) != fields
            or data["schema"] != "org.meshfirmware.partition-helper/v1"
            or data["helper"] != "meshcore_partition_expansion.py"
            or type(data["api_version"]) is not int or data["api_version"] != int(sys.argv[2])
            or data["plan_format"] != sys.argv[3]
            or not isinstance(data["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", data["sha256"])
            or type(data["bytes"]) is not int or not 0 < data["bytes"] <= 262144):
        raise ValueError("unsupported API, format or invalid metadata")
    print(str(data["sha256"]) + "\t" + str(data["bytes"]))
except (OSError, ValueError, TypeError):
    print("Partition helper manifest is invalid or incompatible; update the complete flasher checkout. No helper was executed.", file=sys.stderr)
    sys.exit(1)
PY
}

resolve_meshcore_partition_expansion_tool() {
	local local_tool="${PWD_SCRIPT}/tools/meshcore_partition_expansion.py"
	local manifest="${PWD_SCRIPT}/tools/${MESHCORE_PARTITION_EXPANSION_TOOL_MANIFEST}"
	local tool_dir="${FIRMWARE_ROOT}/tools"
	local cached_tool="${tool_dir}/meshcore_partition_expansion.py" partial_tool=""
	local expected_hash="$MESHCORE_PARTITION_EXPANSION_TOOL_SHA256" expected_bytes="" fields=""
	if [[ -f "$manifest" ]]; then
		fields="$(meshcore_partition_expansion_manifest_values "$manifest")" || return 1
		read -r expected_hash expected_bytes <<< "$fields"
		if [[ ! -f "$local_tool" ]]; then
			echo "The partition helper checkout is incomplete; update the helper and its manifest together." >&2
			return 1
		fi
	fi
	if [[ -f "$local_tool" ]]; then
		if meshcore_partition_expansion_tool_hash_matches "$local_tool" "$expected_hash" "$expected_bytes"; then
			printf '%s\n' "$local_tool"
			return 0
		fi
		echo "The bundled partition-expansion helper does not match its verified manifest; refusing to run it. Update the complete checkout. Developers: regenerate tools/meshcore_partition_expansion.json after compatible helper changes." >&2
		return 1
	fi
	if meshcore_partition_expansion_tool_hash_matches "$cached_tool"; then
		printf '%s\n' "$cached_tool"
		return 0
	fi
	mkdir -p "$tool_dir" || return 1
	partial_tool="$(mktemp "${cached_tool}.partial.XXXXXX")" || return 1
	if ! curl -fL --retry 2 --connect-timeout 10 --max-time 30 --max-filesize 262144 \
		-o "$partial_tool" "$MESHCORE_PARTITION_EXPANSION_TOOL_URL" \
		|| ! meshcore_partition_expansion_tool_hash_matches "$partial_tool"; then
		echo "The partition-expansion helper could not be downloaded and verified." >&2
		rm -f -- "$partial_tool"
		return 1
	fi
	if ! mv -f -- "$partial_tool" "$cached_tool"; then
		rm -f -- "$partial_tool"
		return 1
	fi
	printf '%s\n' "$cached_tool"
}

resolve_meshcore_esp32_bootloader_tool() {
	local local_tool="${PWD_SCRIPT}/tools/meshcore_esp32_bootloader.py"
	local tool_dir="${FIRMWARE_ROOT}/tools"
	local cached_tool="${tool_dir}/meshcore_esp32_bootloader.py" partial_tool="" identity_helper=""
	# The new helper shares the existing, pinned physical-identity/owner checks.
	identity_helper="$(resolve_meshcore_usb_reset_tool)" || return 1
	if [[ -f "$local_tool" ]]; then
		if meshcore_esp32_bootloader_tool_hash_matches "$local_tool" \
			&& [[ "$(dirname "$identity_helper")" == "$(dirname "$local_tool")" ]]; then
			printf '%s\n' "$local_tool"
			return 0
		fi
		echo "The bundled ESP32 bootloader helpers do not match this script; refusing to run them." >&2
		return 1
	fi
	[[ "$(dirname "$identity_helper")" == "$tool_dir" ]] || {
		echo "Keep both USB helper files together with the flasher; refusing a mixed helper installation." >&2
		return 1
	}
	if meshcore_esp32_bootloader_tool_hash_matches "$cached_tool"; then
		printf '%s\n' "$cached_tool"
		return 0
	fi
	mkdir -p "$tool_dir" || return 1
	partial_tool="$(mktemp "${cached_tool}.partial.XXXXXX")" || return 1
	if ! curl -fL --retry 2 --connect-timeout 10 --max-time 30 \
		-o "$partial_tool" "$MESHCORE_ESP32_BOOTLOADER_TOOL_URL" \
		|| ! meshcore_esp32_bootloader_tool_hash_matches "$partial_tool"; then
		echo "The ESP32 bootloader helper could not be downloaded and verified." >&2
		rm -f -- "$partial_tool"
		return 1
	fi
	if ! mv -f -- "$partial_tool" "$cached_tool"; then
		rm -f -- "$partial_tool"
		return 1
	fi
	printf '%s\n' "$cached_tool"
}

esp32_native_usb_mode() {
	local helper="" output=""
	helper="$(resolve_meshcore_esp32_bootloader_tool)" || return 1
	output="$(python3 "$helper" --port "$1" --inspect)" || return 1
	python3 -c '
import json, sys
r = json.loads(sys.argv[1])
mode = r.get("native_mode")
if r.get("status") != "inspected" or mode not in ("tinyusb", "hardware_jtag", "unknown"):
    raise SystemExit(1)
print(mode)
' "$output"
}

request_esp32_tinyusb_bootloader() {
	local port=$1 helper="" snapshot="" result="" usb_path="" path_stem=""
	if no_sudo_mode; then
		echo "MCFIRMWARE_NO_SUDO=1: direct TinyUSB bootloader entry requires elevated USB access and is disabled." >&2
		return 1
	fi
	helper="$(resolve_meshcore_esp32_bootloader_tool)" || return 1
	snapshot="$(python3 "$helper" --port "$port" --inspect)" || return 1
	# A tty number can be recycled between discovery and recovery. Bind this
	# fresh helper snapshot to the ORIGINAL selected serial and physical path,
	# not merely to itself, before issuing any USB control request.
	usb_path="$(python3 -c '
import json, re, sys
r = json.loads(sys.argv[1])
identity = r.get("identity", {})
normalize = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
serial = identity.get("usb_serial", "")
path = identity.get("usb_path", "")
expected = sys.argv[2]
if r.get("status") != "inspected" or r.get("native_mode") != "tinyusb" or not expected:
    raise SystemExit(1)
if not isinstance(serial, str) or normalize(serial) != normalize(expected):
    raise SystemExit(1)
if not isinstance(path, str) or not path.startswith("/sys/devices/") or any(c.isspace() for c in path):
    raise SystemExit(1)
print(path)
' "$snapshot" "${ESP32_FLASH_EXPECTED_SERIAL:-}")" || {
		echo "The TinyUSB snapshot does not match the selected ESP32 serial; refusing its bootloader request." >&2
		return 1
	}
	path_stem="$(udevadm info --query=property --path="$usb_path" 2>/dev/null \
		| sed -n 's/^ID_PATH=//p' | head -n1)"
	# This is a USB DEVICE node: ID_PATH already omits its CDC interface.
	# Applying the tty stem helper here would mistake a two-level port number
	# (for example 0:1.2) for an interface and remove part of the physical path.
	if [[ -z "${ESP32_FLASH_EXPECTED_PATH_STEM:-}" \
		|| "$path_stem" != "$ESP32_FLASH_EXPECTED_PATH_STEM" ]]; then
		echo "The TinyUSB snapshot does not match the selected ESP32 physical USB path; refusing its bootloader request." >&2
		return 1
	fi
	# No tty open, SLIP bytes, USB bus reset, or hub power operation. A request
	# acknowledgement (or reset-induced disconnect) is NOT proof of a ROM session.
	result="$(timeout --kill-after=2 10 sudo -n python3 "$helper" \
		--port "$port" --expected-identity "$snapshot" --timeout 5)" || return 1
	python3 -c '
import json, sys
r, saved = map(json.loads, sys.argv[1:])
if r.get("status") != "request_issued" or r.get("native_mode") != "tinyusb" or r.get("identity") != saved.get("identity"):
    raise SystemExit(1)
' "$result" "$snapshot"
}

verify_esp32_mac_matches_usb_serial() {
	local serial=""
	serial="$(normalize_usb_serial_identity "$1")"
	# Native Espressif USB serials are the chip MAC, sometimes with colons.
	# Board-defined non-MAC serials still retain the existing physical USB gates.
	if [[ "$serial" =~ ^[[:xdigit:]]{12}$ && "${serial,,}" != "${ESP32_FLASH_EXPECTED_MAC:-}" ]]; then
		echo "ESP32 ROM MAC does not match the selected native USB serial; refusing to flash." >&2
		return 1
	fi
}

capture_selected_usb_reset_identity() {
	local helper="" selected_link="" inspected_port=""
	USB_RESET_EXPECTED_IDENTITY=""
	[[ "$(uname -s)" == Linux ]] || return 1
	helper="$(resolve_meshcore_usb_reset_tool)" || return 1
	selected_link="$(nrf52_selected_by_id_path)"
	[[ -n "$selected_link" ]] || return 1
	# Inspect the saved by-id link, not a tty number that another radio may reuse.
	USB_RESET_EXPECTED_IDENTITY="$(python3 "$helper" --port "$selected_link" --inspect)" || return 1
	[[ -n "$USB_RESET_EXPECTED_IDENTITY" ]] || return 1
	inspected_port="$(python3 -c '
import json, sys
result = json.loads(sys.argv[1])
port = result.get("port", "")
if result.get("status") != "inspected" or not isinstance(result.get("identity"), dict):
    raise SystemExit(1)
if not isinstance(port, str) or not port.startswith("/dev/tty") or any(c.isspace() for c in port):
    raise SystemExit(1)
print(port)
' "$USB_RESET_EXPECTED_IDENTITY")" || return 1
	[[ "$inspected_port" == "$(readlink -f "$selected_link")" && -e "$inspected_port" ]] || return 1
	DEVICE_PORT="$inspected_port"
}

usb_reset_host_controller() {
	python3 -c '
import json, re, sys
result = json.loads(sys.argv[1])
driver = result.get("host_controller", "unknown")
if not isinstance(driver, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", driver):
    raise SystemExit(1)
print(driver)
' "${USB_RESET_EXPECTED_IDENTITY:-}" 2>/dev/null
}

require_safe_usb_reset_host() {
	local controller=""
	controller="$(usb_reset_host_controller)" || {
		echo "The USB host controller could not be verified; USB reset is unavailable." >&2
		return 1
	}
	[[ "$controller" == "dwc_otg" ]] || return 0

	echo "USB reset is unsafe on the active Raspberry Pi dwc_otg host driver." >&2
	echo "That legacy driver can freeze the whole Pi while cancelling USB requests." >&2
	echo "Physically reconnect only the selected radio, or use its normal bootloader entry, then reselect it." >&2
	return 1
}

reset_selected_usb_connection() {
	local port=$1 helper="" live_port="" output="" restored_port="" confirmed_port=""
	if no_sudo_mode; then
		echo "MCFIRMWARE_NO_SUDO=1: privileged USB connection recovery is disabled." >&2
		return 1
	fi
	if [[ "$(uname -s)" != Linux || -z "${USB_RESET_EXPECTED_IDENTITY:-}" ]]; then
		echo "No verified Linux USB identity was saved; reselect the radio before recovery." >&2
		return 1
	fi
	require_safe_usb_reset_host || return 1
	live_port="$(selected_flash_serial_port "$port")" || return 1
	helper="$(resolve_meshcore_usb_reset_tool)" || return 1
	echo "Resetting only the selected radio's USB connection. No reboot, flash erase, or GPIO operation." >&2
	# Fail closed once an attempt starts: a timeout may occur after the ioctl.
	# Never continue flashing through the old tty after an uncertain reset.
	USB_RESET_FAILED=1
	USB_RESET_RECOVERED_PORT=""
	if ! output="$(timeout --kill-after=2 20 sudo -n python3 "$helper" \
		--port "$live_port" --timeout 10 --expected-identity "$USB_RESET_EXPECTED_IDENTITY")"; then
		echo "USB recovery did not complete. Reselect the radio before flashing; no services were stopped." >&2
		return 1
	fi
	if ! restored_port="$(python3 -c '
import json, sys
result = json.loads(sys.argv[1])
expected = json.loads(sys.argv[2])
expected = expected.get("identity", expected)
port = result.get("port", "")
if result.get("status") != "reset" or result.get("identity") != expected:
    raise SystemExit(1)
if not isinstance(port, str) or not port.startswith("/dev/tty") or any(c.isspace() for c in port):
    raise SystemExit(1)
print(port)
' "$output" "$USB_RESET_EXPECTED_IDENTITY")"; then
		echo "USB recovery returned an unverified device; flashing remains blocked." >&2
		return 1
	fi
	# The original stable name must still resolve to the helper's exact result.
	# Keep that name unchanged rather than replacing it from a new tty scan.
	confirmed_port="$(readlink -f "$(nrf52_selected_by_id_path)" 2>/dev/null || true)"
	if [[ "$restored_port" != "$confirmed_port" || ! -e "$confirmed_port" ]]; then
		echo "The selected USB identity did not return on the verified port; flashing remains blocked." >&2
		return 1
	fi
	printf '%s\n' "$restored_port" > "$DEVICE_PORT_FILE" || return 1
	DEVICE_PORT="$restored_port"
	DEVICE_NAME="$restored_port"
	USB_RESET_FAILED=0
	USB_RESET_RECOVERED_PORT="$restored_port"
	echo "USB connection recovered on $restored_port; retrying the selected radio." >&2
}

prepare_selected_usb_connection() {
	local port=$1
	USB_RESET_FAILED=0
	USB_RESET_RECOVERED_PORT=""
	DEVICE_PORT="$port"
	if ! capture_selected_usb_reset_identity "$port"; then
		USB_RESET_EXPECTED_IDENTITY=""
		echo "Device-only USB recovery is unavailable for this selection; ordinary probing can continue." >&2
		return 0
	fi
	printf '%s\n' "$DEVICE_PORT" > "$DEVICE_PORT_FILE" || return 1
}

ensure_meshcore_backup_python() {
	local helper="$1"
	local venv_dir="${FIRMWARE_ROOT}/tools/meshcore-backup-venv"
	local venv_python="${venv_dir}/bin/python"

	if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
		echo "MeshCore USB backup requires Python 3.10 or newer; installed $(python3 --version 2>&1)." >&2
		return 1
	fi
	if [[ ! -x "$venv_python" ]]; then
		mkdir -p "$(dirname "$venv_dir")"
		if ! python3 -m venv "$venv_dir" >/dev/null 2>&1; then
			echo "Installing Python venv support for the MeshCore backup helper..." >&2
			install_packages python3-venv
			python3 -m venv "$venv_dir"
		fi
	fi

	# The verified helper owns version reporting, API checks, and pinned repair.
	if ! "$venv_python" "$helper" dependencies --install --text >&2; then
		echo "MeshCore USB backup dependency check/repair failed; see versions and diagnostics above." >&2
		return 1
	fi

	printf '%s\n' "$venv_python"
}

meshcore_linux_usb_identity_args() {
	local port="$1"
	local by_id_name="${2:-}"
	local properties="" serial="" location="" interface=""

	if command -v udevadm >/dev/null 2>&1; then
		properties="$(udevadm info --query=property --name="$port" 2>/dev/null || true)"
		serial="$(sed -n 's/^ID_SERIAL_SHORT=//p' <<<"$properties" | head -n1)"
		location="$(sed -n 's/^ID_PATH=//p' <<<"$properties" | head -n1)"
		interface="$(sed -n 's/^ID_USB_INTERFACE_NUM=//p' <<<"$properties" | head -n1)"
	fi
	if [[ -z "$interface" && "$by_id_name" =~ -if([0-9A-Fa-f]{2})(-port[0-9]+)?$ ]]; then
		interface="${BASH_REMATCH[1]}"
	fi

	[[ -n "$serial" ]] && printf '%s\0%s\0' --usb-serial "$serial"
	[[ -n "$location" ]] && printf '%s\0%s\0' --usb-location "$location"
	[[ -n "$by_id_name" ]] && printf '%s\0%s\0' --usb-parent "by-id:${by_id_name}"
	[[ -n "$interface" ]] && printf '%s\0%s\0' --usb-interface "$interface"
}

canonicalize_meshcore_primary_usb_selection() {
	local port="$1"
	local by_id_name="${2:-}"
	local selected_link="" selected_port=""
	local properties="" interface="" serial="" sibling_name="" sibling_path=""
	local candidate candidate_properties candidate_interface candidate_serial

	# The /dev/tty* number can be reused after an unplug. Re-resolve the exact
	# stable by-id selection immediately before reading secrets or touching DFU.
	if [[ -z "$by_id_name" || "$by_id_name" == */* || "$by_id_name" == "." || "$by_id_name" == ".." ]]; then
		echo "The selected radio has no valid stable /dev/serial/by-id identity." >&2
		return 1
	fi
	selected_link="/dev/serial/by-id/${by_id_name}"
	if [[ ! -L "$selected_link" ]]; then
		echo "The selected radio is no longer present at ${selected_link}." >&2
		return 1
	fi
	selected_port="$(readlink -f -- "$selected_link")"
	if [[ -z "$selected_port" || ! -c "$selected_port" ]]; then
		echo "The selected radio by-id link does not resolve to a serial device." >&2
		return 1
	fi
	if [[ "$selected_port" != "$port" ]]; then
		echo "The selected radio re-enumerated from ${port} to ${selected_port}; using its stable by-id identity." >&2
	fi
	DEVICE_PORT="$selected_port"
	port="$selected_port"

	if command -v udevadm >/dev/null 2>&1; then
		properties="$(udevadm info --query=property --name="$port" 2>/dev/null || true)"
		interface="$(sed -n 's/^ID_USB_INTERFACE_NUM=//p' <<<"$properties" | head -n1)"
		serial="$(sed -n 's/^ID_SERIAL_SHORT=//p' <<<"$properties" | head -n1)"
	fi
	if [[ -z "$interface" && "$by_id_name" =~ -if([0-9A-Fa-f]{2})(-port[0-9]+)?$ ]]; then
		interface="${BASH_REMATCH[1]}"
	fi
	interface="${interface^^}"
	[[ "$interface" == "02" ]] || return 0

	# Dual-CDC nRF52 builds expose interface 00 for the MeshCore API and 02
	# for logs only. Prefer the exact sibling symlink from the same by-id name.
	if [[ "$by_id_name" =~ ^(.*)-if02(-port[0-9]+)?$ ]]; then
		sibling_name="${BASH_REMATCH[1]}-if00${BASH_REMATCH[2]:-}"
		sibling_path="/dev/serial/by-id/${sibling_name}"
		if [[ -L "$sibling_path" ]]; then
			DEVICE_PORT="$(readlink -f "$sibling_path")"
			DEVICE_BY_ID_NAME="$sibling_name"
			echo "${port} is USB logging interface 02; using primary interface 00 on ${DEVICE_PORT}." >&2
			return 0
		fi
	fi

	# Fall back to udev identity matching when distributions format by-id names
	# differently. A missing serial is not safe for sibling substitution.
	if [[ -n "$serial" && -d /dev/serial/by-id ]]; then
		shopt -s nullglob
		for candidate in /dev/serial/by-id/*; do
			candidate_properties="$(udevadm info --query=property --name="$(readlink -f "$candidate")" 2>/dev/null || true)"
			candidate_interface="$(sed -n 's/^ID_USB_INTERFACE_NUM=//p' <<<"$candidate_properties" | head -n1)"
			candidate_serial="$(sed -n 's/^ID_SERIAL_SHORT=//p' <<<"$candidate_properties" | head -n1)"
			if [[ "${candidate_interface^^}" == "00" && "$candidate_serial" == "$serial" ]]; then
				DEVICE_PORT="$(readlink -f "$candidate")"
				DEVICE_BY_ID_NAME="$(basename "$candidate")"
				shopt -u nullglob
				echo "${port} is USB logging interface 02; using primary interface 00 on ${DEVICE_PORT}." >&2
				return 0
			fi
		done
		shopt -u nullglob
	fi

	echo "${port} is USB logging interface 02, but its primary interface 00 did not enumerate." >&2
	echo "Refusing to back up or flash through the logging-only port." >&2
	return 1
}

request_meshcore_usb_backup_before_flash() {
	local action="$1"
	local port="$2"
	local device_hint="$3"
	local role="$4"
	local by_id_name="${5:-}"
	local choice=""
	local helper="" backup_python="" role_hint=""
	local backup_output="" backup_rc=0 backup_requested=1
	local summary_line="" summary_exit="" archive_path=""
	local verify_output="" safe_verify_output=""
	local archive_verified=0 wipe_safe=0
	local -a identity_args=()

	echo >&2
	# Reset per attempt so a previous node's result cannot authorize this one.
	MESHCORE_BACKUP_REQUESTED=1
	MESHCORE_BACKUP_VERIFIED=0
	MESHCORE_BACKUP_WIPE_SAFE=0
	MESHCORE_BACKUP_EXIT_CODE=1
	MESHCORE_BACKUP_UNAVAILABLE_REASON=""
	echo "The logical backup uses the existing MeshCore USB APIs (nRF52 and ESP32)." >&2
	echo "It includes private identity and channel secrets when exposed by the current role and firmware." >&2
	echo "The archive is stored in a current-user backup directory." >&2
	while true; do
		if ! read -r -p "Create and verify a logical USB backup before flashing? [Y/n] " choice </dev/tty; then
			echo "No backup choice was read; aborting." >&2
			return 1
		fi
		case "$choice" in
			""|[Yy]|[Yy][Ee][Ss]) backup_requested=1; break ;;
			[Nn]|[Nn][Oo]) backup_requested=0; backup_rc=1; break ;;
			*) echo "Please enter Y or N." >&2 ;;
		esac
	done
	if (( backup_requested )); then
		if ! ensure_command python3 python3; then
			backup_rc=10
		elif ! helper="$(resolve_meshcore_backup_tool)"; then
			backup_rc=32
		elif ! backup_python="$(ensure_meshcore_backup_python "$helper")"; then
			backup_rc=10
		else
			# ROLE describes the firmware selected for installation, which may
			# differ from the role currently running on this node. Let the helper
			# probe the current USB API instead of forcing the target role.
			role_hint="auto"
			while IFS= read -r -d '' value; do
				identity_args+=("$value")
			done < <(meshcore_linux_usb_identity_args "$port" "$by_id_name")

			if backup_output="$("$backup_python" "$helper" backup \
				--port "$port" \
				--role-hint "$role_hint" \
				--device-hint "$device_hint" \
				"${identity_args[@]}" 2>&1)"; then
				backup_rc=0
			else
				backup_rc=$?
			fi
			[[ -n "$backup_output" ]] && printf '%s\n' "$backup_output" >&2
		fi
	fi

	# Exit status is not enough: require the documented JSON summary, a real
	# archive, and an independent integrity/schema verification. Generated Linux
	# backup paths contain no JSON escapes; an unusual path fails closed here.
	if (( backup_requested && (backup_rc == 0 || backup_rc == 31) )); then
		summary_line="$(printf '%s\n' "$backup_output" | awk 'NF { line=$0 } END { print line }')"
		summary_exit="$(sed -n 's/.*"exit_code": \([0-9][0-9]*\).*/\1/p' <<<"$summary_line")"
		archive_path="$(sed -n 's/.*"path": "\([^"]*\)".*/\1/p' <<<"$summary_line")"
		if [[ "$summary_exit" == "$backup_rc" && -n "$archive_path" && -f "$archive_path" ]] \
			&& grep -Eq '"ok"[[:space:]]*:[[:space:]]*true' <<<"$summary_line"; then
			if verify_output="$("$backup_python" "$helper" verify --input "$archive_path" 2>&1)" \
				&& grep -Eq '"ok"[[:space:]]*:[[:space:]]*true' <<<"$verify_output"; then
				archive_verified=1
				echo "Verified MeshCore logical backup: ${archive_path}" >&2
				if safe_verify_output="$("$backup_python" "$helper" verify \
					--input "$archive_path" --require-safe-for-wipe 2>&1)" \
					&& grep -Eq '"safe_for_wipe"[[:space:]]*:[[:space:]]*true' <<<"$safe_verify_output"; then
					wipe_safe=1
				fi
			else
				backup_rc=40
			fi
		else
			backup_rc=40
		fi
	fi

	MESHCORE_BACKUP_REQUESTED=$backup_requested
	MESHCORE_BACKUP_VERIFIED=$archive_verified
	MESHCORE_BACKUP_WIPE_SAFE=$wipe_safe
	MESHCORE_BACKUP_EXIT_CODE=$backup_rc
	# This stage only collects a snapshot, before the flash action/confirmation.
	[[ "$action" == "backup-only" ]] && return 0
	confirm_meshcore_usb_backup_for_action "$action"
}

confirm_meshcore_usb_backup_for_action() {
	local action="$1"
	local archive_verified="${MESHCORE_BACKUP_VERIFIED:-0}"
	local wipe_safe="${MESHCORE_BACKUP_WIPE_SAFE:-0}"
	local backup_requested="${MESHCORE_BACKUP_REQUESTED:-1}"
	local backup_rc="${MESHCORE_BACKUP_EXIT_CODE:-unknown}"
	local override="" continue_choice=""
	if (( archive_verified )); then
		if [[ "$action" != "flash-wipe" ]] || (( wipe_safe )); then
			return 0
		fi
	fi

	if [[ "$action" == "flash-wipe" ]]; then
		if (( archive_verified )); then
			echo "WARNING: the logical backup is verified, but the current MeshCore APIs do not expose all stored state and messages." >&2
		fi
		echo "WARNING: a wipe will erase node identity and stored data without a full wipe-safe backup." >&2
		read -r -p "Type WIPE WITHOUT BACKUP to continue, or press Enter to abort: " override </dev/tty
		if [[ "$override" != "WIPE WITHOUT BACKUP" ]]; then
			echo "MeshCore flash-wipe aborted because no complete verified backup is available." >&2
			return 1
		fi
		return 0
	fi

	# A deliberate 'no' to the first prompt is enough authorization to skip a
	# backup for a write-only update. A failed requested backup gets a separate
	# fail-closed confirmation.
	if (( backup_requested )); then
		if [[ -n "${MESHCORE_BACKUP_UNAVAILABLE_REASON:-}" ]]; then
			echo "WARNING: ${MESHCORE_BACKUP_UNAVAILABLE_REASON}" >&2
		else
			echo "WARNING: MeshCore USB backup did not produce a usable archive (exit code ${backup_rc})." >&2
		fi
		read -r -p "Continue the write-only update without a complete backup? [y/N] " continue_choice </dev/tty
		[[ "$continue_choice" =~ ^[Yy]([Ee][Ss])?$ ]] || return 1
	fi
	return 0
}

mark_meshcore_backup_unavailable_in_nrf52_dfu() {
	local port=$1

	# Preserve the regular fail-closed action confirmation: a write-only update
	# still needs an explicit yes, and a wipe still needs its full override.
	MESHCORE_BACKUP_REQUESTED=1
	MESHCORE_BACKUP_VERIFIED=0
	MESHCORE_BACKUP_WIPE_SAFE=0
	MESHCORE_BACKUP_EXIT_CODE=30
	MESHCORE_BACKUP_UNAVAILABLE_REASON="The selected nRF52 is already in USB DFU mode on ${port}; MeshCore's running USB API is unavailable, so no logical backup can be created."
	echo "$MESHCORE_BACKUP_UNAVAILABLE_REASON" >&2
}

otafix_boot_app_tool_hash_matches() {
	local tool=$1 actual_hash=""
	[[ -f "$tool" ]] || return 1
	actual_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read().replace(b"\r\n", b"\n")).hexdigest())' "$tool" 2>/dev/null)" || return 1
	[[ "$actual_hash" == "$OTAFIX_BOOT_APP_TOOL_SHA256" ]]
}

resolve_otafix_boot_app_tool() {
	local local_tool="${PWD_SCRIPT}/tools/otafix_boot_app.py"
	local tool_dir="${FIRMWARE_ROOT}/tools" cached_tool="${FIRMWARE_ROOT}/tools/otafix_boot_app.py" partial_tool=""
	if [[ -f "$local_tool" ]]; then
		otafix_boot_app_tool_hash_matches "$local_tool" || { echo "The bundled application-start helper does not match this script." >&2; return 1; }
		printf '%s\n' "$local_tool"; return 0
	fi
	if otafix_boot_app_tool_hash_matches "$cached_tool"; then printf '%s\n' "$cached_tool"; return 0; fi
	mkdir -p "$tool_dir" || return 1
	partial_tool="$(mktemp "${cached_tool}.partial.XXXXXX")" || return 1
	if ! curl -fL --retry 2 --connect-timeout 10 --max-time 30 -o "$partial_tool" "$OTAFIX_BOOT_APP_TOOL_URL" \
		|| ! otafix_boot_app_tool_hash_matches "$partial_tool"; then
		rm -f -- "$partial_tool"; echo "The application-start helper could not be downloaded and verified." >&2; return 1
	fi
	if ! mv -f -- "$partial_tool" "$cached_tool"; then rm -f -- "$partial_tool"; return 1; fi
	printf '%s\n' "$cached_tool"
}

offer_otafix_application_for_backup() {
	local port=$1 answer="" helper="" backup_helper="" backup_python="" output="" app_port="" app_link=""
	local expected_serial="" actual_serial="" reported_ports="" interface=""
	local -a matching_ports=()
	[[ "${NRF52_DFU_TRANSFER_ACTIVE:-0}" == 0 && "${NRF52_RECOVERY_ACTIVE:-0}" == 0 ]] || {
		echo "Finish the active nRF52 transfer or recovery before starting its application." >&2; return 2
	}
	echo "A running application is needed for settings backup. Compatible OTAFIX bootloaders can start it without flashing." >&2
	read -r -p "Ask this DFU bootloader to start its application for backup? [y/N] " answer </dev/tty || return 1
	[[ "$answer" =~ ^[Yy]([Ee][Ss])?$ ]] || return 1
	expected_serial="$(udev_device_property "$port" ID_SERIAL_SHORT)"
	[[ -n "$expected_serial" ]] || { echo "No USB serial was captured; no start command was sent." >&2; return 1; }
	helper="$(resolve_otafix_boot_app_tool)" || return 1
	backup_helper="$(resolve_meshcore_backup_tool)" || return 1
	backup_python="$(ensure_meshcore_backup_python "$backup_helper")" || return 1
	local -a args=(--port "$port" --expected-serial "$expected_serial" --wait-seconds 15)
	if ! output="$("$backup_python" "$helper" "${args[@]}" 2>&1)"; then
		printf '%s\n' "$output" >&2
		echo "Application start was not confirmed. Older bootloaders may need one physical RESET; no firmware was written." >&2; return 1
	fi
	# pyserial and udev describe locations differently; compare the exact serial
	# independently and select primary CDC00 when Full Companion has two ports.
	reported_ports="$(printf '%s\n' "$output" | python3 -c 'import json,sys; r=json.loads(sys.stdin.read()); assert r.get("ok") is True and r.get("state")=="application"; ps=[r["port"]] if r.get("port") else r.get("ports",[]); assert isinstance(ps,list) and ps and all(isinstance(p,str) and p.startswith("/dev/") and "\n" not in p for p in ps); print("\n".join(dict.fromkeys(ps)))' 2>/dev/null)" || return 2
	while IFS= read -r app_port; do
		actual_serial="$(udev_device_property "$app_port" ID_SERIAL_SHORT)"
		[[ "${actual_serial,,}" == "${expected_serial,,}" ]] || { echo "The application USB serial changed; backup was stopped." >&2; return 2; }
		interface="$(udev_device_property "$app_port" ID_USB_INTERFACE_NUM)"
		[[ "$interface" != 02 ]] || continue
		if nrf52_port_is_dfu_before_meshcore_backup "$app_port"; then continue; fi
		matching_ports+=("$app_port")
	done <<< "$reported_ports"
	(( ${#matching_ports[@]} == 1 )) || { echo "The returned application has no unique primary USB port; backup was stopped." >&2; return 2; }
	app_port="${matching_ports[0]}"
	app_link="$(serial_by_id_link_for_port "$app_port" 2>/dev/null)" || return 1
	if nrf52_port_is_dfu_before_meshcore_backup "$app_port"; then echo "The radio is still in DFU; no backup was attempted." >&2; return 1; fi
	# Save only after the returned application independently matches the physical
	# serial selected before the one-shot command. Later flash consent is separate.
	canonicalize_meshcore_primary_usb_selection "$app_port" "$(basename -- "$app_link")" || return 1
	printf '%s\n' "$DEVICE_PORT" > "$DEVICE_PORT_FILE" || return 1
	printf '%s\n' "$DEVICE_BY_ID_NAME" > "$DEVICE_PORT_NAME_FILE" || return 1
	echo "The same radio returned in application mode. Taking a fresh settings backup next." >&2
	return 0
}

prepare_meshcore_usb_backup_before_flash() {
	local action="$1"
	local start_rc=0
	local current_role="${ROLE:-auto}"
	[[ -f "$SELECTED_ROLE_FILE" ]] && current_role="$(<"$SELECTED_ROLE_FILE")"
	DEVICE_BY_ID_NAME=""
	[[ -f "$DEVICE_PORT_NAME_FILE" ]] && DEVICE_BY_ID_NAME="$(<"$DEVICE_PORT_NAME_FILE")"
	canonicalize_meshcore_primary_usb_selection "$DEVICE_PORT" "$DEVICE_BY_ID_NAME" || return 1
	printf '%s\n' "$DEVICE_PORT" > "$DEVICE_PORT_FILE" || return 1
	printf '%s\n' "$DEVICE_BY_ID_NAME" > "$DEVICE_PORT_NAME_FILE" || return 1
	if nrf52_port_is_dfu_before_meshcore_backup "$DEVICE_PORT"; then
		if offer_otafix_application_for_backup "$DEVICE_PORT"; then :; else
			start_rc=$?
			(( start_rc == 2 )) && return 1
			mark_meshcore_backup_unavailable_in_nrf52_dfu "$DEVICE_PORT"
			return 0
		fi
	fi
	# Releases serial owners without resetting the radio into ROM/DFU.
	prepare_serial_port_for_flash "$DEVICE_PORT" || return 1
	request_meshcore_usb_backup_before_flash \
		"$action" "$DEVICE_PORT" "$DEVICE" "$current_role" "$DEVICE_BY_ID_NAME"
}

# Compatibility entry point retained for callers and tests that use the
# original command-preview helper name. The live-port implementation below
# deliberately omits nrfutil's implicit 1200-baud touch.
print_nrfutil_dfu_command() {
	local package_file=$1
	local port="${2:-${DEVICE_PORT:-<matching-port>}}"
	if (( $# > 1 )); then
		shift 2
	else
		shift
	fi
	print_nrfutil_dfu_command_live_port "$package_file" "$port" "$@"
}

nrfutil_serial_timeout_bootstrap() {
	command cat <<'PY'
import sys

from nordicsemi.dfu.dfu_transport_serial import DfuTransportSerial

DfuTransportSerial.ACK_PACKET_TIMEOUT = float(sys.argv.pop(1))

from nordicsemi.__main__ import cli  # noqa: E402

raise SystemExit(cli())
PY
}

print_nrfutil_dfu_command_live_port() {
	local package_file=$1
	local port=$2
	shift 2 || true

	print_command pipx run adafruit-nrfutil --verbose dfu serial --package "$package_file" \
		-p "$port" -b 115200 --singlebank "$@"
	echo "    (using a ${MCFIRMWARE_NRF52_ACK_TIMEOUT_SECONDS:-10}s DFU acknowledgement timeout)"
}

nrf52_serial_port_access() {
	local port=$1

	if [[ -r "$port" && -w "$port" ]]; then
		return 0
	fi

	echo "Serial port $port requires elevated access."
	if [[ -e "$port" ]]; then
		echo "Current permissions: $(ls -l "$port")"
	fi
	if no_sudo_mode; then
		echo "No-sudo mode cannot change serial-port permissions; grant read/write access first." >&2
		return 1
	fi
	echo "Prompting for sudo so flashing can continue..."
	ensure_sudo_session
	sudo chmod a+rw "$port"
}

describe_nrf52_dfu_package() {
	local helper output
	helper="$(resolve_meshcore_serial_touch_tool)" || return 1
	output="$(python3 "$helper" --inspect-package "$1")" || return 1
	python3 -c '
import json, sys
r = json.loads(sys.argv[1])
if r.get("application_only") is True:
    print("Serial DFU writes only the application. MeshCore handles any embedded bootloader after startup.")
else:
    print("DFU package components: " + ", ".join(r["components"]) + ".")
' "$output"
}

run_nrfutil_dfu_serial_checked() {
	local package_file=$1
	local port=$2
	shift 2 || true
	local output_file status bootstrap
	local ack_timeout="${MCFIRMWARE_NRF52_ACK_TIMEOUT_SECONDS:-10}"

	if [[ ! "$ack_timeout" =~ ^([0-9]+)([.][0-9]+)?$ ]] \
		|| [[ "$ack_timeout" =~ ^0+([.]0+)?$ ]]; then
		echo "MCFIRMWARE_NRF52_ACK_TIMEOUT_SECONDS must be a positive number." >&2
		return 1
	fi
	bootstrap="$(nrfutil_serial_timeout_bootstrap)"
	local -a command=(
		pipx run --spec adafruit-nrfutil python -c "$bootstrap" "$ack_timeout"
		--verbose dfu serial
		--package "$package_file"
	)

	# MeshCore nRF52 applications do not have room to retain a second full
	# application bank alongside the SoftDevice. This is also the invocation
	# documented by MeshCore and supported by both older Adafruit bootloaders and
	# OTAFIX. Older bootloaders can also take longer than nrfutil's one-second
	# default while erasing application pages, so the wrapper above gives each DFU
	# acknowledgement a bounded, configurable ten seconds. The identity-safe
	# 1200-baud touch is performed separately; do not pass --touch here.
	command+=(-p "$port" -b 115200 --singlebank "$@")

	describe_nrf52_dfu_package "$package_file" || return 1
	nrf52_serial_port_access "$port" || return 1
	output_file="$(mktemp)"

	# adafruit-nrfutil 0.5.x catches DFU exceptions and returns process status 0
	# after printing "Failed to upgrade target". Preserve its output, but also
	# require the positive completion marker before reporting success ourselves.
	set +e
	NRF52_DFU_TRANSFER_ACTIVE=1
	"${command[@]}" 2>&1 | tee "$output_file"
	status=${PIPESTATUS[0]}
	NRF52_DFU_TRANSFER_ACTIVE=0
	set -e

	if [[ "$status" -eq 0 ]] \
		&& ! grep -Fq "Failed to upgrade target." "$output_file" \
		&& grep -Fq "Device programmed." "$output_file"; then
		rm -f "$output_file"
		return 0
	fi

	if [[ "$status" -eq 0 ]]; then
		echo "adafruit-nrfutil did not confirm that the device was programmed." >&2
	else
		echo "adafruit-nrfutil exited with status $status." >&2
	fi
	rm -f "$output_file"
	return 1
}

run_nrfutil_dfu_serial_live_port() {
	local package_file=$1
	local port=$2
	shift 2 || true

	run_nrfutil_dfu_serial_checked "$package_file" "$port" "$@"
}

udev_device_property() {
	local port=$1
	local property=$2

	command -v udevadm >/dev/null 2>&1 || return 0
	udevadm info --query=property --name="$port" 2>/dev/null \
		| sed -n "s/^${property}=//p" \
		| head -n1
}

normalize_usb_serial_identity() {
	local serial="${1:-}"
	printf '%s' "${serial,,}" | tr -cd '[:alnum:]'
}

nrf52_usb_path_stem() {
	local path="${1:-}"
	local prefix usb_path interface_path interface_component

	# ID_PATH also contains a PCI function such as :00.0. Only remove the final
	# USB interface component after the -usb- marker. A CDC tty may end at :1.0,
	# while the same composite device's mass-storage path continues with -scsi.
	if [[ "$path" != *-usb-* ]]; then
		printf '%s' "$path"
		return 0
	fi

	prefix="${path%%-usb-*}"
	usb_path="${path#*-usb-}"
	interface_path="${usb_path%%-*}"
	interface_component="${interface_path##*:}"
	if [[ "$interface_path" == *:* \
		&& "$interface_component" =~ ^[0-9]+\.[0-9]+$ ]]; then
		printf '%s-usb-%s' "$prefix" "${interface_path%:*}"
	else
		printf '%s' "$path"
	fi
}

serial_ports_share_usb_device() {
	local first_port=$1
	local second_port=$2
	local first_path second_path first_serial second_serial

	first_path="$(nrf52_usb_path_stem "$(udev_device_property "$first_port" ID_PATH)")"
	second_path="$(nrf52_usb_path_stem "$(udev_device_property "$second_port" ID_PATH)")"
	first_serial="$(udev_device_property "$first_port" ID_SERIAL_SHORT)"
	second_serial="$(udev_device_property "$second_port" ID_SERIAL_SHORT)"
	first_serial="$(normalize_usb_serial_identity "$first_serial")"
	second_serial="$(normalize_usb_serial_identity "$second_serial")"
	if [[ -n "$first_path" && -n "$second_path" ]]; then
		[[ "$first_path" == "$second_path" ]] || return 1
		if [[ -n "$first_serial" && -n "$second_serial" \
			&& "$first_serial" != "$second_serial" ]]; then
			return 1
		fi
		return 0
	fi

	[[ -n "$first_serial" && "$first_serial" == "$second_serial" ]]
}

serial_by_id_link_for_port() {
	local port=$1
	local link resolved match=""
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"

	shopt -s nullglob
	for link in "${by_id_dir}"/*; do
		resolved="$(readlink -f "$link" 2>/dev/null || true)"
		[[ "$resolved" == "$port" ]] || continue
		if [[ -n "$match" && "$match" != "$link" ]]; then
			shopt -u nullglob
			return 2
		fi
		match="$link"
	done
	shopt -u nullglob

	[[ -n "$match" ]] || return 1
	printf '%s\n' "$match"
}

serial_port_has_secondary_cdc() {
	local primary_port=$1
	local link candidate candidate_interface
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"

	shopt -s nullglob
	for link in "${by_id_dir}"/*; do
		candidate="$(readlink -f "$link" 2>/dev/null || true)"
		[[ -n "$candidate" && -e "$candidate" && "$candidate" != "$primary_port" ]] || continue
		candidate_interface="$(udev_device_property "$candidate" ID_USB_INTERFACE_NUM)"
		[[ -n "$candidate_interface" && ! "$candidate_interface" =~ ^0+$ ]] || continue
		if serial_ports_share_usb_device "$primary_port" "$candidate"; then
			shopt -u nullglob
			return 0
		fi
	done
	shopt -u nullglob
	return 1
}

esp32_port_uses_native_usb() {
	local port=$1
	local vendor_id product_id

	vendor_id="$(udev_device_property "$port" ID_VENDOR_ID)"
	if [[ "${vendor_id,,}" == "303a" ]]; then
		return 0
	fi
	# Stock XIAO ESP32-S3 has one CDC interface and a Seeed USB identity.
	# Do not generalize to Seeed nRF52 boards. Native mode is qualified by
	# the pinned helper before any reset/probe; unknown descriptors must stay
	# on that refusing path rather than fall back to ordinary UART probing.
	product_id="$(udev_device_property "$port" ID_MODEL_ID)"
	if [[ "${vendor_id,,}:${product_id,,}" == "2886:0059" ]]; then
		return 0
	fi
	# Full Companion may use a board-specific VID/PID, but its second CDC
	# sibling still distinguishes native USB from an external UART bridge.
	serial_port_has_secondary_cdc "$port"
}

esp32_port_is_rom_usb_jtag() {
	local port=$1
	local vendor_id model_id model

	vendor_id="$(udev_device_property "$port" ID_VENDOR_ID)"
	model_id="$(udev_device_property "$port" ID_MODEL_ID)"
	model="$(udev_device_property "$port" ID_MODEL)"
	[[ "${vendor_id,,}" == "303a" && "${model_id,,}" == "1001" \
		&& "${model,,}" == *usb_jtag_serial_debug_unit* ]]
}

save_selected_serial_port() {
	local port=$1
	local by_id_link="" identity_status=0
	local expected_by_id="${2:-}" expected_serial="${3:-}" expected_path_stem="${4:-}"
	local actual_serial="" checked_link=""

	if by_id_link="$(serial_by_id_link_for_port "$port" 2>/dev/null)"; then
		:
	else
		identity_status=$?
		if (( identity_status == 2 )); then
			echo "Multiple stable USB by-id links resolve to $port; refusing an ambiguous device identity." >&2
		else
			echo "No stable USB by-id identity resolves to $port; refusing tty-only device selection." >&2
		fi
		return 1
	fi

	if (( $# > 1 )); then
		# Post-reset ESP32 discovery can see a tty before its udev symlink is
		# ready. Require the current physical identity as well as a unique link;
		# never let a reused by-id name override contradictory serial evidence.
		expected_serial="$(normalize_usb_serial_identity "$expected_serial")"
		actual_serial="$(normalize_usb_serial_identity "$(udev_device_property "$port" ID_SERIAL_SHORT)")"
		if [[ -n "$expected_serial" && -n "$actual_serial" && "$actual_serial" != "$expected_serial" ]]; then
			echo "The ESP32 USB serial changed before its post-reset selection could be saved." >&2
			return 1
		fi
		if ! nrf52_candidate_matches_identity "$port" "$by_id_link" \
			"$expected_by_id" "$expected_serial" "$expected_path_stem"; then
			echo "The ESP32 USB identity changed before its post-reset selection could be saved." >&2
			return 1
		fi
		# Recheck after reading udev properties: a link may disappear, become
		# ambiguous or be reassigned while those queries run.
		if ! checked_link="$(serial_by_id_link_for_port "$port" 2>/dev/null)" \
			|| [[ "$checked_link" != "$by_id_link" || ! -e "$port" \
				|| "$(readlink -f "$by_id_link" 2>/dev/null || true)" != "$port" ]]; then
			echo "The ESP32 stable USB link changed before its post-reset selection could be saved." >&2
			return 1
		fi
	fi

	# Update the cached tty and stable name only after both have been proven to
	# describe one connected USB device. If discovery fails, retain the previous
	# selection rather than replacing it with a fail-open tty-only cache entry.
	# Explicitly check writes: callers may test this function in an if, which
	# suppresses errexit for commands inside the function.
	printf '%s\n' "$port" > "$DEVICE_PORT_FILE" || return 3
	basename -- "$by_id_link" > "$DEVICE_PORT_NAME_FILE" || return 3
	DEVICE_PORT="$port"
}

preferred_flash_serial_link() {
	local selected_link=$1
	local selected_port selected_interface candidate candidate_port candidate_interface
	local preferred_link="" preferred_port=""
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"

	selected_port="$(readlink -f "$selected_link" 2>/dev/null || true)"
	if [[ -z "$selected_port" || ! -e "$selected_port" ]]; then
		printf '%s\n' "$selected_link"
		return 0
	fi

	selected_interface="$(udev_device_property "$selected_port" ID_USB_INTERFACE_NUM)"
	if [[ -z "$selected_interface" || "$selected_interface" =~ ^0+$ ]]; then
		printf '%s\n' "$selected_link"
		return 0
	fi

	# A Full Companion can expose CDC interface 00 for Companion/DFU and a
	# second CDC interface for output-only logging. Only the first CDC instance
	# responds to the 1200-baud DFU touch. Prefer its by-id link when both belong
	# to the same physical USB device, but leave single nonzero interfaces alone.
	shopt -s nullglob
	for candidate in "${by_id_dir}"/*; do
		candidate_port="$(readlink -f "$candidate" 2>/dev/null || true)"
		[[ -n "$candidate_port" && -e "$candidate_port" ]] || continue
		candidate_interface="$(udev_device_property "$candidate_port" ID_USB_INTERFACE_NUM)"
		[[ "$candidate_interface" =~ ^0+$ ]] || continue
		serial_ports_share_usb_device "$selected_port" "$candidate_port" || continue

		if [[ -n "$preferred_port" && "$candidate_port" != "$preferred_port" ]]; then
			# A cloned/ambiguous USB identity must not silently redirect flashing.
			shopt -u nullglob
			printf '%s\n' "$selected_link"
			return 0
		fi
		preferred_link="$candidate"
		preferred_port="$candidate_port"
	done
	shopt -u nullglob

	printf '%s\n' "${preferred_link:-$selected_link}"
}

preferred_flash_serial_port() {
	local selected_port=$1
	local link preferred_link preferred_port
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"

	shopt -s nullglob
	for link in "${by_id_dir}"/*; do
		if [[ "$(readlink -f "$link" 2>/dev/null || true)" == "$selected_port" ]]; then
			preferred_link="$(preferred_flash_serial_link "$link")"
			preferred_port="$(readlink -f "$preferred_link" 2>/dev/null || true)"
			shopt -u nullglob
			printf '%s\n' "${preferred_port:-$selected_port}"
			return 0
		fi
	done
	shopt -u nullglob

	printf '%s\n' "$selected_port"
}

selected_flash_serial_port() {
	local fallback_port=$1
	local selected_by_id="" live_port=""
	if [[ "${USB_RESET_FAILED:-0}" -ne 0 ]]; then
		echo "An incomplete USB recovery requires reselecting the radio; refusing the cached port." >&2
		return 1
	fi

	# Device selection can be followed by several interactive/download steps.
	# Never let a tty-number reuse during that interval replace the USB device the
	# user selected. Prefer the saved by-id identity (including interface-00
	# repair for dual-CDC firmware), and fail closed if that identity disappeared.
	if [[ ! -s "$DEVICE_PORT_NAME_FILE" ]]; then
		fallback_port="$(preferred_flash_serial_port "$fallback_port")"
		if ! selected_by_id="$(serial_by_id_link_for_port "$fallback_port" 2>/dev/null)"; then
			echo "No unique stable USB by-id identity was recorded or found for ${fallback_port:-the selected port}; refusing tty-only fallback." >&2
			return 1
		fi
	else
		selected_by_id="$(nrf52_selected_by_id_path)"
	fi

	live_port="$(readlink -f "$selected_by_id" 2>/dev/null || true)"
	if [[ -z "$selected_by_id" || -z "$live_port" || ! -e "$live_port" ]]; then
		echo "The selected serial USB identity is no longer connected: ${selected_by_id:-unknown}" >&2
		return 1
	fi
	printf '%s\n' "$live_port"
}

nrf52_port_instance() {
	local port=$1
	[[ -e "$port" ]] || return 0
	stat -Lc '%d:%i' "$port" 2>/dev/null || true
}

nrf52_selected_by_id_path() {
	local selected_name="" selected_path=""
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"

	if [[ -s "$DEVICE_PORT_NAME_FILE" ]]; then
		selected_name="$(basename -- "$(<"$DEVICE_PORT_NAME_FILE")")"
		selected_path="${by_id_dir}/${selected_name}"
		# Return the saved identity even if it is currently disconnected. The
		# caller must reject a dangling link instead of falling back to whatever
		# unrelated device may now occupy the old ttyACM number. If this is a
		# secondary CDC port, prefer the matching interface-00 sibling.
		preferred_flash_serial_link "$selected_path"
		return 0
	fi

	local link
	shopt -s nullglob
	for link in "${by_id_dir}"/*; do
		if [[ "$(readlink -f "$link" 2>/dev/null || true)" == "$DEVICE_PORT" ]]; then
			preferred_flash_serial_link "$link"
			break
		fi
	done
	shopt -u nullglob
}

nrf52_uf2_mount_matches_identity() {
	local expected_serial=$1
	local expected_path_stem=$2
	local source target info_file rank=0 best_rank=0
	local -a matches=()
	local -A seen_sources=()

	command -v findmnt >/dev/null 2>&1 || return 1
	while read -r source target; do
		[[ -n "$source" && -n "$target" ]] || continue
		info_file="${target%/}/INFO_UF2.TXT"
		[[ -r "$info_file" && -r "${target%/}/CURRENT.UF2" ]] || continue
		grep -Eiq 'UF2[[:space:]]+Bootloader' "$info_file" 2>/dev/null || continue
		[[ -e "$source" ]] || continue

		rank="$(usb_block_device_identity_rank "$source" \
			"$expected_serial" "$expected_path_stem")"
		[[ "$rank" =~ ^[0-9]+$ ]] || continue
		(( rank > 0 )) || continue
		if (( rank > best_rank )); then
			best_rank=$rank
			matches=("$source")
			seen_sources=(["$source"]=1)
		elif (( rank == best_rank )) && [[ -z "${seen_sources[$source]+x}" ]]; then
			matches+=("$source")
			seen_sources["$source"]=1
		fi
	done < <(findmnt -rn -o SOURCE,TARGET 2>/dev/null)

	if ((${#matches[@]} == 1)); then
		return 0
	fi
	if ((${#matches[@]} > 1)); then
		echo "Refusing ambiguous mounted UF2 identity: ${matches[*]}" >&2
	fi
	return 1
}

nrf52_post_erase_identity_proof() {
	local port=$1
	local expected_serial=$2
	local expected_path_stem=$3
	local actual_serial actual_path_stem

	# This is intentionally stronger than the normal re-enumeration matcher.
	# It is used only for the immediate application install after a successful
	# erase, when the old runtime by-id name is expected to disappear. Both the
	# USB serial and parent physical path must survive and agree; either one
	# alone is not sufficient to bypass the normal by-id requirement.
	expected_serial="$(normalize_usb_serial_identity "$expected_serial")"
	actual_serial="$(normalize_usb_serial_identity \
		"$(udev_device_property "$port" ID_SERIAL_SHORT)")"
	actual_path_stem="$(nrf52_usb_path_stem \
		"$(udev_device_property "$port" ID_PATH)")"
	[[ -n "$expected_serial" && -n "$expected_path_stem" ]] || return 1
	[[ -n "$actual_serial" && -n "$actual_path_stem" ]] || return 1
	[[ "$actual_serial" == "$expected_serial" ]] || return 1
	[[ "$actual_path_stem" == "$expected_path_stem" ]]
}

nrf52_port_is_dfu_bootloader() {
	local port=$1
	local candidate_link=$2
	local selected_by_id=$3
	local expected_serial=$4
	local expected_path_stem=$5
	local verified_post_erase_identity="${6:-0}"
	local allow_unmatched_dfu="${7:-0}"
	local usb_bus usb_interfaces model vendor_id product_id

	case "$verified_post_erase_identity" in
		0|1) ;;
		*)
			echo "Invalid verified post-erase identity mode: $verified_post_erase_identity" >&2
			return 2
			;;
	esac
	case "$allow_unmatched_dfu" in
		0|1) ;;
		*)
			echo "Invalid unmatched nRF52 DFU override mode: $allow_unmatched_dfu" >&2
			return 2
			;;
	esac

	# The selected by-id link uses normal USB identity matching. After an
	# erase, a changed link is accepted only when both the USB serial and
	# physical path match. An explicit unmatched-DFU override remains separate.
	local identity_verified=0
	if [[ -n "$selected_by_id" && "$candidate_link" == "$selected_by_id" ]]; then
		if nrf52_candidate_matches_identity "$port" "$candidate_link" \
			"$selected_by_id" "$expected_serial" "$expected_path_stem"; then
			identity_verified=1
		fi
	elif (( verified_post_erase_identity == 1 )); then
		if nrf52_candidate_matches_identity "$port" "$candidate_link" \
			"$selected_by_id" "$expected_serial" "$expected_path_stem" \
			&& nrf52_post_erase_identity_proof "$port" "$expected_serial" \
				"$expected_path_stem"; then
			identity_verified=1
		fi
	fi
	if (( identity_verified == 0 )); then
		(( allow_unmatched_dfu == 1 )) || return 1
		echo "WARNING: explicit DFU override bypasses the missing or mismatched USB identity on $port." >&2
	fi
	usb_bus="$(udev_device_property "$port" ID_BUS)"
	[[ "$usb_bus" == "usb" ]] || return 1

	# Some serial-only Adafruit DFU products may have no MSC sibling and publish
	# no DFU-like model text. Accept their exact bootloader VID:PIDs,
	# but only after the selected by-id link and stable USB identity gates above.
	# The running base-XIAO MeshCore application is 2886:8044 and must not take
	# this path. Factory Plus and Sense Plus use 0064 and 0065 in DFU.
	# Likewise, the RAK3401 serial DFU endpoint is exactly 239a:002a (not the
	# nearby 239a:802a product), and Heltec Mesh Node T1 OTAFIX is exactly
	# 239a:0029 (not 239a:8029). HT-n5262 application firmware uses 239a:4405
	# and its MeshTower V2 bootloader identity is 239a:0071.
	vendor_id="$(udev_device_property "$port" ID_VENDOR_ID)"
	product_id="$(udev_device_property "$port" ID_MODEL_ID)"
	if [[ "${vendor_id,,}" == "2886" \
		&& "${product_id,,}" =~ ^00(44|45|64|65)$ ]]; then
		return 0
	fi
	# Exact Seeed bootloader identities include XIAO/Sense, T1000-E, and the
	# Wio Tracker L1. Keep them separate from application PIDs such as 2886:8044.
	if [[ "${vendor_id,,}" == "2886" \
		&& ( "${product_id,,}" == "0057" || "${product_id,,}" == "1667" ) ]]; then
		return 0
	fi
	# RAK3401's OTAFIX serial DFU endpoint has no required MSC sibling or DFU
	# model text. This exact bootloader PID remains behind the selected-link (or
	# verified post-erase identity) gates above.
	if [[ "${vendor_id,,}" == "239a" && "${product_id,,}" == "002a" ]]; then
		return 0
	fi
	# Heltec Mesh Node T1 uses the same serial-only OTAFIX family, with this
	# distinct exact bootloader PID. Keep it identity-gated rather than accepting
	# a broader 239a product range.
	if [[ "${vendor_id,,}" == "239a" && "${product_id,,}" == "0029" ]]; then
		return 0
	fi
	if [[ "${vendor_id,,}" == "239a" && "${product_id,,}" == "0071" ]]; then
		return 0
	fi
	# OTAFIX also publishes these exact serial-capable nRF52 bootloader IDs:
	# 00b3 (ProMicro nRF52840 / Keepteen LT1) and 00da (T-Echo Lite,
	# nRF52840 DK, and ThinkNode). They remain behind the same physical identity
	# gate; do not treat the surrounding 239a product range as DFU.
	if [[ "${vendor_id,,}" == "239a" \
		&& ( "${product_id,,}" == "00b3" || "${product_id,,}" == "00da" ) ]]; then
		return 0
	fi

	if nrf52_uf2_mount_matches_identity "$expected_serial" "$expected_path_stem"; then
		return 0
	fi

	# UF2 bootloaders expose CDC plus a USB mass-storage interface even when the
	# volume is not mounted. MeshCore's CDC application and ESP32 USB-JTAG ports
	# do not expose a class-08 mass-storage sibling.
	usb_interfaces="$(udev_device_property "$port" ID_USB_INTERFACES)"
	if [[ "$usb_interfaces" =~ (^|:)08[0-9A-Fa-f]{4}(:|$) ]]; then
		return 0
	fi

	# Some serial-only DFU bootloaders identify themselves explicitly without a
	# mass-storage interface. Product text is accepted only after the exact
	# selected by-id and USB identity checks above.
	model="${model:-$(udev_device_property "$port" ID_MODEL)}"
	case "${model,,}" in
		*bootloader*|*uf2*|*dfu*) return 0 ;;
	esac
	if (( allow_unmatched_dfu == 1 )); then
		echo "WARNING: explicit DFU override accepts the unrecognised USB DFU identity on $port." >&2
		return 0
	fi
	return 1
}

nrf52_saved_by_id_serial_hint() {
	local saved_link_or_name=$1
	local saved_name="" serial_hint=""

	saved_name="$(basename -- "$saved_link_or_name")"
	# Linux by-id names conventionally end with the device serial immediately
	# before -ifNN.  Use it only when it is a reasonably long alphanumeric token;
	# this is a recovery hint, never a broad product-name match.
	if [[ "$saved_name" =~ _([^_]+)-if[0-9A-Fa-f]{2}(-port[0-9]+)?$ ]]; then
		serial_hint="$(normalize_usb_serial_identity "${BASH_REMATCH[1]}")"
	fi
	[[ "$serial_hint" =~ ^[[:alnum:]]{8,}$ ]] || return 1
	printf '%s\n' "$serial_hint"
}

find_selected_nrf52_dfu_port_from_saved_identity() {
	local saved_by_id=$1
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"
	local expected_serial="" link candidate candidate_serial=""
	local -a matches=()
	local -A seen_ports=()

	expected_serial="$(nrf52_saved_by_id_serial_hint "$saved_by_id" 2>/dev/null || true)"
	[[ -n "$expected_serial" && -d "$by_id_dir" ]] || return 1

	shopt -s nullglob
	for link in "${by_id_dir}"/*; do
		candidate="$(readlink -f "$link" 2>/dev/null || true)"
		[[ -n "$candidate" && -e "$candidate" ]] || continue
		candidate_serial="$(normalize_usb_serial_identity \
			"$(udev_device_property "$candidate" ID_SERIAL_SHORT)")"
		[[ "$candidate_serial" == "$expected_serial" ]] || continue
		# The currently enumerated product becomes the candidate's selected link,
		# but its serial must still match the disconnected selection. This accepts
		# only a known DFU identity for that exact physical radio.
		if ! nrf52_port_is_dfu_bootloader "$candidate" "$link" "$link" \
			"$expected_serial" ""; then
			continue
		fi
		if [[ -z "${seen_ports[$candidate]+x}" ]]; then
			seen_ports["$candidate"]=1
			matches+=("$candidate")
		fi
	done
	shopt -u nullglob

	if ((${#matches[@]} == 1)); then
		printf '%s\n' "${matches[0]}"
		return 0
	fi
	if ((${#matches[@]} > 1)); then
		echo "Refusing ambiguous nRF52 DFU recovery identity: ${matches[*]}" >&2
		return 2
	fi
	return 1
}

wait_for_selected_nrf52_port() {
	local original_port=$1 selected_link live_port
	local timeout_seconds="${MCFIRMWARE_NRF52_SELECTION_WAIT_SECONDS:-10}"
	[[ "$timeout_seconds" =~ ^([0-9]|[12][0-9]|30)$ ]] || {
		echo "MCFIRMWARE_NRF52_SELECTION_WAIT_SECONDS must be an integer from 0 to 30." >&2
		return 1
	}
	local until=$((SECONDS + timeout_seconds))
	selected_link="$(nrf52_selected_by_id_path)"
	[[ -n "$selected_link" ]] || return 1
	echo "Waiting up to ${timeout_seconds}s for the originally selected nRF52 USB device..." >&2
	while (( SECONDS <= until )); do
		if live_port="$(selected_flash_serial_port "$original_port" 2>/dev/null)"; then
			printf '%s\n' "$live_port"
			return 0
		fi
		if live_port="$(find_selected_nrf52_dfu_port_from_saved_identity "$selected_link")"; then
			printf '%s\n' "$live_port"
			return 0
		elif (( $? == 2 )); then
			return 2
		fi
		(( SECONDS >= until )) && break
		sleep 0.05
	done
	echo "The original USB device did not return; reselect it or use its physical bootloader entry." >&2
	return 1
}

nrf52_port_is_dfu_before_meshcore_backup() {
	local port=$1
	local selected_link="" expected_serial="" expected_path_stem=""

	[[ -e "$port" ]] || return 1
	selected_link="$(serial_by_id_link_for_port "$port" 2>/dev/null || true)"
	[[ -n "$selected_link" ]] || return 1
	expected_serial="$(udev_device_property "$port" ID_SERIAL_SHORT)"
	expected_path_stem="$(nrf52_usb_path_stem \
		"$(udev_device_property "$port" ID_PATH)")"
	nrf52_port_is_dfu_bootloader "$port" "$selected_link" "$selected_link" \
		"$expected_serial" "$expected_path_stem"
}

trigger_nrf52_1200_touch() {
	local port=$1 preferred_port helper selected_link snapshot output
	local -a owner_args=()
	preferred_port="$(preferred_flash_serial_port "$port")" || return 1
	if [[ "$preferred_port" != "$port" ]]; then
		echo "Refusing a DFU touch on secondary CDC port $port; use $preferred_port." >&2
		return 1
	fi
	helper="$(resolve_meshcore_serial_touch_tool)" || return 1
	selected_link="$(nrf52_selected_by_id_path)"
	[[ -n "$selected_link" ]] || {
		echo "A serial touch needs the original stable USB selection; reselect the radio." >&2
		return 1
	}
	snapshot="${USB_RESET_EXPECTED_IDENTITY:-}"
	if [[ -z "$snapshot" ]]; then
		capture_selected_usb_reset_identity "$port" || return 1
		snapshot="$USB_RESET_EXPECTED_IDENTITY"
	fi
	if [[ -e "$port" ]]; then
		nrf52_serial_port_access "$port" || return 1
	fi
	if ! no_sudo_mode; then
		owner_args+=(--owner-sudo)
	fi
	echo "Sending one identity-checked 1200-baud/DTR touch; waiting briefly for the selected CDC0 if needed..." >&2
	output="$(pipx run --spec adafruit-nrfutil python "$helper" --port "$selected_link" \
		--expected-identity "$snapshot" --timeout "${MCFIRMWARE_SERIAL_TOUCH_TIMEOUT_SECONDS:-10}" \
		"${owner_args[@]}")" || return 1
	python3 -c '
import json, sys
r = json.loads(sys.argv[1])
expected = json.loads(sys.argv[2])
expected = expected.get("identity", expected)
if (r.get("identity") != expected or r.get("status") not in ("requested", "uncertain")
        or r.get("open_attempts") != 1 or r.get("control_attempted") is not True
        or r.get("port_closed") is not True or r.get("cleanup_review_required") is not False
        or r.get("bootloader_verified") is not False
        or r.get("application_bytes_written") != 0 or r.get("application_bytes_captured") != 0):
    raise SystemExit(1)
if r["status"] == "uncertain":
    print("The touch was not acknowledged; checking only the same radio for DFU, without another touch.", file=sys.stderr)
' "$output" "$snapshot"
}

offer_identity_safe_1200_touch() {
	local port="$1" purpose="${2:-bootloader recovery}" answer=""
	local tty_path="${MESHFIRMWARE_TTY:-/dev/tty}"

	echo "The selected device did not enter its bootloader using the normal reset method." >&2
	echo "A 1200-baud touch will re-enumerate that device and may enter its bootloader." >&2
	if ! read -r -p "Try one identity-safe 1200-baud touch for ${purpose}? [y/N] " answer < "$tty_path"; then
		return 1
	fi
	if [[ ! "$answer" =~ ^[Yy]([Ee][Ss])?$ ]]; then
		echo "1200-baud recovery skipped." >&2
		return 1
	fi
	trigger_nrf52_1200_touch "$port"
}

nrf52_candidate_identity_rank() {
	local candidate=$1
	local candidate_link=$2
	local selected_by_id=$3
	local expected_serial=$4
	local expected_path_stem=$5
	local candidate_serial candidate_path_stem candidate_interface interface_bonus=0

	candidate_serial="$(normalize_usb_serial_identity \
		"$(udev_device_property "$candidate" ID_SERIAL_SHORT)")"
	expected_serial="$(normalize_usb_serial_identity "$expected_serial")"
	candidate_path_stem="$(nrf52_usb_path_stem "$(udev_device_property "$candidate" ID_PATH)")"
	candidate_interface="$(udev_device_property "$candidate" ID_USB_INTERFACE_NUM)"
	if [[ "$candidate_interface" =~ ^0+$ ]]; then
		interface_bonus=10
	fi

	# Prefer the physical USB path across the application's and bootloader's
	# different USB product names. If both sides publish a serial, reject a
	# conflicting serial even on the same port. An exact serial is the fallback
	# for VMs that attach the re-enumerated product at a different virtual port.
	if [[ -n "$expected_path_stem" && "$candidate_path_stem" == "$expected_path_stem" ]]; then
		if [[ -n "$expected_serial" && -n "$candidate_serial" \
			&& "$candidate_serial" != "$expected_serial" ]]; then
			printf '%s\n' 0
			return 0
		fi
		printf '%s\n' $((300 + interface_bonus))
		return 0
	fi
	if [[ -n "$expected_serial" && "$candidate_serial" == "$expected_serial" ]]; then
		printf '%s\n' $((200 + interface_bonus))
		return 0
	fi
	if [[ -n "$selected_by_id" && "$candidate_link" == "$selected_by_id" ]]; then
		printf '%s\n' $((100 + interface_bonus))
		return 0
	fi
	printf '%s\n' 0
}

nrf52_candidate_matches_identity() {
	local rank
	rank="$(nrf52_candidate_identity_rank "$@")"
	[[ "$rank" =~ ^[0-9]+$ ]] && (( rank > 0 ))
}

find_reenumerated_nrf52_port() {
	local runtime_port=$1
	local selected_by_id=$2
	local expected_serial=$3
	local expected_path_stem=$4
	local original_instance=$5
	local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"
	local link candidate rank best_rank=0
	local -a links=() ports=() matches=()
	local -A seen_candidates=()

	shopt -s nullglob
	links=("${by_id_dir}"/*)
	ports=(/dev/ttyACM* /dev/ttyUSB*)
	shopt -u nullglob

	for link in "${links[@]}"; do
		candidate="$(readlink -f "$link" 2>/dev/null || true)"
		[[ -n "$candidate" && -e "$candidate" ]] || continue
		rank="$(nrf52_candidate_identity_rank "$candidate" "$link" \
			"$selected_by_id" "$expected_serial" "$expected_path_stem")"
		if [[ "$rank" =~ ^[0-9]+$ ]] && (( rank > 0 )); then
			if (( rank > best_rank )); then
				best_rank=$rank
				matches=()
				seen_candidates=()
			fi
			(( rank == best_rank )) || continue
			if [[ -z "${seen_candidates[$candidate]+x}" ]]; then
				seen_candidates[$candidate]=1
				matches+=("$candidate")
			fi
		fi
	done

	for candidate in "${ports[@]}"; do
		[[ -e "$candidate" ]] || continue
		rank="$(nrf52_candidate_identity_rank "$candidate" "" \
			"$selected_by_id" "$expected_serial" "$expected_path_stem")"
		if [[ "$rank" =~ ^[0-9]+$ ]] && (( rank > 0 )); then
			if (( rank > best_rank )); then
				best_rank=$rank
				matches=()
				seen_candidates=()
			fi
			(( rank == best_rank )) || continue
			if [[ -z "${seen_candidates[$candidate]+x}" ]]; then
				seen_candidates[$candidate]=1
				matches+=("$candidate")
			fi
		fi
	done

	if ((${#matches[@]} == 1)); then
		printf '%s\n' "${matches[0]}"
		return 0
	fi
	if ((${#matches[@]} > 1)); then
		echo "Refusing ambiguous USB serial match: ${matches[*]}" >&2
		return 2
	fi
	return 1
}

wait_for_nrf52_bootloader_port() {
	local runtime_port=$1
	local selected_by_id=$2
	local expected_serial=$3
	local expected_path_stem=$4
	local original_instance=$5
	local purpose="${6:-bootloader CDC port}"
	local allow_unchanged_selected_identity="${7:-0}"
	local timeout_seconds="${NRF52_DFU_REENUMERATE_TIMEOUT_SECONDS:-30}"
	local poll_seconds="${NRF52_DFU_REENUMERATE_POLL_SECONDS:-0.25}"
	local deadline=$((SECONDS + timeout_seconds))
	local reset_seen=0 current_instance live_port

	case "$allow_unchanged_selected_identity" in
		0|1) ;;
		*)
			echo "Invalid nRF52 re-enumeration mode: $allow_unchanged_selected_identity" >&2
			return 2
			;;
	esac

	echo "Waiting up to ${timeout_seconds}s for the matching ${purpose}..." >&2
	while (( SECONDS <= deadline )); do
		current_instance="$(nrf52_port_instance "$runtime_port")"
		if [[ -z "$current_instance" || "$current_instance" != "$original_instance" ]]; then
			reset_seen=1
		fi

		# A verified erase package can deliberately leave the selected DFU CDC
		# endpoint alive without an observable tty-node transition. Only the
		# post-erase caller may opt in; the initial runtime-to-bootloader handoff
		# still requires an observed transition.
		if (( reset_seen || allow_unchanged_selected_identity == 1 )); then
			live_port="$(find_reenumerated_nrf52_port "$runtime_port" "$selected_by_id" \
				"$expected_serial" "$expected_path_stem" "$original_instance" || true)"
			if [[ -n "$live_port" ]]; then
				if (( ! reset_seen )); then
					echo "The verified erase left the matching selected USB endpoint active; continuing on it." >&2
				fi
				printf '%s\n' "$live_port"
				return 0
			fi
		fi
		sleep "$poll_seconds"
	done

	echo "Timed out waiting for the selected USB identity to re-enumerate as ${purpose}." >&2
	return 1
}

nrf52_confirm_unmatched_dfu_override() {
	local port="$1"
	local reason="${2:-The selected USB identity could not be verified.}"
	local tty="${MCFIRMWARE_DFU_OVERRIDE_TTY:-/dev/tty}"
	local configured_answer="${MCFIRMWARE_DFU_OVERRIDE:-}"
	local answer=""

	configured_answer="${configured_answer,,}"
	echo "nRF52 DFU identity check stopped automatic flashing." >&2
	echo "  $reason" >&2
	echo "  Candidate port: ${port:-unknown}" >&2
	echo "  Safe default: cancel before the DFU upload." >&2
	if [[ -n "$configured_answer" ]]; then
		if [[ "$configured_answer" == "y" || "$configured_answer" == "yes" ]]; then
			echo "  Explicit unmatched DFU override accepted." >&2
			return 0
		fi
		echo "  MCFIRMWARE_DFU_OVERRIDE was not y/yes; cancelling." >&2
		return 1
	fi

	if [[ ! -r "$tty" || ! -w "$tty" ]]; then
		echo "  No interactive terminal is available." >&2
		echo "  To continue deliberately in a non-interactive run, use:" >&2
		echo "    MCFIRMWARE_DFU_OVERRIDE=yes ./mcfirmware.sh" >&2
		return 1
	fi

	{
		echo "Continue with this unmatched DFU device? [y/N]"
	} >"$tty"
	IFS= read -r answer <"$tty" || answer=""
	answer="${answer,,}"
	if [[ "$answer" == "y" || "$answer" == "yes" ]]; then
		echo "Explicit one-time unmatched DFU override accepted." >&2
		return 0
	fi

	echo "DFU override was not confirmed; no DFU command was run." >&2
	return 1
}

run_nrf52_dfu_package_buttonless() {
	local package_file=$1
	local runtime_port=$2
	local verified_post_erase_identity="${3:-0}"
	local allow_unmatched_dfu="${4:-0}"
	local runtime_instance bootloader_port bootloader_instance candidate_link=""

	case "$verified_post_erase_identity" in
		0|1) ;;
		*)
			echo "Invalid verified post-erase identity mode: $verified_post_erase_identity" >&2
			return 2
			;;
	esac
	case "$allow_unmatched_dfu" in
		0|1) ;;
		*)
			echo "Invalid unmatched nRF52 DFU override mode: $allow_unmatched_dfu" >&2
			return 2
			;;
	esac

	if [[ "${NRF52_BOARD_GUARD_PASSED:-0}" -ne 1 ]]; then
		echo "The nRF52 board safety check has not passed; refusing DFU." >&2
		return 1
	fi

	[[ -r "$package_file" ]] || {
		echo "nRF52 DFU package is not readable: $package_file" >&2
		return 1
	}
	if [[ ! -e "$runtime_port" ]]; then
		runtime_port="$(wait_for_selected_nrf52_port "$runtime_port")" || return 1
	fi
	if [[ -n "$NRF52_SELECTED_BY_ID" \
		&& "$(readlink -f "$NRF52_SELECTED_BY_ID" 2>/dev/null || true)" == "$runtime_port" ]]; then
		candidate_link="$NRF52_SELECTED_BY_ID"
	fi
	if ! nrf52_candidate_matches_identity "$runtime_port" "$candidate_link" \
		"$NRF52_SELECTED_BY_ID" "$NRF52_RUNTIME_SERIAL" "$NRF52_RUNTIME_PATH_STEM"; then
		if (( allow_unmatched_dfu != 1 )); then
			if ! nrf52_confirm_unmatched_dfu_override "$runtime_port" \
				"Serial port $runtime_port no longer matches the selected nRF52 USB identity."; then
				return 1
			fi
		fi
		allow_unmatched_dfu=1
	fi

	runtime_instance="$(nrf52_port_instance "$runtime_port")"
	[[ -n "$runtime_instance" ]] || {
		echo "Cannot identify the running nRF52 serial port $runtime_port." >&2
		return 1
	}
	if nrf52_port_is_dfu_bootloader "$runtime_port" "$candidate_link" \
		"$NRF52_SELECTED_BY_ID" "$NRF52_RUNTIME_SERIAL" "$NRF52_RUNTIME_PATH_STEM" \
		"$verified_post_erase_identity" "$allow_unmatched_dfu"; then
		if (( allow_unmatched_dfu == 1 )); then
			echo "Using the explicitly approved unmatched DFU endpoint on $runtime_port."
		else
			echo "Selected nRF52 is already in its matching DFU bootloader on $runtime_port."
		fi
		echo "Flashing $package_file directly without a 1200-baud touch..."
		if ! run_nrfutil_dfu_serial_live_port "$package_file" "$runtime_port"; then
			return 1
		fi
		NRF52_LAST_DFU_PORT="$runtime_port"
		NRF52_LAST_DFU_INSTANCE="$runtime_instance"
		return 0
	fi
	if ! trigger_nrf52_1200_touch "$runtime_port"; then
		echo "Failed to send the 1200-baud DFU touch to $runtime_port." >&2
		return 1
	fi
	if ! bootloader_port="$(wait_for_nrf52_bootloader_port "$runtime_port" \
		"$NRF52_SELECTED_BY_ID" "$NRF52_RUNTIME_SERIAL" "$NRF52_RUNTIME_PATH_STEM" \
		"$runtime_instance")"; then
		return 1
	fi

	bootloader_instance="$(nrf52_port_instance "$bootloader_port")"
	[[ -n "$bootloader_instance" ]] || {
		echo "The matched nRF52 bootloader port disappeared before programming: $bootloader_port" >&2
		return 1
	}
	candidate_link="$(serial_by_id_link_for_port "$bootloader_port" 2>/dev/null || true)"
	# The matched bootloader may publish a different by-id product name. Recheck
	# its relation to the original selection before classifying its new link.
	if ! nrf52_candidate_matches_identity "$bootloader_port" "$candidate_link" \
		"$NRF52_SELECTED_BY_ID" "$NRF52_RUNTIME_SERIAL" "$NRF52_RUNTIME_PATH_STEM" \
		|| ! nrf52_port_is_dfu_bootloader "$bootloader_port" "$candidate_link" \
		"$candidate_link" "$NRF52_RUNTIME_SERIAL" "$NRF52_RUNTIME_PATH_STEM" \
		0 "$allow_unmatched_dfu"; then
		echo "The same radio returned, but its DFU bootloader was not verified; no package was sent." >&2
		return 1
	fi
	echo "Matched bootloader port: $bootloader_port"
	echo "Flashing $package_file without another 1200-baud touch..."
	if ! run_nrfutil_dfu_serial_live_port "$package_file" "$bootloader_port"; then
		return 1
	fi

	NRF52_LAST_DFU_PORT="$bootloader_port"
	NRF52_LAST_DFU_INSTANCE="$bootloader_instance"
}

_jq1() {
	local filter=("$@")
	if [[ "$DEBUG_JQ" -eq 1 ]]; then
		echo "[_jq] jq --raw-output ${filter[*]} \"$CONFIG_FILE\"" >/dev/tty
		jq --raw-output "${filter[@]}" "$CONFIG_FILE"
	else
		jq --raw-output "${filter[@]}" "$CONFIG_FILE" 2>/dev/null
	fi
}

_jq2() {
	local filter=("$@")
	if [[ "$DEBUG_JQ" -eq 1 ]]; then
		echo "[_jq] jq --raw-output ${filter[*]} \"$RELEASES_FILE\"" >/dev/tty
		jq --raw-output "${filter[@]}" "$RELEASES_FILE"
	else
		jq --raw-output "${filter[@]}" "$RELEASES_FILE" 2>/dev/null
	fi
}

_cached_json() {
    local primary_url="$1"    # first arg = primary URL
    local cache_file="$2"     # second arg = path to cache file
    shift 2
    local -a urls=("$primary_url" "$@")
    local age_sec="$CACHE_TIMEOUT_SECONDS"
    local validate_filter="${JSON_VALIDATE_FILTER:-.}"

	# JSON downloads are validated below, so install both tools before either
	# curl or jq can be invoked by this path.
	ensure_command curl
	ensure_command jq

    mkdir -p "$(dirname "$cache_file")"

    local fetch_needed=1
    if [[ -f "$cache_file" ]]; then
        local file_age=$(( $(date +%s) - $(stat -c %Y "$cache_file") ))
        if (( file_age < age_sec )) && jq -e "$validate_filter" "$cache_file" >/dev/null 2>&1; then
            fetch_needed=0
        fi
    fi

    if (( fetch_needed )); then
        local cache_name
        local tmp_file
        local attempt
        local max_attempts="${CURL_FETCH_RETRIES:-3}"
        local max_time="${CURL_FETCH_MAX_TIME:-10}"
        local retry_sleep="${CURL_FETCH_RETRY_DELAY:-1}"
        local download_ok=0
        local url

        cache_name="$(basename "$cache_file")"
        tmp_file="${cache_file}.tmp.$$"
        echo "Downloading ${cache_name}"

        for url in "${urls[@]}"; do
            attempt=1
            while (( attempt <= max_attempts )); do
                if curl -sSL --fail --max-time "$max_time" "$url" -o "$tmp_file"; then
                    if [[ -s "$tmp_file" ]] && jq -e "$validate_filter" "$tmp_file" >/dev/null 2>&1; then
                        mv -f "$tmp_file" "$cache_file"
                        download_ok=1
                        break 2
                    fi
                    echo "Downloaded JSON from $url did not have the expected structure." >&2
                    rm -f "$tmp_file"
                fi

                rm -f "$tmp_file"
                if (( attempt < max_attempts )); then
                    echo "Download failed from $url (${attempt}/${max_attempts}); retrying in ${retry_sleep}s..." >&2
                    sleep "$retry_sleep"
                fi
                ((attempt++))
            done

            if [[ "$url" != "${urls[${#urls[@]}-1]}" ]]; then
                echo "Trying fallback JSON source..." >&2
            fi
        done

        if (( !download_ok )); then
            if [[ -s "$cache_file" ]] && jq -e "$validate_filter" "$cache_file" >/dev/null 2>&1; then
                echo "All JSON sources failed; using cached ${cache_name}." >&2
                return 0
            fi
            echo "ERROR: all sources failed for ${cache_name} and no valid cached file is available." >&2
            return 1
        fi
    fi
}

latest_keymind_provider_url() {
    local variant="$1"
    local fallback_url pattern fallback_path latest_path tree_json

    case "$variant" in
        cascade)
            fallback_url="$KEYMIND_CASCADE_FALLBACK_URL"
            pattern='^mesh-america/keymind-cascade-v[0-9][^/]*-provider\.json$'
            ;;
        logging)
            fallback_url="$KEYMIND_CASCADE_LOGGING_FALLBACK_URL"
            pattern='^mesh-america/keymind-cascade-logging-v[0-9][^/]*-provider\.json$'
            ;;
        *)
            echo "Unknown Keymind provider variant: $variant" >&2
            return 1
            ;;
    esac

    fallback_path="${fallback_url#"${KEYMIND_RAW_BASE_URL}"/}"
    tree_json="$(curl -sSL --fail --max-time "${CURL_FETCH_MAX_TIME:-10}" "$KEYMIND_GITHUB_TREE_URL" 2>/dev/null || true)"
    latest_path="$({
        printf '%s\n' "$fallback_path"
        if [[ -n "$tree_json" ]]; then
            jq -r '.tree[]?.path // empty' <<< "$tree_json" 2>/dev/null | grep -E "$pattern" || true
        fi
    } | sort -V | tail -n 1)"

    if [[ -z "$latest_path" ]]; then
        printf '%s\n' "$fallback_url"
    else
        printf '%s/%s\n' "$KEYMIND_RAW_BASE_URL" "$latest_path"
    fi
}

activate_keymind_provider() {
    local variant="$1"
    local provider_url fallback_url provider_file

    provider_url="$(latest_keymind_provider_url "$variant")"
    if [[ "$variant" == "logging" ]]; then
        fallback_url="$KEYMIND_CASCADE_LOGGING_FALLBACK_URL"
    else
        fallback_url="$KEYMIND_CASCADE_FALLBACK_URL"
    fi
    provider_file="${DOWNLOAD_DIR}/providers/$(basename "${provider_url%%[?#]*}")"

    echo "Using Keymind provider manifest: $provider_url"
    if ! JSON_VALIDATE_FILTER='(.device | type == "array") and (.device | length > 0)' \
        _cached_json "$provider_url" "$provider_file" "$fallback_url"; then
        return 1
    fi

    CONFIG_FILE="$provider_file"
    printf '%s\n' "$provider_file" > "$CONFIG_SOURCE_FILE"
}

preserve_selection_for_active_provider() {
    local device="$1"
    local role="$2"
    local title="${3:-}"
    local subtitle="${4:-}"
    local firmware_entry=''
    local role_count=0
    local preserved_role=''
    local preserved_title=''
    local preserved_subtitle=''

    # Provider changes invalidate all derived values. Keep the user's device
    # and role only when the new manifest contains compatible entries.
    rm -f "$SELECTED_DEVICE_FILE" "$ARCHITECTURE_FILE" "$ERASE_URL_FILE" \
        "$SELECTED_ROLE_FILE" "$SELECTED_TITLE_FILE" "$SELECTED_SUBTITLE_FILE" \
        "$SELECTED_VERSION_FILE" "$SELECTED_TYPE_FILE" "$SELECTED_URL_FILE"

    # shellcheck disable=SC2016
    if [[ -z "$device" ]] || ! _jq1 --arg d "$device" \
        'any(.device[]; .name == $d)' | grep -qx true; then
        [[ -n "$device" ]] && echo "The Keymind provider does not support $device; select a device again."
        return 0
    fi

    printf '%s\n' "$device" > "$SELECTED_DEVICE_FILE"
    echo "Keeping previous device: $device"
    [[ -n "$role" ]] || return 0

    # Prefer the exact menu entry. This matters when one role has several
    # Keymind variants distinguished by title or subtitle.
    # shellcheck disable=SC2016
    firmware_entry="$(_jq1 --arg d "$device" --arg r "$role" \
        --arg t "$title" --arg s "$subtitle" '
        [.device[] | select(.name == $d) | .firmware[]
          | select(.role == $r)
          | select((.title // "") == $t)
          | select((.subTitle // "") == $s)][0]
        | select(. != null)
        | [(.role // ""), (.title // ""), (.subTitle // "")] | @tsv'
    )"

    if [[ -z "$firmware_entry" ]]; then
        # shellcheck disable=SC2016
        role_count="$(_jq1 --arg d "$device" --arg r "$role" \
            '[.device[] | select(.name == $d) | .firmware[] | select(.role == $r)] | length')"
        if [[ "$role_count" == 1 ]]; then
            # shellcheck disable=SC2016
            firmware_entry="$(_jq1 --arg d "$device" --arg r "$role" '
                [.device[] | select(.name == $d) | .firmware[] | select(.role == $r)][0]
                | [(.role // ""), (.title // ""), (.subTitle // "")] | @tsv'
            )"
        fi
    fi

    if [[ -z "$firmware_entry" ]]; then
        echo "The previous role is not an exact Keymind option; select a role again."
        return 0
    fi

    IFS=$'\t' read -r preserved_role preserved_title preserved_subtitle <<< "$firmware_entry"
    printf '%s\n' "$preserved_role" > "$SELECTED_ROLE_FILE"
    printf '%s\n' "$preserved_title" > "$SELECTED_TITLE_FILE"
    printf '%s\n' "$preserved_subtitle" > "$SELECTED_SUBTITLE_FILE"
    echo "Keeping previous role: $preserved_role (${preserved_title:-$preserved_role})"
}

normalize_id() {
  # 1) drop parentheses content, 2) lower, 3) non-alnum -> _, 4) squeeze _.
  local s="$1"
  s="${s//\(/ }"; s="${s//\)/ }"
  s="$(printf '%s' "$s" | tr '[:upper:]' '[:lower:]')"
  s="$(printf '%s' "$s" | sed 's/[^a-z0-9]+/_/g; s/[^a-z0-9]/_/g; s/___*/_/g; s/^_//; s/_$//')"
  printf '%s' "$s"
}

strip_vendor_tokens() {
  # remove frequent vendor words so tails focus on model
  local s="$1"
  s=" $s "
  for w in elecrow heltec heltec_heltec lilygo seed seeed studio rak wireless wisblock wismesh raspberry pi pico waveshare promicro faketec uniteng sensecap wio xiao; do
    s="${s// $w / }"
  done
  s="$(printf '%s' "$s" | sed 's/^ *//; s/ *$//; s/  */ /g; s/ /_/g')"
  printf '%s' "$s"
}

contains_word() {
  local hay="$1" needle="$2"
  [[ "$hay" =~ (^|_)${needle}(_|$) ]]
}

is_good_tail() {
  local t="$1"
  # A chip, product suffix or radio module alone can match unrelated boards.
  case "$t" in
    nrf52|nrf52832|nrf52833|nrf52840|plus|30s|33s) return 1 ;;
  esac
  # reject empty, short (<3), all digits/underscores, or mostly numeric like "1_6"
  [[ -n "$t" ]] || return 1
  (( ${#t} >= 3 )) || return 1
  [[ "$t" =~ [a-z] ]] || return 1
  return 0
}

_log() { 
	[[ ${DEBUG:-0} -ne 0 ]] && printf '[mc] %s\n' "$*" >&2; 
}

serial_cmd() {
  local DEVICE_NAME="$1"
  shift
  local line="$*"

  local max_retries="${SERIAL_RETRIES:-3}"
  local delay_between="${SERIAL_RETRY_DELAY:-0.08}"
  local first_candidate_only="${SERIAL_FIRST_CANDIDATE_ONLY:-0}"

  # Fast read/exit behavior
  local total_timeout="${SERIAL_TOTAL_TIMEOUT:-7.5s}"  # hard cap
  local idle_timeout="${SERIAL_IDLE_TIMEOUT:-2.5}"    # socat exits after idle
  local device_name_now="${DEVICE_NAME}"
  if [[ -z "${device_name_now}" ]]; then
	device_name_now="/dev/ttyACM0"
  fi

  # Asynchronous device log lines must not be mistaken for command replies.
  local ts_log_pat='[0-9]{1,2}:[0-9]{2}(:[0-9]{2})?[[:space:]]*-[[:space:]]*[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}[[:space:]]+[A-Z]+([[:space:]]+[A-Z]+)*[:,]'
  local level_log_pat='^\[?(D?EBUG|T?RACE|I?NFO|W?ARN(ING)?|E?RR(OR)?|C?RITICAL|N?OTICE|V?ERBOSE)\]?[[:space:]]*:'
  local traffic_log_pat='(Dispatcher::|RadioLibWrapper:|payload_len=|SNR=|RSSI=|score delay|noise_floor|recv_errors|"(recv|sent|flood_tx|direct_tx|flood_rx|direct_rx)"[[:space:]]*:|[[:space:]]U[[:space:]]*(RX|TX)[,[:space:]])'
  local command_artifact_pat='^[[:space:]]*(get|set)[[:space:]]|[-=]+>[[:space:]]*>?'
  local rx_pat="(${ts_log_pat})|(${level_log_pat})|(${traffic_log_pat})|(${command_artifact_pat})"

  # Ensure serial and binary-inspection tools are installed.
  ensure_command socat

  # Build local candidate list (unique, in priority order)
  local -a candidates=()
  _add_unique() {
    local v="$1"
    local x
    [[ -z "$v" ]] && return 0
    for x in "${candidates[@]}"; do
      [[ "$x" == "$v" ]] && return 0
    done
    candidates+=("$v")
  }

  _add_unique "${SERIAL_BAUD_CACHE-}"
  _add_unique "${BAUD-}"
  local b
  for b in "${DEFAULT_BAUDS[@]}"; do
    _add_unique "$b"
  done
  if [[ "$first_candidate_only" == "1" && ${#candidates[@]} -gt 0 ]]; then
    candidates=("${candidates[0]}")
  fi

  local baud attempt out last_out
  last_out=""

	for baud in "${candidates[@]}"; do
	    for ((attempt=1; attempt<=max_retries; attempt++)); do
			out="$(
			  # shellcheck disable=SC2016
			  timeout -s KILL "${total_timeout}" \
				bash -o pipefail -c '
			  device="$1"
			  baud="$2"
			  line="$3"
			  idle="$4"
			  rx_pat="$5"

			  printf "%b" "${line}\r\n" \
				| socat -T "${idle}" - "OPEN:${device},raw,echo=0,b${baud}" 2>/dev/null \
				| tr -d "\r" \
				| sed -E $'"'"'s/\x1B\\[[0-9;]*[A-Za-z]//g'"'"' \
				| sed -E "s/^[[:space:][:cntrl:]]*(->|>)+[[:space:]]*//" \
				| sed -E "s/^[[:space:][:cntrl:]]+//; s/[[:space:]]+$//" \
				| sed -E "s/^[^0-9A-Za-z+\\-]+//" \
				| grep -a -E -v "$rx_pat" \
				| awk -v cmd="$line" '"'"'
					NF {
					  if ($0 == cmd) next
					  keep = $0
					}
					END { print keep }
				  '"'"'
			' _ "${device_name_now}" "${baud}" "${line}" "${idle_timeout}" "${rx_pat}"
		)"
		rc=$?

		# Timeout (KILL) or other error -> retry
		if (( rc != 0 )); then
		  out=""
		fi

      last_out="$out"

      # Empty, echo, or log line -> retry
      if [[ -z "$out" || "$out" == "$line" || "$out" =~ $rx_pat ]]; then
        sleep "$delay_between"
        continue
      fi

      # Success: cache and return
      SERIAL_BAUD_CACHE="$baud"
      BAUD="$baud"  # optional
      printf '%s' "$out"
      return 0
    done
  done

  # Total failure: return empty (or whatever last_out was), but success exit code
  printf '%s' "$last_out"
  return 0
}

choose_custom_firmware_file() {
  local arch_lc required_ext extra input check check_lc role_lc local_input

  arch_lc=${ARCHITECTURE,,}
  extra=""
  if [[ "$arch_lc" == "esp32" ]]; then
    required_ext=".bin"
    extra="The merged files will do a full erase"
  else
    required_ext=".zip"
  fi

  echo "Rule: ARCHITECTURE='$ARCHITECTURE' requires files ending with ${required_ext} ${extra}"

  # Helpful base URL by role
  role_lc=${ROLE,,}
  case "$role_lc" in
    companion*) printf " https://files.brazio.org/meshcore/nightly/companion/ \n https://analyzer.letsmesh.net/observer/onboard?type=companion \n https://cloud.weyhmueller.org/s/meshcore-stuff?dir=/WiFi+Companion+Patcher \n " ;;
    repeater*)  printf " https://files.brazio.org/meshcore/nightly/repeater/ \n https://analyzer.letsmesh.net/observer/onboard?type=repeater \n https://github.com/IoTThinks/EasySkyMesh/releases/tag/PowerSaving10 \n "  ;;
    room*)      printf " https://files.brazio.org/meshcore/nightly/room-server/ \n https://analyzer.letsmesh.net/observer/onboard?type=room \n "  ;;
  esac

  print_latest_custom_firmware_option "$required_ext"

  while :; do
    read -rp "Enter full filename, url, or latest [latest]: " input < /dev/tty
    [[ -z "$input" ]] && input="latest"

    local_input="$input"
    if [[ "$local_input" == file:///* ]]; then
      local_input="${local_input#file://}"
    fi
    if [[ "${local_input,,}" == "latest" ]]; then
      local_input="$(latest_custom_firmware_file "$required_ext" || true)"
      if [[ -z "$local_input" ]]; then
        echo "ERROR: No custom firmware files ending with ${required_ext} found in ${DOWNLOAD_DIR}/custom"
        continue
      fi
      echo "Selected latest custom firmware: $local_input"
    fi

    # Strip query/fragment for extension test
    check="${local_input%%[\?#]*}"
    check_lc=${check,,}
    if [[ "$check_lc" != *"$required_ext" ]]; then
      echo "ERROR: Selection must end with ${required_ext}"
      continue
    fi

    apply_custom_firmware_selection "$local_input"
    return 0
  done
}

filter_last_two_branches() {
  local -n _IN="$1" _OUT="$2"
  local dbg="${3:-${FILTER_DEBUG:-${DEBUG:-0}}}"

  _OUT=()
  ((dbg)) && printf '[filter] bash=%s  set_e=%s  pipefail=%s\n' "$BASH_VERSION" \
    "$(set -o | awk '/errexit/{print $2}')" "$(set -o | awk '/pipefail/{print $2}')" >&2
  ((dbg)) && printf '[filter] input(%d): %s\n' "${#_IN[@]}" "${_IN[*]}" >&2
  ((${#_IN[@]}==0)) && { ((dbg)) && echo '[filter] input empty' >&2; return 0; }

  # Clean input safely
  local -a _CLEAN=()
  mapfile -t _CLEAN < <(
    printf '%s\n' "${_IN[@]}" \
      | tr -d '\r' \
      | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' \
      | awk 'NF' || true
  )
  ((dbg)) && printf '[filter] clean(%d): %s\n' "${#_CLEAN[@]}" "${_CLEAN[*]}" >&2
  ((${#_CLEAN[@]}==0)) && { ((dbg)) && echo '[filter] nothing after clean' >&2; return 0; }

  # Extract unique branches X.Y sorted desc
  local -a _BRANCHES=()
  mapfile -t _BRANCHES < <(
    printf '%s\n' "${_CLEAN[@]}" \
	  | grep -Eo '[Vv]?[0-9]+\.[0-9]+' \
	  | sed -E 's/^[Vv]//' \
      | sort -t. -k1,1nr -k2,2nr \
      | awk '!seen[$0]++' || true
  )
  ((dbg)) && printf '[filter] branches(%d): %s\n' "${#_BRANCHES[@]}" "${_BRANCHES[*]}" >&2

  local -a choose=("${_BRANCHES[@]:0:2}")
  ((dbg)) && printf '[filter] chosen(%d): %s\n' "${#choose[@]}" "${choose[*]}" >&2
  ((${#choose[@]}==0)) && { ((dbg)) && echo '[filter] no branches parsed' >&2; return 0; }

  local re
  re="$(printf '%s\n' "${choose[@]}" | sed -E 's/\./\\./g' | paste -sd'|' -)"
  ((dbg)) && printf '[filter] regex: ^[Vv]?(%s)(\\.|$)\n' "$re" >&2

  mapfile -t _OUT < <(
    printf '%s\n' "${_CLEAN[@]}" \
	  | grep -E "(^|[^0-9])[Vv]?(${re})(\.|$)" 2>/dev/null \
      | sort -V -r \
      | awk '!seen[$0]++' || true
  )
  ((dbg)) && printf '[filter] output(%d): %s\n' "${#_OUT[@]}" "${_OUT[*]}" >&2
  return 0
}

choose_version_from_releases() {
	local DEVICE="$1"
	local ROLE="$2"
	local ARCHITECTURE="$3"
	local ERASE_URL="$4"
	local TITLE="$5"
	local cache_file="${CACHE_FILE:-$RELEASES_FILE}"

	# ---- fetch / reuse cache ---------------------------------------------
    JSON_VALIDATE_FILTER='type == "array"' \
        _cached_json "$RELEASE_INFO2_URL" "$cache_file" "$RELEASE_INFO2_FALLBACK_URL"

	local VERSION=''
    local TYPE=''
	[[ -f "$SELECTED_VERSION_FILE" ]] && VERSION="$(<"$SELECTED_VERSION_FILE")"
	[[ -f "$SELECTED_TYPE_FILE"    ]] && TYPE="$(<"$SELECTED_TYPE_FILE")"
	local CHOSEN_FILE=''

    # ---------------- step 3 - version ------------------------------------
	if [[ -z "$VERSION" ]]; then
		local -a VERSIONS=()
		mapfile -t VERSIONS < <(
			_jq2 -r 'if type=="array" then .[] | (.version // empty) else empty end' \
			  | sed -E '/^[[:space:]]*$/d' \
			  | sort -ru || true
		)
		if ((${#VERSIONS[@]} == 0)); then
			echo "No versions found in cached releases.json; forcing refresh and retry..." >&2
			local saved_cache_timeout="${CACHE_TIMEOUT_SECONDS}"
			CACHE_TIMEOUT_SECONDS=0 JSON_VALIDATE_FILTER='type == "array"' \
				_cached_json "$RELEASE_INFO2_URL" "$cache_file" "$RELEASE_INFO2_FALLBACK_URL" || true
			CACHE_TIMEOUT_SECONDS="$saved_cache_timeout"

			mapfile -t VERSIONS < <(
				_jq2 -r 'if type=="array" then .[] | (.version // empty) else empty end' \
				  | sed -E '/^[[:space:]]*$/d' \
				  | sort -ru || true
			)

			if ((${#VERSIONS[@]} == 0)); then
				echo "ERROR: no versions in /releases endpoint (file: $RELEASES_FILE)" >&2
				echo "Try removing cache and rerun: rm -f \"$RELEASES_FILE\"" >&2
				return 1
			fi
		fi

		if ((${#VERSIONS[@]} == 1)); then
			VERSION="${VERSIONS[0]}"
			echo "Auto-selected version from fallback: $VERSION"
		else
			# Keep only newest two branches (X.Y)
			local -a VERSIONS_SHOW=()
			filter_last_two_branches VERSIONS VERSIONS_SHOW
			CHOICE=""
			local -a MENU_OPTIONS=("${VERSIONS_SHOW[@]}" "Keymind Cascade" "Keymind Cascade Logging" "Custom")
		
			while [[ -z $VERSION ]]; do
				sleep 0.1
				echo
				echo "[3] Select version:"
				select CHOICE in "${MENU_OPTIONS[@]}"; do
					# Determine required extension rule
					arch_lc=${ARCHITECTURE,,}
					extra=""
					if [[ "$arch_lc" == "esp32" ]]; then
						required_ext=".bin"
						extra="The merged files will do a full erase"
					else
						required_ext=".zip"
					fi


					# If user pasted a URL/filename instead of choosing a number, handle it
					if [[ -z "$CHOICE" ]]; then
						if [[ "$REPLY" =~ ^[0-9]+$ ]]; then
							echo "Invalid selection."
							continue
						fi

						input="$REPLY"
						check="${input%%[\?#]*}"
						check_lc=${check,,}
						if [[ "$check_lc" != *"$required_ext" ]]; then
							echo "ERROR: Selection must end with ${required_ext}"
							continue
						fi
						apply_custom_firmware_selection "$input"
						break
					fi

					case "$CHOICE" in
							"Keymind Cascade"|"Keymind Cascade Logging")
							  local provider_variant="cascade"
							  [[ "$CHOICE" == "Keymind Cascade Logging" ]] && provider_variant="logging"
							  if activate_keymind_provider "$provider_variant"; then
								preserve_selection_for_active_provider \
								  "$DEVICE" "$ROLE" "$TITLE" "${SUBTITLE:-}"
								CHOSEN_FILE=""
								choose_meshcore_firmware
								return
							  fi
							  echo "Keymind provider selection failed; please choose again."
							  continue
							  ;;
							"Custom")
							  if choose_custom_firmware_file; then
								break
							  else
								echo "Custom selection failed; please choose again."
								continue
							  fi
							  
							  ;;
						*)
							VERSION="$CHOICE"
							break
							
							
							;;
					esac
				done < /dev/tty
			done
		fi
	fi

    # ---------------- step 4 - type ---------------------------------------
	if [[ -z "$TYPE" ]]; then
		local -a TYPES=()
		mapfile -t TYPES < <( _jq1 --arg d "$DEVICE" --arg r "$ROLE" ".device[] | select(.name==\$d) | .firmware[] | select(.role==\$r) | .github | .files | keys[]" | sort -u )
		
		if ((${#TYPES[@]} == 1)); then
			TYPE="${TYPES[0]}"
			echo "Auto-selected type: $TYPE"
		elif ((${#TYPES[@]} == 2)) && [[ " ${TYPES[*]} " == *" flash "* ]] && [[ " ${TYPES[*]} " == *" download "* ]]; then
			TYPE="flash"
			echo "Auto-selected type: flash"
		else
			while [[ -z $TYPE ]]; do
				sleep 0.1
				echo; echo "[4] Select type 2:"
				select TYPE in "${TYPES[@]}"; do [[ -n ${TYPE:-} ]] && break; done < /dev/tty
			done
		fi
	fi

    # ---------------- step 5 - filename -----------------------------------
	if [[ -z "$CHOSEN_FILE" ]]; then
		local REGEX=''
		if [[ -n "$TITLE" ]]; then
			REGEX=$( _jq1 --arg type "$TYPE" --arg d "$DEVICE" --arg r "$ROLE" --arg title "$TITLE" ".device[] | select(.name==\$d) | .firmware[] | select(.role==\$r) | select(.title==\$title) | .github | .files | .[\$type]" | sort -u )
		fi
		if [[ -z "$REGEX" ]]; then
			REGEX=$( _jq1 --arg type "$TYPE" --arg d "$DEVICE" --arg r "$ROLE" ".device[] | select(.name==\$d) | .firmware[] | select(.role==\$r) | .github | .files | .[\$type]" | sort -u )
		fi
		#echo ">$TITLE<"
		#echo ">$REGEX<"
		ROLE_ALT="$ROLE"
		if [[ "$ROLE" == "companionBle" || "$ROLE" == "companionUsb" ]]; then
			ROLE_ALT="companion"
		fi
		

		# Provider patterns describe a single release asset. Anchor them so a
		# normal repeater entry cannot accidentally select its
		# _lora_ota_no_external_sensors sibling (or the reverse).
		CHOSEN_FILE=$( _jq2 --arg reg "$REGEX" --arg ver "$VERSION" --arg t "$TYPE" --arg d "$DEVICE" --arg r "$ROLE_ALT" ".[] | select(.version==\$ver and .type==\$r) | .files[] | select(.name|test(\"^(?:\" + \$reg + \")$\")) | .url " )
	fi
	
	echo "$DEVICE" > "$SELECTED_DEVICE_FILE"
	echo "$ROLE" > "$SELECTED_ROLE_FILE"
	echo "$ARCHITECTURE" > "$ARCHITECTURE_FILE"
	echo "$ERASE_URL" > "$ERASE_URL_FILE"

	echo "$VERSION" > "$SELECTED_VERSION_FILE"
	echo "$TYPE" > "$SELECTED_TYPE_FILE"
    echo "$CHOSEN_FILE" > "$SELECTED_URL_FILE"
}

pick_matching_device() {
	local usb_string="$1"
	local -n _DEVICES="$2"   # bash 4.3+ nameref to the array

	local usb_slug base core n cand1 cand2 cand3 name score i
	local -a toks=()
	local best_score=0
	MATCH=""
	MATCH_IDX=-1

	usb_slug="$(normalize_id "$usb_string")"

	for i in "${!_DEVICES[@]}"; do
		name="${_DEVICES[$i]}"
		base="$(normalize_id "$name")"

		# strip common vendor tokens; keep tail model words
		core="$base"
		core=$( printf '%s' "$core" | sed -E "s/\b($VENDORLIST)\b_?//g; s/__+/_/g; s/^_+//; s/_+$//")
		core=$( printf '%s' "$core" | sed -E "s/(^|_)($RADIOLIST)(_|$)/\1\3/g" )
		# Keep "T-Impulse Plus" as a model, without matching every nRF52840.
		core=$( printf '%s' "$core" | sed -E 's/__+/_/g; s/^_+//; s/_+$//; s/_nrf52(832|833|840)?$//' )

		[[ -z "$core" ]] && core="$base"

		IFS='_' read -r -a toks <<< "$core"
		n=${#toks[@]}
		cand3=""; cand2=""; cand1=""
		(( n>=3 )) && cand3="${toks[n-3]}_${toks[n-2]}_${toks[n-1]}"
		(( n>=2 )) && cand2="${toks[n-2]}_${toks[n-1]}"
		(( n>=1 )) && cand1="${toks[n-1]}"

		# Score every candidate before choosing. Returning the first loose tail
		# match makes a generic entry such as "Heltec v4" shadow the longer
		# "Heltec v4 R8" identity solely because it sorts first in the menu.
		# Exact display names are strongest, followed by complete normalized
		# names, vendor-stripped model names, and progressively shorter tails.
		score=0
		if [[ "$usb_slug" == "$base" ]]; then
			score=$((100000 + ${#base}))
		elif contains_word "$usb_slug" "$base"; then
			score=$((90000 + ${#base}))
		elif is_good_tail "$core" && contains_word "$usb_slug" "$core"; then
			score=$((80000 + ${#core}))
		elif is_good_tail "$cand3" && contains_word "$usb_slug" "$cand3"; then
			score=$((30000 + ${#cand3}))
		elif is_good_tail "$cand2" && contains_word "$usb_slug" "$cand2"; then
			score=$((20000 + ${#cand2}))
		elif is_good_tail "$cand1" && contains_word "$usb_slug" "$cand1"; then
			score=$((10000 + ${#cand1}))
		fi

		if (( score > best_score )); then
			best_score=$score
			MATCH="${_DEVICES[$i]}"
			MATCH_IDX=$((i+1))
		fi
	done

	if (( best_score > 0 )); then
		return 0
	fi

	# optional aliases
	case "$usb_slug" in
		*station_g2*)
			for i in "${!_DEVICES[@]}"; do
				if [[ "${_DEVICES[$i]}" == "UnitEng Station G2" ]]; then
					MATCH="${_DEVICES[$i]}"; MATCH_IDX=$((i+1)); return 0
				fi
			done
			;;
		*heltec*wifi*lora*32*v4*)
			for i in "${!_DEVICES[@]}"; do
				if [[ "${_DEVICES[$i]}" == "Heltec v4" ]]; then
					MATCH="${_DEVICES[$i]}"; MATCH_IDX=$((i+1)); return 0
				fi
			done
			;;
	esac

	return 1
}

#############################################################################
# choose_meshcore_firmware
# Interactively select MeshCore firmware (device -> role -> version -> type)  
# Uses a 6-hour JSON cache in $XDG_CACHE_HOME or $HOME/.cache  
# Requires: bash 4+, curl, jq
#############################################################################
choose_meshcore_firmware() {
    # ---- constants --------------------------------------------------------
    local CACHE_DIR="$DOWNLOAD_DIR"
    local CACHE_FILE="$RELEASES_FILE"
    local JSON_URL="$RELEASE_INFO1_URL"

    # ---- ensure folders ---------------------------------------------------
    mkdir -p "$CACHE_DIR"

    # ---- fetch / reuse cache ---------------------------------------------
	local config_available=0
	CONFIG_FILE="$DEFAULT_CONFIG_FILE"
	if [[ -s "$CONFIG_SOURCE_FILE" ]]; then
		local saved_config_file
		saved_config_file="$(<"$CONFIG_SOURCE_FILE")"
		if [[ -s "$saved_config_file" ]] \
			&& jq -e '(.device | type == "array") and (.device | length > 0)' "$saved_config_file" >/dev/null 2>&1; then
			CONFIG_FILE="$saved_config_file"
			config_available=1
		fi
	fi

	if (( !config_available )); then
		rm -f "$CONFIG_SOURCE_FILE"
		if JSON_VALIDATE_FILTER='(.device | type == "array") and (.device | length > 0)' \
			_cached_json "$JSON_URL" "$CONFIG_FILE" "$RELEASE_INFO1_FALLBACK_URL"; then
			config_available=1
		else
			echo "MeshCore and Mesh America flasher configs are unavailable." >&2
		fi
	fi

	local DEVICE=''
	local ARCHITECTURE=''
	local ERASE_URL=''
	local ROLE=''
	local SUBTITLE=''
	local VERSION=''
    local TYPE=''
	local TITLE=''
	[[ -f "$SELECTED_DEVICE_FILE"  ]] && DEVICE="$(<"$SELECTED_DEVICE_FILE")"
	[[ -f "$ARCHITECTURE_FILE"     ]] && ARCHITECTURE="$(<"$ARCHITECTURE_FILE")"
	[[ -f "$ERASE_URL_FILE"        ]] && ERASE_URL="$(<"$ERASE_URL_FILE")"
	[[ -f "$SELECTED_ROLE_FILE"    ]] && ROLE="$(<"$SELECTED_ROLE_FILE")"
	[[ -f "$SELECTED_TITLE_FILE"   ]] && TITLE="$(<"$SELECTED_TITLE_FILE")"
	[[ -f "$SELECTED_SUBTITLE_FILE" ]] && SUBTITLE="$(<"$SELECTED_SUBTITLE_FILE")"
	[[ -f "$SELECTED_VERSION_FILE" ]] && VERSION="$(<"$SELECTED_VERSION_FILE")"
	[[ -f "$SELECTED_TYPE_FILE"    ]] && TYPE="$(<"$SELECTED_TYPE_FILE")"

    # ---------------- step 1 - device -------------------------------------
	if [[ -z "$DEVICE" ]]; then
		if (( !config_available )); then
			echo
			echo "Select a firmware source:"
			select source_choice in "Keymind Cascade" "Keymind Cascade Logging" "Custom"; do
				case "$source_choice" in
					"Keymind Cascade")
						activate_keymind_provider cascade && break
						;;
					"Keymind Cascade Logging")
						activate_keymind_provider logging && break
						;;
					"Custom")
						DEVICE="CustomFirmware"
						break
						;;
					*)
						echo "Invalid selection."
						;;
				esac
			done < /dev/tty
		fi

		while [[ -z "$DEVICE" ]]; do
			local -a DEVICES=()
			mapfile -t DEVICES < <(_jq1 '.device[].name' 2>/dev/null | sort -u)

			if ((${#DEVICES[@]} == 0)); then
				echo "ERROR: no .device[].name entries found in $CONFIG_FILE"
				return 1
			fi

			if ((${#DEVICES[@]} == 1)); then
				DEVICE="${DEVICES[0]}"
				echo "Auto-selected device: $DEVICE"
				break
			fi

			local choice=''
			local device_port_name=''
			local device_name=''
			local detected_identity=''
			[[ -f "$DEVICE_PORT_NAME_FILE" ]] && device_port_name="$(<"$DEVICE_PORT_NAME_FILE")"
			[[ -f "$DEVICE_PORT_FILE" ]] && device_name="$(<"$DEVICE_PORT_FILE")"
			[[ -s "$AUTODETECT_DEVICE_FILE" ]] && detected_identity="$(<"$AUTODETECT_DEVICE_FILE")"
			
			match=""
			match_idx=-1
			
			if pick_matching_device "$detected_identity $device_port_name" DEVICES; then
				match="$MATCH"
				match_idx="$MATCH_IDX"
			elif [[ -n "$device_name" \
				&& "$FAST_IDENTITY_ATTEMPTED_PORT" != "$device_name" ]]; then
				FAST_IDENTITY_ATTEMPTED_PORT="$device_name"
				if fast_detect_esp32_meshcore_identity "$device_name"; then
					detected_identity="$FAST_DETECTED_ENVIRONMENT"
					if pick_matching_device "$detected_identity" DEVICES; then
						match="$MATCH"
						match_idx="$MATCH_IDX"
					fi
				fi
			else
				match=""
				match_idx=-1
			fi
			
			while [[ -z "$DEVICE" ]]; do
				echo
				echo "[1] Select device (0 = Auto-detect):"
				printf '  0) Auto-detect\n'
				for i in "${!DEVICES[@]}"; do
					printf '  %d) %s\n' $((i+1)) "${DEVICES[$i]}"
				done
				keymind_index=$(( ${#DEVICES[@]} + 1 ))
				keymind_logging_index=$(( ${#DEVICES[@]} + 2 ))
				custom_index=$(( ${#DEVICES[@]} + 3 ))
				printf '  %d) Keymind Cascade\n' "$keymind_index"
				printf '  %d) Keymind Cascade Logging\n' "$keymind_logging_index"
				printf '  %d) Custom\n' "$custom_index"
				echo ""

				local detected_summary=''
				detected_summary="$(format_detected_node_summary \
					"$DETECTED_NODE_BOARD" "$DETECTED_NODE_VERSION" 2>/dev/null || true)"
				[[ -n "$detected_summary" ]] && echo "$detected_summary"
				if [[ -n "$match" ]]; then
					read -r -p "Choice (Detected $match on $device_name, Enter will pick $match_idx): " choice </dev/tty
				else
					echo "$device_port_name -> $device_name"
					read -r -p 'Choice: ' choice </dev/tty
				fi
				

				if [[ "$choice" == 0 ]]; then
					echo "Auto-detection requested."
					if autodetect_device; then
						:
					elif [[ $? == 2 ]]; then
						match=""
						match_idx=-1
						continue
					else
						echo "Hardware auto-detection failed; no firmware target was selected." >&2
						return 1
					fi

					[[ -f "$AUTODETECT_DEVICE_FILE" ]] && device_port_name="$(<"$AUTODETECT_DEVICE_FILE")"
					if pick_matching_device "$device_port_name" DEVICES; then
						match="$MATCH"
						match_idx="$MATCH_IDX"
					else
						echo "Auto-detection did not change or flash the selected radio." >&2
						match=""
						match_idx=-1
					fi
					
					[[ -f "$SELECTED_DEVICE_FILE"  ]] && DEVICE="$(<"$SELECTED_DEVICE_FILE")"
				elif [[ "$choice" =~ ^[1-9][0-9]*$ ]] && (( choice >= 1 && choice <= ${#DEVICES[@]} )); then
					DEVICE="${DEVICES[$((choice-1))]}"
				elif [[ -z "$choice" && -n "$match" ]]; then
					choice="$match_idx"
					DEVICE="${DEVICES[$((choice-1))]}"
				elif [[ "$choice" == "${keymind_index}" ]]; then
					if activate_keymind_provider cascade; then
						break
					fi
					choice=''
				elif [[ "$choice" == "${keymind_logging_index}" ]]; then
					if activate_keymind_provider logging; then
						break
					fi
					choice=''
				elif [[ "$choice" == "${custom_index}" ]]; then
					echo "Custom."
					DEVICE="CustomFirmware"
				else
					echo "Invalid selection."
					choice=''
				fi
				done
		done
	fi
	
	
	if [[ "$DEVICE" == "CustomFirmware" ]]; then
		echo "Custom firmware selected."
		echo "Is this an ESP32 or NRF52 device?"
		echo "  1) esp32"
		echo "  2) nrf52"

		while :; do
			read -rp "Choice (1/2): " ans
			case "$ans" in
				1)
					ARCHITECTURE="esp32"
					break
					;;
				2)
					ARCHITECTURE="nrf52"
					break
					;;
				*)
					echo "Please enter 1 or 2."
					;;
			esac
		done

		echo "You selected: $ARCHITECTURE"
		
		while [[ -z $CHOSEN_FILE ]]; do
			sleep 0.1
			if choose_custom_firmware_file; then
				echo ""
				ROLE="custom"
				VERSION="custom"
				[[ -n "$TYPE" ]] || TYPE="custom"
				break
			else
				echo "Custom selection failed; please choose again."
				continue
			fi
		done
	fi
	
	# ---------------- step 2 - architecture & erase -----------------------
	if [[ -z "$ARCHITECTURE" ]]; then
		ARCHITECTURE=$( _jq1 --arg d "$DEVICE" ".device[]|select(.name==\$d)|.type" )
	fi
	if [[ "$DEVICE" != "CustomFirmware" ]]; then
		JSON_VALIDATE_FILTER='type == "array"' \
			_cached_json "$RELEASE_INFO2_URL" "$CACHE_FILE" "$RELEASE_INFO2_FALLBACK_URL" || true
		ERASE_URL=$( _jq1 --arg d "$DEVICE" ".device[]|select(.name==\$d)|.erase // empty" )
		if [[ -n "$ERASE_URL" ]]; then
			ERASE_URL="$(meshcore_erase_url "$ERASE_URL")" || return 1
		fi
	fi

    # ---------------- step 3 - role ---------------------------------------
	if [[ -z "$ROLE" ]]; then

		# ROLES[i], TITLES[i], LABELS[i] belong together
		local -a ROLES=()
		local -a TITLES=()
		local -a SUBTITLES=()
		local -a LABELS=()

		# Read "role<TAB>title<TAB>subtitle" from jq; labels may be empty
		while IFS=$'\t' read -r role title subtitle; do
			[[ -z "$role" ]] && continue

			# Normalize missing or "null" title
			if [[ -z "$title" || "$title" == "null" ]]; then
				case "$role" in
					companionBle|companionUsb)
						title="Companion radio"
						;;
					repeater)
						title="Repeater"
						;;
					roomServer)
						title="Room Server"
						;;
					*)
						# Fallback: use role name as-is
						title="$role"
						;;
				esac
			fi

			ROLES+=("$role")
			TITLES+=("$title")
			SUBTITLES+=("$subtitle")
			done < <(
				# shellcheck disable=SC2016
				_jq1 --arg d "$DEVICE" '.device[] | select(.name == $d) | .firmware[] | "\(.role)\t\(.title // "")\t\(.subTitle // "")"' | sort -u
			)

		if ((${#ROLES[@]} == 0)); then
			echo "ERROR: no firmware roles found for device $DEVICE" >&2
			return 1
		fi

		# Build menu labels that include BLE/USB info (and optional hints)
		local i suffix
		for i in "${!ROLES[@]}"; do
			suffix=""
			case "${ROLES[i]}" in
				companionBle)
					# Show BLE and typical usage
					suffix=" (BLE) Phone"
					;;
				companionUsb)
					# Show USB and typical usage
					suffix=" (USB) Computer"
					;;
				# repeater / roomServer do not need extra suffix
			esac
			LABELS[i]="${TITLES[i]}${suffix}"
			[[ -n "${SUBTITLES[i]}" ]] && LABELS[i]+=" - ${SUBTITLES[i]}"
		done

		if ((${#ROLES[@]} == 1)); then
			ROLE="${ROLES[0]}"
			TITLE="${TITLES[0]}"
			SUBTITLE="${SUBTITLES[0]}"
			echo "Auto-selected role: $ROLE (${LABELS[0]})"
		else
			while [[ -z $ROLE ]]; do
				sleep 0.1
				echo
				echo "[2] Select role for $DEVICE:"

				# Show LABELS (title + BLE/USB), map back to ROLES/TITLES
				local COLUMNS=1
				select choice in "${LABELS[@]}"; do
					[[ -n ${choice:-} ]] || { echo "Invalid selection"; continue; }
					ROLE="${ROLES[REPLY-1]}"
					TITLE="${TITLES[REPLY-1]}"
					SUBTITLE="${SUBTITLES[REPLY-1]}"
					echo "Selected role: $ROLE ($choice)"
					break
				done < /dev/tty
			done
		fi

		fi
	
	# ---------------- step 4 - version ------------------------------------
	if [[ -z "$VERSION" ]]; then
			local -a VERSIONS=()
			mapfile -t VERSIONS < <(
				# shellcheck disable=SC2016
				_jq1 --arg d "$DEVICE" --arg r "$ROLE" --arg title "$TITLE" --arg subtitle "$SUBTITLE" '.device[] | select(.name == $d) | .firmware[] | select(.role == $r) | select((.title // "") == $title) | select((.subTitle // "") == $subtitle) | .version | keys[]' | sort -ru
			)
		if ((${#VERSIONS[@]} == 0)); then
			choose_version_from_releases "$DEVICE" "$ROLE" "$ARCHITECTURE" "$ERASE_URL" "$TITLE"
			return
		fi
		if ((${#VERSIONS[@]} == 1)); then
			VERSION="${VERSIONS[0]}"
			echo "Auto-selected version: $VERSION"
		else
			# Keep only newest two branches (X.Y)
			local -a VERSIONS_SHOW=()
			filter_last_two_branches VERSIONS VERSIONS_SHOW

			if [[ -z "$VERSION" ]]; then
				while [[ -z $VERSION ]]; do
					sleep 0.1
					echo
					echo "[3] Select version:"
					local COLUMNS=1
					select VERSION in "${VERSIONS_SHOW[@]}"; do
						[[ -n ${VERSION:-} ]] && break
					done < /dev/tty
				done
			fi
		fi
	fi


	    # ---------------- step 5 - type ---------------------------------------
		if [[ "$DEVICE" != "CustomFirmware" ]]; then
			# shellcheck disable=SC2016
			_jq1 --arg d "$DEVICE" --arg r "$ROLE" --arg title "$TITLE" --arg subtitle "$SUBTITLE" --arg v "$VERSION" '.device[] | select(.name == $d) | .firmware[] | select(.role == $r) | select((.title // "") == $title) | select((.subTitle // "") == $subtitle) | .version[$v].files[]'
		fi
	
    if [[ -z "$TYPE" ]]; then
	        local -a TYPES=()
	        mapfile -t TYPES < <(
	            # shellcheck disable=SC2016
	            _jq1 --arg d "$DEVICE" --arg r "$ROLE" --arg title "$TITLE" --arg subtitle "$SUBTITLE" --arg v "$VERSION" '.device[] | select(.name == $d) | .firmware[] | select(.role == $r) | select((.title // "") == $title) | select((.subTitle // "") == $subtitle) | .version[$v].files[] | .type' | sort -u
	        )

        if ((${#TYPES[@]} == 0)); then
            echo "ERROR: no file types found for $DEVICE / $ROLE / $VERSION" >&2
            return 1
        fi

        if ((${#TYPES[@]} == 1)); then
            TYPE="${TYPES[0]}"
            echo "Auto-selected type: $TYPE"
        elif ((${#TYPES[@]} == 2)) \
             && [[ " ${TYPES[*]} " == *" flash "* ]] \
             && [[ " ${TYPES[*]} " == *" download "* ]]; then
            TYPE="flash"
            echo "Auto-selected type: flash"
        else
            while [[ -z $TYPE ]]; do
                sleep 0.1
                echo
                echo "[4] Select type:"
                local COLUMNS=1
                select TYPE in "${TYPES[@]}"; do
                    [[ -n ${TYPE:-} ]] && break
                done < /dev/tty
            done
        fi
    fi

    # ---------------- step 6 - filename -----------------------------------
	    if [[ -z "$CHOSEN_FILE" ]]; then
	        CHOSEN_FILE=$(
	            # shellcheck disable=SC2016
	            _jq1 --arg d "$DEVICE" --arg r "$ROLE" --arg title "$TITLE" --arg subtitle "$SUBTITLE" --arg v "$VERSION" --arg t "$TYPE" '.device[] | select(.name == $d) | .firmware[] | select(.role == $r) | select((.title // "") == $title) | select((.subTitle // "") == $subtitle) | .version[$v].files[] | select(.type == $t) | (.url // .name) '
	        )
		if [[ "$CHOSEN_FILE" =~ ^https?:// || "$CHOSEN_FILE" == /* || "$CHOSEN_FILE" == firmware/* ]]; then
			echo "$CHOSEN_FILE" > "$SELECTED_URL_FILE"
		else
			echo "firmware/$CHOSEN_FILE" > "$SELECTED_URL_FILE"
		fi
    else
        echo "$CHOSEN_FILE" > "$SELECTED_URL_FILE"
    fi

    echo "$DEVICE"        > "$SELECTED_DEVICE_FILE"
    echo "$ARCHITECTURE"  > "$ARCHITECTURE_FILE"
    echo "$ERASE_URL"     > "$ERASE_URL_FILE"
	echo "$ROLE"          > "$SELECTED_ROLE_FILE"
	echo "$TITLE"         > "$SELECTED_TITLE_FILE"
	echo "$SUBTITLE"      > "$SELECTED_SUBTITLE_FILE"
    echo "$VERSION"       > "$SELECTED_VERSION_FILE"
    echo "$TYPE"          > "$SELECTED_TYPE_FILE"
	echo ">>>"
	if [[ "$CHOSEN_FILE" == file:///* ]]; then
		CHOSEN_FILE="${CHOSEN_FILE#file://}"
	fi
	if [[ "$CHOSEN_FILE" == /* && -f "$CHOSEN_FILE" ]]; then
		printf '%s\n' "$CHOSEN_FILE"
	elif [[ "$CHOSEN_FILE" =~ ^https?:// || "$CHOSEN_FILE" == firmware/* ]]; then
		printf '%s\n' "$CHOSEN_FILE"
	else
		printf 'firmware/%s\n' "$CHOSEN_FILE"
	fi
	echo "<<<"
}

download_and_verify() {
    local url=$1
	local dest_file=$2
	local verify=$3
	local dl_type=$4
	
	if [[ -z "$url" ]]; then
		echo "ERROR: empty $dl_type URL passed to download_and_verify. Try again after running" >&2
		echo "rm -rf $DOWNLOAD_DIR" >&2
		return 1
	fi

	next_non_overwrite_path_keep_ext() {
		local path="$1"
		local dir file stem ext candidate n

		if [[ ! -e "$path" ]]; then
			printf '%s' "$path"
			return 0
		fi

		dir="$(dirname -- "$path")"
		file="$(basename -- "$path")"

		if [[ "$file" == *.* && "$file" != .* ]]; then
			stem="${file%.*}"
			ext=".${file##*.}"
		else
			stem="$file"
			ext=""
		fi

		n=1
		while :; do
			candidate="${dir}/${stem}.${n}${ext}"
			if [[ ! -e "$candidate" ]]; then
				printf '%s' "$candidate"
				return 0
			fi
			((n++))
		done
	}
	
	local VERSION
	[[ -f "$SELECTED_VERSION_FILE" ]] && VERSION="$(<"$SELECTED_VERSION_FILE")"
	local version_lc="${VERSION,,}"
	local bytes
	local basename
	basename=${url##*/}           # -> file.tar.gz?version=3
	basename=${basename%%[\?#]*}  # -> file.tar.gz   (removes ?version=3 or #fragment)
	local dest="${DOWNLOAD_DIR}/${VERSION}/${basename}"
	mkdir -p "${DOWNLOAD_DIR}/${VERSION}/"

	if [[ "$version_lc" == "custom" && -e "$dest" ]]; then
		dest="$(next_non_overwrite_path_keep_ext "$dest")"
	fi
	
	MIN_BYTES_LOCAL=$MIN_BYTES               # default
    if [[ $verify -eq 0 ]]; then
        MIN_BYTES_LOCAL=$((25*1024))         # 25 kB == 25*1024 bytes
    fi

	if [[ -f "$dest" ]]; then
	    bytes=$(stat -c%s "$dest" 2>/dev/null);
		if (( bytes < MIN_BYTES_LOCAL )); then
			rm -f "$dest"
		fi
	fi

	if [[ ! -f "$dest" ]]; then
		echo "Downloading $url to $dest"
		wget -q --retry-connrefused --waitretry=1 -O "$dest" "$url" || return 1

		bytes=$(stat -c%s "$dest" 2>/dev/null);
		if (( bytes < MIN_BYTES_LOCAL )); then
			echo "Download too small ($bytes bytes < $MIN_BYTES_LOCAL); removing $dest" >&2
			rm -f "$dest"
			return 1
		fi

		echo "Downloaded $dest - $bytes bytes OK"
	else
		bytes=$(stat -c%s "$dest" 2>/dev/null);
		echo "Already downloaded $dest - $bytes bytes OK"
	fi

    echo "$dest" > "$dest_file"
}

meshcore_erase_url() {
	local package="${1:-}"
	if [[ -z "$package" || "$package" == *[[:space:]]* ]]; then
		echo "Invalid or empty erase package URL; cancelling before erase or DFU." >&2
		return 1
	fi
	case "$package" in
		http://*|https://*) printf '%s\n' "$package" ;;
		firmware/*) printf 'https://flasher.meshcore.io/%s\n' "$package" ;;
		/*) printf 'https://flasher.meshcore.io%s\n' "$package" ;;
		*) printf 'https://flasher.meshcore.io/firmware/%s\n' "$package" ;;
	esac
}

nrf52_erase_entries() {
	jq -r '.device[]? | select(.type == "nrf52")
		| select(.name | type == "string" and length > 0)
		| select(.erase | type == "string" and length > 0)
		| [.name, .erase] | @tsv' "$1" 2>/dev/null
}

choose_erase_zip() {
  local selected_device="${1:-}"
  local tty="${MCFIRMWARE_ERASE_TTY:-/dev/tty}"

  declare -A seen=()
  local -a dev=() erase=()
  local -a catalogs=("$CONFIG_FILE") matches=()
  [[ "$DEFAULT_CONFIG_FILE" == "$CONFIG_FILE" ]] || catalogs+=("$DEFAULT_CONFIG_FILE")
  local dn ez key catalog pass

  # Firmware providers can omit .erase altogether. Keep their firmware selection
  # intact, and consult the official catalog only for the missing erase metadata.
  for pass in cached refreshed; do
    if [[ "$pass" == refreshed ]]; then
      echo "No matching erase entry in the cached catalogs; refreshing the official MeshCore erase catalog." >&2
      # A recently downloaded catalog may itself lack .erase. Bypass its age
      # check, without discarding a usable cache if the network is unavailable.
      CACHE_TIMEOUT_SECONDS=0 \
        JSON_VALIDATE_FILTER='(.device | type == "array") and any(.device[]; .type == "nrf52" and (.erase | type == "string" and length > 0))' \
        _cached_json "$RELEASE_INFO1_URL" "$DEFAULT_CONFIG_FILE" "$RELEASE_INFO1_FALLBACK_URL" >&2 || true
    fi
    seen=(); dev=(); erase=(); matches=()
    for catalog in "${catalogs[@]}"; do
      while IFS=$'\t' read -r dn ez; do
        [[ -n "$dn" && -n "$ez" ]] || continue
        key="$dn"$'\t'"$ez"
        [[ -n "${seen[$key]+x}" ]] && continue
        seen[$key]=1
        dev+=("$dn")
        erase+=("$ez")
        [[ "$dn" != "$selected_device" ]] || matches+=("$ez")
      done < <(nrf52_erase_entries "$catalog" || true)

      # Prefer the active provider's exact match, then the official one. Never
      # auto-select a different board or guess between conflicting entries.
      if (( ${#matches[@]} == 1 )); then
        echo "Using erase package for $selected_device from $catalog: ${matches[0]}" >&2
        printf '%s\n' "${matches[0]}"
        return 0
      fi
      (( ${#matches[@]} == 0 )) || break
    done
    (( ${#matches[@]} == 0 )) || break
    if [[ -z "$selected_device" || "$selected_device" == CustomFirmware ]] \
      && (( ${#dev[@]} > 0 )); then
      break
    fi
  done

  local n=${#dev[@]}
  if (( n == 0 )); then
    echo "No nRF52 erase packages found for ${selected_device:-the selected board} in the active or official catalog." >&2
    printf 'Checked catalog: %s\n' "${catalogs[@]}" >&2
    echo "Check the catalog download/connection and retry. Cancelled before erase or DFU; the selected firmware file was not changed." >&2
    return 1
  fi

  {
    echo "No unique erase package matched ${selected_device:-the selected board}."
    echo "Select the erase package for the physical board (q cancels):"
    local i
    for i in "${!dev[@]}"; do
      printf '%3d) %-40s %s\n' "$((i+1))" "${dev[$i]}" "${erase[$i]}"
    done
  } >"$tty"

  local choice
  while true; do
    printf "Enter number (or q): " >"$tty"
    IFS= read -r choice <"$tty" || return 1

    [[ "$choice" == "q" || "$choice" == "Q" ]] && return 1
    [[ "$choice" =~ ^[0-9]+$ ]] || { echo "Not a number." >"$tty"; continue; }
    (( choice >= 1 && choice <= n )) || { echo "Out of range (1-$n)." >"$tty"; continue; }

    # ONLY the selected value goes to stdout:
    printf '%s\n' "${erase[$((choice-1))]}"
    return 0
  done
}

clean_node_info_field() {
	local value="${1:-}"
	# A Binary Companion port can answer an ASCII probe with framed bytes.  Do
	# not let grep classify that stream as a binary file, and never print those
	# bytes as a misleading board label in the serial-device chooser.
	value="$(printf '%s' "$value" \
		| LC_ALL=C tr -cd '\11\12\15\40-\176' \
		| tr '\r' '\n' | sed -n '/./p' | tail -n1)"
	value="$(printf '%s' "$value" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
	shopt -s nocasematch
	case "$value" in
		""|"unknown command"*|"error"*|"unsupported command"*|"invalid command"*)
			value=""
			;;
	esac
	shopt -u nocasematch
	if (( ${#value} > 120 )) \
		|| [[ ! "$value" =~ ^[[:alnum:]][[:alnum:][:space:].,_+:/()#-]*$ ]]; then
		value=""
	fi
	printf '%s' "$value"
}

format_node_info_summary() {
	local label="$1" board="$2" version="$3" summary=""
	summary="$label"
	[[ -n "$board" ]] && summary+=" $board"
	[[ -n "$version" ]] && summary+=" $version"
	printf '%s' "$summary"
}

format_detected_node_summary() {
	local board="${1:-}" version="${2:-}"

	[[ -n "$board" || -n "$version" ]] || return 1
	printf 'Detected:'
	[[ -n "$board" ]] && printf ' %s' "$board"
	if [[ -n "$version" ]]; then
		[[ -n "$board" ]] && printf '.'
		printf ' %s' "$version"
	fi
}

quick_node_info_cmd() {
	local device="$1"
	shift
	SERIAL_RETRIES=1 \
	SERIAL_RETRY_DELAY=0.02 \
	SERIAL_TOTAL_TIMEOUT="${SERIAL_INFO_TOTAL_TIMEOUT:-1.2s}" \
	SERIAL_IDLE_TIMEOUT="${SERIAL_INFO_IDLE_TIMEOUT:-0.35}" \
	SERIAL_FIRST_CANDIDATE_ONLY=1 \
		serial_cmd "$device" "$@"
}

read_board_with_retry() {
	local device="$1"
	local board=""
	local attempt

	# Full Companion normally owns the port in framed Binary mode.  Query that
	# protocol first; spraying ASCII into it both delays selection and used to
	# turn the chooser label into printable fragments of a binary reply.
	board="$(clean_node_info_field \
		"$(query_companion_board_model "$device" 2>/dev/null || true)")"
	[[ -n "$board" ]] && {
		printf '%s' "$board"
		return 0
	}

	for attempt in 1 2; do
		board=$(clean_node_info_field "$(quick_node_info_cmd "${device}" "board")")
		[[ -n "$board" ]] && break
		sleep 0.1
	done

	printf '%s' "$board"
}

query_companion_device_info() {
	local device="$1"
	local total_timeout="${SERIAL_INFO_TOTAL_TIMEOUT:-1.2s}"
	local idle_timeout="${SERIAL_INFO_IDLE_TIMEOUT:-0.35}"

	[[ -e "$device" ]] || return 1
	ensure_command socat || return 1
	ensure_command perl || return 1

	# The positional parameters and shell variables expand in the child shell.
	# shellcheck disable=SC2016
	timeout -s KILL "$total_timeout" \
		bash -o pipefail -c '
			device=$1
			idle=$2
			printf "\x3c\x02\x00\x16\x03" \
				| socat -T "$idle" - "OPEN:${device},raw,echo=0,b115200" 2>/dev/null
		' _ "$device" "$idle_timeout" \
		| LC_ALL=C perl -0777 -ne '
			my $buf = $_;
			my $pos = 0;
			while (($pos = index($buf, ">", $pos)) >= 0) {
				last if $pos + 3 > length($buf);
				my $len = unpack("v", substr($buf, $pos + 1, 2));
				my $end = $pos + 3 + $len;
				if ($len >= 60 && $len <= 300 && $end <= length($buf)) {
					my $payload = substr($buf, $pos + 3, $len);
					if (ord(substr($payload, 0, 1)) == 13) {
						my $model = substr($payload, 20, 40);
						$model =~ s/\x00.*//s;
						$model =~ s/^\s+|\s+$//g;
						my $version = substr($payload, 60, 20);
						$version =~ s/\x00.*//s;
						$version =~ s/^\s+|\s+$//g;
						my $protocol = ord(substr($payload, 1, 1));
						print $model, "\t", $version, "\t", $protocol;
						exit;
					}
				}
				$pos++;
			}
		'
}

query_companion_full_version() {
	local device="$1"
	local total_timeout="${SERIAL_INFO_TOTAL_TIMEOUT:-1.2s}"
	local idle_timeout="${SERIAL_INFO_IDLE_TIMEOUT:-0.35}"

	[[ -e "$device" ]] || return 1
	ensure_command socat || return 1
	ensure_command perl || return 1

	# Protocol v14 added framed CLI commands. Unlike RESP_CODE_DEVICE_INFO's
	# legacy 20-byte field, `version` returns the complete build identity.
	# shellcheck disable=SC2016
	timeout -s KILL "$total_timeout" \
		bash -o pipefail -c '
			device=$1
			idle=$2
			printf "\x3c\x08\x00\x42version" \
				| socat -T "$idle" - "OPEN:${device},raw,echo=0,b115200" 2>/dev/null
		' _ "$device" "$idle_timeout" \
		| LC_ALL=C perl -0777 -ne '
			my $buf = $_;
			my $pos = 0;
			while (($pos = index($buf, ">", $pos)) >= 0) {
				last if $pos + 3 > length($buf);
				my $len = unpack("v", substr($buf, $pos + 1, 2));
				my $end = $pos + 3 + $len;
				if ($len >= 2 && $len <= 300 && $end <= length($buf)) {
					my $payload = substr($buf, $pos + 3, $len);
					if (ord(substr($payload, 0, 1)) == 29) {
						my $reply = substr($payload, 1);
						$reply =~ s/\x00.*//s;
						if ($reply =~ /^Companion\s+(.+?)\s+\(protocol\s+/) {
							print $1;
							exit;
						}
					}
				}
				$pos++;
			}
		'
}

query_companion_board_model() {
	local info=''
	info="$(query_companion_device_info "$1")" || return 1
	printf '%s' "${info%%$'\t'*}"
}

query_companion_cli_command() {
	local device="$1"
	local command_text="$2"
	local total_timeout="${SERIAL_INFO_TOTAL_TIMEOUT:-1.2s}"
	local idle_timeout="${SERIAL_INFO_IDLE_TIMEOUT:-0.35}"

	[[ -e "$device" && -n "$command_text" ]] || return 1
	ensure_command socat || return 1
	ensure_command perl || return 1

	# Companion protocol v14+ command 0x42 carries one UTF-8 CLI command. Build
	# the little-endian frame dynamically so diagnostics such as storage.layout
	# can use the same path as the existing version query.
	# shellcheck disable=SC2016
	timeout -s KILL "$total_timeout" \
		bash -o pipefail -c '
			device=$1
			idle=$2
			command_text=$3
			perl -e '\''$c=$ARGV[0]; print "<", pack("v", length($c)+1), chr(0x42), $c'\'' "$command_text" \
				| socat -T "$idle" - "OPEN:${device},raw,echo=0,b115200" 2>/dev/null
		' _ "$device" "$idle_timeout" "$command_text" \
		| LC_ALL=C perl -0777 -ne '
			my $buf = $_;
			my $pos = 0;
			while (($pos = index($buf, ">", $pos)) >= 0) {
				last if $pos + 3 > length($buf);
				my $len = unpack("v", substr($buf, $pos + 1, 2));
				my $end = $pos + 3 + $len;
				if ($len >= 2 && $len <= 512 && $end <= length($buf)) {
					my $payload = substr($buf, $pos + 3, $len);
					if (ord(substr($payload, 0, 1)) == 29) {
						my $reply = substr($payload, 1);
						$reply =~ s/\x00.*//s;
						print $reply;
						exit;
					}
				}
				$pos++;
			}
		'
}

clean_storage_layout_reply() {
	local value="${1:-}"

	value="$(printf '%s' "$value" \
		| LC_ALL=C tr -cd '\11\12\15\40-\176' \
		| tr '\r' '\n' \
		| sed -n 's/^.*\(int:esp32=[0-9][0-9]*K[[:space:]].*\)$/\1/p' \
		| tail -n1)"
	[[ -n "$value" && ${#value} -le 512 ]] || return 1
	printf '%s' "$value"
}

read_esp32_storage_layout() {
	local device="$1"
	local reply=""

	reply="$(query_companion_cli_command "$device" "get storage.layout" 2>/dev/null || true)"
	reply="$(clean_storage_layout_reply "$reply" 2>/dev/null || true)"
	if [[ -z "$reply" ]]; then
		reply="$(quick_node_info_cmd "$device" "get storage.layout" 2>/dev/null || true)"
		reply="$(clean_storage_layout_reply "$reply" 2>/dev/null || true)"
	fi
	[[ -n "$reply" ]] || return 1
	printf '%s\n' "$reply"
}

read_node_info_with_retry() {
	local device="$1"
	local info=''
	local board=''
	local version=''
	local protocol=''
	local full_version=''

	info="$(query_companion_device_info "$device" 2>/dev/null || true)"
	IFS=$'\t' read -r board version protocol <<< "$info"
	board="$(clean_node_info_field "$board")"
	version="$(clean_node_info_field "$version")"
	if [[ "$protocol" =~ ^[0-9]+$ ]] && (( protocol >= 14 )); then
		full_version="$(clean_node_info_field \
			"$(query_companion_full_version "$device" 2>/dev/null || true)")"
		[[ -z "$full_version" ]] || version="$full_version"
	fi
	[[ -n "$board" ]] || board="$(read_board_with_retry "$device")"
	[[ -n "$version" ]] \
		|| version="$(clean_node_info_field "$(quick_node_info_cmd "$device" "ver")")"
	printf '%s\t%s' "$board" "$version"
}

rak_board_family_from_text() {
	local text="${1:-}"
	local has_3401=0
	local has_4631=0

	if LC_ALL=C grep -Eqi 'rak[[:space:]_-]*3401' <<< "$text"; then
		has_3401=1
	fi
	if LC_ALL=C grep -Eqi 'rak[[:space:]_-]*4631|wismesh[[:space:]_-]*tag' <<< "$text"; then
		has_4631=1
	fi

	if (( has_3401 && has_4631 )); then
		printf '%s' "ambiguous"
	elif (( has_3401 )); then
		printf '%s' "rak3401"
	elif (( has_4631 )); then
		printf '%s' "rak4631"
	fi
}

rak_board_family_label() {
	case "${1:-unknown}" in
		rak3401) printf '%s' "RAK3401" ;;
		rak4631) printf '%s' "RAK4631 / WisMesh Tag" ;;
		ambiguous) printf '%s' "ambiguous RAK3401/RAK4631 identity" ;;
		*) printf '%s' "unknown" ;;
	esac
}

nrf52_firmware_rak_family() {
	local firmware_file="$1"
	local name_lc="${firmware_file,,}"
	local identity_text=""
	local identity_pattern='^(WisCore[ _-]+RAK[ _-]*(3401|4631)([ _-]+Board)?|RAK[[:space:]]+(3401|4631)|RAK(3401|4631)_OTA|RAK[[:space:]]+WisMesh[[:space:]]+Tag|WISMESHTAG_OTA)[[:space:]]*$'

	[[ -r "$firmware_file" ]] || return 1
	ensure_command strings binutils || return 1
	if [[ "$name_lc" == *.zip ]]; then
		ensure_command unzip || return 1
		identity_text="$({
			unzip -p -- "$firmware_file" 2>/dev/null \
				| LC_ALL=C strings -a \
				| LC_ALL=C grep -Eai "$identity_pattern" \
				|| true
		})"
	else
		identity_text="$({
			LC_ALL=C strings -a -- "$firmware_file" 2>/dev/null \
				| LC_ALL=C grep -Eai "$identity_pattern" \
				|| true
		})"
	fi

	rak_board_family_from_text "$identity_text"
}

nrf52_board_override_token() {
	local firmware_family="${1:-unknown}"
	local device_family="${2:-unknown}"

	[[ -n "$firmware_family" ]] || firmware_family="unknown"
	[[ -n "$device_family" ]] || device_family="unknown"
	# Describe the recovery direction: current connected identity -> target.
	printf '%s-to-%s' "$device_family" "$firmware_family"
}

nrf52_confirm_board_override() {
	local firmware_family="${1:-unknown}"
	local device_family="${2:-unknown}"
	local reason="${3:-Board identity could not be verified.}"
	local tty="${MCFIRMWARE_BOARD_GUARD_TTY:-/dev/tty}"
	local required_token configured_token answer

	required_token="$(nrf52_board_override_token "$firmware_family" "$device_family")"
	configured_token="${MCFIRMWARE_BOARD_OVERRIDE:-}"
	configured_token="${configured_token,,}"

	echo "nRF52 board safety check stopped automatic flashing." >&2
	echo "  $reason" >&2
	echo "  Firmware payload: $(rak_board_family_label "$firmware_family")" >&2
	echo "  Connected device: $(rak_board_family_label "$device_family")" >&2
	echo "  Override direction: connected device -> firmware target." >&2
	echo "  Safe default: cancel before erase or DFU." >&2

	if [[ -n "$configured_token" ]]; then
		if [[ "$configured_token" == "$required_token" ]]; then
			echo "  Explicit board override accepted: $required_token" >&2
			return 0
		fi
		echo "  MCFIRMWARE_BOARD_OVERRIDE did not match the required token." >&2
		echo "  Required token: $required_token" >&2
		return 1
	fi

	if [[ ! -r "$tty" || ! -w "$tty" ]]; then
		echo "  No interactive terminal is available." >&2
		echo "  To override deliberately, rerun with:" >&2
		echo "    MCFIRMWARE_BOARD_OVERRIDE=$required_token ./mcfirmware.sh" >&2
		return 1
	fi

	{
		echo "To override this check once, type the exact token shown below."
		echo "Anything else, including Enter, cancels."
		printf 'Override token (%s): ' "$required_token"
	} >"$tty"
	IFS= read -r answer <"$tty" || answer=""
	answer="${answer,,}"
	if [[ "$answer" == "$required_token" ]]; then
		echo "Explicit one-time board override accepted: $required_token" >&2
		return 0
	fi

	echo "Board override was not confirmed; no erase or DFU command was run." >&2
	return 1
}

nrf52_validate_rak_board_pair() {
	local firmware_file="$1"
	local device_port="$2"
	local selected_device="${3:-}"
	local embedded_family=""
	local selection_family=""
	local device_family=""
	local board_family=""
	local usb_family=""
	local reported_board=""
	local usb_identity=""

	embedded_family="$(nrf52_firmware_rak_family "$firmware_file" || true)"
	selection_family="$(rak_board_family_from_text "$selected_device ${firmware_file##*/}")"
	reported_board="$(read_board_with_retry "$device_port" 2>/dev/null || true)"
	if [[ -z "$reported_board" ]]; then
		reported_board="$(query_companion_board_model "$device_port" 2>/dev/null || true)"
	fi
	usb_identity="$(udev_device_property "$device_port" ID_MODEL) \
$(udev_device_property "$device_port" ID_SERIAL) \
$(udev_device_property "$device_port" ID_SERIAL_SHORT)"
	if [[ -s "${DEVICE_PORT_NAME_FILE:-}" ]]; then
		usb_identity+=" $(<"$DEVICE_PORT_NAME_FILE")"
	fi
	board_family="$(rak_board_family_from_text "$reported_board")"
	usb_family="$(rak_board_family_from_text "$usb_identity")"

	if [[ -n "$board_family" && -n "$usb_family" && "$board_family" != "$usb_family" ]]; then
		device_family="ambiguous"
	else
		device_family="${board_family:-$usb_family}"
	fi

	if [[ -n "$embedded_family" && -n "$selection_family" \
		&& "$embedded_family" != "$selection_family" ]]; then
		if nrf52_confirm_board_override "ambiguous" "${device_family:-unknown}" \
			"The embedded firmware target conflicts with its selected device or filename."; then
			return 0
		fi
		return 1
	fi

	if [[ -n "$embedded_family" && -n "$device_family" \
		&& "$embedded_family" == "$device_family" \
		&& "$embedded_family" != "ambiguous" ]]; then
		echo "Board safety check: $(rak_board_family_label "$embedded_family") firmware matches the connected $(rak_board_family_label "$device_family")."
		[[ -n "$reported_board" ]] && echo "  Node reports: $reported_board"
		return 0
	fi

	if [[ -z "$embedded_family" && -z "$selection_family" && -z "$device_family" ]]; then
		return 0
	fi

	if [[ -z "$embedded_family" && -n "$selection_family" ]]; then
		if nrf52_confirm_board_override "$selection_family" "${device_family:-unknown}" \
			"The filename suggests a RAK target, but the firmware payload does not prove it."; then
			return 0
		fi
		return 1
	fi

	if [[ -z "$embedded_family" ]]; then
		if nrf52_confirm_board_override "unknown" "${device_family:-unknown}" \
			"The connected node is a protected RAK target, but the firmware payload target is unknown."; then
			return 0
		fi
		return 1
	fi

	if [[ -z "$device_family" ]]; then
		if nrf52_confirm_board_override "$embedded_family" "unknown" \
			"The firmware is for a protected RAK target, but the connected board identity is unknown."; then
			return 0
		fi
		return 1
	fi

	if nrf52_confirm_board_override "$embedded_family" "$device_family" \
		"The firmware target does not match the connected board target."; then
		return 0
	fi
	return 1
}

choose_serial() {
	local detected_dev
	local devs labels               # arrays that hold paths and friendly names
	local choice
	local node_info=''
	local board=''
	local version=''

    scan() {                        # fill devs[] / labels[]
        local flash_link detected_path
        local by_id_dir="${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}"
        local -A seen_paths=()
        devs=()  labels=()
        shopt -s nullglob           # make the glob expand to nothing if empty
        for link in "${by_id_dir}"/*; do
			flash_link="$(preferred_flash_serial_link "$link")"
			detected_path="$(readlink -f "$flash_link" 2>/dev/null || true)"
			[[ -n "$detected_path" && -e "$detected_path" ]] || continue
			[[ -z "${seen_paths[$detected_path]+x}" ]] || continue
			seen_paths["$detected_path"]=1
			devs+=( "$detected_path" )
			labels+=( "$(basename "$flash_link")" )
        done
        shopt -u nullglob
    }

    while :; do
        scan

        # -------------------------- nothing found --------------------------
        if ((${#devs[@]} == 0)); then
            echo "No serial devices found under ${NRF52_SERIAL_BY_ID_DIR:-/dev/serial/by-id}."
            read -rp "Try again? [y/N] " yn
            [[ $yn =~ ^[Yy]$ ]] || return 1         # give up
            continue                                # rescan
        fi

        # -------------------------- single device --------------------------
        if ((${#devs[@]} == 1)); then
			detected_dev="${devs[0]}"
			echo "$detected_dev" > "$DEVICE_PORT_FILE"
			echo "${labels[0]}" > "$DEVICE_PORT_NAME_FILE"
			prepare_selected_usb_connection "$detected_dev" || return 1
			detected_dev="$DEVICE_PORT"
			echo "Trying to get meshcore info from the node"
			node_info="$(read_node_info_with_retry "$detected_dev")"
			IFS=$'\t' read -r board version <<< "$node_info"
			DETECTED_NODE_BOARD="$board"
			DETECTED_NODE_VERSION="$version"
            echo "Only one device detected - selecting it automatically: $detected_dev - $(format_node_info_summary "${labels[0]}" "$board" "$version")"
			echo "$detected_dev" > "$DEVICE_PORT_FILE"
			echo "${labels[0]}" > "$DEVICE_PORT_NAME_FILE"
			[[ -n "$board" ]] && printf '%s\n' "$board" > "$AUTODETECT_DEVICE_FILE"
			return 0
        fi

        # -------------------------- menu --------------------------
        echo "Select a serial device:"
        for i in "${!devs[@]}"; do
			node_info="$(read_node_info_with_retry "${devs[$i]}")"
			IFS=$'\t' read -r board version <<< "$node_info"
            printf " %2d) %s  (%s)\n" $((i+1)) "${devs[$i]}" "$(format_node_info_summary "${labels[$i]}" "$board" "$version")"
        done
        echo "  0)  Scan again"

        read -rp "Choice: " choice
        if [[ $choice =~ ^[0-9]+$ ]]; then
            if (( choice == 0 ));     then continue          # rescan
            elif (( choice >= 1 && choice <= ${#devs[@]} )); then
				detected_dev="${devs[choice-1]}"
				echo "$detected_dev"
				echo "$detected_dev" > "$DEVICE_PORT_FILE"
				echo "${labels[choice-1]}" > "$DEVICE_PORT_NAME_FILE"
				prepare_selected_usb_connection "$detected_dev" || return 1
				detected_dev="$DEVICE_PORT"
				node_info="$(read_node_info_with_retry "$detected_dev")"
				IFS=$'\t' read -r board version <<< "$node_info"
				DETECTED_NODE_BOARD="$board"
				DETECTED_NODE_VERSION="$version"
				[[ -n "$board" ]] && printf '%s\n' "$board" > "$AUTODETECT_DEVICE_FILE"
				return 0
            fi
        fi
        echo "Invalid selection - please try again."
    done
}

check_tty_lock() {
    local device_path="$1"
    local lock=""
    lock="/var/lock/$(basename "$device_path").lock"

    # open FD 3 on the lock file for the lifetime of this shell
    exec 3>"$lock" || return 1
    # try to acquire non-blocking lock
    if ! flock -n 3; then
        # still locked by someone else
        exec 3>&-
        return 0
    fi
    # we own the lock; release immediately and close FD
    flock -u 3
    exec 3>&-
    # not locked by others
    return 1
}

service_from_pid() {
	local pid="$1"
	local cgroup_part

	[[ -r "/proc/$pid/cgroup" ]] || return 0

	while IFS=/ read -ra cgroup_part; do
		for part in "${cgroup_part[@]}"; do
			if [[ "$part" == *.service && "$part" != user@*.service ]]; then
				printf '%s\n' "$part"
				return 0
			fi
		done
	done < "/proc/$pid/cgroup"
}

serial_lock_pids() {
	local device_name="$1"

	[[ -n "$device_name" && -e "$device_name" ]] || return 0

	ensure_command lsof
	if no_sudo_mode; then
		lsof -t "$device_name" 2>/dev/null | sort -u
	else
		sudo lsof -t "$device_name" 2>/dev/null | sort -u
	fi
}

get_locked_service() {
    local device_name="${1:-}"
    [[ -z "$device_name" && -f "$DEVICE_PORT_FILE" ]] && device_name="$(<"$DEVICE_PORT_FILE")"

    if [[ -z "$device_name" ]]; then
        # nothing to check yet
        return 0
    fi

    if [[ ! -e "$device_name" ]]; then
        echo "Serial port ${device_name} is not present." > /dev/tty
        return 0
    fi

	# Get all users locking the device (skip the header line)
	echo "Finding the process that has $device_name locked" > /dev/tty
	local -a pids=()
	mapfile -t pids < <(serial_lock_pids "$device_name")
	if ((${#pids[@]} == 0)); then
		if check_tty_lock "$device_name"; then
			echo "A UUCP-style lock exists for ${device_name}, but no open process was found." > /dev/tty
		else
			echo "No process found locking ${device_name}." > /dev/tty
		fi
		return 0
	fi

	local -a found_services=()
	local pid
	for pid in "${pids[@]}"; do
		echo "PID: $pid" > /dev/tty

		# Get the full command line for the process.
		local cmd
		cmd=$(ps -p "$pid" -o cmd= 2>/dev/null | awk '{$1=$1};1')
		echo "Command: ${cmd:-unknown}" > /dev/tty

		local service
		service="$(service_from_pid "$pid")"
		if [ -n "$service" ]; then
			found_services+=("$service")
		else
			service="None"
		fi
		echo "Service: $service"  > /dev/tty
	done

	if ((${#found_services[@]})); then
		printf '%s\n' "${found_services[@]}" | sort -u | xargs
	fi
}

record_locked_service() {
	local service="$1"

	[[ -n "$service" && "$service" != "None" ]] || return 0
	if [[ " ${LOCKEDSERVICE:-} " != *" $service "* ]]; then
		LOCKEDSERVICE="${LOCKEDSERVICE:+$LOCKEDSERVICE }$service"
	fi
}

stop_service_names() {
	local services="$1"
	local service
	local -a service_list=()

	[[ -n "$services" && "$services" != "None" ]] || return 1
	read -r -a service_list <<< "$services"
	((${#service_list[@]})) || return 1
	if no_sudo_mode; then
		echo "No-sudo mode found locking service(s): $services; stop them explicitly first." >&2
		return 1
	fi

	# Record every unit before stopping any of them. systemctl may stop one unit
	# and still return failure for another; EXIT cleanup must still restore the
	# service that was successfully stopped.
	for service in "${service_list[@]}"; do
		record_locked_service "$service"
	done
	echo "Stopping service $services..."
	sudo systemctl stop "${service_list[@]}"
}

stop_serial_locking_services() {
	local port="$1"
	local services=""

	services="$(get_locked_service "$port" || true)"
	[[ -n "$services" && "$services" != "None" ]] || return 1
	if ! stop_service_names "$services"; then
		return 1
	fi
	sleep 3
	return 0
}

stop_active_serial_probe_services() {
	local service
	local -a active_services=()

	# ModemManager, brltty, and gpsd can briefly claim a newly enumerated CDC
	# device and release it before lsof is sampled. This path is reached only
	# after esptool reports a busy selected USB radio, so stop active serial
	# probers for the duration of this flash and restore them from EXIT cleanup.
	for service in ModemManager.service brltty.service gpsd.service; do
		if systemctl is-active --quiet "$service" 2>/dev/null; then
			active_services+=("$service")
		fi
	done
	((${#active_services[@]})) || return 1
	stop_service_names "${active_services[*]}"
}

terminate_serial_locking_processes() {
	local port="$1"
	local pid service cmd owner choice
	local -a pids=()
	local -a process_pids=()
	local -a remaining_pids=()

	mapfile -t pids < <(serial_lock_pids "$port")
	((${#pids[@]})) || return 1

	for pid in "${pids[@]}"; do
		service="$(service_from_pid "$pid")"
		[[ -z "$service" ]] || continue
		[[ "$pid" != "$$" && "$pid" != "$BASHPID" && "$pid" != "$PPID" ]] || continue
		process_pids+=("$pid")
	done

	((${#process_pids[@]})) || return 1
	if no_sudo_mode; then
		echo "No-sudo mode found a process holding $port; close it explicitly before flashing." >&2
		return 1
	fi

	echo "The following non-service process(es) are holding ${port}:" > /dev/tty
	for pid in "${process_pids[@]}"; do
		owner=$(ps -p "$pid" -o user= 2>/dev/null | awk '{$1=$1};1')
		cmd=$(ps -p "$pid" -o cmd= 2>/dev/null | awk '{$1=$1};1')
		echo "  PID ${pid} (${owner:-unknown}): ${cmd:-unknown}" > /dev/tty
	done

	read -r -p "Terminate these process(es) so flashing can continue? [y/N]: " choice < /dev/tty
	case "$choice" in
		y|Y|yes|YES)
			;;
		*)
			return 1
			;;
	esac

	sudo kill -TERM -- "${process_pids[@]}" 2>/dev/null || true
	for _ in {1..20}; do
		mapfile -t remaining_pids < <(serial_lock_pids "$port")
		((${#remaining_pids[@]} == 0)) && return 0
		sleep 0.25
	done

	echo "Process(es) still hold ${port}; forcing termination..." > /dev/tty
	sudo kill -KILL -- "${process_pids[@]}" 2>/dev/null || true
	sleep 1
	mapfile -t remaining_pids < <(serial_lock_pids "$port")
	((${#remaining_pids[@]} == 0))
}

prepare_serial_port_for_flash() {
	local port="$1"

	echo "Checking for services or processes using ${port} before flashing..."
	if stop_serial_locking_services "$port"; then
		return 0
	fi

	if terminate_serial_locking_processes "$port"; then
		return 0
	fi

	echo "No process found locking ${port}."
	return 0
}

resolve_esptool_pipx_app() {
	local candidate="" output="" attempted_output=""

	[[ -n "${ESPTOOL_PIPX_APP:-}" ]] && return 0
	for candidate in esptool esptool.py; do
		if output="$(pipx run --spec esptool "$candidate" version 2>&1)"; then
			ESPTOOL_PIPX_APP="$candidate"
			ESPTOOL_VERSION_OUTPUT="$output"
			return 0
		fi
		attempted_output+="${output}"$'\n'
	done

	printf '%s' "$attempted_output" >&2
	echo "Unable to run either the esptool or esptool.py package entry point." >&2
	return 1
}


esptool_set_variables() {
	local version_output="" ver="" major=""

	echo "Checking the esptool version"
	# esptool 5 prints both a banner and a bare version. With pipefail enabled,
	# grep -m1 can close that producer early and abort the entire flasher with a
	# SIGPIPE before any device operation. Capture the small response first and
	# extract its first version without a producer/consumer pipeline.
	resolve_esptool_pipx_app || return 1
	version_output="$ESPTOOL_VERSION_OUTPUT"
	# pipx/uv notices can mention Python 3.x before the real esptool banner.
	# Do not select reset/command spellings from an unrelated dotted value.
	if [[ "$version_output" =~ esptool([[:space:]]+|\.py[[:space:]]+)v?([0-9]+(\.[0-9]+)+) ]]; then
		ver="${BASH_REMATCH[2]}"
	elif [[ "$version_output" =~ ^[[:space:]]*([0-9]+(\.[0-9]+)+)[[:space:]]*$ ]]; then
		ver="${BASH_REMATCH[1]}"
	else
		echo "Unable to identify the esptool version; refusing unqualified reset commands." >&2
		return 1
	fi
	major="${ver%%.*}"
	
	if [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 5 )); then
	  # X: esptool >= 5
	  NORESET="no-reset"
	  DEFAULTRESET="default-reset"
	  USBRESET="usb-reset"
	  READMAC="read-mac"
	  FLASHID="flash-id"
	  READFLASH="read-flash"
	  WRITEFLASH="write-flash"
	  ERASEFLASH="erase-flash"
	  HARDRESET="hard-reset"
	  WATCHDOGRESET="watchdog-reset"
	else
	  NORESET="no_reset"
	  DEFAULTRESET="default_reset"
	  USBRESET="usb_reset"
	  READMAC="read_mac"
	  FLASHID="flash_id"
	  READFLASH="read_flash"
	  WRITEFLASH="write_flash"
	  ERASEFLASH="erase_flash"
	  HARDRESET="hard_reset"
	  WATCHDOGRESET="watchdog_reset"
	fi

}

# esptool opens Linux serial ports before it applies --before=no-reset. On a
# native ESP32-S3 USB/JTAG CDC port, pySerial's default DTR/RTS=True state can
# therefore reset the chip before esptool has selected its requested reset
# strategy. Besides selecting the wrong boot mode, that reset can also drop a
# host powered through the attached device. Pre-open every local serial port
# with both active-low control lines idle and disable HUPCL; esptool still owns
# all intentional reset transitions after the safe open.
esptool_safe_serial_bootstrap() {
	command cat <<'PY'
import sys
import termios

import serial


_serial_for_url = serial.serial_for_url


def safe_serial_for_url(*args, **kwargs):
    open_immediately = not kwargs.get("do_not_open", False)
    kwargs["do_not_open"] = True
    port = _serial_for_url(*args, **kwargs)
    port.rts = False
    port.dtr = False
    original_open = port.open

    def safe_open():
        # pySerial applies these cached states as part of open(). Set them
        # before every reopen because an esptool reset strategy may have
        # changed them during a previous connection attempt.
        port.rts = False
        port.dtr = False
        original_open()
        try:
            attributes = termios.tcgetattr(port.fileno())
            attributes[2] &= ~termios.HUPCL
            termios.tcsetattr(port.fileno(), termios.TCSANOW, attributes)
        except (AttributeError, OSError, ValueError, termios.error):
            # RFC2217/socket transports and a few USB drivers do not expose
            # termios state. The pre-open DTR/RTS protection still applies.
            pass

    port.open = safe_open
    if open_immediately:
        port.open()
    return port


serial.serial_for_url = safe_serial_for_url

import esptool  # noqa: E402 (import only after installing the serial guard)

esptool.main(sys.argv[1:])
PY
}

esptool_port_argument() {
	local arg
	while (($#)); do
		arg=$1
		case "$arg" in
			--port|-p)
				(($# >= 2)) || return 1
				printf '%s\n' "$2"
				return 0
				;;
			--port=*)
				printf '%s\n' "${arg#--port=}"
				return 0
				;;
		esac
		shift
	done
	return 1
}

configure_esptool_invocation() {
	local port="" before="" previous="" arg bootstrap=""
	port="$(esptool_port_argument "$@" 2>/dev/null || true)"
	resolve_esptool_pipx_app || return 1
	ESPTOOL_INVOKE_COMMAND=(pipx run --spec esptool "$ESPTOOL_PIPX_APP")
	for arg in "$@"; do
		if [[ "$previous" == "--before" ]]; then
			before="$arg"
		fi
		case "$arg" in
			--before=*) before="${arg#--before=}" ;;
		esac
		previous="$arg"
	done

	# Image inspection and version checks have no serial port and need no guard.
	# Restrict the bootstrap to local device paths so socket/RFC2217 behavior is
	# unchanged. An explicit ESP32 USB-JTAG reset is the one intentional
	# exception: esptool must own every DTR/RTS transition across its internal
	# close/reopen retry. The bootstrap forces idle lines before every reopen and
	# prevents the V4 USB reset sequence from completing. The caller captures and
	# verifies the selected by-id USB identity before and after this operation.
	if [[ "$port" == /dev/* && "$before" != "usb-reset" && "$before" != "usb_reset" \
		&& "${ESP32_NATIVE_ROM_READY:-0}" -ne 1 ]]; then
		bootstrap="$(esptool_safe_serial_bootstrap)"
		ESPTOOL_INVOKE_COMMAND=(
			pipx run --spec esptool python -c "$bootstrap"
		)
	fi
}

invoke_esptool() {
	configure_esptool_invocation "$@"
	"${ESPTOOL_INVOKE_COMMAND[@]}" "$@"
}

invoke_esptool_timeout() {
	local duration=$1
	shift
	configure_esptool_invocation "$@"
	command timeout "$duration" "${ESPTOOL_INVOKE_COMMAND[@]}" "$@"
}

get_espcmd() {
	[[ -f "$ESPTOOL_FILE"     ]] && ESPTOOL_CMD="$(<"$ESPTOOL_FILE")"

	# Locate a Python interpreter.
	PYTHON=""
	for candidate in python3 python; do
		if command -v "$candidate" >/dev/null 2>&1; then
			PYTHON=$(command -v "$candidate")
			break
		fi
	done
	if [ -z "$PYTHON" ]; then
		echo "No Python interpreter found. Installing python3..."
		install_packages python3
		install_packages pipx
		PYTHON=$(command -v python3) || {
			echo "Failed to install python3"
			exit 1
		}
	fi

	# Ensure pipx & meshcore-cli are installed.
	ensure_command pip 
	ensure_command pipx

	esptool_set_variables
	ESPTOOL_CMD="pipx run --spec esptool $ESPTOOL_PIPX_APP"

	#if sudo "$PYTHON" -m esptool version >/dev/null 2>&1; then
	#	ESPTOOL_CMD="$PYTHON -m esptool"
	#elif sudo env "PATH=$HOME/.local/bin:$PATH" command -v esptool >/dev/null 2>&1; then
	#	ESPTOOL_CMD="esptool"
	#elif sudo env "PATH=$HOME/.local/bin:$PATH" command -v esptool.py >/dev/null 2>&1; then
	#	ESPTOOL_CMD="esptool.py"
	#else
	#	pipx install esptool
	#	ESPTOOL_CMD="esptool.py"
	#	pipx ensurepath
	#	# shellcheck disable=SC1091
	#	source "$HOME/.bashrc"
	#fi

	echo "$ESPTOOL_CMD" > "$ESPTOOL_FILE"
}

print_esptool_recovery_hint() {
	local output="$1"
	if grep -qiE 'Failed to connect to Espressif device|Protocol error|No serial data received' <<<"$output"; then
		echo "Hint: Reboot the node, wait 10 seconds, and try again." >&2
	fi
}

esptool_output_needs_reset() {
	local output="$1"
	grep -qiE 'Failed to connect to Espressif device|Protocol error|No serial data received' <<<"$output"
}

esptool_output_port_busy() {
	local output="$1"
	grep -qiE 'Could not exclusively lock port|Resource temporarily unavailable|Device or resource busy|port is busy' <<<"$output"
}

recover_busy_serial_port() {
	local port="$1"
	local live_port=""
	local service_stopped=0
	local attempt

	echo "Serial port $port is busy; checking for locking services..."
	# The selected CDC device may re-enumerate between esptool's failed open and
	# service discovery. Follow its saved by-id identity instead of querying or
	# retrying the stale tty number.
	for ((attempt=0; attempt<20; attempt++)); do
		live_port="$(selected_flash_serial_port "$port" 2>/dev/null || true)"
		[[ -n "$live_port" && -e "$live_port" ]] && break
		sleep 0.1
	done
	if [[ -n "$live_port" && -e "$live_port" ]]; then
		if [[ "$live_port" != "$port" ]]; then
			echo "The selected radio re-enumerated from $port to $live_port; checking the live port."
		fi
		port="$live_port"
		USB_RESET_RECOVERED_PORT="$live_port"
	fi

	if stop_serial_locking_services "$port"; then
		service_stopped=1
	elif [[ -s "${DEVICE_PORT_NAME_FILE:-}" ]] \
		&& stop_active_serial_probe_services; then
		service_stopped=1
	fi

	if (( ! service_stopped )) && terminate_serial_locking_processes "$port"; then
		return 0
	fi
	if (( service_stopped )); then
		# A probing service may have raced the USB enumeration and made the tty
		# disappear. Give the same saved identity a bounded chance to return, then
		# direct the caller's retry to that live port.
		for ((attempt=0; attempt<30; attempt++)); do
			live_port="$(selected_flash_serial_port "$port" 2>/dev/null || true)"
			if [[ -n "$live_port" && -e "$live_port" ]]; then
				USB_RESET_RECOVERED_PORT="$live_port"
				return 0
			fi
			sleep 0.1
		done
		echo "The locking service was stopped, but the selected USB radio did not return." >&2
		return 1
	fi
	if no_sudo_mode; then
		echo "No-sudo mode refuses to continue while ${port} may still be busy." >&2
		return 1
	fi

	echo "No locking service was stopped; waiting briefly for ${port} to be released..."
	sleep 2
	return 0
}

offer_serial_port_recovery() {
	local port="$1" live_port="" answer=""
	local tty_path="${MESHFIRMWARE_TTY:-/dev/tty}"
	[[ -z "$port" ]] && return 1
	if ! live_port="$(selected_flash_serial_port "$port")"; then
		echo "The selected USB identity is no longer available; refusing serial recovery." >&2
		return 1
	fi
	port="$live_port"
	if esp32_port_uses_native_usb "$port"; then
		echo "Skipping raw DTR/RTS recovery on native ESP32 USB port $port." >&2
		echo "The identity-safe application-to-ROM handoff must be retried instead." >&2
		return 1
	fi

	echo "esptool could not connect through the selected UART bridge on $port." >&2
	echo "A DTR/RTS toggle may place that ESP32 into its ROM bootloader." >&2
	echo "This does not reset the USB bus and does not send a 1200-baud touch." >&2
	if ! read -r -p "Try one DTR/RTS recovery toggle on this device? [y/N] " answer < "$tty_path"; then
		return 1
	fi
	if [[ ! "$answer" =~ ^[Yy]([Ee][Ss])?$ ]]; then
		echo "Serial recovery skipped." >&2
		return 1
	fi

	echo "Trying one DTR/RTS toggle on $port..."
	if ! python3 -c '
import os, sys, fcntl, termios, struct, time
port = sys.argv[1]
TIOCM_DTR = getattr(termios, "TIOCM_DTR", 0x002)
TIOCM_RTS = getattr(termios, "TIOCM_RTS", 0x004)
TIOCMBIS = getattr(termios, "TIOCMBIS", 0x5416)
TIOCMBIC = getattr(termios, "TIOCMBIC", 0x5417)
try:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
except OSError:
    sys.exit(1)
try:
    for flag in (TIOCM_DTR, TIOCM_RTS):
        fcntl.ioctl(fd, TIOCMBIC, struct.pack("I", flag))
    time.sleep(0.1)
    fcntl.ioctl(fd, TIOCMBIS, struct.pack("I", TIOCM_DTR))
    fcntl.ioctl(fd, TIOCMBIC, struct.pack("I", TIOCM_RTS))
    time.sleep(0.1)
    fcntl.ioctl(fd, TIOCMBIS, struct.pack("I", TIOCM_RTS))
    time.sleep(0.25)
except OSError:
    sys.exit(1)
finally:
    os.close(fd)
' "$port"; then
		echo "DTR/RTS recovery failed; use the board's BOOT/RESET controls." >&2
		return 1
	fi

	echo "Waiting briefly for the selected device to enter its bootloader..."
	sleep 2
	return 0
}

manual_reboot_choice() {
	local port="$1" step="$2" choice
	echo
	echo "Manual recovery needed for ${step:-this step}."
	echo "To enter manual bootloader mode on many boards:"
	echo "  1) press and hold BOOT (sometimes labeled PRG or FLASH)"
	echo "  2) while holding BOOT, briefly press and release RESET/RST"
	echo "  3) keep holding BOOT for 1-2 seconds, then release it"
	echo "If the board has only two buttons, this is usually hold BOOT, tap RESET, release BOOT."
	echo "Reboot the node connected to ${port:-the serial port}, wait 10 seconds, then choose:"
	echo "  1) retry this step"
	echo "  2) move on"
	echo "  3) reset USB connection (not a radio reboot), then retry"
	while :; do
		read -r -p "Recovery choice [1/2/3]: " choice < /dev/tty || return 1
		case "$choice" in
			1)
				echo "Retrying ${step:-step} after manual reboot..."
				sleep 10
				return 0
				;;
			2)
				echo "Moving on without retrying ${step:-this step}."
				return 1
				;;
			3)
				reset_selected_usb_connection "$port" || return 1
				return 0
				;;
			*)
				echo "Please enter 1, 2, or 3."
				;;
		esac
	done
}

refresh_usb_recovered_esptool_args() {
	local -n reset_args=$1
	local i=0 live_port=""
	[[ -n "${USB_RESET_RECOVERED_PORT:-}" ]] || return 0
	live_port="$(selected_flash_serial_port "$USB_RESET_RECOVERED_PORT")" || return 1
	for ((i=0; i<${#reset_args[@]}; i++)); do
		case "${reset_args[i]}" in
			--port|-p)
				(( i + 1 < ${#reset_args[@]} )) || return 1
				reset_args[i+1]="$live_port"
				USB_RESET_RECOVERED_PORT=""
				return 0
				;;
			--port=*)
				reset_args[i]="--port=$live_port"
				USB_RESET_RECOVERED_PORT=""
				return 0
				;;
		esac
	done
	echo "Cannot retry esptool after USB recovery without an explicit selected port." >&2
	return 1
}

esp32_prepare_esptool_attempt() {
	local args_name=$1
	local port_name=$2
	shift 2
	local -n prepared_args="$args_name"
	local -n prepared_port="$port_name"
	local verified_port="" arg="" previous=""
	local i

	prepared_args=("$@")
	if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
		refresh_usb_recovered_esptool_args "$args_name" || return 1
	fi
	prepared_port="$(esptool_port_argument "${prepared_args[@]}" 2>/dev/null || true)"
	if ! esp32_esptool_args_are_destructive "$@"; then
		return 0
	fi
	if [[ -z "$prepared_port" ]]; then
		echo "A destructive esptool command has no serial port; refusing it." >&2
		return 1
	fi
	if ! verified_port="$(esp32_verified_destructive_port "$prepared_port" "$*")"; then
		return 1
	fi

	for ((i=0; i<${#prepared_args[@]}; i++)); do
		arg="${prepared_args[i]}"
		if [[ "$previous" == "--port" || "$previous" == "-p" ]]; then
			prepared_args[i]="$verified_port"
			break
		fi
		case "$arg" in
			--port=*)
				prepared_args[i]="--port=$verified_port"
				break
				;;
		esac
		previous="$arg"
	done

	prepared_port="$verified_port"
	# Keep the already-bound by-id name unchanged. Re-saving here could replace
	# it with another device's identity if a tty number were reused in the tiny
	# interval after the MAC probe.
	DEVICE_PORT="$prepared_port"
}

esptool_output_transport_interrupted() {
	local output=$1

	grep -qiE 'No more data to read from the serial port|device reports readiness to read but returned no data|serial exception error occurred|serial data stream stopped|packet (content )?transfer stopped|device disconnected|write timeout|timed out waiting for packet header|invalid head of packet|lost connection to' <<<"$output"
}

esp32_replace_after_mode() {
	local args_name=$1
	local mode=$2
	local -n args_ref="$args_name"
	local i arg previous=""

	for ((i=0; i<${#args_ref[@]}; i++)); do
		arg="${args_ref[i]}"
		if [[ "$previous" == "--after" ]]; then
			args_ref[i]="$mode"
			return 0
		fi
		case "$arg" in
			--after=*)
				args_ref[i]="--after=$mode"
				return 0
				;;
		esac
		previous="$arg"
	done

	args_ref+=(--after "$mode")
}

esp32_recover_interrupted_transport() {
	local requested_port=$1
	local live_port="" reset_port="" candidate_port="" native_mode="" candidate_mode="" original_instance=""
	local attempts="${ESP32_FLASH_RECOVERY_ATTEMPTS:-3}"
	local attempt tinyusb_request_confirmed

	if [[ ! "$attempts" =~ ^[1-5]$ ]]; then
		echo "ESP32_FLASH_RECOVERY_ATTEMPTS must be between 1 and 5." >&2
		return 1
	fi

	for ((attempt=1; attempt<=attempts; attempt++)); do
		live_port="$(selected_flash_serial_port "$requested_port" 2>/dev/null || true)"
		if [[ -z "$live_port" ]]; then
			sleep 1
			continue
		fi

		if ! esp32_port_uses_native_usb "$live_port"; then
			# An external UART bridge repeats its configured default-reset during
			# esp32_prepare_esptool_attempt. Waiting here is enough to let the
			# bridge and ROM settle before that identity-gated retry.
			sleep 2
			return 0
		fi
		native_mode="$(esp32_native_usb_mode "$live_port")" || return 1
		if [[ "$native_mode" == tinyusb ]]; then
			echo "The verified ESP32 returned in TinyUSB application mode; requesting its CDC bootloader handoff."
			ESP32_NATIVE_ROM_READY=0
			original_instance="$(nrf52_port_instance "$live_port")"
			tinyusb_request_confirmed=0
			if request_esp32_tinyusb_bootloader "$live_port"; then
				tinyusb_request_confirmed=1
			fi
			candidate_port="$(wait_for_nrf52_bootloader_port "$live_port" \
				"${ESP32_FLASH_SELECTED_BY_ID:-}" "${ESP32_FLASH_EXPECTED_SERIAL:-}" \
				"${ESP32_FLASH_EXPECTED_PATH_STEM:-}" "$original_instance" \
				"ESP32 ROM serial port" || true)"
			candidate_mode=""
			if [[ -n "$candidate_port" ]]; then
				candidate_mode="$(esp32_native_usb_mode "$candidate_port" 2>/dev/null || true)"
			fi
			if [[ -n "$candidate_port" \
				&& ( "$candidate_mode" == hardware_jtag \
					|| ( "$tinyusb_request_confirmed" == 1 \
						&& ( "$candidate_mode" == tinyusb || "$candidate_mode" == unknown ) ) ) ]]; then
				if [[ "$candidate_mode" != hardware_jtag ]]; then
					echo "The identity-matched TinyUSB handoff kept a non-JTAG descriptor; using one no-reset MAC probe as ROM proof."
				fi
				ESP32_NATIVE_ROM_READY=1
				if raw_esptool_mac_probe --port "$candidate_port" --before "$NORESET" \
					--after "$NORESET" --baud 115200 "$READMAC"; then
					DEVICE_PORT="$candidate_port"
					return 0
				fi
			fi
			ESP32_NATIVE_ROM_READY=0
			sleep 2
			continue
		elif [[ "$native_mode" != hardware_jtag ]]; then
			echo "The verified ESP32 returned with an unknown USB mode; refusing a guessed recovery reset." >&2
			return 1
		fi

		reset_port="${ESP32_FLASH_SELECTED_BY_ID:-$live_port}"
		if [[ -n "${ESP32_FLASH_SELECTED_BY_ID:-}" \
			&& "$(readlink -f "$reset_port" 2>/dev/null || true)" != "$live_port" ]]; then
			echo "The selected ESP32 by-id identity no longer resolves to its verified port." >&2
			return 1
		fi

		echo "Recovering the verified ESP32 native USB transport (attempt ${attempt}/${attempts})..."
		ESP32_NATIVE_ROM_READY=0
		if raw_esptool_mac_probe --port "$reset_port" --before "$USBRESET" \
			--after "$NORESET" --baud 115200 "$READMAC"; then
			ESP32_NATIVE_ROM_READY=1
			DEVICE_PORT="$live_port"
			return 0
		fi

		# A USB-reset probe may time out after it has already put the exact
		# physical device in ROM. Re-resolve only the saved USB identity, then
		# require the original chip MAC before permitting another write.
		ESP32_NATIVE_ROM_READY=1
		candidate_port="$(selected_flash_serial_port "$live_port" 2>/dev/null || true)"
		if [[ -n "$candidate_port" ]] \
			&& [[ "$(esp32_native_usb_mode "$candidate_port")" == hardware_jtag ]] \
			&& raw_esptool_mac_probe --port "$candidate_port" --before "$NORESET" \
				--after "$NORESET" --baud 115200 "$READMAC"; then
			DEVICE_PORT="$candidate_port"
			return 0
		fi
		ESP32_NATIVE_ROM_READY=0
		sleep 2
	done

	echo "The verified ESP32 USB transport did not recover; refusing to continue the partial write." >&2
	return 1
}

esp32_prepare_chunk_write_attempt() {
	local args_name=$1
	local port_name=$2
	local requested_port=$3
	shift 3
	local -n chunk_attempt_args="$args_name"
	# Assigned through the caller's requested output nameref.
	# shellcheck disable=SC2034
	local -n chunk_attempt_port="$port_name"
	local selected_by_id="${ESP32_FLASH_SELECTED_BY_ID:-}"
	local live_port="" resolved_selected="" arg="" previous=""
	local i

	# UART bridges do not suffer the native-USB reopen failure and retain the
	# ordinary pre-write MAC gate. This single-session exception requires the
	# exact stable by-id identity captured by prepare_esp32_flash_session.
	if [[ -z "$selected_by_id" ]]; then
		esp32_prepare_esptool_attempt "$args_name" "$port_name" "$@"
		return
	fi
	if [[ ! "${ESP32_FLASH_EXPECTED_MAC:-}" =~ ^[0-9a-f]{12}$ ]]; then
		echo "No verified ESP32 chip MAC is bound; refusing chunk write." >&2
		return 1
	fi
	live_port="$(selected_flash_serial_port "$requested_port")" || return 1
	resolved_selected="$(readlink -f "$selected_by_id" 2>/dev/null || true)"
	if [[ -z "$resolved_selected" || "$resolved_selected" != "$live_port" ]]; then
		echo "The selected ESP32 by-id identity changed before a chunk write." >&2
		return 1
	fi

	chunk_attempt_args=("$@")
	chunk_attempt_port="$live_port"
	[[ "$chunk_attempt_port" == "$live_port" ]] || return 1
	for ((i=0; i<${#chunk_attempt_args[@]}; i++)); do
		arg="${chunk_attempt_args[i]}"
		if [[ "$previous" == "--port" || "$previous" == "-p" ]]; then
			chunk_attempt_args[i]="$live_port"
			return 0
		fi
		case "$arg" in
			--port=*) chunk_attempt_args[i]="--port=$live_port"; return 0 ;;
		esac
		previous="$arg"
	done
	echo "A chunked ESP32 write has no serial port; refusing it." >&2
	return 1
}

esp32_run_chunked_write_recovery() {
	local requested_port=$1
	shift
	# One 16 KiB chunk fits a single esptool transfer block. This keeps the
	# recovery transaction below the disconnect point seen on unstable native
	# USB hubs while avoiding sector overlap between independently retried writes.
	local chunk_size="${ESP32_FLASH_RECOVERY_CHUNK_BYTES:-16384}"
	local attempts="${ESP32_FLASH_RECOVERY_ATTEMPTS:-3}"
	local command_seen=0 write_command="" arg
	local pair_count pair_index image_offset image_file image_size
	local base_offset byte_offset chunk_number chunk_offset chunk_bytes
	local chunk_dir chunk_file output status attempt port=""
	local is_final=0
	local -a prefix=() operands=() chunk_prefix=() chunk_args=()
	local -a chunk_prepared_args=()

	if [[ ! "$chunk_size" =~ ^[0-9]+$ ]] \
		|| (( chunk_size < 4096 || chunk_size > 262144 || chunk_size % 4096 != 0 )); then
		echo "ESP32_FLASH_RECOVERY_CHUNK_BYTES must be a 4096-byte multiple from 4096 through 262144." >&2
		return 1
	fi
	if [[ ! "$attempts" =~ ^[1-5]$ ]]; then
		echo "ESP32_FLASH_RECOVERY_ATTEMPTS must be between 1 and 5." >&2
		return 1
	fi

	for arg in "$@"; do
		if (( ! command_seen )); then
			case "$arg" in
				write-flash|write_flash)
					command_seen=1
					write_command="$arg"
					;;
				*) prefix+=("$arg") ;;
			esac
		else
			operands+=("$arg")
		fi
	done
	if (( ! command_seen || ${#operands[@]} < 2 || ${#operands[@]} % 2 != 0 )); then
		return 1
	fi
	for ((pair_index=0; pair_index<${#operands[@]}; pair_index+=2)); do
		image_offset="${operands[pair_index]}"
		image_file="${operands[pair_index + 1]}"
		if [[ ! "$image_offset" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ || ! -r "$image_file" ]]; then
			return 1
		fi
	done

	chunk_dir="$(mktemp -d)" || return 1
	pair_count=$((${#operands[@]} / 2))
	echo "The monolithic ESP32 write lost its serial transport; retrying in ${chunk_size}-byte verified chunks."
	if ! esp32_recover_interrupted_transport "$requested_port"; then
		rm -rf -- "$chunk_dir"
		return 1
	fi

	for ((pair_index=0; pair_index<pair_count; pair_index++)); do
		image_offset="${operands[pair_index * 2]}"
		image_file="${operands[pair_index * 2 + 1]}"
		image_size="$(stat -c %s "$image_file")"
		if [[ ! "$image_size" =~ ^[0-9]+$ || "$image_size" -eq 0 ]]; then
			rm -rf -- "$chunk_dir"
			return 1
		fi
		base_offset=$((image_offset))
		chunk_number=0
		for ((byte_offset=0; byte_offset<image_size; byte_offset+=chunk_size)); do
			chunk_file="${chunk_dir}/chunk-${pair_index}-${chunk_number}.bin"
			command dd if="$image_file" of="$chunk_file" bs="$chunk_size" \
				skip="$chunk_number" count=1 status=none
			chunk_bytes="$(stat -c %s "$chunk_file")"
			chunk_offset="$(printf '0x%x' "$((base_offset + byte_offset))")"
			is_final=0
			if (( pair_index + 1 == pair_count && byte_offset + chunk_bytes >= image_size )); then
				is_final=1
			fi

			chunk_prefix=("${prefix[@]}")
			if (( ! is_final )); then
				esp32_replace_after_mode chunk_prefix "$NORESET"
			fi
			chunk_args=("${chunk_prefix[@]}" "$write_command" "$chunk_offset" "$chunk_file")
			status=1
			for ((attempt=1; attempt<=attempts; attempt++)); do
				if ! esp32_prepare_chunk_write_attempt chunk_prepared_args port \
					"$requested_port" "${chunk_args[@]}"; then
					if (( attempt < attempts )) \
						&& esp32_recover_interrupted_transport "$requested_port"; then
						continue
					fi
					break
				fi

				if output="$(invoke_esptool "${chunk_prepared_args[@]}" 2>&1)"; then
					status=0
				else
					status=$?
				fi
				if (( status == 0 )) \
					&& esp32_record_and_verify_probe_output "$output" \
					&& esp32_esptool_output_confirms_destructive_success "$output" "${chunk_args[@]}"; then
					break
				fi
				status=1
				# Once the flasher is in identity-bound chunk mode, every rejected
				# chunk is safe to retry a bounded number of times. Acceptance still
				# requires the expected MAC and esptool's hash-verification marker, so
				# new esptool transport wording cannot strand a partial image.
				if (( attempt == attempts )) \
					|| ! esp32_recover_interrupted_transport "$requested_port"; then
					printf '%s\n' "$output" >&2
					break
				fi
			done
			if (( status != 0 )); then
				echo "ESP32 chunk recovery stopped at ${chunk_offset}; the device remains in its verified ROM session." >&2
				rm -rf -- "$chunk_dir"
				return 1
			fi
			chunk_number=$((chunk_number + 1))
		done
	done

	rm -rf -- "$chunk_dir"
	echo "ESP32 chunked recovery completed with esptool verification for every chunk."
	return 0
}

run_esptool() {
	local output status retry_output port="" tmpfile=""
	local -a attempt_args=()

	if ! esp32_prepare_esptool_attempt attempt_args port "$@"; then
		return 1
	fi

	if tmpfile=$(mktemp); then
		if invoke_esptool "${attempt_args[@]}" 2>&1 | tee "$tmpfile"; then
			output="$(<"$tmpfile")"
			status=0
		else
			status=${PIPESTATUS[0]}
			output="$(<"$tmpfile")"
		fi
		rm -f "$tmpfile"
	else
		output=""
		status=1
	fi

	if [[ ${status:-0} -eq 0 ]]; then
		if ! esp32_esptool_output_confirms_destructive_success "$output" "$@"; then
			return 1
		fi
		return 0
	fi

	if [[ -n "$port" ]] && esptool_output_port_busy "$output"; then
		if ! recover_busy_serial_port "$port"; then
			printf '%s\n' "$output" >&2
			return "$status"
		fi
		if ! esp32_prepare_esptool_attempt attempt_args port "$@"; then
			return 1
		fi
		if tmpfile=$(mktemp); then
			if invoke_esptool "${attempt_args[@]}" 2>&1 | tee "$tmpfile"; then
			retry_output="$(<"$tmpfile")"
				rm -f "$tmpfile"
				if ! esp32_esptool_output_confirms_destructive_success "$retry_output" "$@"; then
					return 1
				fi
				return 0
			fi
			status=${PIPESTATUS[0]}
			retry_output="$(<"$tmpfile")"
			rm -f "$tmpfile"
		else
			retry_output=""
			status=1
		fi
		output="$retry_output"
	fi

	if grep -qi "Permission denied" <<<"$output"; then
		if no_sudo_mode; then
			echo "No-sudo mode cannot change access to ${port:-the serial port}." >&2
			return "$status"
		fi
		echo "Granting access to ${port:-serial port} and retrying esptool..."
		if [[ -n "$port" ]]; then
			sudo chmod a+rw "$port"
		fi
		if ! esp32_prepare_esptool_attempt attempt_args port "$@"; then
			return 1
		fi
		if tmpfile=$(mktemp); then
			if invoke_esptool "${attempt_args[@]}" 2>&1 | tee "$tmpfile"; then
				retry_output="$(<"$tmpfile")"
				rm -f "$tmpfile"
				if ! esp32_esptool_output_confirms_destructive_success "$retry_output" "$@"; then
					return 1
				fi
				return 0
			fi
			status=${PIPESTATUS[0]}
			retry_output="$(<"$tmpfile")"
			rm -f "$tmpfile"
		else
			retry_output=""
			status=1
		fi
		if [[ ${status:-0} -eq 0 ]]; then
			return 0
		fi
		printf '%s\n' "$retry_output" >&2
		print_esptool_recovery_hint "$retry_output"
		return "$status"
	fi

	if [[ "${MESH_DISABLE_1200_RECOVERY:-0}" != "1" && -n "$port" ]] && esptool_output_needs_reset "$output"; then
		if offer_serial_port_recovery "$port"; then
			if ! esp32_prepare_esptool_attempt attempt_args port "$@"; then
				return 1
			fi
			if tmpfile=$(mktemp); then
				if invoke_esptool "${attempt_args[@]}" 2>&1 | tee "$tmpfile"; then
					retry_output="$(<"$tmpfile")"
					rm -f "$tmpfile"
					if ! esp32_esptool_output_confirms_destructive_success "$retry_output" "$@"; then
						return 1
					fi
					return 0
				fi
				status=${PIPESTATUS[0]}
				retry_output="$(<"$tmpfile")"
				rm -f "$tmpfile"
			else
				retry_output=""
				status=1
			fi
			if [[ ${status:-0} -eq 0 ]]; then
				return 0
			fi
			if manual_reboot_choice "$port" "esptool command"; then
				if ! esp32_prepare_esptool_attempt attempt_args port "$@"; then
					return 1
				fi
				if tmpfile=$(mktemp); then
					if invoke_esptool "${attempt_args[@]}" 2>&1 | tee "$tmpfile"; then
						retry_output="$(<"$tmpfile")"
						rm -f "$tmpfile"
						if ! esp32_esptool_output_confirms_destructive_success "$retry_output" "$@"; then
							return 1
						fi
						return 0
					fi
					status=${PIPESTATUS[0]}
					retry_output="$(<"$tmpfile")"
					rm -f "$tmpfile"
				else
					retry_output=""
					status=1
				fi
				if [[ ${status:-0} -eq 0 ]]; then
					return 0
				fi
			fi
			printf '%s\n' "$retry_output" >&2
			print_esptool_recovery_hint "$retry_output"
			return "$status"
		fi
	fi

	if [[ -n "$port" ]] && esptool_output_transport_interrupted "$output" \
		&& ! esp32_esptool_args_are_destructive "$@"; then
		echo "The ESP32 read lost its serial transport; recovering the verified device and retrying."
		if esp32_recover_interrupted_transport "$port" \
			&& esp32_prepare_esptool_attempt attempt_args port "$@"; then
			if retry_output="$(invoke_esptool "${attempt_args[@]}" 2>&1)"; then
				printf '%s\n' "$retry_output"
				return 0
			else
				status=$?
				output="$retry_output"
			fi
		fi
	fi

	if [[ -n "$port" ]] && esptool_output_transport_interrupted "$output" \
		&& esp32_run_chunked_write_recovery "$port" "$@"; then
		return 0
	fi

	printf '%s\n' "$output" >&2
	print_esptool_recovery_hint "$output"
	return "$status"
}

esp32_esptool_args_are_destructive() {
	local arg

	for arg in "$@"; do
		case "$arg" in
			erase-flash|erase_flash|erase-region|erase_region|write-flash|write_flash)
				return 0
				;;
		esac
	done
	return 1
}

esp32_esptool_output_confirms_destructive_success() {
	local output=$1
	shift
	local arg="" operation=""

	for arg in "$@"; do
		case "$arg" in
			write-flash|write_flash)
				operation="write"
				break
				;;
			erase-flash|erase_flash)
				operation="erase-all"
				break
				;;
			erase-region|erase_region)
				operation="erase-region"
				break
				;;
		esac
	done
	if [[ -n "$operation" ]] && grep -Fqi 'A fatal error occurred' <<<"$output"; then
		echo "esptool reported a fatal error despite its successful exit status." >&2
		return 1
	fi

	case "$operation" in
		"")
			return 0
			;;
		write)
			if grep -Fqi 'Hash of data verified.' <<<"$output"; then
				return 0
			fi
			echo "esptool exited successfully but did not confirm flash data verification." >&2
			;;
		erase-all)
			if grep -Eqi 'Chip erase completed successfully|Flash memory erased successfully' <<<"$output"; then
				return 0
			fi
			echo "esptool exited successfully but did not confirm the chip erase." >&2
			;;
		erase-region)
			if grep -Eqi 'Erase completed successfully|Flash memory region erased successfully' <<<"$output"; then
				return 0
			fi
			echo "esptool exited successfully but did not confirm the region erase." >&2
			;;
	esac
	return 1
}

esp32_verified_destructive_port() {
	local requested_port=$1
	local operation=${2:-destructive ESP32 operation}
	local live_port="" confirmed_port=""

	if [[ ! "${ESP32_FLASH_EXPECTED_MAC:-}" =~ ^[0-9a-f]{12}$ ]]; then
		echo "No verified ESP32 chip MAC is bound; refusing ${operation}." >&2
		return 1
	fi
	if ! live_port="$(selected_flash_serial_port "$requested_port")"; then
		return 1
	fi
	if ! raw_esptool_mac_probe --port "$live_port" \
		--before "${ESP32_OPERATION_BEFORE:-$NORESET}" --after "$NORESET" \
		--baud 115200 "$READMAC"; then
		echo "The selected ESP32 did not pass its MAC identity probe immediately before ${operation}." >&2
		return 1
	fi
	if ! confirmed_port="$(selected_flash_serial_port "$live_port")"; then
		echo "The selected ESP32 USB identity disappeared after its MAC probe; refusing ${operation}." >&2
		return 1
	fi
	if [[ "$confirmed_port" != "$live_port" ]]; then
		echo "The selected ESP32 USB identity changed ports after its MAC probe; refusing ${operation}." >&2
		return 1
	fi
	printf '%s\n' "$live_port"
}

run_esp32_session_esptool() {
	local port=$1
	shift

	run_esptool --port "$port" \
		--before "${ESP32_OPERATION_BEFORE:-$NORESET}" "$@"
}

record_esp32_chip_from_esptool_output() {
	local output=$1
	if grep -qiE '(^|[^[:alnum:]])ESP32[-_ ]?S3([^[:alnum:]]|$)' <<<"$output"; then
		ESP32_SESSION_IS_S3=1
	fi
}

esp32_mac_from_esptool_output() {
	local output=$1 mac=""

	mac="$(
		printf '%s\n' "$output" \
			| LC_ALL=C grep -i 'MAC' \
			| LC_ALL=C grep -Eio -m1 '([0-9a-f]{2}:){5}[0-9a-f]{2}' \
			| head -n1 \
			|| true
	)"
	[[ -n "$mac" ]] || return 1
	printf '%s' "${mac,,}" | tr -cd '[:xdigit:]'
}

esp32_probe_output_has_mac() {
	local output=$1
	record_esp32_chip_from_esptool_output "$output"
	esp32_mac_from_esptool_output "$output" >/dev/null
}

esp32_record_and_verify_probe_output() {
	local output=$1 probed_mac=""

	record_esp32_chip_from_esptool_output "$output"
	probed_mac="$(esp32_mac_from_esptool_output "$output" 2>/dev/null || true)"
	if [[ -z "$probed_mac" ]]; then
		echo "ESP32 identity probe completed without a parseable chip MAC." >&2
		return 1
	fi

	if [[ -n "${ESP32_FLASH_EXPECTED_MAC:-}" \
		&& "$probed_mac" != "$ESP32_FLASH_EXPECTED_MAC" ]]; then
		echo "ESP32 chip identity changed: expected MAC $ESP32_FLASH_EXPECTED_MAC, got $probed_mac." >&2
		return 1
	fi
	if [[ -z "${ESP32_FLASH_EXPECTED_MAC:-}" ]]; then
		ESP32_FLASH_EXPECTED_MAC="$probed_mac"
	fi
}

raw_esptool_mac_probe() {
	local output
	if ! output="$(invoke_esptool_timeout "${ESP32_PROBE_TIMEOUT_SECONDS:-8}s" \
		"$@" 2>&1)"; then
		return 1
	fi
	esp32_record_and_verify_probe_output "$output"
}

esp32_require_native_s3_watchdog_reset() {
	[[ "${ESP32_SESSION_IS_S3:-0}" -eq 1 ]] || return 0
	# esptool 4 has write_mem, but no --after watchdog_reset implementation.
	# Do not erase/write an S3 native USB target unless its finish is supported.
	if [[ "${NORESET:-}" != no-reset || "${WATCHDOGRESET:-}" != watchdog-reset ]]; then
		echo "Native ESP32-S3 USB flashing requires esptool 5 or newer for a qualified watchdog reset; upgrade esptool before erasing or writing." >&2
		return 1
	fi
	return 0
}

prepare_esp32_flash_session() {
	local port="$1"
	local device="$2"
	local preferred_port selected_by_id selected_live_port expected_serial expected_path_stem reset_port
	local original_instance bootloader_port candidate_port native_mode candidate_mode
	local tinyusb_request_confirmed

	# Native USB remains on the identity-verified ROM port, while an ordinary
	# UART bridge may need a fresh DTR/RTS bootloader reset for every command.
	ESP32_OPERATION_BEFORE="$NORESET"
	ESP32_SESSION_IS_S3=0
	ESP32_NATIVE_ROM_READY=0
	ESP32_FLASH_EXPECTED_MAC=""
	if ! preferred_port="$(selected_flash_serial_port "$port")"; then
		return 1
	fi
	if [[ "$preferred_port" != "$port" ]]; then
		echo "Using live primary Companion/flashing port $preferred_port instead of stale or secondary port $port."
		port="$preferred_port"
	fi
	if ! save_selected_serial_port "$port"; then
		return 1
	fi

	prepare_serial_port_for_flash "$port"

	BOOTLOADER_PROBE_PORT="$port"
	BOOTLOADER_PROBE_ACTIVE=1

	selected_by_id="$(serial_by_id_link_for_port "$port" 2>/dev/null || true)"
	expected_serial="$(udev_device_property "$port" ID_SERIAL_SHORT)"
	expected_path_stem="$(nrf52_usb_path_stem \
		"$(udev_device_property "$port" ID_PATH)")"
	original_instance="$(nrf52_port_instance "$port")"
	ESP32_FLASH_SELECTED_BY_ID="$selected_by_id"
	ESP32_FLASH_EXPECTED_SERIAL="$expected_serial"
	ESP32_FLASH_EXPECTED_PATH_STEM="$expected_path_stem"

	# Native USB is not one reset protocol: software TinyUSB applications
	# (including Meshtastic) need CDC line coding; hardware USB/JTAG needs the
	# USB/JTAG reset sequence. VID/PID 303a:1001 alone cannot distinguish them.
	# Never send an ordinary no-reset sync probe first: a damaged
	# application can leave USB-Serial/JTAG enumerated without servicing CDC OUT,
	# and writing SLIP sync bytes to that dead endpoint can wedge a DWC USB host.
	# USB-reset is also safe when the selected device is already in ROM. Prefer
	# the selected by-id link so a tty-number change cannot redirect the reset to
	# another board. The ROM may retain the same tty or re-enumerate with a
	# different product name and serial punctuation; in either case, match the
	# captured physical USB identity before allowing any erase or write.
	if esp32_port_uses_native_usb "$port"; then
		native_mode="$(esp32_native_usb_mode "$port")" || return 1
		if [[ "$native_mode" == tinyusb ]]; then
			echo "Setting ${device} on ${port} into ROM with the TinyUSB 1200-baud control request."
			tinyusb_request_confirmed=0
			if request_esp32_tinyusb_bootloader "${selected_by_id:-$port}"; then
				tinyusb_request_confirmed=1
			else
				# Reset may interrupt the USB status stage. Never infer ROM success
				# from that error: only a matching hardware USB/JTAG descriptor may
				# receive the subsequent no-reset MAC probe.
				echo "The TinyUSB request was not acknowledged; checking only the same physical USB identity."
			fi
			if ! bootloader_port="$(wait_for_nrf52_bootloader_port "$port" \
				"$selected_by_id" "$expected_serial" "$expected_path_stem" \
				"$original_instance" "ESP32 ROM serial port")"; then
				return 1
			fi
			candidate_mode="$(esp32_native_usb_mode "$bootloader_port" 2>/dev/null || true)"
			if [[ "$candidate_mode" != hardware_jtag \
				&& ( "$tinyusb_request_confirmed" != 1 \
					|| ( "$candidate_mode" != tinyusb && "$candidate_mode" != unknown ) ) ]]; then
				echo "The selected TinyUSB application did not return as a verified ROM USB/JTAG interface; no flash operation was started." >&2
				return 1
			fi
			if [[ "$candidate_mode" != hardware_jtag ]]; then
				echo "The identity-matched TinyUSB handoff kept a non-JTAG descriptor; using one no-reset MAC probe as ROM proof."
			fi
			ESP32_NATIVE_ROM_READY=1
			if ! raw_esptool_mac_probe --port "$bootloader_port" --before "$NORESET" \
				--after "$NORESET" --baud 115200 "$READMAC" \
				|| ! verify_esp32_mac_matches_usb_serial "$expected_serial"; then
				ESP32_NATIVE_ROM_READY=0
				echo "The matched TinyUSB-to-ROM port did not pass its chip identity probe; no flash operation was started." >&2
				return 1
			fi
			save_selected_serial_port "$bootloader_port" || return 1
			BOOTLOADER_PROBE_PORT="$bootloader_port"
			esp32_require_native_s3_watchdog_reset || return 1
			echo "TinyUSB bootloader handoff verified; ROM flashing session is ready."
			rm -f "$DOWNLOAD_DIR/CURRENT.BAK"
			return 0
		elif [[ "$native_mode" != hardware_jtag ]]; then
			echo "Unknown native ESP32 USB mode; refusing a guessed reset sequence. Reselect an enumerated application or ROM port." >&2
			return 1
		fi
		reset_port="${selected_by_id:-$port}"
		if [[ -n "$selected_by_id" ]]; then
			selected_live_port="$(readlink -f "$selected_by_id" 2>/dev/null || true)"
			if [[ "$selected_live_port" != "$port" ]]; then
				echo "The selected ESP32 by-id link no longer resolves to $port; refusing to reset another USB device." >&2
				return 1
			fi
		fi
		echo "Setting device ${device} on ${port} into its ESP32 ROM bootloader with an identity-safe USB reset."
		if raw_esptool_mac_probe --port "$reset_port" --before "$USBRESET" \
			--after "$NORESET" --baud 115200 "$READMAC"; then
			# The selected physical USB identity just completed a real ROM/stub
			# exchange.  From this point onward, let esptool reopen that proven
			# session normally.  Forcing idle DTR/RTS on every later no-reset
			# open makes some ESP32-S3 USB/JTAG ports (including Heltec V4)
			# stop answering between read-mac and erase/write.
			ESP32_NATIVE_ROM_READY=1
			# The successful esptool exchange proves that a reset occurred. Pass an
			# empty original instance so a V4 that keeps the same tty is accepted,
			# while the ordinary identity ranking still rejects a different board.
			if ! bootloader_port="$(wait_for_nrf52_bootloader_port "$port" \
				"$selected_by_id" "$expected_serial" "$expected_path_stem" \
				"" "ESP32 ROM serial port")"; then
				return 1
			fi
		else
			echo "The ESP32 USB reset did not answer; an optional identity-safe 1200-baud recovery is available."
			# A timed-out USB-reset command may nevertheless have entered ROM. Find
			# only the captured identity and probe it before touching the port.
			candidate_port="$(find_reenumerated_nrf52_port "$port" \
				"$selected_by_id" "$expected_serial" "$expected_path_stem" \
				"$original_instance" 2>/dev/null || true)"
			# A timed-out usb-reset can still have put this exact physical USB
			# identity in ROM.  Probe that candidate with the normal ROM reopen;
			# restore the pre-ROM guard if it did not answer.
			ESP32_NATIVE_ROM_READY=1
			if [[ -n "$candidate_port" ]] \
				&& [[ "$(esp32_native_usb_mode "$candidate_port")" == hardware_jtag ]] \
				&& raw_esptool_mac_probe --port "$candidate_port" --before "$NORESET" \
					--after "$NORESET" --baud 115200 "$READMAC"; then
				bootloader_port="$candidate_port"
			else
				ESP32_NATIVE_ROM_READY=0
				[[ -n "$candidate_port" ]] || {
					echo "The selected ESP32 USB identity disappeared after the reset attempt; refusing to touch another serial port." >&2
					return 1
				}
				if [[ "$(esp32_native_usb_mode "$candidate_port")" != hardware_jtag ]]; then
					echo "The reset candidate is not a verified hardware USB/JTAG interface; refusing a guessed recovery or serial probe." >&2
					return 1
				fi
				port="$candidate_port"
				original_instance="$(nrf52_port_instance "$port")"
				if ! offer_identity_safe_1200_touch "$port" "ESP32 ROM recovery"; then
					echo "ESP32 bootloader recovery was not performed; no flash operation was started." >&2
					return 1
				fi
				if ! bootloader_port="$(wait_for_nrf52_bootloader_port "$port" \
					"$selected_by_id" "$expected_serial" "$expected_path_stem" \
					"$original_instance" "ESP32 ROM serial port")"; then
					return 1
				fi
				if [[ "$(esp32_native_usb_mode "$bootloader_port")" != hardware_jtag ]]; then
					echo "The recovery port is not a verified hardware USB/JTAG interface; no flash operation was started." >&2
					return 1
				fi
				ESP32_NATIVE_ROM_READY=1
			fi
		fi
		echo "Matched ESP32 ROM port: $bootloader_port"
		if ! raw_esptool_mac_probe --port "$bootloader_port" \
			--before "$NORESET" --after "$NORESET" --baud 115200 "$READMAC"; then
			echo "The matched ESP32 ROM port dropped its identity probe; recovering the same USB identity." >&2
			if ! esp32_recover_interrupted_transport "$bootloader_port"; then
				echo "The matched ESP32 ROM port did not answer an identity probe." >&2
				return 1
			fi
			bootloader_port="$DEVICE_PORT"
		fi
		if ! save_selected_serial_port "$bootloader_port"; then
			return 1
		fi
		verify_esp32_mac_matches_usb_serial "$expected_serial" || return 1
		BOOTLOADER_PROBE_PORT="$bootloader_port"
		esp32_require_native_s3_watchdog_reset || return 1
		echo "ESP chip responded; ROM flashing session is ready."
		rm -f "$DOWNLOAD_DIR/CURRENT.BAK"
		echo
		return 0
	fi

	# A manually selected ROM port already answers without another reset.
	if raw_esptool_mac_probe --port "$port" --before "$NORESET" \
		--after "$NORESET" --baud 115200 "$READMAC"; then
		ESP32_NATIVE_ROM_READY=1
		echo "ESP chip already responds in bootloader mode; flashing session is ready."
		rm -f "$DOWNLOAD_DIR/CURRENT.BAK"
		echo
		return 0
	fi

	# UART-based ESP32 boards keep the same tty while esptool performs their
	# ordinary DTR/RTS reset sequence. Retain the established recovery flow for
	# those boards.
	echo "Setting device ${device} on ${port} into bootloader mode"
	echo "$ESPTOOL_CMD --port ${port} --before $DEFAULTRESET --after $NORESET --baud 115200 $READMAC"
	if probe_esptool_mac --port "$port" --before "$DEFAULTRESET" \
		--after "$NORESET" --baud 115200 "$READMAC"; then
		ESP32_OPERATION_BEFORE="$DEFAULTRESET"
		echo "ESP chip responded; ROM flashing session is ready."
		rm -f "$DOWNLOAD_DIR/CURRENT.BAK"
		echo
		return 0
	fi

	echo "ESP chip did not confirm bootloader mode; refusing to flash a stale or ambiguous serial port." >&2
	rm -f "$DOWNLOAD_DIR/CURRENT.BAK"
	return 1
}

esp32_write_after_mode() {
	local port=$1
	if [[ "${ESP32_SESSION_IS_S3:-0}" -eq 1 ]] || esp32_port_is_rom_usb_jtag "$port"; then
		printf '%s\n' "$NORESET"
	else
		printf '%s\n' "$HARDRESET"
	fi
}

wait_for_esp32_primary_usb_port_after_reset() {
	local old_port=$1 selected_by_id=$2 expected_serial=$3 expected_path_stem=$4
	local timeout_seconds="${ESP32_FLASH_REENUMERATE_TIMEOUT_SECONDS:-${NRF52_DFU_REENUMERATE_TIMEOUT_SECONDS:-30}}"
	local poll_seconds="${ESP32_FLASH_REENUMERATE_POLL_SECONDS:-${NRF52_DFU_REENUMERATE_POLL_SECONDS:-0.25}}"
	local deadline live_port="" save_status=0

	if [[ ! "$timeout_seconds" =~ ^[0-9]{1,5}$ || ! "$poll_seconds" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
		echo "Invalid ESP32 USB re-enumeration timeout or polling interval." >&2
		return 1
	fi
	deadline=$((SECONDS + 10#$timeout_seconds))
	echo "Waiting up to ${timeout_seconds}s for the matching ESP32 primary USB port and stable by-id identity after reset..." >&2
	while (( SECONDS <= deadline )); do
		# This matcher may see an identity-qualified raw tty before udev creates
		# its by-id link. Keep BOTH discovery and the stronger save condition in
		# the same deadline; do not reset again or fall back to a bare tty.
		if live_port="$(find_reenumerated_nrf52_port "$old_port" "$selected_by_id" \
			"$expected_serial" "$expected_path_stem" "")" && [[ -n "$live_port" ]]; then
			if save_selected_serial_port "$live_port" "$selected_by_id" \
				"$expected_serial" "$expected_path_stem" 2>/dev/null; then
				return 0
			else
				save_status=$?
				if (( save_status == 3 )); then
					echo "Could not save the ESP32 USB selection cache after reset; check the cache directory permissions." >&2
					return 1
				fi
			fi
		fi
		sleep "$poll_seconds"
	done
	echo "Timed out waiting for the matching ESP32 USB device with one stable by-id identity. Application startup remains unverified; no additional reset or flash was attempted." >&2
	return 1
}

finish_esp32_flash_session() {
	local port="${1:-${DEVICE_PORT:-}}"
	local runtime_port="" live_port="" native_usb=0
	local finish_kind="${2:-}"
	case "$finish_kind" in
		""|partition-expansion) ;;
		*) echo "Unknown ESP32 session finish mode; refusing a guessed reset." >&2; return 1 ;;
	esac

	if [[ -z "$port" ]]; then
		echo "The verified ESP32 port disappeared before the flash session could be finished: ${port:-unknown}" >&2
		return 1
	fi
	if ! live_port="$(selected_flash_serial_port "$port")"; then
		echo "The verified ESP32 USB identity disappeared before the flash session could be finished." >&2
		return 1
	fi
	port="$live_port"
	DEVICE_PORT="$port"
	if [[ ! -e "$port" ]]; then
		echo "The verified ESP32 port disappeared before the flash session could be finished: $port" >&2
		return 1
	fi
	if esp32_port_is_rom_usb_jtag "$port"; then
		native_usb=1
	fi
	if [[ "${ESP32_SESSION_IS_S3:-0}" -eq 1 ]] || (( native_usb )); then
		if ! port="$(esp32_verified_destructive_port "$port" "ESP32 session finish")"; then
			return 1
		fi
		DEVICE_PORT="$port"
	fi

	if (( native_usb )); then
		esp32_require_native_s3_watchdog_reset || return 1
		# USB may disconnect after reset took effect but before esptool reports
		# success. End automatic ROM cleanup authority before attempting reset;
		# on failure, require a fresh identity/ROM handoff rather than blind SLIP.
		# Keep ROM_READY only for this command's already-qualified serial open.
		BOOTLOADER_PROBE_ACTIVE=0
		BOOTLOADER_PROBE_PORT=""
	fi
	if [[ "${ESP32_SESSION_IS_S3:-0}" -eq 1 ]] && (( native_usb )); then
		# USB/JTAG RTS reset does not re-sample the download boot straps. A
		# watchdog does, but USB-reset also sets FORCE_DOWNLOAD_BOOT. Clear only
		# bit 0 of S3 RTC_CNTL_OPTION1 (preserving other bits), then watchdog reset
		# in the same identity/MAC-qualified ROM command without another USB reset.
		echo "Native ESP32-S3 operation complete; clearing forced download mode and watchdog-resetting."
		# Do not use run_esptool's automatic transport recovery here: a reset
		# can already have started the app even when its final USB reply is lost.
		if ! invoke_esptool_timeout "${ESP32_PROBE_TIMEOUT_SECONDS:-12}s" \
			--port "$port" --before "$NORESET" --after "$WATCHDOGRESET" \
			write-mem 0x6000812c 0x0 0x1; then
			ESP32_NATIVE_ROM_READY=0
			echo "Warning: native ESP32-S3 forced-download clear/watchdog reset failed; application boot is not confirmed." >&2
			return 1
		fi
	elif [[ "${ESP32_SESSION_IS_S3:-0}" -eq 1 ]]; then
		# A UART chip already answering in ROM can retain a no-reset session.
		# Reopening pySerial then asserts DTR/BOOT; hard-reset only pulses RTS.
		# Explicit default-reset releases DTR before the final hard reset, even
		# for an already-ROM session. Preserve its policy for unrelated calls.
		echo "ESP32-S3 operation complete; hard-resetting out of the ROM stub."
		if ! ESP32_OPERATION_BEFORE="$DEFAULTRESET" \
			run_esp32_session_esptool "$port" --after "$HARDRESET" run; then
			ESP32_NATIVE_ROM_READY=0
			echo "Warning: the ESP32-S3 hard reset failed; press RESET once to start the application." >&2
			return 1
		fi
	elif (( native_usb )); then
		echo "ESP32 native USB ROM port is still active; safely hard-resetting into the application."
		if ! invoke_esptool_timeout "${ESP32_PROBE_TIMEOUT_SECONDS:-12}s" \
			--port "$port" --before "$NORESET" --after "$HARDRESET" "$READMAC"; then
			ESP32_NATIVE_ROM_READY=0
			echo "Warning: the ESP32 native USB safe hard reset failed; press RESET once to start the application." >&2
			return 1
		fi
	else
		return 0
	fi

	# Reset has ended the verified ROM session, even if the application keeps
	# the same USB endpoint or its USB identity fails to return. A failed wait
	# must not let the exit trap send ROM/SLIP commands to an unverified app.
	BOOTLOADER_PROBE_ACTIVE=0
	BOOTLOADER_PROBE_PORT=""
	ESP32_NATIVE_ROM_READY=0
	if [[ "$finish_kind" == partition-expansion ]]; then
		# The pinned bridge deliberately disables native USB CDC while editing
		# flash. Its safe reset completed, but a runtime CDC endpoint is neither
		# expected nor proof of migration. The caller waits for automatic ROM
		# return or settled UART status, then verifies the raw restoration proof.
		return 0
	fi

	if (( native_usb )); then
		# The identity-bound reset command above completed successfully.
		# HW USB/JTAG can keep its tty and fixed hardware descriptors when the
		# application starts. Neither an inode change nor a different product
		# string is required, and the descriptors do not prove ROM/runtime state.
		# Passing no old instance permits the same endpoint, while the ordinary
		# USB serial/path matcher still rejects missing or ambiguous identities.
		if ! wait_for_esp32_primary_usb_port_after_reset "$port" \
			"${ESP32_FLASH_SELECTED_BY_ID:-}" \
			"${ESP32_FLASH_EXPECTED_SERIAL:-}" \
			"${ESP32_FLASH_EXPECTED_PATH_STEM:-}"; then
			echo "The flashed ESP32 did not return on its verified USB identity." >&2
			return 1
		fi
		runtime_port="$DEVICE_PORT"
		if [[ -z "$runtime_port" ]]; then
			echo "The flashed ESP32 returned no verified physical USB port after reset." >&2
			return 1
		fi
		echo "Matched ESP32 physical USB port after reset: $runtime_port"
		echo "Application boot is not confirmed by USB descriptors; verify it through the application CLI."
	fi
}

probe_esptool() {
	local output status port="" retry_output
	local -a attempt_args=("$@")
	if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
		refresh_usb_recovered_esptool_args attempt_args || return 1
	fi

	for ((i=0; i<${#attempt_args[@]}; i++)); do
		if [[ "${attempt_args[i]}" == "--port" || "${attempt_args[i]}" == "-p" ]] \
			&& (( i + 1 < ${#attempt_args[@]} )); then
			port="${attempt_args[i+1]}"
			break
		fi
		[[ "${attempt_args[i]}" != --port=* ]] || port="${attempt_args[i]#--port=}"
	done

	if output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
		return 0
	else
		status=$?
	fi

	if [[ -n "$port" ]] && esptool_output_port_busy "$output"; then
		if ! recover_busy_serial_port "$port"; then
			printf '%s\n' "$output" >&2
			return "$status"
		fi
		if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
			refresh_usb_recovered_esptool_args attempt_args || return 1
		fi
		if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
			return 0
		else
			status=$?
		fi
		output="$retry_output"
	fi

	if grep -qi "Permission denied" <<<"$output"; then
		if no_sudo_mode; then
			echo "No-sudo mode cannot change access to ${port:-the serial port}." >&2
			return "$status"
		fi
		echo "Granting access to ${port:-serial port} and retrying esptool..."
		if [[ -n "$port" ]]; then
			sudo chmod a+rw "$port"
		fi
		if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
			return 0
		else
			status=$?
		fi
		print_esptool_recovery_hint "$retry_output"
		return "$status"
	fi

	if [[ "${MESH_DISABLE_1200_RECOVERY:-0}" != "1" && -n "$port" ]] && esptool_output_needs_reset "$output"; then
		if offer_serial_port_recovery "$port"; then
			if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
				return 0
			else
				status=$?
			fi
			if manual_reboot_choice "$port" "bootloader probe"; then
				if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
					refresh_usb_recovered_esptool_args attempt_args || return 1
				fi
				if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
					return 0
				else
					status=$?
				fi
			fi
			print_esptool_recovery_hint "$retry_output"
			return "$status"
		fi
	fi

	print_esptool_recovery_hint "$output"
	return "$status"
}

probe_esptool_mac() {
	local output status port="" retry_output
	local -a attempt_args=("$@")
	if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
		refresh_usb_recovered_esptool_args attempt_args || return 1
	fi

	for ((i=0; i<${#attempt_args[@]}; i++)); do
		if [[ "${attempt_args[i]}" == "--port" || "${attempt_args[i]}" == "-p" ]] \
			&& (( i + 1 < ${#attempt_args[@]} )); then
			port="${attempt_args[i+1]}"
			break
		fi
		[[ "${attempt_args[i]}" != --port=* ]] || port="${attempt_args[i]#--port=}"
	done

	if output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
		esp32_record_and_verify_probe_output "$output"
		return $?
	else
		status=$?
	fi

	if [[ -n "$port" ]] && esptool_output_port_busy "$output"; then
		if ! recover_busy_serial_port "$port"; then
			printf '%s\n' "$output" >&2
			return "$status"
		fi
		if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
			refresh_usb_recovered_esptool_args attempt_args || return 1
		fi
		if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
			esp32_record_and_verify_probe_output "$retry_output"
			return $?
		else
			status=$?
		fi
		output="$retry_output"
	fi

	if grep -qi "Permission denied" <<<"$output"; then
		if no_sudo_mode; then
			echo "No-sudo mode cannot change access to ${port:-the serial port}." >&2
			return "$status"
		fi
		echo "Granting access to ${port:-serial port} and retrying esptool..."
		if [[ -n "$port" ]]; then
			sudo chmod a+rw "$port"
		fi
		if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
			esp32_record_and_verify_probe_output "$retry_output"
			return $?
		else
			status=$?
		fi
		print_esptool_recovery_hint "$retry_output"
		return "$status"
	fi

	if [[ "${MESH_DISABLE_1200_RECOVERY:-0}" != "1" && -n "$port" ]] && esptool_output_needs_reset "$output"; then
		if offer_serial_port_recovery "$port"; then
			if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
				esp32_record_and_verify_probe_output "$retry_output"
				return $?
			else
				status=$?
			fi
			if manual_reboot_choice "$port" "ESP32 MAC probe"; then
				if [[ -n "${USB_RESET_RECOVERED_PORT:-}" ]]; then
					refresh_usb_recovered_esptool_args attempt_args || return 1
				fi
				if retry_output=$(invoke_esptool "${attempt_args[@]}" 2>&1); then
					esp32_record_and_verify_probe_output "$retry_output"
					return $?
				else
					status=$?
				fi
			fi
			print_esptool_recovery_hint "$retry_output"
			return "$status"
		fi
	fi

	print_esptool_recovery_hint "$output"
	return "$status"
}

parse_esp32_app_partitions() {
	local partition_file="$1"

	python3 - "$partition_file" <<'PY'
import struct
import sys

path = sys.argv[1]
data = open(path, "rb").read()
seen = set()

for i in range(0, min(len(data), 0x1000), 32):
    entry = data[i:i + 32]
    if len(entry) < 32:
        break

    magic = entry[0:2]
    if magic == b"\xff\xff":
        break
    if magic != b"\xaa\x50":
        continue

    part_type = entry[2]
    subtype = entry[3]
    if part_type != 0x00:
        continue

    offset, size = struct.unpack_from("<II", entry, 4)
    if offset and offset not in seen:
        seen.add(offset)
        print(f"0x{offset:x}\t0x{size:x}\t0x{subtype:x}")
PY
}

describe_esp32_partition_table() {
	local partition_file="$1"
	python3 - "$partition_file" <<'PY'
import struct
import sys

data = open(sys.argv[1], "rb").read()
if len(data) != 0x1000:
    raise SystemExit("ERROR: incomplete ESP32 partition table")
print("ESP32 flash partition table (read-only at 0x8000):", file=sys.stderr)
count = 0
for i in range(0, len(data), 32):
    entry = data[i:i + 32]
    if entry[:2] == b"\xff\xff":
        break
    if entry[:2] != b"\xaa\x50":
        continue
    kind, subtype = entry[2:4]
    offset, size = struct.unpack_from("<II", entry, 4)
    if not offset or not size:
        continue
    label = entry[12:28].split(b"\0", 1)[0].decode("ascii", "replace")
    print(f"  {label or '(unnamed)'}: type=0x{kind:02x} subtype=0x{subtype:02x} "
          f"offset=0x{offset:x} size=0x{size:x} ({size // 1024} KiB)",
          file=sys.stderr)
    count += 1
if not count:
    raise SystemExit("ERROR: no ESP32 partition entries found")
PY
}

parse_esp32_storage_layout_min_app_size() {
	local layout="${1:-}" partition_text entry label size_kib size_bytes min_bytes=0
	local -a entries=()

	[[ "$layout" =~ (^|[[:space:]])int:esp32=[0-9]+K([[:space:]]|$) ]] || return 1
	[[ "$layout" == *';'* ]] || return 1
	partition_text="${layout#*;}"
	IFS=',' read -r -a entries <<< "$partition_text"
	for entry in "${entries[@]}"; do
		entry="$(printf '%s' "$entry" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
		if [[ "$entry" =~ ^([[:alnum:]_.-]+)\*?@0x[0-9a-fA-F]+\+([0-9]+)K$ ]]; then
			label="${BASH_REMATCH[1],,}"
			size_kib="${BASH_REMATCH[2]}"
			case "$label" in
				app*|ota_[0-9]*|ota-[0-9]*|factory|test) ;;
				*) continue ;;
			esac
			size_bytes=$((size_kib * 1024))
			if (( size_bytes > 0 && (min_bytes == 0 || size_bytes < min_bytes) )); then
				min_bytes=$size_bytes
			fi
		fi
	done

	(( min_bytes > 0 )) || return 1
	printf '%s\n' "$min_bytes"
}

esp32_selected_app_payload_size() {
	local firmware_file="$1"
	local layout="$2"

	[[ -f "$firmware_file" ]] || return 1
	if [[ "$layout" == "app-only" ]]; then
		stat -c '%s' "$firmware_file"
		return
	fi
	[[ "$layout" == "merged" ]] || return 1

	python3 - "$firmware_file" <<'PY'
import struct
import sys

data = open(sys.argv[1], "rb").read()
table_offset = 0x8000
table = data[table_offset:table_offset + 0x1000]
if len(table) != 0x1000:
    raise SystemExit(1)

apps = []
for index in range(0, len(table), 32):
    entry = table[index:index + 32]
    if len(entry) < 32 or entry[0:2] == b"\xff\xff":
        break
    if entry[0:2] != b"\xaa\x50" or entry[2] != 0x00:
        continue
    subtype = entry[3]
    offset, size = struct.unpack_from("<II", entry, 4)
    if offset and size:
        apps.append((subtype, offset, size))

if not apps:
    raise SystemExit(1)
primary = next((part for part in apps if part[0] == 0x10), None)
if primary is None:
    primary = next((part for part in apps if part[0] == 0x00), apps[0])
_, offset, size = primary
if len(data) <= offset or len(data) > offset + size:
    raise SystemExit(1)
print(len(data) - offset)
PY
}

esp32_runtime_storage_preflight() {
	local requested_port="$1"
	local firmware_file="$2"
	local layout="$3"
	local selection="$4"
	local runtime_port="" storage_layout="" partition_size="" payload_size=""
	local partition_kib=0 payload_kib=0 alternate=""

	ESP32_PREFLIGHT_ALTERNATE=""
	ESP32_PREFLIGHT_ALTERNATE_TYPE=""
	ESP32_PREFLIGHT_ALTERNATE_AVAILABLE=0
	[[ "$layout" == "app-only" || "$layout" == "merged" ]] || return 0

	runtime_port="$(selected_flash_serial_port "$requested_port" 2>/dev/null || true)"
	[[ -n "$runtime_port" ]] || return 0
	storage_layout="$(read_esp32_storage_layout "$runtime_port" 2>/dev/null || true)"
	[[ -n "$storage_layout" ]] || return 0
	echo "ESP32 running partition layout (read-only): $storage_layout"
	partition_size="$(parse_esp32_storage_layout_min_app_size "$storage_layout" 2>/dev/null || true)"
	payload_size="$(esp32_selected_app_payload_size "$firmware_file" "$layout" 2>/dev/null || true)"
	[[ "$partition_size" =~ ^[0-9]+$ && "$payload_size" =~ ^[0-9]+$ ]] || return 0
	partition_kib=$((partition_size / 1024))
	payload_kib=$(( (payload_size + 1023) / 1024 ))

	echo "ESP32 runtime storage preflight: selected app payload ${payload_size} bytes (${payload_kib} KiB); smallest reported app partition ${partition_size} bytes (${partition_kib} KiB)."
	if [[ "$layout" == "app-only" ]]; then
		if (( payload_size <= partition_size )); then
			echo "The app-only image fits the currently reported ESP32 app partition."
			return 0
		fi
		echo "Warning: the app-only image is too large for the currently reported ESP32 app partition." >&2
		echo "A confirmed app-only update will check for a verified intermediate partition-expansion firmware before writing the selected app." >&2
		echo "A merged install is an optional erase-and-replace alternative, not the automatic update path." >&2
		alternate="$(esp_merged_sibling_selection "$selection" 2>/dev/null || true)"
		if [[ -n "$alternate" ]]; then
			ESP32_PREFLIGHT_ALTERNATE="$alternate"
			ESP32_PREFLIGHT_ALTERNATE_TYPE="flash-wipe"
			if firmware_selection_exists "$alternate"; then
				ESP32_PREFLIGHT_ALTERNATE_AVAILABLE=1
				echo "Verified merged alternative: $alternate" >&2
			else
				echo "Likely merged filename (availability not verified): $alternate" >&2
			fi
		fi
		return 0
	fi

	if (( payload_size <= partition_size )); then
		echo "Merged firmware is not required for capacity: its app payload fits the currently reported ESP32 app partition."
		echo "Using the merged image will still erase the device and replace its partition layout." >&2
		alternate="$(esp_app_sibling_selection "$selection" 2>/dev/null || true)"
		if [[ -n "$alternate" ]]; then
			ESP32_PREFLIGHT_ALTERNATE="$alternate"
			ESP32_PREFLIGHT_ALTERNATE_TYPE="flash-update"
			if firmware_selection_exists "$alternate"; then
				ESP32_PREFLIGHT_ALTERNATE_AVAILABLE=1
				echo "Verified app-only alternative: $alternate"
			else
				echo "Likely app-only filename (availability not verified): $alternate"
			fi
		fi
	else
		echo "The merged image's app payload is too large for the current app partition. An app-only update can check for a supported intermediate partition expansion; this merged install instead erases settings and replaces the layout." >&2
	fi
}

parse_esp32_ota_data_partition() {
	local partition_file="$1"

	python3 - "$partition_file" <<'PY'
import struct
import sys

data = open(sys.argv[1], "rb").read()
for i in range(0, min(len(data), 0x1000), 32):
    entry = data[i:i + 32]
    if len(entry) < 32 or entry[0:2] == b"\xff\xff":
        break
    if entry[0:2] != b"\xaa\x50":
        continue
    part_type, subtype = entry[2], entry[3]
    offset, size = struct.unpack_from("<II", entry, 4)
    if part_type == 0x01 and subtype == 0x00 and offset and size >= 0x2000:
        print(f"0x{offset:x}\t0x2000")
        raise SystemExit(0)

print("ERROR: ESP32 partition table has OTA app slots but no usable otadata partition.", file=sys.stderr)
raise SystemExit(1)
PY
}

parse_esp32_active_ota_offset() {
	local partition_file="$1"
	local otadata_file="$2"

	python3 - "$partition_file" "$otadata_file" <<'PY'
import struct
import sys
import zlib

partition_path, otadata_path = sys.argv[1:3]
table = open(partition_path, "rb").read()
otadata = open(otadata_path, "rb").read()

ota_slots = []
for i in range(0, min(len(table), 0x1000), 32):
    entry = table[i:i + 32]
    if len(entry) < 32 or entry[0:2] == b"\xff\xff":
        break
    if entry[0:2] != b"\xaa\x50" or entry[2] != 0x00:
        continue
    subtype = entry[3]
    offset, _ = struct.unpack_from("<II", entry, 4)
    if 0x10 <= subtype <= 0x1f and offset:
        ota_slots.append((subtype, offset))

ota_slots.sort()
if not ota_slots:
    print("ERROR: no OTA app slots were available while parsing otadata.", file=sys.stderr)
    raise SystemExit(1)
if len(otadata) != 0x2000:
    print("ERROR: otadata read did not return two complete flash sectors.", file=sys.stderr)
    raise SystemExit(1)

valid = []
for sector in (0, 0x1000):
    entry = otadata[sector:sector + 32]
    seq, = struct.unpack_from("<I", entry, 0)
    state, stored_crc = struct.unpack_from("<II", entry, 24)
    expected_crc = zlib.crc32(struct.pack("<I", seq), 0xffffffff) & 0xffffffff
    if seq not in (0, 0xffffffff) and stored_crc == expected_crc \
            and state not in (0x3, 0x4):
        valid.append(seq)

if not valid:
    # ESP-IDF's documented initial-otadata behavior selects ota_0 when there is
    # no factory partition. The sorted first OTA subtype is that same slot.
    active_index = 0
else:
    newest = valid[0]
    for candidate in valid[1:]:
        delta = (candidate - newest) & 0xffffffff
        if 0 < delta < 0x80000000:
            newest = candidate
    active_index = (newest - 1) % len(ota_slots)

print(f"0x{ota_slots[active_index][1]:x}")
PY
}

read_esp32_active_ota_offset() {
	local port="$1"
	local partition_file otadata_file ota_layout="" ota_offset ota_size
	local partition_size="" otadata_size="" active_offset=""

	partition_file="$(mktemp)" || return 1
	otadata_file="$(mktemp)" || {
		rm -f -- "$partition_file"
		return 1
	}
	if ! run_esp32_session_esptool "$port" --after "$NORESET" \
		--baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
		0x8000 0x1000 "$partition_file" >/dev/null; then
		echo "ERROR: could not read the ESP32 partition table while identifying the active OTA slot." >&2
		rm -f -- "$partition_file" "$otadata_file"
		return 1
	fi
	partition_size="$(stat -c '%s' "$partition_file" 2>/dev/null || true)"
	if [[ "$partition_size" != "4096" ]] \
		|| ! ota_layout="$(parse_esp32_ota_data_partition "$partition_file")"; then
		echo "ERROR: could not identify a complete ESP32 otadata partition; refusing a non-transactional update." >&2
		rm -f -- "$partition_file" "$otadata_file"
		return 1
	fi
	read -r ota_offset ota_size <<< "$ota_layout"
	if ! run_esp32_session_esptool "$port" --after "$NORESET" \
		--baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
		"$ota_offset" "$ota_size" "$otadata_file" >/dev/null; then
		echo "ERROR: could not read ESP32 otadata; refusing to risk the active app slot first." >&2
		rm -f -- "$partition_file" "$otadata_file"
		return 1
	fi
	otadata_size="$(stat -c '%s' "$otadata_file" 2>/dev/null || true)"
	if [[ "$otadata_size" != "8192" ]]; then
		echo "ERROR: ESP32 otadata read returned ${otadata_size:-0} of 8192 bytes." >&2
		rm -f -- "$partition_file" "$otadata_file"
		return 1
	fi
	if ! active_offset="$(parse_esp32_active_ota_offset \
		"$partition_file" "$otadata_file")"; then
		rm -f -- "$partition_file" "$otadata_file"
		return 1
	fi
	rm -f -- "$partition_file" "$otadata_file"
	printf '%s\n' "$active_offset"
}

esp32_prepare_merged_ota_mirror() {
	local merged_file="$1"
	local output_file="$2"

	# PlatformIO merged images normally end with the app embedded in ota_0. The
	# partition table is the authority for both that source range and every
	# destination slot. Refuse images with later merged data instead of guessing
	# an app boundary and accidentally copying SPIFFS or another partition.
	python3 - "$merged_file" "$output_file" <<'PY'
import struct
import sys

merged_path, output_path = sys.argv[1:3]
data = open(merged_path, "rb").read()
table_offset = 0x8000
table_size = 0x1000

if len(data) < table_offset + table_size:
    print("ERROR: merged ESP32 image does not contain a complete partition table.", file=sys.stderr)
    raise SystemExit(1)

ota = []
seen = set()
table = data[table_offset:table_offset + table_size]
for i in range(0, len(table), 32):
    entry = table[i:i + 32]
    if len(entry) < 32 or entry[0:2] == b"\xff\xff":
        break
    if entry[0:2] != b"\xaa\x50" or entry[2] != 0x00:
        continue
    subtype = entry[3]
    offset, size = struct.unpack_from("<II", entry, 4)
    if 0x10 <= subtype <= 0x1F and offset and offset not in seen:
        seen.add(offset)
        ota.append((subtype, offset, size))

if len(ota) < 2:
    raise SystemExit(0)

ota.sort()
primary = next((part for part in ota if part[0] == 0x10), ota[0])
_, primary_offset, primary_size = primary
if len(data) <= primary_offset:
    print("ERROR: merged ESP32 image does not contain its primary OTA app.", file=sys.stderr)
    raise SystemExit(1)
if len(data) > primary_offset + primary_size:
    print("ERROR: merged ESP32 image contains data after its primary OTA partition; cannot safely mirror it.", file=sys.stderr)
    raise SystemExit(1)

app = data[primary_offset:]
if len(app) < 4 or app[0] != 0xE9 or not (1 <= app[1] <= 16) or app[2] > 3:
    print("ERROR: merged ESP32 primary OTA payload is not a valid app image.", file=sys.stderr)
    raise SystemExit(1)

for _, offset, size in ota:
    if len(app) > size:
        print(
            f"ERROR: extracted ESP32 app is {len(app)} bytes, but OTA slot "
            f"at 0x{offset:x} is only {size} bytes (0x{size:x}).",
            file=sys.stderr,
        )
        raise SystemExit(1)

with open(output_path, "wb") as output:
    output.write(app)

for _, offset, _ in ota:
    if offset != primary_offset:
        print(f"0x{offset:x}")
PY
}

read_esp32_app_partitions() {
	local port="$1"
	local partition_file partition_size=""

	partition_file="$(mktemp)"
	if run_esp32_session_esptool "$port" --after "$NORESET" \
		--baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
		0x8000 0x1000 "$partition_file" >/dev/null; then
		partition_size="$(stat -c '%s' "$partition_file" 2>/dev/null || true)"
		if [[ "$partition_size" != "4096" ]]; then
			echo "ERROR: ESP32 partition-table read returned ${partition_size:-0} of 4096 bytes; refusing an unchecked app update." >&2
			rm -f "$partition_file"
			return 1
		fi
		if ! describe_esp32_partition_table "$partition_file"; then
			rm -f "$partition_file"
			return 1
		fi
		if ! parse_esp32_app_partitions "$partition_file"; then
			echo "ERROR: could not parse the ESP32 partition table." >&2
			rm -f "$partition_file"
			return 1
		fi
	else
		echo "ERROR: could not read the ESP32 partition table; refusing an unchecked app update." >&2
		rm -f "$partition_file"
		return 1
	fi
	rm -f "$partition_file"
}

esp32_firmware_fits_app_partition() {
	local firmware_size="$1"
	local offset="$2"
	local partition_size_hex="$3"
	local partition_size

	partition_size=$((partition_size_hex))
	if (( firmware_size <= partition_size )); then
		return 0
	fi

	echo "ERROR: firmware is ${firmware_size} bytes, but the ESP32 app partition at ${offset} is only ${partition_size} bytes (${partition_size_hex})." >&2
	echo "The app-only image cannot be flashed safely with the device's current partition table." >&2
	echo "A verified intermediate partition-expansion firmware may support this board and layout. Otherwise use a smaller app-only image or an explicitly confirmed matching -merged.bin new install (which erases settings)." >&2
	return 1
}

remove_esp32_expansion_scratch() {
	local scratch="${ESP32_PARTITION_EXPANSION_SCRATCH:-}"
	[[ -n "$scratch" && -d "$scratch" ]] || return 0
	# Only remove this transaction's known temporary reads. In particular, keep
	# its cached package and pending record for an interrupted migration retry.
	rm -f -- "$scratch/old-table.bin" "$scratch/new-table.bin" \
		"$scratch/nvs.bin" "$scratch/otadata.bin" "$scratch/flash-id.txt"
	rmdir -- "$scratch" 2>/dev/null || true
	ESP32_PARTITION_EXPANSION_SCRATCH=""
}

esp32_partition_expansion_plan_fields() {
	python3 -c '
import json, os, re, sys
p = json.loads(sys.argv[1])
if p.get("ok") is not True or not isinstance(p.get("needed"), bool):
    raise SystemExit("Invalid partition-expansion plan")
firmware_hash = p.get("firmware_sha256", "")
if not isinstance(firmware_hash, str) or not re.fullmatch("[0-9a-f]{64}", firmware_hash):
    raise SystemExit("Partition-expansion plan has no verified final firmware hash")
if not p["needed"]:
    print("false\t" + firmware_hash)
    raise SystemExit(0)
chip = p.get("chip")
if isinstance(chip, bool) or not isinstance(chip, int) or chip not in (0, 5, 9) or p.get("usb_safe") is not True \
        or p.get("automatic_rom_return") is not (chip != 0) \
        or p.get("uart_completion_status") is not (chip == 0):
    raise SystemExit("Partition-expansion plan does not describe a reviewed USB-safe bridge")
keys = ("bridge_file", "target_table_file", "plan_file")
paths = [p.get(k) for k in keys]
if any(not isinstance(v, str) or not os.path.isabs(v) or not os.path.isfile(v)
       or "\t" in v or "\n" in v or "\r" in v for v in paths):
    raise SystemExit("Partition-expansion plan contains invalid files")
nums = [p.get(k) for k in ("nvs_offset", "nvs_size", "ota_offset", "ota_size")]
if any(isinstance(v, bool) or not isinstance(v, int) or v <= 0 for v in nums):
    raise SystemExit("Partition-expansion plan contains invalid read geometry")
if nums[0:2] != [0x9000, 0x5000] or nums[2:4] != [0xe000, 0x2000]:
    raise SystemExit("Partition-expansion plan changed the stable proof geometry")
print("\t".join(["true", firmware_hash] + paths + [str(v) for v in nums]
                + ["1" if p.get("resume") is True else "0", str(chip)]))
' "$1"
}

parse_esp32_expansion_nvs_partition() {
	python3 - "$1" <<'PY'
import struct, sys
d = open(sys.argv[1], "rb").read()
parts = []
found = 0
for i in range(0, min(len(d), 0x1000), 32):
    e = d[i:i+32]
    if len(e) != 32 or e[:2] == b"\xff\xff":
        break
    if e[:2] == b"\xaa\x50" and e[2:4] == b"\x01\x02":
        found += 1
        if e[12:28].split(b"\x00", 1)[0] == b"nvs":
            parts.append(struct.unpack_from("<II", e, 4))
if not found:
    raise SystemExit(0)
if found != 1 or len(parts) != 1:
    raise SystemExit("Cannot identify one unambiguous ESP32 NVS partition; refusing an unchecked app update")
offset, size = parts[0]
if not offset or offset % 0x1000 or not 0x1000 <= size <= 0x100000 or size % 0x1000:
    raise SystemExit("Invalid ESP32 NVS read geometry; refusing an unchecked app update")
print(f"0x{offset:x}\t0x{size:x}")
PY
}

esp32_read_partition_expansion_region() {
	local requested_port=$1 offset=$2 length=$3 output_file=$4
	local verified_port="" actual_size=""
	verified_port="$(esp32_verified_destructive_port "$requested_port" \
		"partition-expansion proof read")" || return 1
	if ! run_esp32_session_esptool "$verified_port" --after "$NORESET" \
		--baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
		"$offset" "$length" "$output_file" >/dev/null; then
		echo "Could not read the partition-expansion proof at $offset; the final firmware was not written." >&2
		return 1
	fi
	actual_size="$(stat -c '%s' "$output_file" 2>/dev/null || true)"
	if [[ "$actual_size" != "$((length))" ]]; then
		echo "Partition-expansion read at $offset returned ${actual_size:-0} of $((length)) bytes; refusing the final firmware." >&2
		return 1
	fi
}

esp32_require_planned_firmware_hash() {
	local firmware_file=$1 expected="${ESP32_PLANNED_FIRMWARE_SHA256:-}" actual=""
	if [[ ! "$expected" =~ ^[0-9a-f]{64}$ || ! -f "$firmware_file" ]]; then
		echo "No verified final firmware hash is bound; refusing the app write." >&2
		return 1
	fi
	actual="$(sha256sum -- "$firmware_file")" || return 1
	actual="${actual%% *}"
	if [[ "$actual" != "$expected" ]]; then
		echo "The selected final firmware changed after partition planning; refusing the app write." >&2
		return 1
	fi
}

resolve_meshcore_partition_uart_python() {
	local candidate="${FIRMWARE_ROOT}/tools/meshcore-backup-venv/bin/python"
	local version_check='import sys,serial; raise SystemExit(0 if sys.version_info >= (3,10) else 1)'
	# Reuse an already provisioned serial-capable interpreter. Do not create or
	# repair a backup venv, or try system pip after installing the bridge.
	if [[ -x "$candidate" ]] && "$candidate" -c "$version_check" >/dev/null 2>&1; then
		printf '%s\n' "$candidate"
		return 0
	fi
	if python3 -c "$version_check" >/dev/null 2>&1; then
		command -v python3
		return 0
	fi
	# esptool was already successfully provisioned for the current ROM session;
	# its existing pipx environment includes pyserial. Resolve that executable
	# now, before begin/first helper write, and keep using it through UART wait.
	candidate="$(pipx run --spec esptool python -c \
		'import sys,serial; assert sys.version_info >= (3,10); print(sys.executable)' 2>/dev/null)" || return 1
	if [[ "$candidate" != /* || "$candidate" == *$'\n'* || ! -x "$candidate" ]] \
		|| ! "$candidate" -c "$version_check" >/dev/null 2>&1; then
		echo "No existing Python 3.10+ environment with pyserial is available for safe UART completion; no bridge will be written." >&2
		return 1
	fi
	printf '%s\n' "$candidate"
}

esp32_wait_partition_expansion_rom() {
	local requested_port=$1 original_by_id=$2 original_serial=$3 original_path=$4
	local original_mac=$5 chip=$6 candidate="" confirmed=""
	local deadline=$((SECONDS + 180))
	ESP32_EXPANSION_ROM_PORT=""
	echo "Waiting up to 180 seconds for this USB-safe bridge to finish and return the same board to ROM. Keep power connected; no BOOT button or reset is needed."
	while (( SECONDS < deadline )); do
		candidate="$(find_reenumerated_nrf52_port "$requested_port" "$original_by_id" \
			"$original_serial" "$original_path" "" 2>/dev/null || true)"
		# The bridge itself enters ROM after it has settled. Never send a USB
		# reset/DTR handoff to an application still changing flash or settings.
		if [[ -n "$candidate" ]] && raw_esptool_mac_probe --port "$candidate" \
			--before "$NORESET" --after "$NORESET" --baud 115200 "$READMAC"; then
			if [[ "$ESP32_FLASH_EXPECTED_MAC" != "$original_mac" ]]; then
				ESP32_FLASH_EXPECTED_MAC="$original_mac"
				echo "The ESP32 chip MAC changed after partition expansion; refusing the final firmware." >&2
				return 1
			fi
			confirmed="$(find_reenumerated_nrf52_port "$candidate" "$original_by_id" \
				"$original_serial" "$original_path" "" 2>/dev/null || true)"
			if [[ "$confirmed" != "$candidate" ]]; then
				echo "The same physical ESP32 USB identity changed during its ROM probe; refusing the final firmware." >&2
				return 1
			fi
			save_selected_serial_port "$candidate" || return 1
			DEVICE_PORT="$candidate"
			ESP32_OPERATION_BEFORE="$NORESET"
			ESP32_NATIVE_ROM_READY=1
			ESP32_SESSION_IS_S3=0
			if [[ "$chip" == 9 ]]; then ESP32_SESSION_IS_S3=1; fi
			BOOTLOADER_PROBE_ACTIVE=1
			BOOTLOADER_PROBE_PORT="$candidate"
			ESP32_EXPANSION_ROM_PORT="$candidate"
			return 0
		fi
		sleep 1
	done
	echo "The same ESP32 USB identity did not confirm ROM mode in time. No reset or final write was attempted; keep power connected and retry." >&2
	return 1
}

esp32_prepare_partition_expansion_if_needed() {
	local requested_port=$1 firmware_file=$2 device=$3
	local original_mac="${ESP32_FLASH_EXPECTED_MAC:-}"
	local original_by_id="${ESP32_FLASH_SELECTED_BY_ID:-}"
	local original_serial="${ESP32_FLASH_EXPECTED_SERIAL:-}"
	local original_path="${ESP32_FLASH_EXPECTED_PATH_STEM:-}"
	local helper="" scratch="" cache_dir="" firmware_sha="" chip="" uart_python=""
	local plan_output="" fields="" needed="" bridge_file="" target_table="" plan_file=""
	local nvs_offset="" nvs_size="" ota_offset="" ota_size="" choice=""
	local bridge_offsets_output="" write_after="" slot_after="" verified_port="" live_port=""
	local completion_output="" begin_output="" uart_output="" source_ota_layout="" source_nvs_layout="" resumed=0 i
	local -a bridge_offsets=()
	local -a source_ota_args=()
	local -a source_nvs_args=() package_args=() usb_set_args=()

	# This guard also protects direct callers and hermetic echo-only tests.
	if [[ "${EXECUTION_MODE:-run}" == echo ]]; then
		echo "Echo-only selected; partition expansion will not run."
		return 0
	fi
	ESP32_PLANNED_FIRMWARE_SHA256=""
	if [[ ! "$original_mac" =~ ^[0-9a-f]{12}$ ]]; then
		echo "No original ESP32 chip MAC is bound; refusing partition expansion." >&2
		return 1
	fi
	[[ -f "$firmware_file" ]] || return 1
	helper="$(resolve_meshcore_partition_expansion_tool)" || return 1
	if [[ -n "${MESHFIRMWARE_PARTITION_PACKAGE:-}" ]]; then
		package_args=(--package "$MESHFIRMWARE_PARTITION_PACKAGE")
	fi
	if [[ -n "${MESHFIRMWARE_USB_MIGRATION_SET:-}" ]]; then
		usb_set_args=(--usb-set "$MESHFIRMWARE_USB_MIGRATION_SET")
	elif [[ -f "${PWD_SCRIPT:-}/tools/meshcore-usb-partition-bridges.zip" ]]; then
		usb_set_args=(--usb-set "$PWD_SCRIPT/tools/meshcore-usb-partition-bridges.zip")
	fi
	remove_esp32_expansion_scratch
	scratch="$(mktemp -d)" || return 1
	ESP32_PARTITION_EXPANSION_SCRATCH="$scratch"
	cache_dir="${FIRMWARE_ROOT}/partition-expansion/${original_mac}"
	mkdir -p "$cache_dir" || return 1
	# Plan every confirmed app-only update. The helper's persisted started/
	# completed records prevent an already-expanded app-fit result (or a newly
	# selected final image) from bypassing an interrupted settings restoration.
	esp32_read_partition_expansion_region "$requested_port" 0x8000 0x1000 \
		"$scratch/old-table.bin" || return 1
	# Device-side markers also guard cross-host retries where this host has no
	# local pending plan. App fit/table match alone must not hide a migration
	# whose identity or saved configuration is still waiting for restoration.
	source_nvs_layout="$(parse_esp32_expansion_nvs_partition "$scratch/old-table.bin")" || return 1
	if [[ -n "$source_nvs_layout" ]]; then
		read -r nvs_offset nvs_size <<< "$source_nvs_layout"
		esp32_read_partition_expansion_region "$requested_port" "$nvs_offset" "$nvs_size" \
			"$scratch/nvs.bin" || return 1
		source_nvs_args=(--nvs "$scratch/nvs.bin")
	fi
	if python3 -c '
import sys
d = open(sys.argv[1], "rb").read()
found = any(d[i:i+2] == b"\xaa\x50" and d[i+2] == 0 and 0x10 <= d[i+3] <= 0x1f
            for i in range(0, len(d)-31, 32))
raise SystemExit(0 if found else 1)
' "$scratch/old-table.bin"; then
		source_ota_layout="$(parse_esp32_ota_data_partition "$scratch/old-table.bin")" || return 1
		read -r ota_offset ota_size <<< "$source_ota_layout"
		esp32_read_partition_expansion_region "$requested_port" "$ota_offset" "$ota_size" \
			"$scratch/otadata.bin" || return 1
		source_ota_args=(--otadata "$scratch/otadata.bin")
	fi
	verified_port="$(esp32_verified_destructive_port "$requested_port" \
		"partition-expansion capacity check")" || return 1
	if ! run_esp32_session_esptool "$verified_port" --after "$NORESET" \
		--baud "${ESP32_SAFE_BAUD:-115200}" "${FLASHID:-flash-id}" \
		>"$scratch/flash-id.txt"; then
		echo "Could not verify the ESP32 flash capacity; the final firmware was not written." >&2
		return 1
	fi
	if ! plan_output="$(python3 "$helper" plan --firmware "$firmware_file" \
		--partition-table "$scratch/old-table.bin" "${source_nvs_args[@]}" "${source_ota_args[@]}" \
		--flash-id-output "$scratch/flash-id.txt" --output-dir "$cache_dir" \
		--device-mac "$original_mac" "${package_args[@]}" "${usb_set_args[@]}")"; then
		echo "No verified partition-expansion plan is available; the final firmware was not written." >&2
		return 1
	fi
	fields="$(esp32_partition_expansion_plan_fields "$plan_output")" || return 1
	IFS=$'\t' read -r needed firmware_sha bridge_file target_table plan_file \
		nvs_offset nvs_size ota_offset ota_size resumed chip <<< "$fields"
	ESP32_PLANNED_FIRMWARE_SHA256="$firmware_sha"
	esp32_require_planned_firmware_hash "$firmware_file" || return 1
	if [[ "$needed" == false ]]; then
		remove_esp32_expansion_scratch
		return 0
	fi

	if (( ! resumed )); then
		echo "The selected app needs larger partitions; a verified intermediate partition-expansion firmware is available."
		echo "This changes the partition table without a chip erase. The helper stages and verifies identity and supported configuration; unsupported stored files may not survive." >&2
		echo "Partition-table replacement is not power-loss atomic: an interruption at that stage may require recovery." >&2
		echo "Keep stable power throughout both helper boots. The selected final firmware is written only after the new layout and saved-state recovery verify." >&2
		if ! read -r -p "Run the intermediate partition expansion, then continue this update? [y/N] " \
			choice < "${MESHFIRMWARE_TTY:-/dev/tty}" \
			|| [[ ! "$choice" =~ ^[Yy]([Ee][Ss])?$ ]]; then
			echo "Partition expansion cancelled; no helper or final app was written." >&2
			return 1
		fi
		if [[ "$chip" == 0 ]] && ! uart_python="$(resolve_meshcore_partition_uart_python)"; then
			echo "USB-UART completion dependencies are unavailable; no helper or final app was written." >&2
			return 1
		fi
		# Select only existing OTA app slots, validate helper fit and retain the
		# established inactive-first/active-last verified write ordering.
		if ! bridge_offsets_output="$(esp32_update_flash_offsets "$requested_port" "$bridge_file")" \
			|| [[ -z "$bridge_offsets_output" ]]; then
			return 1
		fi
		mapfile -t bridge_offsets <<< "$bridge_offsets_output"
		# The shared helper persists started=true before the first write. A plan
		# made for a declined update is never marked as an unfinished migration.
		if ! begin_output="$(python3 "$helper" begin --plan "$plan_file")" \
			|| ! python3 -c 'import json,sys; r=json.loads(sys.argv[1]); raise SystemExit(0 if r.get("ok") is True else 1)' "$begin_output"; then
			echo "Could not persist the partition-expansion recovery record; no helper was written." >&2
			return 1
		fi
		write_after="$(esp32_write_after_mode "$requested_port")" || return 1
		for ((i=0; i<${#bridge_offsets[@]}; i++)); do
			slot_after="$NORESET"
			if (( i + 1 == ${#bridge_offsets[@]} )); then slot_after="$write_after"; fi
			if ! run_esp32_session_esptool "$requested_port" --after "$slot_after" \
				--baud "${ESP32_SAFE_BAUD:-115200}" "$WRITEFLASH" \
				"${bridge_offsets[i]}" "$bridge_file"; then
				echo "The intermediate firmware write failed; the final app was not written. Its pending recovery record was retained." >&2
				return 1
			fi
		done
		finish_esp32_flash_session "$requested_port" partition-expansion || return 1
		BOOTLOADER_PROBE_ACTIVE=0
		BOOTLOADER_PROBE_PORT=""
		ESP32_NATIVE_ROM_READY=0
		if [[ "$chip" == 0 ]]; then
			live_port="$(find_reenumerated_nrf52_port "$requested_port" "$original_by_id" \
				"$original_serial" "$original_path" "" 2>/dev/null || true)"
			if [[ -z "$live_port" ]]; then
				echo "The same physical USB-UART identity did not return; refusing a guessed reset or final firmware." >&2
				return 1
			fi
			echo "Waiting up to 180 seconds for the USB-UART bridge to report settled restoration before software bootloader entry. Keep power connected."
			if ! uart_output="$("$uart_python" "$helper" wait-uart --port "$live_port" \
				--device-mac "$original_mac" --timeout 180)" \
				|| ! python3 -c 'import json,sys; r=json.loads(sys.argv[1]); raise SystemExit(0 if r.get("ok") is True and r.get("settled") is True and r.get("device_mac", "").lower() == sys.argv[2] else 1)' "$uart_output" "$original_mac"; then
				echo "The same USB-UART bridge did not report a verified settled identity; no reset or final firmware was attempted." >&2
				return 1
			fi
			# A settled UART status permits a DTR/RTS ROM handoff, not final app
			# writing. The raw table/NVS/OTA proof below remains mandatory.
			if [[ "$(find_reenumerated_nrf52_port "$live_port" "$original_by_id" \
				"$original_serial" "$original_path" "" 2>/dev/null || true)" != "$live_port" ]]; then
				echo "The same physical USB-UART identity changed after its settled status; refusing reset or final firmware." >&2
				return 1
			fi
			save_selected_serial_port "$live_port" || return 1
			if ! prepare_esp32_flash_session "$live_port" "$device"; then
				ESP32_FLASH_EXPECTED_MAC="$original_mac"
				return 1
			fi
			if [[ "$ESP32_FLASH_EXPECTED_MAC" != "$original_mac" ]]; then
				ESP32_FLASH_EXPECTED_MAC="$original_mac"
				echo "The ESP32 chip MAC changed after partition expansion; refusing the final firmware." >&2
				return 1
			fi
			requested_port="${DEVICE_PORT:-$live_port}"
		else
			esp32_wait_partition_expansion_rom "$requested_port" "$original_by_id" \
				"$original_serial" "$original_path" "$original_mac" "$chip" || return 1
			requested_port="$ESP32_EXPANSION_ROM_PORT"
		fi
	else
		echo "An unfinished partition expansion is recorded for this ESP32; verifying preserved-state recovery before any final app write."
	fi

	esp32_read_partition_expansion_region "$requested_port" 0x8000 0x1000 \
		"$scratch/new-table.bin" || return 1
	esp32_read_partition_expansion_region "$requested_port" "$nvs_offset" "$nvs_size" \
		"$scratch/nvs.bin" || return 1
	esp32_read_partition_expansion_region "$requested_port" "$ota_offset" "$ota_size" \
		"$scratch/otadata.bin" || return 1
	if ! completion_output="$(python3 "$helper" verify --plan "$plan_file" \
		--partition-table "$scratch/new-table.bin" --nvs "$scratch/nvs.bin" \
		--otadata "$scratch/otadata.bin")" \
		|| ! python3 -c 'import json,sys; r=json.loads(sys.argv[1]); raise SystemExit(0 if r.get("ok") is True else 1)' "$completion_output"; then
		echo "Partition expansion or saved-state recovery did not verify; the final firmware was not written. Keep the pending record and let the intermediate firmware finish recovery." >&2
		return 1
	fi
	remove_esp32_expansion_scratch
	esp32_require_planned_firmware_hash "$firmware_file" || return 1
	echo "Partition expansion and preserved-state recovery verified. Continuing with the selected final firmware."
}

esp32_device_image_present_at_offset() {
	local port="$1"
	local offset="$2"
	local probe_file probe_size="" magic segs mode segs_dec mode_dec

	probe_file="$(mktemp)"
	if ! run_esp32_session_esptool "$port" --after "$NORESET" \
		--baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
		"$offset" 4 "$probe_file" >/dev/null; then
		echo "ERROR: could not inspect ESP32 app partition at ${offset}." >&2
		rm -f "$probe_file"
		return 2
	fi
	probe_size="$(stat -c '%s' "$probe_file" 2>/dev/null || true)"
	if [[ "$probe_size" != "4" ]]; then
		echo "ERROR: ESP32 app-partition probe at ${offset} returned ${probe_size:-0} of 4 bytes." >&2
		rm -f "$probe_file"
		return 2
	fi

	magic=$(xxd -p -l 1 -s 0 "$probe_file" 2>/dev/null | tr -d '\n')
	segs=$(xxd -p -l 1 -s 1 "$probe_file" 2>/dev/null | tr -d '\n')
	mode=$(xxd -p -l 1 -s 2 "$probe_file" 2>/dev/null | tr -d '\n')
	rm -f "$probe_file"

	[[ "$magic" == "e9" && -n "$segs" && -n "$mode" ]] || return 1

	segs_dec=$((16#$segs))
	mode_dec=$((16#$mode))
	(( segs_dec >= 1 && segs_dec <= 16 )) || return 1
	(( mode_dec >= 0 && mode_dec <= 3 )) || return 1
}

esp32_update_flash_offsets() {
	local port="$1"
	local firmware_file="$2"
	local firmware_size partition offset size subtype primary_index=0 i probe_status=0
	local subtype_dec=0 has_ota_slots=0 active_ota_offset="" active_selected=0
	local fallback_count=0
	local partition_output=""
	local -a app_partitions=()
	local -a app_offsets=()
	local -a app_sizes=()
	local -a app_subtypes=()
	local -a update_indices=()

	if [[ ! -f "$firmware_file" ]]; then
		echo "ERROR: firmware file not found: ${firmware_file}" >&2
		return 1
	fi
	firmware_size="$(stat -c '%s' "$firmware_file")"

	if ! partition_output="$(read_esp32_app_partitions "$port")"; then
		return 1
	fi
	if [[ -n "$partition_output" ]]; then
		mapfile -t app_partitions <<< "$partition_output"
	fi
	for partition in "${app_partitions[@]}"; do
		read -r offset size subtype <<< "$partition"
		[[ "$offset" =~ ^0x[0-9a-fA-F]+$ \
			&& "$size" =~ ^0x[0-9a-fA-F]+$ \
			&& "$subtype" =~ ^0x[0-9a-fA-F]+$ ]] || continue
		app_offsets+=("$offset")
		app_sizes+=("$size")
		app_subtypes+=("$subtype")
		subtype_dec=$((subtype))
		if (( subtype_dec >= 0x10 && subtype_dec <= 0x1f )); then
			has_ota_slots=1
		fi
	done

	if ((${#app_offsets[@]} == 0)); then
		echo "ERROR: no valid app partitions were parsed; refusing an unchecked app update." >&2
		return 1
	fi

	if (( has_ota_slots )); then
		if ! active_ota_offset="$(read_esp32_active_ota_offset "$port")"; then
			return 1
		fi
		# Prefer ota_0, but malformed/nonstandard tables with only another OTA
		# subtype must still choose an OTA partition rather than an unrelated
		# factory or test application that happened to appear first.
		for ((i=0; i<${#app_offsets[@]}; i++)); do
			subtype_dec=$((app_subtypes[i]))
			if (( subtype_dec >= 0x10 && subtype_dec <= 0x1f )); then
				primary_index=$i
				break
			fi
		done
		for ((i=0; i<${#app_offsets[@]}; i++)); do
			subtype_dec=$((app_subtypes[i]))
			if (( subtype_dec == 0x10 )); then
				primary_index=$i
				break
			fi
		done
	else
		for ((i=0; i<${#app_offsets[@]}; i++)); do
			if [[ "${app_offsets[i]}" == "0x10000" ]]; then
				primary_index=$i
				break
			fi
		done
	fi
	subtype_dec=$((app_subtypes[primary_index]))
	if (( has_ota_slots && subtype_dec != 0x10 )); then
		echo "ESP32 partition table has OTA slots but no ota_0 subtype; using ${app_offsets[primary_index]}." >&2
	elif (( ! has_ota_slots )) && [[ "${app_offsets[primary_index]}" != "0x10000" ]]; then
		echo "ESP32 partition table does not list an app slot at 0x10000; using first app slot at ${app_offsets[primary_index]}." >&2
	fi

	esp32_firmware_fits_app_partition "$firmware_size" "${app_offsets[primary_index]}" "${app_sizes[primary_index]}" || return 1
	update_indices+=("$primary_index")

	for ((i=0; i<${#app_offsets[@]}; i++)); do
		(( i == primary_index )) && continue
		offset="${app_offsets[i]}"
		subtype_dec=$((app_subtypes[i]))
		if (( has_ota_slots )); then
			if (( subtype_dec >= 0x10 && subtype_dec <= 0x1f )); then
				esp32_firmware_fits_app_partition "$firmware_size" "$offset" "${app_sizes[i]}" || return 1
				echo "Adding ESP32 OTA app slot at ${offset}; empty OTA slots are mirrored too." >&2
				update_indices+=("$i")
			fi
			continue
		fi
		if esp32_device_image_present_at_offset "$port" "$offset"; then
			esp32_firmware_fits_app_partition "$firmware_size" "$offset" "${app_sizes[i]}" || return 1
			echo "Detected existing ESP32 app image at ${offset}; adding that app slot to the update." >&2
			update_indices+=("$i")
		else
			probe_status=$?
			if (( probe_status != 1 )); then
				echo "ERROR: secondary ESP32 app-slot inspection failed; refusing a partial update." >&2
				return 1
			fi
			echo "ESP32 app partition at ${offset} contains no app image; skipping that slot." >&2
		fi
	done

	if (( has_ota_slots )); then
		# esptool processes address/file pairs in order. Put every non-active OTA
		# slot first, so interruption either leaves the old active image untouched
		# or leaves a fully verified fallback before the active slot is modified.
		for i in "${update_indices[@]}"; do
			[[ "${app_offsets[i]}" == "$active_ota_offset" ]] && continue
			((fallback_count+=1))
			printf '%s\n' "${app_offsets[i]}"
		done
		for i in "${update_indices[@]}"; do
			if [[ "${app_offsets[i]}" == "$active_ota_offset" ]]; then
				active_selected=1
				printf '%s\n' "${app_offsets[i]}"
			fi
		done
		if (( ! active_selected )); then
			echo "ERROR: active ESP32 OTA slot ${active_ota_offset} was not selected; refusing the update." >&2
			return 1
		fi
		if (( fallback_count )); then
			echo "Active ESP32 OTA slot ${active_ota_offset} will be written last, after ${fallback_count} fallback slot(s) verify." >&2
		else
			echo "WARNING: this ESP32 layout has no second OTA slot; interruption-safe fallback is unavailable." >&2
		fi
	else
		for i in "${update_indices[@]}"; do
			printf '%s\n' "${app_offsets[i]}"
		done
	fi
}

list_usb_block_devs() {
	lsblk -rpo NAME,TYPE,TRAN,MOUNTPOINT | awk '$3=="usb" {print $1}' | sort -u; 
}

usb_block_device_identity_rank() {
	local device=$1
	local expected_serial="${2:-}"
	local expected_path_stem="${3:-}"
	local device_serial device_path_stem

	device_serial="$(normalize_usb_serial_identity \
		"$(udev_device_property "$device" ID_SERIAL_SHORT)")"
	expected_serial="$(normalize_usb_serial_identity "$expected_serial")"
	device_path_stem="$(nrf52_usb_path_stem \
		"$(udev_device_property "$device" ID_PATH)")"

	if [[ -n "$expected_path_stem" && "$device_path_stem" == "$expected_path_stem" ]]; then
		if [[ -n "$expected_serial" && -n "$device_serial" \
			&& "$device_serial" != "$expected_serial" ]]; then
			printf '%s\n' 0
			return 0
		fi
		printf '%s\n' 300
		return 0
	fi
	if [[ -n "$expected_serial" && "$device_serial" == "$expected_serial" ]]; then
		printf '%s\n' 200
	else
		printf '%s\n' 0
	fi
}

usb_block_device_matches_identity() {
	local rank
	rank="$(usb_block_device_identity_rank "$@")"
	[[ "$rank" =~ ^[0-9]+$ ]] && (( rank > 0 ))
}

scan_and_maybe_mount() {
	local expected_serial="${1:-}"
	local expected_path_stem="${2:-}"
	local device_id="" mount_pt="" rank=0 best_rank=0
	local -a USB_DEVS=() matching_devs=()
	mapfile -t USB_DEVS < <(list_usb_block_devs)

    if ((${#USB_DEVS[@]} == 0)); then
        return 1                # nothing found
    fi

	for device_id in "${USB_DEVS[@]}"; do
		if [[ -n "$expected_serial" || -n "$expected_path_stem" ]]; then
			rank="$(usb_block_device_identity_rank "$device_id" \
				"$expected_serial" "$expected_path_stem")"
		else
			rank=1
		fi
		[[ "$rank" =~ ^[0-9]+$ ]] || continue
		(( rank > 0 )) || continue
		if (( rank > best_rank )); then
			best_rank=$rank
			matching_devs=("$device_id")
		elif (( rank == best_rank )); then
			matching_devs+=("$device_id")
		fi
	done

	if ((${#matching_devs[@]} == 0)); then
		return 2
	fi
	if ((${#matching_devs[@]} != 1)); then
		echo "Refusing ambiguous UF2 block-device identity: ${matching_devs[*]}" >&2
		return 3
	fi

	for device_id in "${matching_devs[@]}"; do
		# find existing mountpoint (first column after device name)
		mount_pt=$(lsblk -nrpo MOUNTPOINT "$device_id" | head -n1)

        if [[ -z "$mount_pt" ]]; then
            echo "$device_id is not mounted. Mounting now..."
			if no_sudo_mode; then
				echo "No-sudo mode cannot mount $device_id; mount it explicitly first." >&2
				return 1
			fi
            sudo mkdir -p "$MOUNT_FOLDER"
            sudo mount "$device_id" "$MOUNT_FOLDER"
            mount_pt="$MOUNT_FOLDER"
        fi

        if [[ -e "$mount_pt/CURRENT.UF2" ]]; then
            echo "Found CURRENT.UF2 on $device_id ($mount_pt)"
			MOUNT_FOLDER="$mount_pt"
            return 0             # success
        fi
    done

    return 2                     # USB present but no UF2
}


parse_esp32_meshcore_identity() {
	local image_file="$1"

	python3 - "$image_file" <<'PY'
import struct
import sys

path = sys.argv[1]
data = open(path, "rb").read()
record_offset = 0x120
record_format = "<8sHH96s96sI"
record_size = struct.calcsize(record_format)

if len(data) < record_offset + record_size:
    raise SystemExit(1)

magic, schema, declared_size, environment, version, end_magic = struct.unpack_from(
    record_format, data, record_offset
)
if (
    magic != b"MCFWID01"
    or schema != 1
    or declared_size != record_size
    or end_magic != 0x3144494D
):
    raise SystemExit(1)

def decode_field(raw):
    value = raw.split(b"\0", 1)[0]
    if not value or any(byte < 0x20 or byte > 0x7E for byte in value):
        raise ValueError
    return value.decode("ascii")

try:
    environment = decode_field(environment)
    version = decode_field(version)
except (UnicodeDecodeError, ValueError):
    raise SystemExit(1)

print(f"{environment}\t{version}")
PY
}

fast_detect_esp32_meshcore_identity() {
	local requested_port="$1"
	local requested_vendor_id=''
	local selected_port=''
	local partition_output=''
	local partition=''
	local offset=''
	local size=''
	local subtype=''
	local identity=''
	local probe_file=''
	local probe_size=''
	local finish_status=0
	local ESPTOOL_CMD=''

	FAST_DETECTED_ENVIRONMENT=''
	FAST_DETECTED_VERSION=''

	# An automatic reset is appropriate only for the native Espressif USB/JTAG
	# device. Generic UART and nRF52 ports remain opt-in through full detection.
	requested_vendor_id="$(udev_device_property "$requested_port" ID_VENDOR_ID)"
	[[ "${requested_vendor_id,,}" == "303a" ]] || return 1
	ensure_command python3 || return 1

	if ! selected_port="$(selected_flash_serial_port "$requested_port")"; then
		return 1
	fi
	if [[ "$selected_port" != "$requested_port" ]] \
		&& ! save_selected_serial_port "$selected_port"; then
		return 1
	fi
	if ! get_espcmd; then
		echo "Could not prepare esptool for the fast firmware identity read." >&2
		return 1
	fi

	ESP32_OPERATION_BEFORE="$NORESET"
	ESP32_SESSION_IS_S3=0
	ESP32_FLASH_EXPECTED_MAC=''
	if ! prepare_esp32_flash_session "$selected_port" "fast MeshCore identity read"; then
		echo "Fast firmware identity read could not enter the ESP32 bootloader." >&2
		return 1
	fi
	if ! selected_port="$(selected_flash_serial_port "$selected_port")"; then
		restore_port_after_bootloader_probe
		return 1
	fi

	if partition_output="$(read_esp32_app_partitions "$selected_port")"; then
		while read -r offset size subtype; do
			[[ -n "$offset" ]] || continue
			probe_file="$(mktemp)"
			if run_esp32_session_esptool "$selected_port" --after "$NORESET" \
				--baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
				"$offset" 0x200 "$probe_file" >/dev/null; then
				probe_size="$(stat -c '%s' "$probe_file" 2>/dev/null || true)"
				if [[ "$probe_size" == 512 ]]; then
					identity="$(parse_esp32_meshcore_identity "$probe_file" 2>/dev/null || true)"
				fi
			fi
			rm -f -- "$probe_file"
			probe_file=''
			[[ -n "$identity" ]] && break
		done <<< "$partition_output"
	fi

	if ! finish_esp32_flash_session "$selected_port"; then
		finish_status=1
	fi
	BOOTLOADER_PROBE_ACTIVE=0
	BOOTLOADER_PROBE_PORT=''
	(( finish_status == 0 )) || return 1
	[[ -n "$identity" ]] || {
		echo "No fixed MeshCore identity found; use 0 for full firmware detection."
		return 1
	}

	IFS=$'\t' read -r FAST_DETECTED_ENVIRONMENT FAST_DETECTED_VERSION <<< "$identity"
	DETECTED_NODE_BOARD="$FAST_DETECTED_ENVIRONMENT"
	DETECTED_NODE_VERSION="$FAST_DETECTED_VERSION"
	printf '%s\n' "$FAST_DETECTED_ENVIRONMENT" > "$AUTODETECT_DEVICE_FILE"
	echo "Fast firmware identity: $FAST_DETECTED_ENVIRONMENT ($FAST_DETECTED_VERSION)"
	return 0
}


solarxiao_from_current_uf2() {
	# Several carriers share the XIAO USB identity. Release builds can omit
	# .pio paths, but retain a MeshCore EndF record for the installed app.
	python3 -I - "$1" <<'PY'
import hashlib, re, struct, sys

with open(sys.argv[1], "rb") as f:
    data = f.read(2 * 1024 * 1024 + 1)
if not data or len(data) % 512:
    sys.exit(1)
start = struct.unpack_from("<I", data, 12)[0]
family = struct.unpack_from("<I", data, 28)[0]
if start not in (0x1000, 0x27000) or family not in (0x28860044, 0x28860064, 0x28860065, 0xADA52840):
    sys.exit(1)
app = bytearray()
blocks = len(data) // 512
for i in range(blocks):
    address = start + i * 256
    header = struct.unpack_from("<8I", data, 512 * i)
    if (header != (0x0A324655, 0x9E5D5157, 0x2000, address, 256, i, blocks, family)
            or struct.unpack_from("<I", data, 512 * i + 508)[0] != 0x0AB16F30):
        sys.exit(1)
    if 0x27000 <= address < 0xF4000:
        app.extend(data[512 * i + 32:512 * i + 288])

# A previous installation can leave old strings beyond the active image.
for match in re.finditer(rb"EndF", app):
    pos = match.start()
    if not pos or pos + 56 > len(app):
        continue
    size, digest, version, target, model = struct.unpack_from("<I8sII32s", app, pos + 4)
    model = model.rstrip(b"\0")
    if (size == pos and version and target
            and model in (b"solarxiao_30S", b"solarxiao_33S", b"solarxiao_400M33S")
            and hashlib.sha256(app[:pos]).digest()[:8] == digest):
        print(model.decode("ascii"))
        sys.exit(0)
sys.exit(1)
PY
}

nrf52_device_from_uf2_volume() {
	local mount=$1 image="$1/CURRENT.UF2" info="$1/INFO_UF2.TXT"
	local identity source vid='' pid=''
	if [[ ! -f "$image" || ! -r "$image" ]]; then
		echo "The selected volume lacks a readable CURRENT.UF2 file." >&2
		return 1
	fi
	if [[ -s "$image" ]]; then
		if identity="$(solarxiao_from_current_uf2 "$image" 2>/dev/null)"; then
			printf '%s\n' "$identity"
			return 0
		fi
		if identity="$(detect_device_from_fw "$image")" && [[ -n "$identity" && "$identity" != unknown ]]; then
			printf '%s\n' "$identity"
			return 0
		fi
		echo "CURRENT.UF2 did not contain a usable hardware identity." >&2
	else
		echo "CURRENT.UF2 is an empty drive marker. Firmware readback is unavailable." >&2
	fi
	if [[ -f "$info" && -r "$info" && -s "$info" ]]; then
		source="$(findmnt -nro SOURCE --mountpoint "$mount" 2>/dev/null || true)"
		if [[ -n "$source" ]]; then
			vid="$(udev_device_property "$source" ID_VENDOR_ID)"
			pid="$(udev_device_property "$source" ID_MODEL_ID)"
		fi
		if [[ -r "$PWD_SCRIPT/tools/uf2_board_hint.mjs" ]] && command -v node >/dev/null &&
			node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)'; then
			identity="$(node "$PWD_SCRIPT/tools/uf2_board_hint.mjs" "$info" "$CONFIG_FILE" "$vid" "$pid" 2>/dev/null)" || identity=''
		else
			identity="$(run_radio_cli hint "$info" "$CONFIG_FILE" "$vid" "$pid" 2>/dev/null)" || identity=''
		fi
		if [[ -n "$identity" ]]; then
			echo "Installed bootloader information matches this catalog entry. Confirm the physical board." >&2
			printf '%s\n' "$identity"
			return 0
		fi
	fi
	echo "The bootloader information does not identify a unique supported target. Choose the hardware manually." >&2
	return 2
}

autodetect_device() {
	local -a DEVICES=()
	local vendor_id="" product_id="" esp32_ready=0 scan_status=0
	local selected_live_port="" selected_serial="" selected_path_stem=""
	local DEVICE_BY_ID_NAME=""
	local backup_size=""
	mapfile -t DEVICES < <(_jq1 '.device[].name' 2>/dev/null | sort -u)
	
	if ! choose_serial; then
		echo "No serial device was selected for hardware autodetection." >&2
		return 1
	fi
	local DEVICE_PORT=""
	[[ -f "$DEVICE_PORT_FILE"     ]] && DEVICE_PORT="$(<"$DEVICE_PORT_FILE")"
	[[ -f "$DEVICE_PORT_NAME_FILE" ]] && DEVICE_BY_ID_NAME="$(<"$DEVICE_PORT_NAME_FILE")"
	if ! selected_live_port="$(selected_flash_serial_port "$DEVICE_PORT")"; then
		return 1
	fi
	if [[ "$selected_live_port" != "$DEVICE_PORT" ]]; then
		echo "Using live selected serial port $selected_live_port instead of stale port $DEVICE_PORT."
		DEVICE_PORT="$selected_live_port"
		if ! save_selected_serial_port "$DEVICE_PORT"; then
			return 1
		fi
	fi
	selected_serial="$(udev_device_property "$DEVICE_PORT" ID_SERIAL_SHORT)"
	selected_path_stem="$(nrf52_usb_path_stem \
		"$(udev_device_property "$DEVICE_PORT" ID_PATH)")"
	if [[ -z "$selected_serial" && -z "$selected_path_stem" ]]; then
		echo "Cannot preserve a stable USB identity for $DEVICE_PORT; refusing ambiguous autodetection." >&2
		return 1
	fi
	
	# Probe for ESP32. Native ESP32-S3 USB must be followed across its application
	# CDC -> ROM USB/JTAG re-enumeration; probing a stale application tty cannot
	# work and an ordinary pySerial open can assert DTR/RTS before esptool applies
	# --before=no-reset.
	local ESPTOOL_CMD=""
	if ! get_espcmd; then
		echo "Could not prepare esptool for hardware autodetection." >&2
		return 1
	fi
	ESP32_OPERATION_BEFORE="$NORESET"
	ESP32_SESSION_IS_S3=0
	ESP32_FLASH_EXPECTED_MAC=""
	vendor_id="$(udev_device_property "$DEVICE_PORT" ID_VENDOR_ID)"
	product_id="$(udev_device_property "$DEVICE_PORT" ID_MODEL_ID)"
	# Include only the known stock XIAO S3 identity, not the dual-CDC fallback:
	# nRF52 boards also expose dual CDC. Native preparation still requires the
	# qualified descriptor mode and same-radio ROM/MAC handoff before reads.
	if [[ "${vendor_id,,}" == "303a" || "${vendor_id,,}:${product_id,,}" == "2886:0059" ]]; then
		if prepare_esp32_flash_session "$DEVICE_PORT" "ESP32 autodetect"; then
			esp32_ready=1
		else
			echo "The selected native ESP32 USB device failed its ROM identity handoff; refusing to treat it as nRF52." >&2
			return 1
		fi
	elif raw_esptool_mac_probe --port "$DEVICE_PORT" --before "$DEFAULTRESET" \
		--after "$NORESET" --baud 115200 "$READMAC"; then
		# UART bridges keep the same tty but may need this reset before every command.
		ESP32_OPERATION_BEFORE="$DEFAULTRESET"
		BOOTLOADER_PROBE_PORT="$DEVICE_PORT"
		BOOTLOADER_PROBE_ACTIVE=1
		esp32_ready=1
	fi

	if (( esp32_ready )); then
		echo "ESP chip responded; getting existing firmware"
		if ! DEVICE_PORT="$(esp32_verified_destructive_port \
			"$DEVICE_PORT" "ESP32 autodetect read")"; then
			restore_port_after_bootloader_probe
			return 1
		fi
		if ! rm -f -- "$DOWNLOAD_DIR/CURRENT.BAK"; then
			echo "Could not clear the previous ESP32 autodetect backup." >&2
			restore_port_after_bootloader_probe
			return 1
		fi
		if ! run_esp32_session_esptool "$DEVICE_PORT" \
			--after "$NORESET" --baud "${ESP32_SAFE_BAUD:-115200}" "$READFLASH" \
			0x10000 0x70000 "$DOWNLOAD_DIR/CURRENT.BAK"; then
			echo "Could not read the ESP32 application for hardware autodetection." >&2
			rm -f -- "$DOWNLOAD_DIR/CURRENT.BAK" || true
			restore_port_after_bootloader_probe
			return 1
		fi
		backup_size="$(stat -c '%s' "$DOWNLOAD_DIR/CURRENT.BAK" 2>/dev/null || true)"
		if [[ "$backup_size" != "458752" ]]; then
			echo "ESP32 autodetect read returned ${backup_size:-0} of 458752 bytes; refusing stale or truncated firmware identity." >&2
			rm -f -- "$DOWNLOAD_DIR/CURRENT.BAK" || true
			restore_port_after_bootloader_probe
			return 1
		fi

		if ! AUTODETECT_DEVICE="$(detect_device_from_fw \
			"$DOWNLOAD_DIR/CURRENT.BAK")" \
			|| [[ -z "$AUTODETECT_DEVICE" || "$AUTODETECT_DEVICE" == "unknown" ]]; then
			echo "The downloaded ESP32 application did not contain a usable hardware identity." >&2
			restore_port_after_bootloader_probe
			return 1
		fi
		if [[ "${ESP32_SESSION_IS_S3:-0}" -eq 1 ]] \
			|| esp32_port_is_rom_usb_jtag "$DEVICE_PORT"; then
			if ! finish_esp32_flash_session "$DEVICE_PORT"; then
				restore_port_after_bootloader_probe
				return 1
			fi
		else
			if ! DEVICE_PORT="$(esp32_verified_destructive_port \
				"$DEVICE_PORT" "ESP32 autodetect session finish")"; then
				restore_port_after_bootloader_probe
				return 1
			fi
			if ! raw_esptool_mac_probe --port "$DEVICE_PORT" \
				--before "$ESP32_OPERATION_BEFORE" --after "$HARDRESET" \
				--baud 115200 "$READMAC"; then
				echo "The verified ESP32 did not confirm its autodetect session reset." >&2
				restore_port_after_bootloader_probe
				return 1
			fi
		fi
		BOOTLOADER_PROBE_ACTIVE=0
		BOOTLOADER_PROBE_PORT=""
	else
		# ---- Y: timed-out or grep found no match -------------------------
		echo "nrf52 device"
		list_usb_block_devs
		
		if scan_and_maybe_mount "$selected_serial" "$selected_path_stem"; then
			:
		else
			scan_status=$?
			if (( scan_status == 3 )); then
				return 1
			fi
			prepare_serial_port_for_flash "$DEVICE_PORT"
			if ! request_meshcore_usb_backup_before_flash \
				"flash-update" "$DEVICE_PORT" "auto-detect nRF52" "auto" "$DEVICE_BY_ID_NAME"; then
				echo "Auto-detection stopped before entering nRF52 DFU." >&2
				return 1
			fi
			echo "No USB mass-storage device found. Automatic detection will not issue a pre-backup 1200-baud reset."
			echo "Put the nRF52 into DFU from the app, or unplug/re-plug quickly twice."
		fi
		
		sleep 8
		
		if scan_and_maybe_mount "$selected_serial" "$selected_path_stem"; then
			:
		else
			scan_status=$?
			if (( scan_status == 3 )); then
				return 1
			fi
			echo "Device not in DFU mode. Connect via the app and set into DFU or unplug/re-plug quickly 2x."
			echo "Waiting for DFU"
			for ((i=0; i<60; i++)); do
				spinner
				if scan_and_maybe_mount "$selected_serial" "$selected_path_stem"; then
					echo
					break
				else
					scan_status=$?
					if (( scan_status == 3 )); then
						return 1
					fi
				fi
				sleep 1
				done
		fi
		if ! scan_and_maybe_mount "$selected_serial" "$selected_path_stem"; then
			echo "The selected USB device did not expose a matching UF2 volume." >&2
			return 1
		fi
		if AUTODETECT_DEVICE="$(nrf52_device_from_uf2_volume "$MOUNT_FOLDER")"; then
			:
		else
			scan_status=$?
			: > "$AUTODETECT_DEVICE_FILE" || return 1
			return "$scan_status"
		fi
		
	fi
	echo
	echo "Device detected:"
	echo "$AUTODETECT_DEVICE"
	if ! printf '%s\n' "$AUTODETECT_DEVICE" >"$AUTODETECT_DEVICE_FILE"; then
		echo "Could not save the auto-detected hardware identity." >&2
		return 1
	fi
	read -r -p "Press Enter to continue..."
}

extract_name_from_firmware() {
  local f="$1"
  LC_ALL=C perl -0777 -ne '
    # Arduino-ESP32 stores the USB product and manufacturer as adjacent
    # NUL-terminated strings.  Match that boundary exactly: looking merely
    # "near" Espressif Systems can select the tail of a parenthesized memory
    # description (for example, "MB PSRAM") instead of the board name.
    if (/([\x20-\x7e]{1,160})\x00+Espressif Systems\x00/s) {
      my $name = $1;
      $name =~ s/\s*\([^)]*(?:FLASH|PSRAM)[^)]*\)\s*$//i;
      print "$name\n"; exit
    }
  ' "$f" 2>/dev/null
}

# prints one line with fallback to .pio/libdeps/... segment
print_fw_line() {
  local label="$1" file="$2" val
  # The PlatformIO environment names the exact firmware target and therefore
  # carries more information than the generic USB product (for example V4.3,
  # Full Companion, and FEM-off). Use the USB product only for binaries that
  # do not retain a PlatformIO path.
  val="$(LC_ALL=C grep -aom1 -P '\.pio/libdeps/\K[^/\n]{1,100}' "$file" 2>/dev/null || true)"
  [[ -z "$val" ]] && val="$(extract_name_from_firmware "$file")"
  printf '    %-20s %s\n' "$label" "${val:-unknown}"
}

print_file_size_line() {
  local label="$1" file="$2" bytes=""
  [[ -f "$file" ]] && bytes="$(stat -c%s "$file" 2>/dev/null || true)"
  printf '    %-20s %s\n' "$label" "${bytes:-missing}"
}

# wrapper that returns just the detected name (same logic as print_fw_line)
detect_device_from_fw() {
  local f="$1" v
  v="$(LC_ALL=C grep -aom1 -P '\.pio/libdeps/\K[^/\n]{1,100}' "$f" 2>/dev/null || true)"
  [[ -z "$v" ]] && v="$(extract_name_from_firmware "$f")"
  printf '%s\n' "${v:-unknown}"
}

meshcore_embedded_bootloader_notice() {
	local name="${1##*/}"
	[[ "$name" =~ -with-bootloader-([0-9]+(\.[0-9]+){1,3})(-|\.zip$) ]] || return 0
	echo "This build is labeled for embedded OTAFIX ${BASH_REMATCH[1]}. Keep the radio powered and idle for at least 90 seconds after startup."
	echo "MeshCore checks compatibility before installing. Verify with 'get bootloader.ver' and 'ota bootloader embedded status'."
}

meshcore_bluetooth_usb_notice() {
	local device="${1:-}" role="${2:-}" name="${3:-}"
	name="${name##*/}"
	# The current Keymind T1000-E Full/BLE application pauses Bluetooth for
	# USB hosts. Do not generalize that policy to stock, USB-only companions,
	# other boards, or the intermediate erase/bootloader/recovery transfers.
	case "${device,,}" in
		'seeed studio sensecap t1000-e'|'seeed tracker t1000-e'|'t1000-e') ;;
		*) return 0 ;;
	esac
	case "${role,,}" in
		companionfull|companionble|companion) ;;
		*) return 0 ;;
	esac
	name="${name,,}"
	[[ "$name" =~ ^t1000e_companion_radio_(full|ble)(-|\.) \
		&& "$name" == *keymind* && "$name" == *.zip ]] || return 0
	# Application wrappers may embed an update. Strip only the exact versioned
	# marker, never the name of a standalone bootloader/SoftDevice component.
	name="$(printf '%s' "$name" | sed -E 's/-with-bootloader-[0-9]+(\.[0-9]+){1,3}(-|\.zip$)/\2/g')"
	[[ ! "$name" =~ (^|[_.[:space:]-])(bootloader|softdevice|erase|formatter|recovery)([_.[:space:]-]|$) ]] || return 0
	printf '%s\n' "Bluetooth (BLE) is paused while this T1000-E is connected to a computer by USB. Finish any USB verification first, then unplug USB to use Bluetooth. Bluetooth must be enabled in the radio's settings."
}

# --------------------------------------------------
# MAIN
# --------------------------------------------------

ensure_pipx_uv_backend
mkdir -p "$FIRMWARE_ROOT"

rm -f  \
  "$CONFIG_SOURCE_FILE"       \
  "$SELECTED_DEVICE_FILE"   \
  "$ARCHITECTURE_FILE"      \
  "$ERASE_URL_FILE"         \
  "$SELECTED_ROLE_FILE"     \
  "$SELECTED_TITLE_FILE"    \
  "$SELECTED_SUBTITLE_FILE" \
  "$SELECTED_VERSION_FILE"  \
  "$SELECTED_TYPE_FILE"     \
  "$SELECTED_URL_FILE"      \
  "$DOWNLOADED_FILE_FILE"   \
  "$ERASE_FILE_FILE"        \
  "$DEVICE_PORT_NAME_FILE"  \
  "$ESPTOOL_FILE"           \
  "$AUTODETECT_DEVICE_FILE" \
  "$DEVICE_PORT_FILE"
  
URL_PATH=''
echo "Looking for a node"
choose_serial || true
DEVICE_NAME=""
[[ -f "$DEVICE_PORT_FILE" ]] && DEVICE_NAME="$(<"$DEVICE_PORT_FILE")"

while [[ -z $URL_PATH ]]; do
	choose_meshcore_firmware

	URL_PATH=$(cat "$SELECTED_URL_FILE")
	if [[ -z "$URL_PATH" ]]; then
		ROLE=$(cat "$SELECTED_ROLE_FILE")
		echo "$ROLE is not supported with that version"
		rm -f "$SELECTED_ROLE_FILE"
		rm -f "$SELECTED_VERSION_FILE"
	fi
done
download_firmware_selection "$URL_PATH"

ARCHITECTURE=''
DEVICE=''
ROLE=''
DEVICE_PORT=''
DOWNLOADED_FILE=''
TYPE=''
[[ -f "$ARCHITECTURE_FILE"    ]] && ARCHITECTURE="$(<"$ARCHITECTURE_FILE")"
[[ -f "$DEVICE_PORT_FILE"     ]] && DEVICE_PORT="$(<"$DEVICE_PORT_FILE")"
[[ -f "$DOWNLOADED_FILE_FILE" ]] && DOWNLOADED_FILE="$(<"$DOWNLOADED_FILE_FILE")"
[[ -f "$SELECTED_DEVICE_FILE" ]] && DEVICE="$(<"$SELECTED_DEVICE_FILE")"
[[ -f "$SELECTED_ROLE_FILE" ]] && ROLE="$(<"$SELECTED_ROLE_FILE")"
if [[ -z $DEVICE_PORT ]]; then
	choose_serial
	[[ -f "$ARCHITECTURE_FILE"    ]] && ARCHITECTURE="$(<"$ARCHITECTURE_FILE")"
	[[ -f "$DEVICE_PORT_FILE"     ]] && DEVICE_PORT="$(<"$DEVICE_PORT_FILE")"
	[[ -f "$DOWNLOADED_FILE_FILE" ]] && DOWNLOADED_FILE="$(<"$DOWNLOADED_FILE_FILE")"
	[[ -f "$SELECTED_DEVICE_FILE" ]] && DEVICE="$(<"$SELECTED_DEVICE_FILE")"
fi

echo "Architecture: $ARCHITECTURE"
if [[ "$ARCHITECTURE" =~ esp32 ]]; then

	get_espcmd
	[[ -f "$ESPTOOL_FILE"     ]] && ESPTOOL_CMD="$(<"$ESPTOOL_FILE")"
	export ESPTOOL_PORT=$DEVICE_PORT
	[[ -f "$SELECTED_TYPE_FILE"    ]] && TYPE="$(<"$SELECTED_TYPE_FILE")"
	while :; do
		print_fw_line "Downloaded firmware:" "$DOWNLOADED_FILE"
		print_file_size_line "Downloaded bytes:" "$DOWNLOADED_FILE"
		FW_LAYOUT="$(esp_firmware_layout "$DOWNLOADED_FILE")"
		FW_NAME_HINT="$(esp_filename_layout_hint "$URL_PATH")"
		esp32_runtime_storage_preflight "$DEVICE_PORT" "$DOWNLOADED_FILE" \
			"$FW_LAYOUT" "$URL_PATH"
		if [[ "${ESP32_PREFLIGHT_ALTERNATE_AVAILABLE:-0}" -ne 1 ]]; then
			break
		fi
		PREFLIGHT_CHOICE=""
		if ! read -r -p "Use the verified suggested firmware instead? [y/N] " \
			PREFLIGHT_CHOICE < "${MESHFIRMWARE_TTY:-/dev/tty}"; then
			break
		fi
		case "$PREFLIGHT_CHOICE" in
			y|Y|yes|YES|Yes)
				URL_PATH="$ESP32_PREFLIGHT_ALTERNATE"
				TYPE="$ESP32_PREFLIGHT_ALTERNATE_TYPE"
				printf '%s\n' "$URL_PATH" > "$SELECTED_URL_FILE"
				printf '%s\n' "$TYPE" > "$SELECTED_TYPE_FILE"
				download_firmware_selection "$URL_PATH"
				DOWNLOADED_FILE="$(<"$DOWNLOADED_FILE_FILE")"
				echo "Switched to $(describe_flash_action "$TYPE"): $URL_PATH"
				;;
			*) break ;;
		esac
	done
	if [[ "$FW_LAYOUT" == "merged" ]]; then
		echo "Firmware layout: merged image detected from file contents"
	elif [[ "$FW_LAYOUT" == "app-only" ]]; then
		echo "Firmware layout: app-only image detected from file contents"
	elif [[ "$TYPE" == "flash-wipe" ]]; then
		echo "Firmware layout: unknown from file contents; using custom file hint for a new install"
	elif [[ "$TYPE" == "flash-update" ]]; then
		echo "Firmware layout: unknown from file contents; using custom file hint for an update"
	else
		echo "Firmware layout: unknown from file contents; falling back to selected type"
	fi
	if [[ "$FW_NAME_HINT" == "unknown" ]]; then
		echo "Notice: filename does not match the usual merged/app-only pattern."
	elif [[ "$FW_LAYOUT" != "unknown" && "$FW_NAME_HINT" != "$FW_LAYOUT" ]]; then
		echo "Notice: filename does not match the detected firmware layout."
	fi
	esp32_validate_image_for_device "$DEVICE" "$DOWNLOADED_FILE" "$FW_LAYOUT"
	
	echo
	if ! prepare_meshcore_usb_backup_before_flash backup-only; then
		echo "No ESP32 flash commands were run." >&2
		exit 1
	fi
	echo "Commands that would be run."
	
	if [[ "$FW_LAYOUT" == "merged" || ( "$FW_LAYOUT" != "app-only" && "$TYPE" == "flash-wipe" ) ]]; then

		echo "  serial preparation and identity-safe native USB handoff"
		echo "  $ESPTOOL_CMD --port <matching-port> --before <session-reset> --after $NORESET --baud 115200 $ERASEFLASH"
		echo "  $ESPTOOL_CMD --port <matching-port> --before <session-reset> --after <safe-reset> --baud 115200 $WRITEFLASH 0x0000 \"${DOWNLOADED_FILE}\""
		if [[ "$FW_LAYOUT" == "merged" ]]; then
			echo "  dual-OTA layouts also mirror the embedded app into every secondary OTA slot"
		fi
		confirm_meshcore_usb_backup_for_action flash-wipe || exit 1
		EXECUTION_MODE="$(choose_flash_execution_mode "ERASE and INSTALL ${DEVICE} on ${DEVICE_PORT}")"
		if [[ "$EXECUTION_MODE" == "echo" ]]; then
			echo "Echo-only selected; no ESP32 flash commands were run."
			exit 0
		fi
		ESP32_MERGED_WRITE_ARGS=(0x0000 "${DOWNLOADED_FILE}")
		if [[ "$FW_LAYOUT" == "merged" ]]; then
			ESP32_MERGED_OTA_IMAGE="$(mktemp)"
			ESP32_MERGED_OTA_OFFSETS_OUTPUT=""
			if ! ESP32_MERGED_OTA_OFFSETS_OUTPUT="$(esp32_prepare_merged_ota_mirror \
				"${DOWNLOADED_FILE}" "$ESP32_MERGED_OTA_IMAGE")"; then
				exit 1
			fi
			if [[ -n "$ESP32_MERGED_OTA_OFFSETS_OUTPUT" ]]; then
				mapfile -t ESP32_MERGED_OTA_OFFSETS <<< "$ESP32_MERGED_OTA_OFFSETS_OUTPUT"
				for flash_offset in "${ESP32_MERGED_OTA_OFFSETS[@]}"; do
					echo "Mirroring merged-image app into ESP32 OTA slot at ${flash_offset}."
					ESP32_MERGED_WRITE_ARGS+=("$flash_offset" "$ESP32_MERGED_OTA_IMAGE")
				done
			else
				rm -f -- "$ESP32_MERGED_OTA_IMAGE"
				ESP32_MERGED_OTA_IMAGE=""
			fi
		fi
		prepare_esp32_flash_session "${DEVICE_PORT}" "${DEVICE}"
		echo "ESP32 operation reset mode: $ESP32_OPERATION_BEFORE"
		run_esp32_session_esptool "${DEVICE_PORT}" \
			--after "$NORESET" --baud 115200 "$ERASEFLASH"
		sleep 1
		# S3 uses an explicit hard reset after the verified write. Native
		# USB also keeps the known ROM instance until its guarded finish step.
		ESP32_WRITE_AFTER="$(esp32_write_after_mode "$DEVICE_PORT")"
		run_esp32_session_esptool "${DEVICE_PORT}" \
			--after "$ESP32_WRITE_AFTER" --baud 115200 "$WRITEFLASH" \
			"${ESP32_MERGED_WRITE_ARGS[@]}"
		finish_esp32_flash_session "${DEVICE_PORT}"
		if [[ -n "$ESP32_MERGED_OTA_IMAGE" ]]; then
			rm -f -- "$ESP32_MERGED_OTA_IMAGE"
			ESP32_MERGED_OTA_IMAGE=""
		fi
	else
		echo "  serial preparation and identity-safe native USB handoff"
		echo "  $ESPTOOL_CMD --port <matching-port> --before <session-reset> --after <safe-reset> --baud 115200 $WRITEFLASH <device app offset> \"${DOWNLOADED_FILE}\""
		echo "The actual ESP32 layout and flash capacity will be read. If necessary, a supported, verified intermediate partition-expansion firmware will be offered before the selected app; unsupported expansion stops without writing the final app. Every OTA app slot is updated, including empty slots."
		confirm_meshcore_usb_backup_for_action flash-update || exit 1
		EXECUTION_MODE="$(choose_flash_execution_mode "UPDATE ${DEVICE} on ${DEVICE_PORT}")"
		if [[ "$EXECUTION_MODE" == "echo" ]]; then
			echo "Echo-only selected; no ESP32 flash commands were run."
			echo "Dynamic app offsets are not read in echo-only mode."
			exit 0
		fi
		prepare_esp32_flash_session "${DEVICE_PORT}" "${DEVICE}"
		echo "ESP32 operation reset mode: $ESP32_OPERATION_BEFORE"
		if ! esp32_prepare_partition_expansion_if_needed \
			"${DEVICE_PORT}" "${DOWNLOADED_FILE}" "${DEVICE}"; then
			exit 1
		fi
		ESP32_UPDATE_OFFSETS_OUTPUT=""
		if ! ESP32_UPDATE_OFFSETS_OUTPUT="$(esp32_update_flash_offsets "${DEVICE_PORT}" "${DOWNLOADED_FILE}")"; then
			exit 1
		fi
		if [[ -z "$ESP32_UPDATE_OFFSETS_OUTPUT" ]]; then
			echo "ERROR: no ESP32 app partitions were selected for the update." >&2
			exit 1
		fi
		mapfile -t ESP32_UPDATE_OFFSETS <<< "$ESP32_UPDATE_OFFSETS_OUTPUT"
		ESP32_WRITE_AFTER="$(esp32_write_after_mode "$DEVICE_PORT")"
		for ((i=0; i<${#ESP32_UPDATE_OFFSETS[@]}; i++)); do
			esp32_require_planned_firmware_hash "${DOWNLOADED_FILE}" || exit 1
			flash_offset="${ESP32_UPDATE_OFFSETS[i]}"
			ESP32_SLOT_WRITE_AFTER="$NORESET"
			if (( i + 1 == ${#ESP32_UPDATE_OFFSETS[@]} )); then
				ESP32_SLOT_WRITE_AFTER="$ESP32_WRITE_AFTER"
			fi
			printf '%s --port %s --before %s --after %s --baud 115200 %s %s "%s"\n' \
				"$ESPTOOL_CMD" "$DEVICE_PORT" "$ESP32_OPERATION_BEFORE" \
				"$ESP32_SLOT_WRITE_AFTER" "$WRITEFLASH" "$flash_offset" "${DOWNLOADED_FILE}"
			# Each slot is its own verified phase. The active slot is last, so a
			# killed shell, power loss, or transport failure cannot strand both OTA
			# slots partially written in one monolithic command.
			run_esp32_session_esptool "${DEVICE_PORT}" \
				--after "$ESP32_SLOT_WRITE_AFTER" --baud 115200 "$WRITEFLASH" \
				"$flash_offset" "${DOWNLOADED_FILE}"
		done
		finish_esp32_flash_session "${DEVICE_PORT}"
	fi
	BOOTLOADER_PROBE_ACTIVE=0
	BOOTLOADER_PROBE_PORT=""
	
else
	echo "nrf52 device"
	echo "Downloaded firmware: $DOWNLOADED_FILE"
	if ! NRF52_RUNTIME_PORT="$(selected_flash_serial_port "$DEVICE_PORT")"; then
		if NRF52_RUNTIME_PORT="$(wait_for_selected_nrf52_port "$DEVICE_PORT")"; then
			echo "The originally selected nRF52 USB device returned on $NRF52_RUNTIME_PORT."
			if ! save_selected_serial_port "$NRF52_RUNTIME_PORT"; then
				exit 1
			fi
			DEVICE_PORT="$NRF52_RUNTIME_PORT"
		else
			echo "The selected nRF52 USB identity is unavailable; refusing board validation on a cached tty." >&2
			exit 1
		fi
	fi
	if [[ "$NRF52_RUNTIME_PORT" != "$DEVICE_PORT" ]]; then
		echo "Using live port $NRF52_RUNTIME_PORT instead of stale port $DEVICE_PORT before board validation."
	fi
	if ! save_selected_serial_port "$NRF52_RUNTIME_PORT"; then
		exit 1
	fi
	DEVICE_PORT="$NRF52_RUNTIME_PORT"
	if ! nrf52_validate_rak_board_pair "$DOWNLOADED_FILE" "$DEVICE_PORT" "$DEVICE"; then
		echo "Firmware selection was cancelled by the nRF52 board safety check." >&2
		exit 1
	fi
	NRF52_BOARD_GUARD_PASSED=1

	if ! prepare_meshcore_usb_backup_before_flash backup-only; then
		echo "No nRF52 DFU command was run." >&2
		exit 1
	fi

	if [[ "$TYPE" == "flash-update" || "$TYPE" == "flash-wipe" ]]; then
		ACTION="$TYPE"
		echo "Auto-detected firmware action: $(describe_flash_action "$ACTION")"
	else
		while true; do
			echo "Choose firmware action for ${DEVICE} on ${DEVICE_PORT}:"
			echo "  1) flash-update       (write only)"
			echo "  2) flash-wipe + flash (erase, then write)"
			read -r -p "Selection [1/2]: " choice < /dev/tty

			case "$choice" in
				1) ACTION="flash-update"; break ;;
				2) ACTION="flash-wipe";   break ;;
				0) echo "Skipped."; exit 0 ;;
				*) echo "Invalid choice."; continue ;;
			esac
		done
	fi
	
	confirm_meshcore_usb_backup_for_action "$ACTION" || exit 1
	if [[ $ACTION == "flash-wipe" ]]; then
		
		[[ -f "$ERASE_URL_FILE" ]] && ERASE_URL="$(<"$ERASE_URL_FILE")"
		#echo "$ERASE_URL"
		if [[ -z "$ERASE_URL" ]]; then
			ERASE_ZIP="$(choose_erase_zip "$DEVICE")" || exit 1
			ERASE_URL="$ERASE_ZIP"
		fi
		ERASE_URL="$(meshcore_erase_url "$ERASE_URL")" || exit 1
		download_and_verify "$ERASE_URL" "$ERASE_FILE_FILE" 0 "Erase"
		[[ -f "$ERASE_FILE_FILE" ]] && ERASE_FILE="$(<"$ERASE_FILE_FILE")"
	fi

	echo "Commands that would be run."
	if [[ $ACTION == "flash-wipe" ]]; then
		echo "  identity-safe 1200-baud touch ${DEVICE_PORT}"
		echo "  wait up to ${NRF52_DFU_REENUMERATE_TIMEOUT_SECONDS:-30}s for the same USB device's bootloader"
		print_nrfutil_dfu_command_live_port "$ERASE_FILE" "<matching-bootloader-port>"
		echo "  wait for the same USB device to return after erase"
	fi
	echo "  identity-safe 1200-baud touch <matching-runtime-port>"
	echo "  wait up to ${NRF52_DFU_REENUMERATE_TIMEOUT_SECONDS:-30}s for the same USB device's bootloader"
	print_nrfutil_dfu_command_live_port "$DOWNLOADED_FILE" "<matching-bootloader-port>"
	EXECUTION_MODE="$(choose_flash_execution_mode "${ACTION} ${DEVICE} on ${DEVICE_PORT}")"
	if [[ "$EXECUTION_MODE" == "echo" ]]; then
		echo "Echo-only selected; no nRF52 DFU commands were run."
		exit 0
	fi
	echo "Getting the latest version of adafruit-nrfutil"
	pipx run adafruit-nrfutil version

	echo "Running ${ACTION}..."
	NRF52_SELECTED_BY_ID="$(nrf52_selected_by_id_path)"
	NRF52_RUNTIME_PORT="$DEVICE_PORT"
	if [[ -n "$NRF52_SELECTED_BY_ID" ]]; then
		NRF52_RUNTIME_PORT="$(readlink -f "$NRF52_SELECTED_BY_ID" 2>/dev/null || true)"
		if [[ -z "$NRF52_RUNTIME_PORT" || ! -e "$NRF52_RUNTIME_PORT" ]]; then
			if NRF52_RUNTIME_PORT="$(wait_for_selected_nrf52_port "$DEVICE_PORT")"; then
				echo "The originally selected nRF52 USB device returned on $NRF52_RUNTIME_PORT."
				if ! save_selected_serial_port "$NRF52_RUNTIME_PORT"; then
					exit 1
				fi
				NRF52_SELECTED_BY_ID="$(nrf52_selected_by_id_path)"
			else
				echo "The selected nRF52 USB identity is no longer connected: $NRF52_SELECTED_BY_ID" >&2
				exit 1
			fi
		fi
		if [[ "$NRF52_RUNTIME_PORT" != "$DEVICE_PORT" ]]; then
			echo "Using live port $NRF52_RUNTIME_PORT instead of stale port $DEVICE_PORT."
		fi
	fi
	NRF52_RUNTIME_SERIAL="$(udev_device_property "$NRF52_RUNTIME_PORT" ID_SERIAL_SHORT)"
	NRF52_RUNTIME_PATH_STEM="$(nrf52_usb_path_stem "$(udev_device_property "$NRF52_RUNTIME_PORT" ID_PATH)")"
	NRF52_RUNTIME_INSTANCE="$(nrf52_port_instance "$NRF52_RUNTIME_PORT")"
	NRF52_LAST_DFU_PORT=""
	NRF52_LAST_DFU_INSTANCE=""
	NRF52_ALLOW_UNMATCHED_DFU=0

	if [[ -z "$NRF52_RUNTIME_INSTANCE" ]]; then
		echo "Cannot identify the running nRF52 serial port $NRF52_RUNTIME_PORT." >&2
		exit 1
	fi
	if [[ -z "$NRF52_SELECTED_BY_ID" && -z "$NRF52_RUNTIME_SERIAL" \
		&& -z "$NRF52_RUNTIME_PATH_STEM" ]]; then
		echo "Cannot preserve a stable USB identity for $NRF52_RUNTIME_PORT; refusing an ambiguous DFU reset." >&2
		exit 1
	fi
	DEVICE_PORT="$NRF52_RUNTIME_PORT"

	if [[ $ACTION == "flash-wipe" ]]; then
		echo "Erasing UF2 area using $ERASE_FILE"
		sleep 1
		if ! run_nrf52_dfu_package_buttonless "$ERASE_FILE" "$NRF52_RUNTIME_PORT"; then
			echo "Failed to erase ${DEVICE} on ${DEVICE_PORT}."
			exit 1
		fi
		echo "Erase done."
		echo

		echo "Flashing firmware file $DOWNLOADED_FILE..."
		sleep 1
		if ! NRF52_RUNTIME_PORT="$(wait_for_nrf52_bootloader_port "$NRF52_LAST_DFU_PORT" \
			"$NRF52_SELECTED_BY_ID" "$NRF52_RUNTIME_SERIAL" "$NRF52_RUNTIME_PATH_STEM" \
			"$NRF52_LAST_DFU_INSTANCE" "serial port after erase" 1)"; then
			NRF52_RUNTIME_PORT="${NRF52_LAST_DFU_PORT:-}"
			if [[ ! -e "$NRF52_RUNTIME_PORT" ]] \
				|| ! nrf52_confirm_unmatched_dfu_override "$NRF52_RUNTIME_PORT" \
					"The erase package completed, but no matching USB identity returned for the firmware install."; then
				echo "The erase package programmed successfully, but the selected USB identity did not return for the firmware install." >&2
				exit 1
			fi
			NRF52_ALLOW_UNMATCHED_DFU=1
			echo "Continuing on explicit unmatched-DFU override port $NRF52_RUNTIME_PORT." >&2
		fi
		# The preceding post-erase wait resolved this exact physical USB identity,
		# so it may remain in a serial-only DFU product whose by-id link changed.
		if ! run_nrf52_dfu_package_buttonless "$DOWNLOADED_FILE" "$NRF52_RUNTIME_PORT" \
			1 "$NRF52_ALLOW_UNMATCHED_DFU"; then
			echo "Firmware ${ACTION} failed for ${DEVICE} on ${DEVICE_PORT}."
			exit 1
		fi
	else
		if ! run_nrf52_dfu_package_buttonless "$DOWNLOADED_FILE" "$NRF52_RUNTIME_PORT"; then
			echo "Firmware ${ACTION} failed for ${DEVICE} on ${DEVICE_PORT}." >&2
			exit 1
		fi
	fi
	echo
	echo "DFU package transfer completed for ${DEVICE} on ${DEVICE_PORT}."
	if [[ -z "${NRF52_RUNTIME_SERIAL:-}" || "${NRF52_ALLOW_UNMATCHED_DFU:-0}" == 1 ]] ||
		! run_radio_cli verify-app --serial "$NRF52_RUNTIME_SERIAL"; then
		echo "Application startup has not been verified; confirm the selected radio returns normally."
	fi
	meshcore_embedded_bootloader_notice "$DOWNLOADED_FILE"
	meshcore_bluetooth_usb_notice "$DEVICE" "${ROLE:-}" "$DOWNLOADED_FILE"
fi

# Restart the stopped service.
restart_locked_services
