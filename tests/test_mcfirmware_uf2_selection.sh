#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script_path="${repo_root}/mcfirmware.sh"
tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT

extract_function() {
	local function_name=$1
	awk -v signature="${function_name}() {" '
		$0 == signature { capture = 1 }
		capture { print }
		capture && $0 == "}" { exit }
	' "$script_path"
}

for function_name in normalize_usb_serial_identity nrf52_usb_path_stem \
	usb_block_device_identity_rank usb_block_device_matches_identity \
	scan_and_maybe_mount solarxiao_from_current_uf2 nrf52_device_from_uf2_volume detect_device_from_fw \
	extract_name_from_firmware; do
	definition="$(extract_function "$function_name")"
	[[ "$definition" == "${function_name}() {"* ]] || {
		echo "failed to extract ${function_name}" >&2
		exit 1
	}
	# Deliberately evaluate functions extracted from the production script.
	# shellcheck disable=SC2294
	eval "$definition"
done

tower_device="${tmp_dir}/sda"
clone_device="${tmp_dir}/sdaa"
xiao_device="${tmp_dir}/sdb"
tower_mount="${tmp_dir}/tower"
clone_mount="${tmp_dir}/clone"
xiao_mount="${tmp_dir}/xiao"
touch "$tower_device" "$clone_device" "$xiao_device"
mkdir -p "$tower_mount" "$clone_mount" "$xiao_mount"
touch "${tower_mount}/CURRENT.UF2" "${tower_mount}/INFO_UF2.TXT"
touch "${clone_mount}/CURRENT.UF2" "${clone_mount}/INFO_UF2.TXT"
touch "${xiao_mount}/CURRENT.UF2" "${xiao_mount}/INFO_UF2.TXT"

list_usb_block_devs() {
	printf '%s\n' "$tower_device" "$clone_device" "$xiao_device"
}

lsblk() {
	local device="${*: -1}"
	case "$device" in
		"$tower_device") printf '%s\n' "$tower_mount" ;;
		"$clone_device") printf '%s\n' "$clone_mount" ;;
		"$xiao_device") printf '%s\n' "$xiao_mount" ;;
	esac
}

udev_device_property() {
	local device=$1 property=$2
	case "${device}|${property}" in
		"${tower_device}|ID_SERIAL_SHORT") printf '%s\n' 9352162A72082314 ;;
		"${tower_device}|ID_PATH") printf '%s\n' 'pci-test-usb-0:1.4:1.0-scsi-0:0:0:0' ;;
		"${clone_device}|ID_SERIAL_SHORT") printf '%s\n' B35E71C1C3726CE7 ;;
		"${clone_device}|ID_PATH") printf '%s\n' 'pci-test-usb-0:1.9:1.0-scsi-0:0:0:0' ;;
		"${xiao_device}|ID_SERIAL_SHORT") printf '%s\n' B35E71C1C3726CE7 ;;
		"${xiao_device}|ID_PATH") printf '%s\n' 'pci-test-usb-0:1.3:1.0-scsi-0:0:0:0' ;;
	esac
}

no_sudo_mode() { return 0; }
MOUNT_FOLDER="${tmp_dir}/fallback-mount"

scan_and_maybe_mount B35E71C1C3726CE7 pci-test-usb-0:1.3
[[ "$MOUNT_FOLDER" == "$xiao_mount" ]] || {
	echo "FAIL: selected XIAO identity resolved to '$MOUNT_FOLDER'" >&2
	exit 1
}
echo "PASS: exact UF2 USB path outranks another board and a cloned serial"

MOUNT_FOLDER="${tmp_dir}/fallback-mount"
if scan_and_maybe_mount B35E71C1C3726CE7 "" \
	>"${tmp_dir}/ambiguous.out" 2>"${tmp_dir}/ambiguous.err"; then
	echo "FAIL: duplicate serial-only UF2 identities were accepted" >&2
	exit 1
fi
grep -Fq 'Refusing ambiguous UF2 block-device identity' "${tmp_dir}/ambiguous.err"
[[ "$MOUNT_FOLDER" == "${tmp_dir}/fallback-mount" ]]
echo "PASS: duplicate best-rank UF2 identities fail closed"

MOUNT_FOLDER="${tmp_dir}/fallback-mount"
if scan_and_maybe_mount NOT-CONNECTED pci-test-usb-0:9.9 \
	>"${tmp_dir}/missing.out" 2>"${tmp_dir}/missing.err"; then
	echo "FAIL: missing selected USB identity fell back to another UF2 volume" >&2
	exit 1
fi
[[ "$MOUNT_FOLDER" == "${tmp_dir}/fallback-mount" ]]
echo "PASS: missing UF2 identity fails closed"

PWD_SCRIPT="$repo_root"
CONFIG_FILE="${tmp_dir}/config.json"
catalog_name='RAK WisBlock / WisMesh (RAK 4631)'
printf '{"device":[{"name":"%s","type":"nrf52"}]}\n' "$catalog_name" >"$CONFIG_FILE"
findmnt() { printf '%s\n' "$tower_device"; }
volume_hint() { nrf52_device_from_uf2_volume "$tower_mount"; }
expect_manual() {
	local hint status=0
	hint="$(volume_hint 2>"${tmp_dir}/reason")" || status=$?
	[[ $status == 2 && -z "$hint" ]]
	grep -Fq 'Choose the hardware manually' "${tmp_dir}/reason"
}
write_info() {
	printf 'UF2 Bootloader %s\r\nModel: %s\r\nBoard-ID: %s\r\n' "$@" >"$tower_mount/INFO_UF2.TXT"
}

expect_manual
grep -Fq 'empty drive marker' "${tmp_dir}/reason"
printf '.pio/libdeps/RAK_4631_companion_radio_full/source.cpp\0' >"$tower_mount/CURRENT.UF2"
[[ "$(volume_hint)" == RAK_4631_companion_radio_full ]]
: >"$tower_mount/CURRENT.UF2"
echo "PASS: empty metadata offers manual selection and historical firmware readback still identifies a board"

# Split the EndF record across two UF2 blocks and retain a stale model string.
python3 - "$tower_mount/CURRENT.UF2" <<'PY'
import hashlib, struct, sys
body = b"solarxiao_33S".ljust(244, b"\0")
endf = struct.pack("<4sI8sII32s", b"EndF", len(body), hashlib.sha256(body).digest()[:8],
                   0x01130001, 0xb38ebf22, b"solarxiao_30S")
image = (body + endf).ljust(512, b"\xff")
with open(sys.argv[1], "wb") as f:
    for i in range(2):
        f.write(struct.pack("<8I256s220xI", 0x0A324655, 0x9E5D5157, 0x2000,
                            0x27000 + 256*i, 256, i, 2, 0x28860044,
                            image[i*256:(i+1)*256], 0x0AB16F30))
PY
[[ "$(volume_hint)" == solarxiao_30S ]]
printf 'x' | dd of="$tower_mount/CURRENT.UF2" bs=1 seek=32 conv=notrunc status=none
expect_manual
: >"$tower_mount/CURRENT.UF2"
echo "PASS: only an intact SolarXiao application identity can distinguish the shared XIAO module"

write_info 0.11.0 RAK4631 4631A
run_radio_cli() {
	[[ $1 == hint ]]
	shift
	python3 -I "$repo_root/tools/radio_hint.py" "$@"
}
for PWD_SCRIPT in "$repo_root" "$tmp_dir"; do
	udev_device_property() { :; }
	printf '{"device":[{"name":"%s","type":"nrf52"}]}\n' "$catalog_name" >"$CONFIG_FILE"
	[[ "$(volume_hint)" == "$catalog_name" ]]
	printf '\357\273\277{"device":[{"name":"%s","type":"nrf52"}]}\n' "$catalog_name" >"$CONFIG_FILE"
	[[ "$(volume_hint)" == "$catalog_name" ]]
	udev_device_property() { [[ $2 == ID_VENDOR_ID ]] && echo 1234 || echo 0029; }
	expect_manual
	udev_device_property() { :; }
	write_info TEST_0x02040CFE RAK4631 4631A
	expect_manual
	write_info 0.11.0 RAK4631 '4631A extra'
	expect_manual
	write_info 0.11.0 'Seeed XIAO nRF52840' 'nRF52840-SeeedXiao-v1'
	printf '{"device":[{"name":"Seeed Studio Xiao nRF52 WIO","type":"nrf52"}]}\n' >"$CONFIG_FILE"
	expect_manual
	write_info 0.11.0 RAK4631 4631A
	printf '{"device":[{"name":"%s","type":"nrf52"},{"name":"%s","type":"esp32"}]}\n' "$catalog_name" "$catalog_name" >"$CONFIG_FILE"
	expect_manual
	echo "PASS: complete unique bootloader identities match. Conflicts, test loaders and shared targets stay manual"
done
