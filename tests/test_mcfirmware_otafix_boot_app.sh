#!/usr/bin/env bash
# Exercise the production DFU backup gate with no USB, downloads or flashing.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script_path="${repo_root}/mcfirmware.sh"
extract_function() {
	awk -v signature="${1}() {" '$0 == signature { copying=1 } copying { print } copying && $0 == "}" { exit }' "$script_path"
}
for name in offer_otafix_application_for_backup prepare_meshcore_usb_backup_before_flash mark_meshcore_backup_unavailable_in_nrf52_dfu; do
	eval "$(extract_function "$name" | sed -E 's@[[:space:]]*<[[:space:]]*/dev/tty@@g')"
done
test_tmp="$(mktemp -d)"
case "$test_tmp" in /tmp/*|/var/tmp/*) ;; *) exit 1 ;; esac
trap 'rm -rf -- "$test_tmp"' EXIT
SELECTED_ROLE_FILE="$test_tmp/role"
DEVICE_PORT_FILE="$test_tmp/port"
DEVICE_PORT_NAME_FILE="$test_tmp/by-id"
DEVICE='Test radio'
events="$test_tmp/events"
normalize_usb_serial_identity() { printf '%s\n' "$1"; }
udev_device_property() {
	case "$2" in
		ID_SERIAL_SHORT) if [[ "$mode" == mismatch && "$1" != /dev/ttyDFU ]]; then echo other-radio; else echo "$selected_serial"; fi ;;
		ID_USB_INTERFACE_NUM) if [[ "$1" == /dev/ttyLOG ]]; then echo 02; else echo 00; fi ;;
	esac
}
resolve_otafix_boot_app_tool() { echo 'helper with spaces.py'; }
resolve_meshcore_backup_tool() { echo backup-helper.py; }
ensure_meshcore_backup_python() { echo fake_start_python; }
fake_start_python() {
	printf 'start:%s\n' "$*" >> "$events"
	[[ "$*" == "helper with spaces.py --port /dev/ttyDFU --expected-serial ${selected_serial} --wait-seconds 15" ]] || return 99
	case "$mode" in
		unsupported) echo '{"ok":false,"state":"unconfirmed"}'; return 1 ;;
		malformed) echo '{}'; return 0 ;;
		multi) echo '{"ok":true,"state":"application","port":null,"ports":["/dev/ttyLOG","/dev/ttyAPP"]}' ;;
		*) echo '{"ok":true,"state":"application","port":"/dev/ttyAPP"}' ;;
	esac
}
serial_by_id_link_for_port() { printf '/dev/serial/by-id/usb-selected-radio-if00\n'; }
canonicalize_meshcore_primary_usb_selection() { DEVICE_PORT="$1"; DEVICE_BY_ID_NAME=usb-selected-radio-if00; }
nrf52_port_is_dfu_before_meshcore_backup() { [[ "$1" == /dev/ttyDFU || "$mode" == still-dfu ]]; }
prepare_serial_port_for_flash() { [[ "$1" == /dev/ttyAPP ]] || return 1; echo prepare-application >> "$events"; }
request_meshcore_usb_backup_before_flash() {
	[[ "$1" == backup-only && "$2" == /dev/ttyAPP && "$5" == usb-selected-radio-if00 ]] || return 1
	echo fresh-backup >> "$events"
}
reset_case() {
	mode=$1; selected_serial=selected-radio; DEVICE_PORT=/dev/ttyDFU; NRF52_DFU_TRANSFER_ACTIVE=0; NRF52_RECOVERY_ACTIVE=0
	: > "$events"; echo usb-selected-radio-if00 > "$DEVICE_PORT_NAME_FILE"
}
for mode in success multi punctuated; do
	reset_case "$mode"
	[[ "$mode" != punctuated ]] || selected_serial='TEST-123:Ab'
	prepare_meshcore_usb_backup_before_flash backup-only < <(printf 'y\n') > "$test_tmp/output" 2>&1
	[[ "$DEVICE_PORT" == /dev/ttyAPP && "$(<"$DEVICE_PORT_FILE")" == /dev/ttyAPP ]]
	[[ "$(wc -l < "$events")" -eq 3 && "$(tail -n 2 "$events")" == $'prepare-application\nfresh-backup' ]]
	done
for mode in decline unsupported; do
	reset_case "$mode"
	answer=y; [[ "$mode" != decline ]] || answer=n
	prepare_meshcore_usb_backup_before_flash backup-only < <(printf '%s\n' "$answer") > "$test_tmp/output" 2>&1
	[[ "$DEVICE_PORT" == /dev/ttyDFU && "$MESHCORE_BACKUP_VERIFIED" == 0 && "$MESHCORE_BACKUP_EXIT_CODE" == 30 ]]
	! grep -Eq 'fresh-backup|prepare-application' "$events"
	[[ "$mode" != decline || ! -s "$events" ]]
done
for mode in mismatch malformed still-dfu active-transfer active-recovery; do
	reset_case "$mode"
	[[ "$mode" != active-transfer ]] || NRF52_DFU_TRANSFER_ACTIVE=1
	[[ "$mode" != active-recovery ]] || NRF52_RECOVERY_ACTIVE=1
	if prepare_meshcore_usb_backup_before_flash backup-only < <(printf 'y\n') > "$test_tmp/output" 2>&1; then
		echo "FAIL $mode was accepted" >&2; exit 1
	fi
	[[ "$DEVICE_PORT" == /dev/ttyDFU ]]
	! grep -Eq 'fresh-backup|prepare-application' "$events"
	[[ "$mode" != active-* || ! -s "$events" ]]
done
echo 'PASS explicit one-shot OTAFIX start, same-radio primary application backup and fail-closed guards'
