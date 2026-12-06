#!/usr/bin/env bash

# Hermetic integration/static checks for the Linux MeshCore backup gate.
# No hardware, network access, package installation, or firmware commands are used.

set -uo pipefail

TEST_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${TEST_DIR}/.." && pwd)"
FIRMWARE_SCRIPT="${REPO_DIR}/mcfirmware.sh"
BACKUP_HELPER="${REPO_DIR}/tools/meshcore_backup.py"
FAILURES=0

fail() {
	printf 'FAIL: %s\n' "$1" >&2
	FAILURES=$((FAILURES + 1))
}

pass() {
	printf 'PASS: %s\n' "$1"
}

extract_function() {
	local function_name="$1"
	awk -v signature="${function_name}() {" '
		$0 == signature { copying = 1 }
		copying { print }
		copying && $0 == "}" { exit }
	' "$FIRMWARE_SCRIPT"
}

extract_backup_region() {
	awk '
		/^resolve_meshcore_backup_tool\(\) \{/ { copying = 1 }
		/^print_nrfutil_dfu_command\(\) \{/ { exit }
		copying { print }
	' "$FIRMWARE_SCRIPT"
}

if [[ ! -r "$FIRMWARE_SCRIPT" ]]; then
	printf 'FAIL: cannot read %s\n' "$FIRMWARE_SCRIPT" >&2
	exit 1
fi

# Load only the backup integration functions. Removing the /dev/tty input
# redirections lets each case provide deterministic prompt responses on stdin.
BACKUP_REGION="$(extract_backup_region | sed -E 's@[[:space:]]*<[[:space:]]*/dev/tty@@g')"
if [[ -z "$BACKUP_REGION" ]]; then
	printf 'FAIL: could not extract the MeshCore backup integration functions\n' >&2
	exit 1
fi
eval "$BACKUP_REGION"

TEST_TMP="$(mktemp -d)"
case "$TEST_TMP" in
	/tmp/*|/var/tmp/*) ;;
	*) printf 'FAIL: unexpected temporary directory: %s\n' "$TEST_TMP" >&2; exit 1 ;;
esac
trap 'rm -rf -- "$TEST_TMP"' EXIT

FAKE_ARCHIVE="${TEST_TMP}/backup.json"
printf '{}\n' > "$FAKE_ARCHIVE"
FAKE_MODE=safe
BACKUP_CALLED_FILE="${TEST_TMP}/backup-called"

# Replace every external operation reached by the request function.
ensure_command() {
	return 0
}

resolve_meshcore_backup_tool() {
	printf '%s\n' fake_helper
}

ensure_meshcore_backup_python() {
	printf '%s\n' fake_backup_python
}

meshcore_linux_usb_identity_args() {
	return 0
}

fake_backup_python() {
	local operation="${2:-}"
	if [[ "$operation" == "backup" ]]; then
		printf 'called\n' >> "$BACKUP_CALLED_FILE"
	fi

	case "$FAKE_MODE" in
		non_json)
			printf 'helper diagnostic, but no JSON summary\n'
			return 0
			;;
		unsafe|partial)
			printf '{"ok": true,"exit_code": 0,"archive": "%s","path": "%s","completeness": "partial","safe_for_wipe": false}\n' \
				"$FAKE_ARCHIVE" "$FAKE_ARCHIVE"
			if [[ "$operation" == "verify" && ( "$FAKE_MODE" == unsafe || "$*" == *--require-safe-for-wipe* ) ]]; then
				return 40
			fi
			return 0
			;;
		safe)
			printf '{"ok": true,"exit_code": 0,"archive": "%s","path": "%s","completeness": "complete","safe_for_wipe": true}\n' \
				"$FAKE_ARCHIVE" "$FAKE_ARCHIVE"
			return 0
			;;
		*)
			printf 'unknown fake mode\n' >&2
			return 99
			;;
	esac
}

run_request() {
	local action="$1"
	local responses="$2"
	local output_file="${TEST_TMP}/request-output"

	printf '%b' "$responses" | request_meshcore_usb_backup_before_flash \
		"$action" /dev/ttyFAKE 'Test nRF52' companion test-if00 \
		>"$output_file" 2>&1
	REQUEST_RC=${PIPESTATUS[1]}
	REQUEST_OUTPUT="$(<"$output_file")"
}

# Exit status alone is not proof that a usable backup exists. A wipe must stay
# blocked when the helper does not emit its documented JSON summary.
FAKE_MODE=non_json
rm -f -- "$BACKUP_CALLED_FILE"
run_request flash-wipe '\n\n'
if (( REQUEST_RC == 0 )); then
	fail 'non-JSON helper output with exit 0 authorized a destructive wipe'
else
	pass 'non-JSON helper output cannot authorize a destructive wipe'
fi

# Even internally consistent exit-0 JSON is not wipe-safe unless the summary
# explicitly says safe_for_wipe=true (and the archive is verifiable).
FAKE_MODE=unsafe
rm -f -- "$BACKUP_CALLED_FILE"
run_request flash-wipe '\n\n'
if (( REQUEST_RC == 0 )); then
	fail 'safe_for_wipe=false helper summary authorized a destructive wipe'
else
	pass 'unsafe helper summary cannot authorize a destructive wipe'
fi

# An unrecognised answer must not be interpreted as an intentional "no" and
# silently authorize an update. Re-prompting and then making a backup, or
# rejecting EOF, are both safe outcomes.
FAKE_MODE=safe
rm -f -- "$BACKUP_CALLED_FILE"
run_request flash-update 'definitely-not-a-choice\n\n'
if (( REQUEST_RC == 0 )) && [[ ! -s "$BACKUP_CALLED_FILE" ]]; then
	fail 'invalid Y/n input silently skipped backup and authorized update'
else
	pass 'invalid Y/n input cannot silently skip backup'
fi

# Collecting a backup must not ask for flash permission yet. Exercise the
# two stages in the same shell, as main does, for safe/partial/failed/skipped
# snapshots; the result must be reset for every attempt.
FAKE_MODE=safe
if request_meshcore_usb_backup_before_flash backup-only /dev/ttyFAKE Test auto test-if00 \
	< <(printf 'y\n') >"${TEST_TMP}/two-stage" 2>&1 \
	&& [[ "$MESHCORE_BACKUP_VERIFIED" == 1 && "$MESHCORE_BACKUP_WIPE_SAFE" == 1 ]] \
	&& confirm_meshcore_usb_backup_for_action flash-wipe </dev/null; then
	pass 'safe backup is collected before a separately authorized flash action'
else
	fail 'two-stage safe backup failed'
fi

FAKE_MODE=partial
if request_meshcore_usb_backup_before_flash backup-only /dev/ttyFAKE Test auto test-if00 \
	< <(printf 'y\n') >"${TEST_TMP}/two-stage" 2>&1 \
	&& [[ "$MESHCORE_BACKUP_VERIFIED" == 1 && "$MESHCORE_BACKUP_WIPE_SAFE" == 0 ]] \
	&& confirm_meshcore_usb_backup_for_action flash-update </dev/null \
	&& ! confirm_meshcore_usb_backup_for_action flash-wipe < <(printf '\n') 2>/dev/null \
	&& confirm_meshcore_usb_backup_for_action flash-wipe < <(printf 'WIPE WITHOUT BACKUP\n') 2>/dev/null; then
	pass 'partial backup permits update but still requires an explicit wipe override'
else
	fail 'two-stage partial backup lost its wipe safety guard'
fi

FAKE_MODE=non_json
if request_meshcore_usb_backup_before_flash backup-only /dev/ttyFAKE Test auto test-if00 \
	< <(printf 'y\n') >"${TEST_TMP}/two-stage" 2>&1 \
	&& [[ "$MESHCORE_BACKUP_VERIFIED" == 0 && "$MESHCORE_BACKUP_WIPE_SAFE" == 0 ]] \
	&& ! confirm_meshcore_usb_backup_for_action flash-update < <(printf '\n') 2>/dev/null \
	&& confirm_meshcore_usb_backup_for_action flash-update < <(printf 'yes\n') 2>/dev/null; then
	pass 'failed backup clears earlier success and requires explicit update consent'
else
	fail 'two-stage failed backup reused stale success or bypassed consent'
fi

if request_meshcore_usb_backup_before_flash backup-only /dev/ttyFAKE Test auto test-if00 \
	< <(printf 'n\n') >"${TEST_TMP}/two-stage" 2>&1 \
	&& [[ "$MESHCORE_BACKUP_REQUESTED" == 0 ]] \
	&& confirm_meshcore_usb_backup_for_action flash-update </dev/null \
	&& ! confirm_meshcore_usb_backup_for_action flash-wipe < <(printf '\n') 2>/dev/null; then
	pass 'skipping backup permits update but does not authorize erase'
else
	fail 'skipped backup lost action-specific safety'
fi
[[ -f "$FAKE_ARCHIVE" ]] && pass 'backup archive is retained independently of flashing' \
	|| fail 'backup archive was removed'

# Verify the live entry points, not just the request helper: both ESP32 paths
# and nRF52 must collect the backup ahead of the action/confirmation and any
# reset/write. Echo-only exits before any firmware operation.
if python3 - "$FIRMWARE_SCRIPT" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text()
main = source[source.index('# MAIN\n'):]
esp, nrf = main.split('\n\techo "nrf52 device"', 1)
backup = esp.index('prepare_meshcore_usb_backup_before_flash backup-only')
assert esp.count('choose_flash_execution_mode') == 2
for branch in esp[backup:].split('EXECUTION_MODE=')[1:]:
    assert branch.index('choose_flash_execution_mode') < branch.index('prepare_esp32_flash_session')
    assert branch.index('exit 0') < branch.index('prepare_esp32_flash_session')
assert nrf.index('prepare_meshcore_usb_backup_before_flash backup-only') < nrf.index('Choose firmware action')
assert nrf.index('confirm_meshcore_usb_backup_for_action') < nrf.index('choose_flash_execution_mode')
assert nrf.index('choose_flash_execution_mode') < nrf.index('run_nrf52_dfu_package_buttonless')
assert nrf.index('exit 0', nrf.index('choose_flash_execution_mode')) < nrf.index('run_nrf52_dfu_package_buttonless')
assert 'request_meshcore_usb_backup_before_flash' not in nrf  # No duplicate late prompt.
PY
then
	pass 'Linux ESP32/nRF52 backup precedes flash confirmation and echo-only performs no firmware write'
else
	fail 'Linux backup/confirmation/firmware operation ordering is wrong'
fi

(
	SELECTED_ROLE_FILE="${TEST_TMP}/selected-role"
	DEVICE_PORT_FILE="${TEST_TMP}/selected-port"
	DEVICE_PORT_NAME_FILE="${TEST_TMP}/selected-by-id"
	DEVICE_PORT=/dev/ttySTALE
	DEVICE='Test radio'
	printf 'test-if02\n' > "$DEVICE_PORT_NAME_FILE"
	canonicalize_meshcore_primary_usb_selection() {
		[[ "$1" == /dev/ttySTALE && "$2" == test-if02 ]] || return 1
		DEVICE_PORT=/dev/ttyPRIMARY
		DEVICE_BY_ID_NAME=test-if00
	}
	prepare_serial_port_for_flash() { [[ "$1" == /dev/ttyPRIMARY ]]; }
	nrf52_port_is_dfu_before_meshcore_backup() { return 1; }
	request_meshcore_usb_backup_before_flash() {
		[[ "$1" == backup-only && "$2" == /dev/ttyPRIMARY && "$5" == test-if00 ]]
	}
	prepare_meshcore_usb_backup_before_flash backup-only || exit 1
	[[ "$(<"$DEVICE_PORT_FILE")" == /dev/ttyPRIMARY ]] || exit 1
	# Identity resolution failure must stop even the read of private state.
	canonicalize_meshcore_primary_usb_selection() { return 1; }
	request_meshcore_usb_backup_before_flash() { touch "${TEST_TMP}/unexpected-backup"; }
	if prepare_meshcore_usb_backup_before_flash backup-only; then exit 1; fi
	[[ ! -e "${TEST_TMP}/unexpected-backup" ]]
	# An already-DFU nRF52 cannot answer the MeshCore USB API. It must skip the
	# impossible backup before serial preparation or any private-state reads,
	# while preserving the later action-specific confirmation.
	canonicalize_meshcore_primary_usb_selection() {
		DEVICE_PORT=/dev/ttyPRIMARY
		DEVICE_BY_ID_NAME=test-if00
	}
	nrf52_port_is_dfu_before_meshcore_backup() { return 0; }
	offer_otafix_application_for_backup() { return 1; }
	prepare_serial_port_for_flash() { touch "${TEST_TMP}/unexpected-serial-prep"; }
	request_meshcore_usb_backup_before_flash() { touch "${TEST_TMP}/unexpected-backup"; }
	rm -f "${TEST_TMP}/unexpected-serial-prep" "${TEST_TMP}/unexpected-backup"
	prepare_meshcore_usb_backup_before_flash backup-only || exit 1
	[[ "$MESHCORE_BACKUP_REQUESTED" == 1 && "$MESHCORE_BACKUP_VERIFIED" == 0 \
		&& "$MESHCORE_BACKUP_WIPE_SAFE" == 0 && "$MESHCORE_BACKUP_EXIT_CODE" == 30 ]]
	[[ ! -e "${TEST_TMP}/unexpected-serial-prep" && ! -e "${TEST_TMP}/unexpected-backup" ]]
) && pass 'early backup resolves identity, fails closed on loss, and skips known DFU mode' \
	|| fail 'early backup lost its USB-identity or DFU preflight gate'

# Auto-detection runs before the final backup gate. It therefore must remain a
# read-only classification step and contain no direct or transitive baud-touch /
# DFU transition before its own early backup gate.
AUTODETECT_SOURCE="$(extract_function autodetect_device)"
AUTODETECT_BEFORE_BACKUP="${AUTODETECT_SOURCE%%request_meshcore_usb_backup_before_flash*}"
SERIAL_RECOVERY_SOURCE="$(extract_function offer_serial_port_recovery)"
PREBACKUP_RESET_CHAIN=''
for probe_name in probe_esptool probe_esptool_mac; do
	if grep -Eq "(^|[^[:alnum:]_])${probe_name}([^[:alnum:]_]|$)" <<<"$AUTODETECT_BEFORE_BACKUP"; then
		probe_source="$(extract_function "$probe_name")"
		unguarded_calls="$(grep -E "(^|[^[:alnum:]_])${probe_name}([^[:alnum:]_]|$)" <<<"$AUTODETECT_BEFORE_BACKUP" \
			| grep -Ev "MESH_DISABLE_1200_RECOVERY=1[[:space:]]+${probe_name}([^[:alnum:]_]|$)" || true)"
		if [[ -n "$unguarded_calls" ]] \
			&& grep -Eq '(^|[^[:alnum:]_])offer_serial_port_recovery([^[:alnum:]_]|$)' <<<"$probe_source" \
			&& grep -Eq -- 'stty.*[[:space:]]1200|--baud[[:space:]]+1200|--touch[[:space:]]+1200' <<<"$SERIAL_RECOVERY_SOURCE"; then
			PREBACKUP_RESET_CHAIN="${probe_name} -> offer_serial_port_recovery -> 1200 baud"
			break
		fi
		if grep -Eq '(^|[^[:alnum:]_])offer_serial_port_recovery([^[:alnum:]_]|$)' <<<"$probe_source" \
			&& ! grep -Fq 'MESH_DISABLE_1200_RECOVERY' <<<"$probe_source"; then
			PREBACKUP_RESET_CHAIN="${probe_name} ignores its pre-backup 1200-recovery guard"
			break
		fi
	fi
done
if [[ -z "$AUTODETECT_SOURCE" ]]; then
	fail 'could not extract autodetect_device for the pre-backup ordering check'
elif grep -Eq -- '--baud[[:space:]]+1200|stty.*[[:space:]]1200|--touch[[:space:]]+1200' <<<"$AUTODETECT_BEFORE_BACKUP"; then
	fail 'autodetect_device can trigger 1200 baud before the MeshCore backup gate'
elif [[ -n "$PREBACKUP_RESET_CHAIN" ]]; then
	fail "autodetect_device has a pre-backup reset chain: ${PREBACKUP_RESET_CHAIN}"
else
	pass 'autodetect_device performs no 1200-baud transition before backup'
fi

# The helper owns the dependency contract; the shell must invoke its repair
# and version-reporting entry point with the very same Python used for backup.
DEPENDENCIES_SOURCE="$(extract_function ensure_meshcore_backup_python)"
if grep -Fq -- '"$venv_python" "$helper" dependencies --install --text >&2' <<<"$DEPENDENCIES_SOURCE" \
	&& ! grep -Fq -- 'dependency_probe' <<<"$DEPENDENCIES_SOURCE"; then
	pass 'mcfirmware.sh delegates API checks, version reporting, and repair to the helper'
else
	fail 'mcfirmware.sh does not use the shared dependency check/repair contract'
fi

# Exercise the actual launcher function with an existing fake venv. Its
# stdout must contain only the Python path, never diagnostics; failure must
# propagate and never provide a usable interpreter to the flashing gate.
(
	eval "$DEPENDENCIES_SOURCE"
	FIRMWARE_ROOT="${TEST_TMP}/cache with spaces"
	mkdir -p "${FIRMWARE_ROOT}/tools/meshcore-backup-venv/bin"
	EXPECTED_PYTHON="${FIRMWARE_ROOT}/tools/meshcore-backup-venv/bin/python"
	cp "${TEST_DIR}/fixtures/meshcore_backup_dependency_python.sh" "$EXPECTED_PYTHON"
	chmod +x "$EXPECTED_PYTHON"
	export MESHFIRMWARE_TEST_DEPENDENCY_EXIT=0
	ACTUAL="$(ensure_meshcore_backup_python 'helper with spaces.py')" || exit 1
	[[ "$ACTUAL" == "$EXPECTED_PYTHON" ]] || exit 1
	export MESHFIRMWARE_TEST_DEPENDENCY_EXIT=10
	ACTUAL="$(ensure_meshcore_backup_python 'helper with spaces.py')" && exit 1
	[[ -z "$ACTUAL" ]]
) && pass 'dependency launcher keeps diagnostics off stdout and fails closed' \
	|| fail 'dependency launcher lost its interpreter/output/failure contract'

# A cached helper is executable code and owns the archive safety contract. The
# launcher must reject an older helper instead of trusting its historical
# safe_for_wipe decision.
HELPER_VERSION="$(sed -n 's/^TOOL_VERSION = "\([^"]*\)"$/\1/p' "$BACKUP_HELPER" | head -n1)"
RESOLVER_SOURCE="$(extract_function resolve_meshcore_backup_tool)"
if [[ -z "$HELPER_VERSION" ]]; then
	fail 'could not read the bundled backup helper contract version'
elif ! grep -Fq -- "MESHCORE_BACKUP_TOOL_VERSION=\"${HELPER_VERSION}\"" "$FIRMWARE_SCRIPT"; then
	fail 'mcfirmware.sh helper contract version does not match the bundled helper'
elif ! grep -Fq -- 'meshcore_backup_tool_version_matches "$cached_tool"' <<<"$RESOLVER_SOURCE"; then
	fail 'mcfirmware.sh can reuse a cached helper without checking its contract version'
elif ! grep -Fq -- 'meshcore_backup_tool_version_matches "$partial_tool"' <<<"$RESOLVER_SOURCE"; then
	fail 'mcfirmware.sh can install a downloaded helper without checking its contract version'
else
	pass "mcfirmware.sh pins the backup helper contract at ${HELPER_VERSION}"
fi

HELPER_SHA256="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$BACKUP_HELPER")"
VERSION_CHECK_SOURCE="$(extract_function meshcore_backup_tool_version_matches)"
if ! grep -Fq -- "MESHCORE_BACKUP_TOOL_SHA256=\"${HELPER_SHA256}\"" "$FIRMWARE_SCRIPT"; then
	fail 'mcfirmware.sh helper SHA-256 pin does not match the bundled helper'
elif ! grep -Fq -- '[[ "$actual_hash" == "$MESHCORE_BACKUP_TOOL_SHA256" ]]' <<<"$VERSION_CHECK_SOURCE"; then
	fail 'mcfirmware.sh does not enforce its helper SHA-256 pin'
else
	pass "mcfirmware.sh pins the backup helper SHA-256 at ${HELPER_SHA256}"
fi

if (( FAILURES != 0 )); then
	printf '%d MeshCore backup integration test(s) failed.\n' "$FAILURES" >&2
	exit 1
fi

printf 'All mcfirmware.sh backup integration tests passed.\n'
