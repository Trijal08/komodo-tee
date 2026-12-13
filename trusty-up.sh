#!/bin/sh
# Per-boot bring-up of the AP side of the Trusty TEE (trusty-userspace), common to
# every Tensor G4 phone: storageproxyd serving Trusty's secure storage (UFS RPMB
# + the trusty_userdata / trusty_persist partitions), then the KeyMint shared
# secret + earlyBootEnded. TAs that need storage (gatekeeper, fingerprint, ...)
# work once this has run.
#
# Binaries are found next to this script (packaged layout) or in the source tree's
# target/release + storageproxyd-musl (dev layout).
# Overrides:  TRUSTY_DIR   binary dir           (default: this script's directory)
#             TRUSTY_SS    storage root         (default: /run/trusty-userspace/ss)
#             TRUSTY_SP    storageproxyd unit   (default: trusty-storageproxyd)
#             TRUSTY_WAIT  seconds to wait for devices (default: 120)

D=${TRUSTY_DIR:-$(dirname "$(readlink -f "$0")")}
SS=${TRUSTY_SS:-/run/trusty-userspace/ss}
SP=${TRUSTY_SP:-trusty-storageproxyd}
WAIT=${TRUSTY_WAIT:-120}

bin() {
	for p in "$D/$1" "$D/target/release/$1" "$D/storageproxyd-musl/$1"; do
		[ -x "$p" ] && { echo "$p"; return 0; }
	done
	echo "trusty-up: cannot find $1 under $D" >&2
	return 1
}
STORAGEPROXYD=$(bin storageproxyd) || exit 1
KEYMINT=$(bin keymint-probe) || exit 1

# At boot this can run before the Trusty driver, the RPMB sg node or the partition
# links exist: wait for each, and fail (non-zero, so systemd retries) rather than
# continue half-ready.
wait_for() { # <what> <test command...>
	what=$1; shift
	i=0
	while ! "$@" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -ge "$WAIT" ] && { echo "trusty-up: gave up waiting for $what" >&2; return 1; }
		sleep 1
	done
	[ "$i" -gt 0 ] && echo "trusty-up: $what ready after ${i}s"
	return 0
}
rpmb_node() {
	# RPMB = the SCSI generic node of the UFS RPMB well-known LUN (49476 = 0xC144)
	RPMB=""
	for d in /sys/class/scsi_generic/sg*; do
		case "$(readlink -f "$d"/device 2>/dev/null)" in *:49476) RPMB=/dev/$(basename "$d") ;; esac
	done
	[ -n "$RPMB" ]
}

wait_for "Trusty IPC device" test -c /dev/trusty-ipc-dev0 || exit 1
wait_for "UFS RPMB sg node" rpmb_node || exit 1
wait_for "trusty partitions" test -b /dev/disk/by-partlabel/trusty_userdata -a -b /dev/disk/by-partlabel/trusty_persist || exit 1

TD=$(readlink -f /dev/disk/by-partlabel/trusty_userdata)
TDP=$(readlink -f /dev/disk/by-partlabel/trusty_persist)
echo "RPMB=$RPMB TD=$TD TDP=$TDP"

# storageproxyd needs the datapath symlinks to exist BEFORE launch (otherwise it
# serves zeros and the storage TA bails). One proxy per boot: never run two.
if systemctl is-active -q "$SP"; then
	echo "$SP already running (re-run): keeping it"
else
	rm -rf "$SS"; mkdir -p "$SS/persist"; ln -sf "$TD" "$SS/0"; ln -sf "$TDP" "$SS/persist/0"
	systemctl reset-failed "$SP" 2>/dev/null
	systemd-run --unit="$SP" --collect "$STORAGEPROXYD" -d /dev/trusty-ipc-dev0 -r "$RPMB" \
		-p "$SS" -t ufs -f 0:"$TD" -m "$TD" -f persist/0:"$TDP" >/dev/null 2>&1
	sleep 7
fi
echo "$SP: $(systemctl is-active "$SP")"; journalctl -u "$SP" --no-pager -o cat 2>/dev/null | tail -3
systemctl is-active -q "$SP" || { echo "trusty-up: storageproxyd is not running" >&2; exit 1; }

echo "--- keymint ---"; "$KEYMINT" 2>&1 | tail -3
echo "trusty-up: Trusty userspace is up"
