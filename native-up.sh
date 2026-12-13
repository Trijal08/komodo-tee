#!/bin/sh
# Per-boot bring-up of the native (chroot-free) fingerprint stack:
#   AOC udfps transducer clock -> storageproxyd on the real trusty partitions ->
#   load qfs.app via the apploader -> KeyMint shared secret + earlyBootEnded.
#
# Layout-agnostic: binaries are found next to this script (packaged layout), or in
# the source tree's target/release + storageproxyd-musl (dev layout).
# Overrides:  KOMODO_FP_DIR  binary dir      (default: this script's directory)
#             QFS_APP        fingerprint TA  (default: /usr/lib/firmware/qfs.app,
#                                             from firmware-google-<dev>-fp)
#             KOMODO_FP_SS   storage root    (default: /run/komodo-fp-native/ss)
#             KOMODO_FP_SP   storageproxyd unit name (default: komodo-fp-sp)

D=${KOMODO_FP_DIR:-$(dirname "$(readlink -f "$0")")}
QFS_APP=${QFS_APP:-/usr/lib/firmware/qfs.app}
SS=${KOMODO_FP_SS:-/run/komodo-fp-native/ss}
SP=${KOMODO_FP_SP:-komodo-fp-sp}

bin() {
	for p in "$D/$1" "$D/target/release/$1" "$D/storageproxyd-musl/$1"; do
		[ -x "$p" ] && { echo "$p"; return 0; }
	done
	echo "native-up: cannot find $1 under $D" >&2
	return 1
}
STORAGEPROXYD=$(bin storageproxyd) || exit 1
APPLOADER=$(bin apploader-probe) || exit 1
KEYMINT=$(bin keymint-probe) || exit 1

# At boot this can run before the AOC (a module that boots its own firmware), the
# Trusty driver, the RPMB sg node or the partition links exist: wait for each,
# and fail (non-zero, so systemd retries) rather than continue half-ready.
WAIT=${KOMODO_FP_WAIT:-120}
wait_for() { # <what> <test command...>
	what=$1; shift
	i=0
	while ! "$@" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -ge "$WAIT" ] && { echo "native-up: gave up waiting for $what" >&2; return 1; }
		sleep 1
	done
	[ "$i" -gt 0 ] && echo "native-up: $what ready after ${i}s"
	return 0
}
clk_node() { CLK=$(find /sys/devices -name udfps_set_clock_source 2>/dev/null | head -1); [ -n "$CLK" ]; }
rpmb_node() {
	# RPMB = the SCSI generic node of the UFS RPMB well-known LUN (49476 = 0xC144)
	RPMB=""
	for d in /sys/class/scsi_generic/sg*; do
		case "$(readlink -f "$d"/device 2>/dev/null)" in *:49476) RPMB=/dev/$(basename "$d") ;; esac
	done
	[ -n "$RPMB" ]
}

wait_for "Trusty IPC device" test -c /dev/trusty-ipc-dev0 || exit 1
wait_for "AOC udfps clock node" clk_node || exit 1
wait_for "UFS RPMB sg node" rpmb_node || exit 1
wait_for "trusty partitions" test -b /dev/disk/by-partlabel/trusty_userdata -a -b /dev/disk/by-partlabel/trusty_persist || exit 1

# AOC udfps transducer clock (the ultrasonic sensor needs it running)
ok=""
for i in 1 2 3 4 5; do timeout 2 sh -c "echo 1 > $CLK" 2>/dev/null && { ok=1; break; } || sleep 2; done
[ -n "$ok" ] || { echo "native-up: could not start the udfps clock ($CLK)" >&2; exit 1; }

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
systemctl is-active -q "$SP" || { echo "native-up: storageproxyd is not running" >&2; exit 1; }

echo "--- apploader ($QFS_APP) ---"
out=$("$APPLOADER" "$QFS_APP" 2>&1); rc=$?
echo "$out" | tail -3
[ "$rc" -eq 0 ] || { echo "native-up: loading qfs.app failed (rc $rc)" >&2; exit 1; }
echo "--- keymint ---"; "$KEYMINT" 2>&1 | tail -3
echo "native-up: fingerprint stack is up"
