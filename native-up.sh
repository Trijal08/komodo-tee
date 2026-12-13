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

# AOC udfps transducer clock (the ultrasonic sensor needs it running)
CLK=$(find /sys/devices -name udfps_set_clock_source 2>/dev/null | head -1)
if [ -n "$CLK" ]; then
	for i in 1 2 3; do timeout 2 sh -c "echo 1 > $CLK" 2>/dev/null && break || sleep 2; done
else
	echo "native-up: WARNING no AOC udfps_set_clock_source node" >&2
fi

# RPMB = the SCSI generic node of the UFS RPMB well-known LUN (49476 = 0xC144)
RPMB=""
for d in /sys/class/scsi_generic/sg*; do
	case "$(readlink -f "$d"/device 2>/dev/null)" in *:49476) RPMB=/dev/$(basename "$d") ;; esac
done
[ -n "$RPMB" ] || { echo "native-up: no RPMB scsi_generic node found" >&2; exit 1; }
TD=$(readlink -f /dev/disk/by-partlabel/trusty_userdata)
TDP=$(readlink -f /dev/disk/by-partlabel/trusty_persist)
[ -b "$TD" ] && [ -b "$TDP" ] || { echo "native-up: trusty_userdata/persist partitions missing" >&2; exit 1; }
echo "RPMB=$RPMB TD=$TD TDP=$TDP"

# storageproxyd needs the datapath symlinks to exist BEFORE launch (otherwise it
# serves zeros and the storage TA bails). One proxy per boot: never run two.
rm -rf "$SS"; mkdir -p "$SS/persist"; ln -sf "$TD" "$SS/0"; ln -sf "$TDP" "$SS/persist/0"
systemctl reset-failed "$SP" 2>/dev/null
systemd-run --unit="$SP" --collect "$STORAGEPROXYD" -d /dev/trusty-ipc-dev0 -r "$RPMB" \
	-p "$SS" -t ufs -f 0:"$TD" -m "$TD" -f persist/0:"$TDP" >/dev/null 2>&1
sleep 7
echo "$SP: $(systemctl is-active "$SP")"; journalctl -u "$SP" --no-pager -o cat 2>/dev/null | tail -3

echo "--- apploader ($QFS_APP) ---"; "$APPLOADER" "$QFS_APP" 2>&1 | tail -3
echo "--- keymint ---"; "$KEYMINT" 2>&1 | tail -3
