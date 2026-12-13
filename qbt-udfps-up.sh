#!/bin/sh
# Per-boot bring-up of the Qualcomm ultrasonic under-display fingerprint sensor
# (qbt-udfps: Pixel 9 / 9 Pro / 9 Pro XL; not the 9 Pro Fold or 9a). Runs after
# trusty-up.sh: loads the fingerprint TA (qfs.app) into Trusty.
#
# Overrides:  QFS_APP          fingerprint TA  (default: /usr/lib/firmware/qfs.app,
#                                               from firmware-google-<dev>-fp)
#             TRUSTY_DIR       where apploader-probe lives
#                                               (default: /usr/lib/trusty-userspace)
#             QBT_UDFPS_SET_CLOCK  write this AOC udfps clock source (experiment;
#                                   default: never - it wedges the AOC)
#             QBT_UDFPS_WAIT   seconds to wait for the AOC node (default: 120)

QFS_APP=${QFS_APP:-/usr/lib/firmware/qfs.app}
TD=${TRUSTY_DIR:-/usr/lib/trusty-userspace}
WAIT=${QBT_UDFPS_WAIT:-120}

APPLOADER=""
for p in "$TD/apploader-probe" "$(dirname "$(readlink -f "$0")")/target/release/apploader-probe"; do
	[ -x "$p" ] && { APPLOADER=$p; break; }
done
[ -n "$APPLOADER" ] || { echo "qbt-udfps-up: apploader-probe not found (is trusty-userspace installed?)" >&2; exit 1; }
[ -r "$QFS_APP" ] || { echo "qbt-udfps-up: $QFS_APP missing (firmware-google-<dev>-fp)" >&2; exit 1; }

# AOC udfps clock-source write: OFF by default. Stock Android never writes
# .../aoc/control/udfps_set_clock_source in normal operation (nothing in the vendor
# image does; init only grants the fingerprint HAL permission, labelled "UDFPS clock
# compensation"). Selecting the oscillator source (1) makes the AOC configure a TDM
# for the transducer clock, which times out ("UDFPS OSC clock timeout") and wedges
# the AOC a few seconds later - audio, sensors, gestures and touch handoff all die.
# QBT_UDFPS_SET_CLOCK=<0|1|2> restores the write for experiments.
if [ -n "$QBT_UDFPS_SET_CLOCK" ]; then
	i=0
	while :; do
		CLK=$(find /sys/devices -name udfps_set_clock_source 2>/dev/null | head -1)
		[ -n "$CLK" ] && break
		i=$((i + 1))
		[ "$i" -ge "$WAIT" ] && { echo "qbt-udfps-up: gave up waiting for the AOC udfps clock node" >&2; exit 1; }
		sleep 1
	done
	echo "qbt-udfps-up: setting AOC udfps clock source $QBT_UDFPS_SET_CLOCK (experiment)"
	timeout 2 sh -c "echo $QBT_UDFPS_SET_CLOCK > $CLK" || echo "qbt-udfps-up: clock write failed" >&2
fi

echo "--- apploader ($QFS_APP) ---"
out=$("$APPLOADER" "$QFS_APP" 2>&1); rc=$?
echo "$out" | tail -3
[ "$rc" -eq 0 ] || { echo "qbt-udfps-up: loading qfs.app failed (rc $rc)" >&2; exit 1; }
echo "qbt-udfps-up: fingerprint TA loaded"
