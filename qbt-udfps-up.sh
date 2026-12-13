#!/bin/sh
# Per-boot bring-up of the Qualcomm ultrasonic under-display fingerprint sensor
# (qbt-udfps: Pixel 9 / 9 Pro / 9 Pro XL; not the 9 Pro Fold or 9a). Runs after
# trusty-up.sh: starts the AOC's udfps transducer clock and loads the
# fingerprint TA (qfs.app) into Trusty.
#
# Overrides:  QFS_APP          fingerprint TA  (default: /usr/lib/firmware/qfs.app,
#                                               from firmware-google-<dev>-fp)
#             TRUSTY_DIR       where apploader-probe lives
#                                               (default: /usr/lib/trusty-userspace)
#             QBT_UDFPS_WAIT   seconds to wait for the AOC (default: 120)

QFS_APP=${QFS_APP:-/usr/lib/firmware/qfs.app}
TD=${TRUSTY_DIR:-/usr/lib/trusty-userspace}
WAIT=${QBT_UDFPS_WAIT:-120}

APPLOADER=""
for p in "$TD/apploader-probe" "$(dirname "$(readlink -f "$0")")/target/release/apploader-probe"; do
	[ -x "$p" ] && { APPLOADER=$p; break; }
done
[ -n "$APPLOADER" ] || { echo "qbt-udfps-up: apploader-probe not found (is trusty-userspace installed?)" >&2; exit 1; }
[ -r "$QFS_APP" ] || { echo "qbt-udfps-up: $QFS_APP missing (firmware-google-<dev>-fp)" >&2; exit 1; }

# the AOC (a module that boots its own firmware) may come up after us
i=0
while :; do
	CLK=$(find /sys/devices -name udfps_set_clock_source 2>/dev/null | head -1)
	[ -n "$CLK" ] && break
	i=$((i + 1))
	[ "$i" -ge "$WAIT" ] && { echo "qbt-udfps-up: gave up waiting for the AOC udfps clock node" >&2; exit 1; }
	sleep 1
done
[ "$i" -gt 0 ] && echo "qbt-udfps-up: AOC udfps clock node ready after ${i}s"

# AOC udfps transducer clock (the ultrasonic sensor needs it running)
ok=""
for i in 1 2 3 4 5; do timeout 2 sh -c "echo 1 > $CLK" 2>/dev/null && { ok=1; break; } || sleep 2; done
[ -n "$ok" ] || { echo "qbt-udfps-up: could not start the udfps clock ($CLK)" >&2; exit 1; }

echo "--- apploader ($QFS_APP) ---"
out=$("$APPLOADER" "$QFS_APP" 2>&1); rc=$?
echo "$out" | tail -3
[ "$rc" -eq 0 ] || { echo "qbt-udfps-up: loading qfs.app failed (rc $rc)" >&2; exit 1; }
echo "qbt-udfps-up: fingerprint TA loaded"
