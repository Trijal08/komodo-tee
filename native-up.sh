#!/bin/sh
Nn=$(find /sys/devices -name udfps_set_clock_source 2>/dev/null|head -1); for i in 1 2 3; do timeout 2 sh -c "echo 1 > $Nn" 2>/dev/null && break || sleep 2; done
RPMB=""; for d in /sys/class/scsi_generic/sg*; do case "$(readlink -f "$d"/device 2>/dev/null)" in *:49476) RPMB=/dev/$(basename "$d");; esac; done
[ -z "$RPMB" ] && RPMB=/dev/sg1
TD=$(readlink -f /dev/disk/by-partlabel/trusty_userdata); TDP=$(readlink -f /dev/disk/by-partlabel/trusty_persist)
echo "RPMB=$RPMB TD=$TD TDP=$TDP"
rm -rf /tmp/ss; mkdir -p /tmp/ss/persist; ln -sf "$TD" /tmp/ss/0; ln -sf "$TDP" /tmp/ss/persist/0
systemctl reset-failed sp 2>/dev/null
systemd-run --unit=sp --collect /home/user/komodo-tee/storageproxyd-musl/storageproxyd -d /dev/trusty-ipc-dev0 -r "$RPMB" -p /tmp/ss -t ufs -f 0:"$TD" -m "$TD" -f persist/0:"$TDP" >/dev/null 2>&1
sleep 7
echo "sp: $(systemctl is-active sp)"; journalctl -u sp --no-pager -o cat 2>/dev/null | tail -3
cd /home/user/komodo-tee
echo "--- apploader ---"; ./target/release/apploader-probe 2>&1 | tail -3
echo "--- keymint ---"; ./target/release/keymint-probe 2>&1 | tail -3
