#!/bin/sh
# Run as the SOLE storage proxy of the boot (two per boot desync Trusty storage).
# Pre-create the datapath symlinks the TA's files map to, else the proxy serves
# zeros ("pending symlink") and the TA rejects the superblock.
set -e
DATA=/run/sp-data
mkdir -p "$DATA/persist"
ln -sfn /dev/sda9 "$DATA/0"           # trusty_userdata
ln -sfn /dev/sda8 "$DATA/persist/0"   # trusty_persist
exec ./storageproxyd -d /dev/trusty-ipc-dev0 -r /dev/sg1 -t ufs -p "$DATA" \
    -f 0:/dev/sda9 -f persist/0:/dev/sda8 -m /dev/sda9
