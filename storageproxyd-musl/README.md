# storageproxyd-musl

Builds AOSP's `storageproxyd` (the Trusty secure-storage proxy) natively for
Alpine/musl, so the fingerprint TA's storage works with no bionic/chroot.

Only the Android-only dependencies are replaced (see `src/stubs.c`): vold/fstab
A/B-OTA checkpointing, the binder notification thread, `property_set`, the
wakelock, and the watchdog. The functional core - tipc, RPMB over `SG_IO`, and
the file-backed storage (`proxy.c`, `ipc.c`, `rpmb.c`, `storage.c`) - is the
unmodified AOSP source, compiled against `shim/` for the handful of
glibc/bionic headers musl lacks.

Build (on-device, pmOS): place the AOSP `system/core/trusty/{storage,libtrusty}`
under `aosp/` and the storage interface include under `iface/include`, then
`make`. Run as the sole storage proxy of the boot:
  storageproxyd -d /dev/trusty-ipc-dev0 -r <rpmb_sg> -t ufs -p <datadir> \
    -f 0:<trusty_userdata> -f persist/0:<trusty_persist>

## Two musl gotchas (fixed)

- **`__packed`**: musl/gcc leaves `__packed` undefined, so `struct … } __packed;`
  parses as a *variable declaration*, not a packing attribute - the SCSI CDB and
  the storage wire structs come out unpacked and the TA rejects every RPMB/op.
  Fixed with `-D'__packed=__attribute__((packed))'` (see Makefile).
- **Datapath symlinks**: the proxy serves zeros ("pending symlink, forcing read
  result 0") until the `<datapath>/<fsid>` symlinks exist. Pre-create them (see
  `run.sh`), as Android's init / the chroot launcher does.

Verified on komodo (fresh boot, sole proxy): connects to the storage TA, does
RPMB, and serves trusty_userdata/trusty_persist from the real partitions.
