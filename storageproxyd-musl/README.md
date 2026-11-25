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
