# komodo-tee

Native-Linux (Alpine/musl) access to the Trusty secure world on Pixel 9 Pro XL
(komodo), with **no Android userspace** — no bionic, no binder, no
servicemanager, no chroot. The foundation for a chroot-free fingerprint stack.

## Layers

- **`trusty/`** — native tipc transport over `/dev/trusty-ipc-dev0` (ours,
  Apache-2.0). Mirrors AOSP's `libtrusty` with zero Android dependency.
- **`keymint-probe/`** — talks to the Trusty KeyMint TA directly over tipc using
  the AOSP `kmr-wire` message types (ours, Apache-2.0). Device-verified:
  `GetHardwareInfo` round-trips to `com.android.trusty.keymint` natively.

## Vendored (upstream AOSP, Apache-2.0)

- **`kmr-wire/`**, **`kmr-derive/`** — copied verbatim from AOSP
  `system/keymint/{wire,derive}`. Built with cargo (Google ships the
  `Cargo.toml` for exactly this). Not our code; re-vendor from upstream rather
  than fork.

## Status

Transport + KeyMint channel proven chroot-free. Next: KeyMint ISharedSecret
(session key), Gatekeeper (enrol HAT), storageproxyd (secure storage) for musl,
and the `qfs` fingerprint TA (QFSM) — then wire into tee-fprintd and delete the
chroot + `qfp-daemon`/`libqfp*` blobs.
