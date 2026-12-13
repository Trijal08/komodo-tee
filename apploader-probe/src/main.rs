// SPDX-License-Identifier: Apache-2.0
//! Load a Trusty app (qfs.app, the fingerprint TA) into the TEE via the
//! apploader, natively over tipc - the app package is handed over as a dma-buf
//! (shared memory). Then connect to the fingerprint TA to prove it is up.
//! No bionic, no Android apploader binary, no chroot.

use std::os::fd::AsRawFd;
use trusty::{dmabuf_with, Channel, TRUSTY_SHARE};

const APPLOADER_PORT: &str = "com.android.trusty.apploader";
const APPLOADER_CMD_LOAD: u32 = 0;
const APPLOADER_RESP_BIT: u32 = 1;
const QFS_PORT: &str = "com.android.trusty.qfs";

fn main() {
    // qfs.app: argv[1], else $QFS_APP, else the firmware-google-<dev>-fp location.
    let path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("QFS_APP").ok())
        .unwrap_or_else(|| "/usr/lib/firmware/qfs.app".into());
    let pkg = std::fs::read(&path).expect("read app package");
    println!("package {path} = {} bytes", pkg.len());

    // Copy the package into a dma-buf and hand it to the apploader.
    let dmabuf = dmabuf_with(&pkg).expect("alloc+fill dma-buf");
    let mut ch = Channel::connect(APPLOADER_PORT).expect("connect to apploader TA");

    let hdr = APPLOADER_CMD_LOAD.to_le_bytes();
    let req = (pkg.len() as u64).to_le_bytes();
    ch.send_msg(&[&hdr, &req], &[(dmabuf.as_raw_fd(), TRUSTY_SHARE)])
        .expect("send load message");

    let mut buf = [0u8; 64];
    let n = ch.recv(&mut buf).expect("recv response");
    assert!(n >= 8, "short apploader response");
    let cmd = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let error = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    println!("apploader resp: cmd={cmd:#x} error={error}");
    // apploader errors (trusty apploader.h): 0 OK, 6 ALREADY_EXISTS (loaded earlier
    // this boot: fine, keeps re-runs idempotent), anything else is a real failure
    // and must fail the bring-up so systemd can retry it.
    if cmd != (APPLOADER_CMD_LOAD | APPLOADER_RESP_BIT) || !(error == 0 || error == 6) {
        println!("load failed (apploader cmd {cmd:#x} error {error})");
        std::process::exit(1);
    }
    println!("{}", if error == 6 { "qfs.app already loaded" } else { "qfs.app LOADED natively" });

    // The qfs TA is SINGLE-CLIENT and begins loading its framework from secure
    // storage on the first client connect. Verifying here by connecting then
    // immediately dropping the channel can abort that load, so the real client
    // (enroll) then sees a half-initialised TA. Skip the verify connect unless
    // explicitly asked, so enroll is the SOLE and FIRST qfs client.
    if std::env::var("QFS_VERIFY").is_ok() {
        match Channel::connect(QFS_PORT) {
            Ok(_) => println!("CONNECTED to {QFS_PORT} - fingerprint TA reachable natively!"),
            Err(e) => println!("{QFS_PORT} connect: {e}"),
        }
    } else {
        println!("qfs.app loaded (verify-connect skipped; enroll is sole client)");
    }
}
