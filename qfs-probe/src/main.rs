// SPDX-License-Identifier: Apache-2.0
//! Native qfs (fingerprint TA) QFSM client: set up the MSFQ shared-memory queue
//! and send a decoded command, reading the response back out of shared memory.
//! No binder, no qfp-daemon, no chroot - talks straight to com.android.trusty.qfs.
//!
//! MSFQ doorbell (80 bytes, reverse-engineered from the kernel ring dump):
//!   [MSFQ][buf0_size][0][0]  [MSFQ][buf1_size][0][0]      two buffer descriptors
//!   [seqA][1][buf0_size][0][0][0]  [seqA+1][1][buf1_size][0][0][0]  ring entries
//! Command in buf0: [u32 cmd_id/size][payload]; response comes back in the buffers.

use trusty::{Channel, DmaBuf, TRUSTY_SHARE};

const QFS_PORT: &str = "com.android.trusty.qfs";
const MSFQ: u32 = 0x5146_534d; // "MSFQ"

fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn doorbell(seq: u32, buf0_sz: u32, buf1_sz: u32) -> Vec<u8> {
    let mut d = Vec::new();
    put_u32(&mut d, MSFQ);
    put_u32(&mut d, buf0_sz);
    put_u32(&mut d, 0);
    put_u32(&mut d, 0);
    put_u32(&mut d, MSFQ);
    put_u32(&mut d, buf1_sz);
    put_u32(&mut d, 0);
    put_u32(&mut d, 0);
    for (s, sz) in [(seq, buf0_sz), (seq + 1, buf1_sz)] {
        put_u32(&mut d, s);
        put_u32(&mut d, 1);
        put_u32(&mut d, sz);
        put_u32(&mut d, 0);
        put_u32(&mut d, 0);
        put_u32(&mut d, 0);
    }
    d
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let mut ch = Channel::connect(QFS_PORT).expect("connect to qfs TA");
    println!("connected to {QFS_PORT}");

    let buf0 = DmaBuf::alloc(0x1000).expect("buf0");
    let buf1 = DmaBuf::alloc(0x1000).expect("buf1");

    // GET_VERSION: [u32 0x8a]["TZ_API_VERSION"] (replayed from the ring dump).
    let mut cmd = Vec::new();
    put_u32(&mut cmd, 0x8a);
    cmd.extend_from_slice(b"TZ_API_VERSION\0");
    buf0.clear();
    buf0.write(&cmd);

    let seq = 1u32;
    let db = doorbell(seq, 0x1000, 0x1000);
    match ch.send_msg(
        &[&db],
        &[(buf0.raw_fd(), TRUSTY_SHARE), (buf1.raw_fd(), TRUSTY_SHARE)],
    ) {
        Ok(()) => println!("sent GET_VERSION doorbell (seq {seq})"),
        Err(e) => {
            println!("send_msg failed: {e}");
            return;
        }
    }

    let mut rb = vec![0u8; 256];
    match ch.recv(&mut rb) {
        Ok(n) => println!("recv {n}B reply doorbell: {}", hex(&rb[..n.min(96)])),
        Err(e) => println!("recv err: {e}"),
    }
    println!("buf0 after: {}", hex(&buf0.read(64)));
    println!("buf1 after: {}", hex(&buf1.read(64)));
}
