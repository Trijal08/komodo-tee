// SPDX-License-Identifier: Apache-2.0
//! Native qfs (fingerprint TA) QFSM client: set up the MSFQ shared-memory queue
//! and drive the fingerprint TA through its command sequence, reading each
//! response back out of shared memory. No binder, no qfp-daemon, no chroot -
//! talks straight to com.android.trusty.qfs.
//!
//! MSFQ doorbell (80 bytes, reverse-engineered from the kernel ring dump):
//!   [MSFQ][buf0_size][0][0]  [MSFQ][buf1_size][0][0]      two buffer descriptors
//!   [seqA][1][buf0_size][0][0][0]  [seqA+1][1][buf1_size][0][0][0]  ring entries
//! Command in buf0: [u32 cmd_id][u8 subtype][payload]. The TA writes its reply
//! into buf1 and signals completion with a 4-byte "ABCD" tipc message.

mod initseq;
use initseq::INIT_SEQ;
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

/// The QFSM per-command token is the monotonic uptime in ms, low 16 bits,
/// taken at command-build time (RE'd from libqfp-service.so + the ring dump:
/// token == (clock_gettime(MONOTONIC) ms) & 0xffff).
fn uptime_ms_token() -> u16 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    let ms = (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000;
    (ms & 0xffff) as u16
}

fn main() {
    let mut ch = Channel::connect(QFS_PORT).expect("connect to qfs TA");
    println!("connected to {QFS_PORT}\n");

    let buf0 = DmaBuf::alloc(0x1000).expect("buf0");
    // Data buffer: big enough for the largest buf1 in the sequence.
    let max_b1 = INIT_SEQ.iter().map(|c| c.buf1_sz as usize).max().unwrap_or(0x2000);
    let buf1 = DmaBuf::alloc(max_b1).expect("buf1");

    let mut seq = 1u32;
    for (i, cmd) in INIT_SEQ.iter().enumerate() {
        let cmd_id = u32::from_le_bytes(cmd.data[0..4].try_into().unwrap());
        // Rebuild the command with a FRESH uptime-ms token (the capture's token
        // was last boot's timestamp; the TA correlates by it).
        let mut data = cmd.data.to_vec();
        let mut tok = 0u16;
        if cmd.tok_off != usize::MAX && cmd.tok_off + 2 <= data.len() {
            tok = uptime_ms_token();
            data[cmd.tok_off..cmd.tok_off + 2].copy_from_slice(&tok.to_le_bytes());
        }
        buf0.clear();
        buf0.write(&data);
        buf1.clear();

        let db = doorbell(seq, 0x1000, cmd.buf1_sz);
        if let Err(e) = ch.send_msg(
            &[&db],
            &[(buf0.raw_fd(), TRUSTY_SHARE), (buf1.raw_fd(), TRUSTY_SHARE)],
        ) {
            println!("#{i:2} cmd={cmd_id:#06x} send_msg FAILED: {e}");
            break;
        }

        let mut rb = vec![0u8; 64];
        let ack = match ch.recv(&mut rb) {
            Ok(n) => hex(&rb[..n]),
            Err(e) => format!("recv-err:{e}"),
        };

        // Response the TA wrote into buf1.
        let r = buf1.read(buf1.len());
        let end = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
        let r0 = u32::from_le_bytes(r[0..4].try_into().unwrap());
        let r1 = u32::from_le_bytes(r[4..8].try_into().unwrap());
        let preview = &r[..end.min(32)];
        let asc: String = preview
            .iter()
            .map(|&b| if (32..127).contains(&b) { b as char } else { '.' })
            .collect();
        // QFSM status semantics (RE'd from libqfp-service.so):
        //   0 and -110 -> success (0x9bf7c: cbz / cmp #110 both branch to OK)
        //   -402       -> request accepted; the paired dir=1 command fetches it
        let r0i = r0 as i32;
        let status = match r0i {
            0 | -110 => "SUCCESS",
            -402 => "fetch  ",
            _ => "status ",
        };
        println!(
            "#{i:2} cmd={cmd_id:#06x} tok={tok:#06x} {status} r0={r0i:<5} r1={r1:#x} buf1[{end}B] {}  {asc}",
            hex(preview)
        );

        seq += 3;
    }
    println!("\nsequence done.");
}
