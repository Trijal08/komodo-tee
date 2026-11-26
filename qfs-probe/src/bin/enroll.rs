// SPDX-License-Identifier: Apache-2.0
//! Native chroot-free fingerprint ENROLL driver for com.android.trusty.qfs.
//! Ports qfp-daemon's enroll state machine: replay the init+calibration+begin
//! preamble (fresh uptime-ms tokens), read the TA-minted enrollment handle,
//! run the capture loop driven by 0x16f progress, then commit with the handle.
//!
//! Command templates (PREAMBLE/CAPTURE/COMMIT) are in enrollseq.rs, pulled from
//! the kernel ring dump of a real enroll.

#[path = "../enrollseq.rs"]
mod enrollseq;
use enrollseq::{C, CAPTURE, COMMIT, PREAMBLE};
use std::io::{self, Write};
use trusty::{Channel, DmaBuf, TRUSTY_SHARE};

const QFS_PORT: &str = "com.android.trusty.qfs";
const MSFQ: u32 = 0x5146_534d;

fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn doorbell(seq: u32, b0: u32, b1: u32) -> Vec<u8> {
    let mut d = Vec::new();
    for (m, s) in [(MSFQ, b0), (MSFQ, b1)] {
        put_u32(&mut d, m);
        put_u32(&mut d, s);
        put_u32(&mut d, 0);
        put_u32(&mut d, 0);
    }
    for (s, sz) in [(seq, b0), (seq + 1, b1)] {
        put_u32(&mut d, s);
        put_u32(&mut d, 1);
        put_u32(&mut d, sz);
        put_u32(&mut d, 0);
        put_u32(&mut d, 0);
        put_u32(&mut d, 0);
    }
    d
}
fn tok() -> u16 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (((ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000) & 0xffff) as u16
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Qfs {
    ch: Channel,
    buf0: DmaBuf,
    buf1: DmaBuf,
    seq: u32,
}
impl Qfs {
    fn open() -> io::Result<Qfs> {
        Ok(Qfs {
            ch: Channel::connect(QFS_PORT)?,
            buf0: DmaBuf::alloc(0x1000)?,
            buf1: DmaBuf::alloc(0x81000)?, // large enough for any data/capture buffer
            seq: 1,
        })
    }
    /// Send a template command (patching the uptime-ms token), return the
    /// TA's status (buf1 word0 as i32) and the full response bytes.
    fn send(&mut self, c: &C, patch: Option<(usize, &[u8])>) -> (i32, Vec<u8>) {
        let mut data = unhex(c.d);
        if c.tok != 9999 && c.tok + 2 <= data.len() {
            data[c.tok..c.tok + 2].copy_from_slice(&tok().to_le_bytes());
        }
        if let Some((off, bytes)) = patch {
            if off + bytes.len() <= data.len() {
                data[off..off + bytes.len()].copy_from_slice(bytes);
            }
        }
        self.buf0.clear();
        self.buf0.write(&data);
        self.buf1.clear();
        let db = doorbell(self.seq, 0x1000, c.b1);
        self.ch
            .send_msg(&[&db], &[(self.buf0.raw_fd(), TRUSTY_SHARE), (self.buf1.raw_fd(), TRUSTY_SHARE)])
            .expect("send_msg");
        let mut rb = [0u8; 32];
        let _ = self.ch.recv(&mut rb); // "ABCD" completion
        self.seq += 3;
        let r = self.buf1.read(c.b1 as usize);
        let st = i32::from_le_bytes(r[0..4].try_into().unwrap());
        (st, r)
    }
}

fn cid(c: &C) -> u32 {
    u32::from_le_bytes(unhex(c.d)[0..4].try_into().unwrap())
}

fn main() {
    let mut q = Qfs::open().expect("connect qfs (is it loaded + free?)");
    println!("connected; running enroll preamble ({} cmds)...", PREAMBLE.len());

    let mut handle: Option<Vec<u8>> = None;
    for (i, c) in PREAMBLE.iter().enumerate() {
        let (st, r) = q.send(c, None);
        let id = cid(c);
        // 0x152 sub=1 fetch carries the minted enrollment handle
        if id == 0x152 && unhex(c.d)[4] == 1 {
            let nz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
            println!("  #{i} 0x152 ENROLL_BEGIN resp [{nz}B]: {}", hex(&r[..nz.min(96)]));
            // handle is the 8 bytes following the [status][0]*3 header region
            if nz >= 24 {
                handle = Some(r[16..24].to_vec());
            }
        }
        if st != 0 && st != -110 && st != -402 {
            println!("  #{i:2} cmd={id:#06x} status={st}");
        }
    }
    println!("preamble done. handle = {:?}", handle.as_ref().map(|h| hex(h)));

    // Capture loop: issue one CAPTURE iteration per finger press, read 0x16f progress.
    println!("\n== CAPTURE LOOP: press+lift your finger; Ctrl-C to stop ==");
    for round in 0..20 {
        print!("round {round}: ");
        io::stdout().flush().ok();
        let mut prog = String::new();
        for c in CAPTURE.iter() {
            let (st, r) = q.send(c, None);
            let id = cid(c);
            if id == 0x16f {
                let nz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                prog = format!("progress[{nz}B]={}", hex(&r[..nz.min(40)]));
            } else if id == 0x142 {
                prog = format!("{prog} cap={st}");
            }
        }
        println!("{prog}");
    }

    // Commit with the handle.
    if let Some(h) = &handle {
        println!("\ncommitting enrollment (handle {})...", hex(h));
        for c in COMMIT.iter() {
            let id = cid(c);
            let patch = if id == 0x136 || id == 0x152 {
                Some((8usize, h.as_slice()))
            } else {
                None
            };
            let (st, _) = q.send(c, patch);
            println!("  commit {id:#06x} status={st}");
        }
    }
    println!("done.");
}
