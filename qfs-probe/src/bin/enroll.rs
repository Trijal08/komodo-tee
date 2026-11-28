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
#[path = "../gk.rs"]
mod gk;
use enrollseq::{C, CAPTURE, COMMIT, PREAMBLE};
use std::io::{self, Write};
use trusty::{Channel, DmaBuf, TRUSTY_SHARE};

const QFS_PORT: &str = "com.android.trusty.qfs";
const MSFQ: u32 = 0x5146_534d;
/// 0x12c.s4 enroll-session init (217 bytes) that the live qfp-daemon sends
/// before verifyEnroll. The static template omits it; without the enroll
/// session established, verifyEnroll (0x152) returns -1. Captured byte-exact
/// from a working device enroll.
const ENROLL_INIT_12C: &str = "2c010000040000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000001000000e10200005d080000000000000000000000000000113b0700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";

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
        self.send_raw(&data, c.b1)
    }

    fn send_raw(&mut self, data: &[u8], b1: u32) -> (i32, Vec<u8>) {
        self.buf0.clear();
        self.buf0.write(data);
        self.buf1.clear();
        let db = doorbell(self.seq, 0x1000, b1);
        self.ch
            .send_msg(&[&db], &[(self.buf0.raw_fd(), TRUSTY_SHARE), (self.buf1.raw_fd(), TRUSTY_SHARE)])
            .expect("send_msg");
        let mut rb = [0u8; 32];
        let _ = self.ch.recv(&mut rb); // "ABCD" completion
        self.seq += 3;
        let r = self.buf1.read(b1 as usize);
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
    // 0x135 (sub=1) issues the enroll challenge at resp[8..16]; we mint a HAT
    // over it with the NATIVE Gatekeeper credential and inject the token into
    // 0x152 ENROLL_BEGIN (HAT at offset 16, version byte stripped = 68 bytes).
    let mut hat68: Option<Vec<u8>> = None;
    let hat_off = std::env::var("HAT_OFF").ok().and_then(|s| s.parse().ok()).unwrap_or(16usize);
    let skip_ver: usize = std::env::var("SKIP_VER").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    // Correct order (from RE): enrollBegin(0x12d) must precede verifyEnroll(0x152).
    // The template has 0x152 at 23-24 then 0x12d at 25-26; run 0x12d first.
    let order: Vec<usize> = if std::env::var("REORDER").is_ok() {
        let mut v: Vec<usize> = (0..PREAMBLE.len()).collect();
        // move the 0x152 pair to just after the following 0x12d pair
        if let Some(p152) = (0..PREAMBLE.len()).find(|&k| cid(&PREAMBLE[k]) == 0x152) {
            if let Some(p12d) = (p152..PREAMBLE.len()).find(|&k| cid(&PREAMBLE[k]) == 0x12d) {
                // remove 152 pair (p152, p152+1), reinsert after 12d pair
                let a = v.remove(p152 + 1);
                let b = v.remove(p152);
                let ins = v.iter().position(|&x| x == p12d + 1).unwrap() + 1;
                v.insert(ins, b);
                v.insert(ins + 1, a);
            }
        }
        v
    } else {
        (0..PREAMBLE.len()).collect()
    };
    let mut sent_init = false;
    for &i in &order {
        let c = &PREAMBLE[i];
        let id = cid(c);
        let sub = unhex(c.d)[4];
        // Establish the enroll session (0x12c.s4) just before the first challenge,
        // matching the live qfp-daemon flow, so verifyEnroll has a valid context.
        if id == 0x135 && !sent_init {
            sent_init = true;
            let (sti, _) = q.send_raw(&unhex(ENROLL_INIT_12C), 0x1000);
            println!("  -> 0x12c.s4 enroll-init sent: st={sti}");
        }
        let (st, r) = if id == 0x152 && hat68.is_some() {
            // The device-captured WORKING verifyEnroll sends BOTH frames:
            //   s2 (90B) then s1 (88B) = [cmd 0x152][sub][handle8=0][HAT@16 (68B)]
            //   [token@84 (4B)]  and s2 additionally [token@88 (2B)].
            // The s1 reply buffer comes back empty (status 0 = success). We send
            // both, injecting the fresh HAT, matching the live flow byte-for-byte.
            // THE HAT in the 0x152 command is the AIDL HardwareAuthToken with
            // natural 8-byte struct alignment, NOT the packed 68-byte Gatekeeper
            // HAT. The u32 authType is followed by 4 bytes of padding so the u64
            // timestamp lands on an 8-byte boundary => the HAT is 72 bytes, and
            // the timestamp is the Gatekeeper's REAL value (the qfs TA validates
            // the HMAC over the canonical packed form, reconstructed by removing
            // this padding; it does NOT want a zeroed ts). Verified byte-exact vs
            // the device-captured working enroll:
            //   [cmd 0x152][sub u32][handle8=0]
            //   [challenge8][sid8][authId8][authType4][PAD4=0][ts8][hmac32]  = 72B HAT
            // s1 = 88B (ends at the HAT); s2 = 90B (+2B session token @88).
            // Earlier bug: packed 68B HAT with ts@44 zeroed shifted ts+hmac 4B
            // early -> qfs read a garbage HAT -> verifyEnroll -1.
            let h = hat68.as_ref().unwrap();
            if h.len() < 68 {
                println!("       HAT too short ({}B), skipping 0x152", h.len());
                continue;
            }
            let len = if sub == 2 { 90 } else { 88 };
            let mut cmd = vec![0u8; len];
            cmd[0..4].copy_from_slice(&0x152u32.to_le_bytes());
            cmd[4..8].copy_from_slice(&(sub as u32).to_le_bytes());
            // handle @8 stays 0
            // challenge+sid+authId+authType (packed) -> cmd[16..44]
            cmd[16..44].copy_from_slice(&h[0..28]);
            // cmd[44..48] = 4-byte alignment padding (stays 0)
            // ts(8)+hmac(32) from the Gatekeeper HAT -> cmd[48..88], ts KEPT real
            cmd[48..88].copy_from_slice(&h[28..68]);
            if std::env::var("ZERO_HMAC").is_ok() {
                for b in cmd[56..88].iter_mut() {
                    *b = 0;
                }
            }
            if sub == 2 {
                // s2 session token @88 (2B)
                cmd[88..90].copy_from_slice(&tok().to_le_bytes());
                println!("       SENT 0x152 s2 [90] = {}", hex(&cmd));
            } else {
                println!("       SENT 0x152 s1 [88] = {}", hex(&cmd));
            }
            q.send_raw(&cmd, c.b1)
        } else if id == 0x154 {
            // Point enrollment at an ISOLATED user store so qfs.app uses a
            // FRESH template dir (no existing SID binding) that the first enroll
            // binds to our uid-1 Gatekeeper SID - fully decoupled from Android's
            // user-0 store. Rewrite /data/vendor_de/0/fpdata ->
            // /data/vendor_de/<FP_STORE_USER>/fpdata (default 1). Optional FP_GID
            // (decimal) overwrites the u32 group field at offset 8.
            let mut data = unhex(c.d);
            if c.tok != 9999 && c.tok + 2 <= data.len() {
                data[c.tok..c.tok + 2].copy_from_slice(&tok().to_le_bytes());
            }
            let su = std::env::var("FP_STORE_USER").unwrap_or_else(|_| "0".into());
            let needle = b"/vendor_de/0/";
            if let Some(p) = data.windows(needle.len()).position(|w| w == needle) {
                data[p + 11] = su.as_bytes()[0];
                println!("  #{i:2} 0x0154 storage path -> user {su}");
            }
            if let Ok(g) = std::env::var("FP_GID") {
                if let Ok(gv) = g.parse::<u32>() {
                    if data.len() >= 12 {
                        data[8..12].copy_from_slice(&gv.to_le_bytes());
                        println!("  #{i:2} 0x0154 gid field -> {gv}");
                    }
                }
            }
            q.send_raw(&data, c.b1)
        } else {
            q.send(c, None)
        };
        if matches!(id, 0x135 | 0x152 | 0x12d | 0x144) {
            let nz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
            println!("  #{i:2} {id:#06x} s{sub} st={st:<4} RESP[{nz}B]={}", hex(&r[..nz.min(64)]));
            if id == 0x135 && sub == 1 && nz >= 16 {
                let ch_bytes = &r[8..16];
                let challenge = u64::from_le_bytes(ch_bytes.try_into().unwrap());
                println!("       challenge = {} ({challenge:#018x})", hex(ch_bytes));
                match gk::mint_hat(challenge) {
                    Ok(full) => {
                        println!("       native HAT minted: {} bytes = {}", full.len(), hex(&full));
                        hat68 = Some(full[skip_ver..].to_vec());
                    }
                    Err(e) => println!("       HAT mint FAILED: {e}"),
                }
            }
            if id == 0x152 && sub == 1 && st == 0 && nz >= 16 {
                handle = Some(r[8..16].to_vec());
            }
        } else if st != 0 && st != -110 && st != -402 {
            println!("  #{i:2} cmd={id:#06x} status={st}");
        }
    }
    println!("preamble done (hat_off={hat_off}, skip_ver={skip_ver}). handle = {:?}", handle.as_ref().map(|h| hex(h)));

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
