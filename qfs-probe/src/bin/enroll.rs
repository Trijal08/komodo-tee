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
#[path = "../qbt.rs"]
mod qbt;
#[path = "../bringup.rs"]
mod bringup;
use enrollseq::{C, CAPTURE, COMMIT, PREAMBLE};
use std::io;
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
// Set true only while a 0x142 capture holds the Qfs channel, so the concurrent
// qbt_ipc servicer skips retrieveIPC then (it would block on the lock for the
// ~3 s secure-SPI image and stall the sensor doorbell FIFO -> -248). Outside
// captures (the whole activation/pre-enroll phase) the servicer DOES retrieveIPC
// to drive the async framework load's 0x1d re-init loop.
/// While true the wakelock-holder thread keeps the AP awake (preamble, enroll).
static WL_HOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
static CAPTURING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
// The concurrent qbt_ipc servicer must NOT issue qfs sends (retrieveIPC 0x15c) during
// the preamble: a single-threaded qfs-probe runs the whole init + setPath st=0 cleanly,
// but the enroll's servicer sending 0x15c on the shared channel during the preamble
// corrupts it after command 1 (every later send -> ENOTCONN). The servicer's 0x15c was
// based on the disproven theory that it drives the async framework load; the framework/
// CBGE is actually built by the straight pre-challenge 0x132+calib run. Gate it: the
// servicer only drains the qbt_ipc doorbell (ack-only) until the preamble completes.
static PREAMBLE_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn doorbell(seq: u32, b0: u32, b1: u32) -> Vec<u8> {
    let _ = seq;
    let mut d = Vec::new();
    // The MSFQ doorbell iov is JUST the two buffer descriptors [MSFQ][size][0][0];
    // the kernel (TIPC_IOC_SEND_MSG) appends one FFA handle entry per shared fd,
    // in order (buf0 then buf1). Our old code ALSO hand-wrote two seq-based handle
    // entries, so the TA saw FOUR entries (our bogus seq ones + the kernel's real
    // handles) = a 128B doorbell vs the HAL's 80B. The framework-load (0x17b
    // openFramework) path parses this strictly and never loaded. Match the HAL:
    // emit only the two descriptors and let the kernel append the real handles.
    for (m, s) in [(MSFQ, b0), (MSFQ, b1)] {
        put_u32(&mut d, m);
        put_u32(&mut d, s);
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
/// Full u32 monotonic-ms transaction token, as the chroot's CBGE/activation
/// commands (0x130/0x154/0x160/0x15c/0x134) carry it (e.g. 0x18960).
fn tok32() -> u32 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ((ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000) as u32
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
    registered: bool,
}
// Qfs holds dma-buf mmap pointers (*mut u8); all access is serialized behind a
// Mutex (the concurrent qbt_ipc servicer + main thread share one qfs channel),
// so it is safe to send across threads.
unsafe impl Send for Qfs {}
impl Qfs {
    fn open() -> io::Result<Qfs> {
        Ok(Qfs {
            ch: Channel::connect(QFS_PORT)?,
            buf0: DmaBuf::alloc(0x1000)?,
            // buf1 size MUST match the MSFQ descriptor the TA parses. The HAL uses
            // a 0x1000 buf1 (capture showed handle size 0x1000); our old 0x81000
            // buffer made the shared handle 0x81000 while the descriptor said
            // 0x1000, a mismatch the openFramework load rejects. BUF1_SZ env lets
            // capture phases request a bigger buffer later.
            buf1: DmaBuf::alloc(
                std::env::var("BUF1_SZ").ok().and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0x1000) as usize,
            )?,
            seq: 1,
            registered: false,
        })
    }
    /// Send a template command (patching the uptime-ms token), return the
    /// TA's status (buf1 word0 as i32) and the full response bytes.
    fn send(&mut self, c: &C, patch: Option<(usize, &[u8])>) -> (i32, Vec<u8>) {
        let mut data = unhex(c.d);
        if c.tok != 9999 && c.tok + 2 <= data.len() {
            data[c.tok..c.tok + 2].copy_from_slice(&tok().to_le_bytes());
            // Vendor commands carry a 3-byte token [u16 uptime_ms][stage=0x01].
            // Our enrollseq extraction dropped the trailing stage byte on every
            // patched command, so they went out 1 byte short (chroot cmds are all
            // exactly +1). Append it when the token is the final field.
            if std::env::var("NO_STAGE").is_err() && c.tok + 2 == data.len() {
                data.push(0x01);
            }
        }
        if let Some((off, bytes)) = patch {
            if off + bytes.len() <= data.len() {
                data[off..off + bytes.len()].copy_from_slice(bytes);
            }
        }
        self.send_raw(&data, c.b1)
    }

    fn send_raw(&mut self, data: &[u8], b1: u32) -> (i32, Vec<u8>) {
        // The strace of the real qfp-daemon shows it allocates a FRESH buf0 AND
        // buf1 dma-buf for EVERY qfs command (DMA_HEAP_IOCTL_ALLOC x2 per send),
        // then drops them. Our old code REUSED one buf0/buf1 pair and cleared buf1
        // each send — which clobbers the async openFramework (0x17b) result buffer
        // on the very next 0x17b.s1 poll, so the framework never finishes loading
        // (ev=-140). Match the HAL: fresh buffers per command. NO_FRESH_BUF keeps
        // the old reuse path for A/B testing.
        if std::env::var("NO_FRESH_BUF").is_err() {
            // Floor the fresh buf1 at the capture-buffer size (0x81000) like the
            // persistent path's max_b1. loadBGE and the calib polls pass a small b1 in
            // the doorbell but the TA writes a larger result into buf1; a 0x2000 fresh
            // buf1 was too small -> loadBGE -110 (persistent's always-big buf1 gave
            // st=0). Fresh fds per command (fixes the re-lend ENOTCONN) + a big alloc.
            let b1sz = std::env::var("BUF1_SZ")
                .ok()
                .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0x8000)
                .max(b1) as usize;
            let mut buf0 = DmaBuf::alloc(0x1000).expect("alloc buf0");
            let mut buf1 = DmaBuf::alloc(b1sz).expect("alloc buf1");
            buf0.write(data);
            let db = doorbell(self.seq, 0x1000, b1);
            self.ch
                .send_msg(&[&db], &[(buf0.raw_fd(), TRUSTY_SHARE), (buf1.raw_fd(), TRUSTY_SHARE)])
                .expect("send_msg");
            let mut rb = [0u8; 32];
            let _ = self.ch.recv(&mut rb); // "ABCD" completion
            self.seq += 3;
            let r = buf1.read(b1 as usize);
            let st = i32::from_le_bytes(r[0..4].try_into().unwrap());
            return (st, r);
        }
        self.buf0.clear();
        self.buf0.write(data);
        self.buf1.clear();
        let db = doorbell(self.seq, 0x1000, b1);
        {
            // The concurrent qbt_ipc servicer shares this channel and can issue its
            // first send before the TIPC socket has finished connecting at startup,
            // yielding ENOTCONN (107). Retry instead of .expect() panicking — a panic
            // here poisons the Qfs mutex and takes down the main thread too. Earlier
            // runs only survived by winning the race.
            let fd0 = self.buf0.raw_fd();
            let fd1 = self.buf1.raw_fd();
            let shm = [(fd0, TRUSTY_SHARE), (fd1, TRUSTY_SHARE)];
            let mut tries = 0;
            loop {
                match self.ch.send_msg(&[&db], &shm) {
                    Ok(_) => break,
                    Err(_) if tries < 150 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(e) => {
                        eprintln!("send_msg gave up after {tries} retries: {e}");
                        return (-107, vec![0u8; b1.max(4) as usize]);
                    }
                }
            }
        }
        let mut rb = [0u8; 32];
        let _ = self.ch.recv(&mut rb);
        self.seq += 3;
        let r = self.buf1.read(b1 as usize);
        let st = i32::from_le_bytes(r[0..4].try_into().unwrap());
        (st, r)
    }
}

fn cid(c: &C) -> u32 {
    u32::from_le_bytes(unhex(c.d)[0..4].try_into().unwrap())
}

/// AOC under-display-FPS clock-source write (experiment only, see below):
/// write the clock source (1 = SOURCE_OSC, 2 = SOURCE_DISP), then READ both osc+disp freqs. The reads
/// are not cosmetic - each issues an AOC CMD_UDFPS_GET_CLOCK_FREQUENCY on the
/// control queue, which makes the AOC actually measure/stabilise the sensor
/// clock. Without a clock the ultrasonic sensor never runs and the TA framework
/// returns -140 forever (0x139/0x16f). Order matters: AOC setup BEFORE qfs.
fn aoc_udfps_clock_setup() {
    let base = "/sys/devices/platform/soc@0/15200000.aoc/control";
    let src = std::env::var("CLK_SRC").unwrap_or_else(|_| "1".into());
    // Each clock-source WRITE sits in the AOC control queue; one per enroll run piles
    // up and WEDGES the queue after ~5 runs (then every write EAGAINs). The chroot sets
    // it ONCE per boot. Mirror that: a /tmp marker (cleared on cold boot) means the
    // transducer clock is already on this boot -> skip the re-set, keep the AOC healthy.
    // OFF by default: stock never writes this node in normal operation, and selecting
    // the oscillator source makes the AOC time out configuring the transducer TDM and
    // wedge (audio, sensors, gestures die). UDFPS_SET_CLOCK=1 re-enables it.
    if std::env::var("UDFPS_SET_CLOCK").is_err() {
        return;
    }
    let marker = "/tmp/.aoc-udfps-clock-set";
    if std::path::Path::new(marker).exists() && std::env::var("FORCE_CLK_SET").is_err() {
        println!("AOC udfps: transducer clock already set this boot (skipping re-set)");
        return;
    }
    // The clock-source WRITE itself returns EAGAIN (os error 11) when the AOC
    // control queue is still busy right after boot — the chroot HAL only writes it
    // ~20 s in, by which point the AOC is warm, so its write succeeds. Our native
    // fires it at startup and the single write fails, leaving the ultrasonic
    // TRANSDUCER clock off: passive acoustic reads (0x13e) still work, but active
    // finger imaging (0x142 capture) gets no frame -> -248 and the enroll never
    // progresses. RETRY the write on EAGAIN until the AOC services it.
    let set_secs: u64 = std::env::var("CLK_SET_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(15);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(set_secs);
    let mut set_ok = false;
    let mut attempts = 0u32;
    while std::time::Instant::now() < deadline {
        attempts += 1;
        match std::fs::write(format!("{base}/udfps_set_clock_source"), &src) {
            Ok(_) => {
                println!("AOC udfps: clock source set = {src} (after {attempts} attempts)");
                set_ok = true;
                let _ = std::fs::write(marker, "1");
                break;
            }
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => {
                println!("AOC udfps: set clock source FAILED (non-EAGAIN): {e}");
                break;
            }
        }
    }
    if !set_ok {
        println!("AOC udfps: clock source write never succeeded in {set_secs}s ({attempts} attempts) — transducer clock OFF");
    }
    // DO NOT read udfps_get_osc_freq / udfps_get_disp_freq here. Each GET issues a
    // CMD_UDFPS_GET_CLOCK_FREQUENCY on the AOC "control" queue and, on our minimal
    // stack, the AOC does not service it promptly; our 12x retry flood then leaves
    // the control queue FULL (tx-rx>=slots) so EVERY later udfps write EAGAINs —
    // including the NEXT process's clock SET, leaving its transducer clock OFF and
    // the ultrasonic imaging timing out. The freq reads only ever return 0 anyway.
    // The SET alone starts the transducer clock (verified: with the clock set,
    // createSession baseline imaging blocks ~0.5 s and succeeds; with it off it
    // times out). Skip the reads entirely to keep the AOC control queue healthy.
    if set_ok {
        println!("AOC udfps: transducer clock ON (freq reads skipped — they stick the AOC queue)");
    }
    // DO_FREQ_READ: the real HAL reads udfps_get_osc_freq/udfps_get_disp_freq (AOC
    // CMD 211) after setting the source. We normally skip them (they flood/stick the
    // control queue). But our imaging is degraded vs the chroot (9c no-frame / 00
    // no-features — states the HAL never emits), which hints the freq read may not be
    // purely informational: it may finalize the transducer oscillator config. Do ONE
    // read of each (no retry/flood) and log the value to test that.
    if set_ok { println!("AOC udfps: transducer clock ON"); }
    // freq read is DEFAULT OFF: it EAGAINs on both chroot and us (AOC never services
    // the GET) and the retry flood WEDGES the AOC control queue. Only on DO_FREQ_READ.
    if set_ok && std::env::var("DO_FREQ_READ").is_ok() {
        // Chroot parity: the bridge reads osc/disp freq right after setting the clock.
        // This is NOT just logging — it appears to START the transducer's CONTINUOUS
        // oscillation (without it our sensor images ONE frame then idles; the chroot
        // images the background continuously -> builds the baseline). The read EAGAINs
        // until the AOC control queue is warm (~20s post-boot), so RETRY each ONCE-warm
        // (spaced, not flooded) until it returns a value.
        let fr_secs: u64 = std::env::var("FREQ_READ_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(25);
        for name in ["udfps_get_osc_freq", "udfps_get_disp_freq"] {
            let dl = std::time::Instant::now() + std::time::Duration::from_secs(fr_secs);
            loop {
                match std::fs::read_to_string(format!("{base}/{name}")) {
                    Ok(v) => { println!("AOC udfps: {name} = {}", v.trim()); break; }
                    Err(e) if e.raw_os_error() == Some(libc::EAGAIN) && std::time::Instant::now() < dl => {
                        std::thread::sleep(std::time::Duration::from_millis(300));
                    }
                    Err(e) => { println!("AOC udfps: {name} read gave up: {e}"); break; }
                }
            }
        }
    }
}

/// Pre-create the VFS calibration files, exactly like komodo-fp-chroot
/// setup_data(). The HAL's updateToVfsInternal opens these WITHOUT O_CREAT; on a
/// fresh unit they are absent, every save ENOENTs, the TA can never persist its
/// acoustic baseline, and the finger-detect scan reads the VFS back as magic 0/0
/// -> BAD_CALIBRATION -> SG_ERR 0x14 then 0x07, finger-independent. Pre-creating
/// them empty lets the save succeed so a real BG-E calibration fills the baseline.
fn stage_vfs_files() {
    let files = [
        "/data/vendor/misc/qti_fp/vfs_calib.dat",
        "/data/vendor/misc/qti_fp/tmplt_update_log.dat",
        "/data/vendor/misc/qti_fp/debuglite/last_call.txt",
        "/data/vendor_de/0/fpdata/vfs_tmplt.dat",
        "/mnt/vendor/persist/qti_fp/vfs_bge.dat",
    ];
    for f in files {
        if let Some(dir) = std::path::Path::new(f).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match std::fs::OpenOptions::new().create(true).write(true).open(f) {
            Ok(_) => {}
            Err(e) => println!("VFS stage: {f} FAILED: {e}"),
        }
    }
    println!("VFS: staged {} calibration files", files.len());
}

fn main() {
    if std::env::var("NO_CLK").is_err() {
        aoc_udfps_clock_setup();
    }
    if std::env::var("NO_VFS").is_err() {
        stage_vfs_files();
    }
    let q = std::sync::Arc::new(std::sync::Mutex::new(Qfs::open().expect("connect qfs (is it loaded + free?)")));
    println!("connected; running enroll preamble ({} cmds)...", PREAMBLE.len());

    let mut handle: Option<Vec<u8>> = None;
    // The COMMIT (0x136) handle is the enroll CHALLENGE from the first 0x135
    // (the working template commits with the same 8 bytes it put in the HAT),
    // NOT the empty 0x152 reply. Capture it when we mint the HAT.
    let mut challenge_handle: Option<Vec<u8>> = None;
    // The finalize (0x143) binds the captured template to our Gatekeeper
    // secure_user_id (SID) - HAT bytes 9..17.
    let mut sid: Option<Vec<u8>> = None;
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
    // The static enrollseq replays a WHOLE captured enroll: first challenge/
    // verify/enrollBegin, then a mid-sequence 0x136 COMMIT (idx 31) + a second
    // begin. Replaying that commit leaves the TA out of enroll mode, so our
    // capture frames never accumulate (0x16f stays -140). Stop the preamble right
    // after the first enrollBegin + 0x144 arm (idx 28) and let OUR loop capture.
    let preamble_end: usize = std::env::var("PREAMBLE_END")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(29);

    // Arm the qbt sensor relay BEFORE the preamble. 0x0180 (OPEN_DEVICE) is the
    // FIRST preamble command and it TIMES OUT (-110) when the sensor HW/IPC isn't
    // armed — the chroot coordinates the sensor before opening the device. With
    // the device not truly open, the enroll never activates (0x139/0x16f = -140).
    // QBT_IPC_ONLY: match the chroot's activation sequence — ENABLE_IPC only, NO
    // finger-detect / CONFIGURE until capture time (configure_fd() later).
    // DEFAULT to ENABLE_IPC-only arming (like the HAL): arming finger-detect
    // (ENABLE_FD) up front holds the ultrasonic sensor in the wrong mode so the
    // TA's imaging TIMES OUT (createSession baseline capture blocked 2.4-10 s and
    // failed; with ENABLE_FD deferred it images in ~0.5 s like the chroot). We arm
    // ENABLE_FD only at capture time via configure_fd(). QBT_FULL_ARM forces the
    // old full arm() for A/B testing.
    let ipc_only = std::env::var("QBT_FULL_ARM").is_err();
    let qbt = match if ipc_only { qbt::Qbt::arm_ipc_only() } else { qbt::Qbt::arm() } {
        Ok(q) => {
            println!(
                "qbt: armed BEFORE preamble ({})",
                if ipc_only { "ENABLE_IPC only, like the HAL" } else { "CONFIGURE + ENABLE_FD + ENABLE_IPC" }
            );
            Some(q)
        }
        Err(e) => {
            println!("qbt: arm FAILED: {e}");
            None
        }
    };

    // CHROOT PARITY: the HAL runs GET_TOUCH_FD_VERSION (0x6d) -> CONFIGURE_TOUCH_FD_V3
    // (0x70) -> IS_WUHB_CONNECTED (0x64) during init, BEFORE the baseline build. We
    // deferred CONFIGURE to the capture loop, so the finger-free baseline ran with the
    // sensor unconfigured -> it imaged one frame and idled. Do the full init here.
    if ipc_only && std::env::var("NO_EARLY_CONFIG").is_err() {
        if let Some(qb) = qbt.as_ref() {
            match qb.get_touch_fd_version() {
                Ok(_) => println!("qbt: GET_TOUCH_FD_VERSION ok"),
                Err(e) => println!("qbt: GET_TOUCH_FD_VERSION err: {e}"),
            }
            match qb.configure_aoi() {
                Ok(_) => println!("qbt: early CONFIGURE_TOUCH_FD_V3 (chroot parity)"),
                Err(e) => println!("qbt: early configure_aoi err: {e}"),
            }
            match qb.is_wuhb_connected() {
                Ok(v) => println!("qbt: IS_WUHB_CONNECTED = {v}"),
                Err(e) => println!("qbt: IS_WUHB_CONNECTED err: {e}"),
            }
        }
    }

    // WAKELOCK HOLDER: keep the AP awake across the ENTIRE enroll — the preEnroll
    // BASELINE build as well as the captures. The HAL wraps every sensor read
    // (including the baseline capture at createSession) in ACQUIRE_WAKELOCK; our
    // capture loop did too, but the baseline build (preamble) had none, so the AP
    // idled during it, the acoustic baseline came out noisy, and NO fingerprint
    // features were ever extracted (158/179 captures returned "no features"). A
    // dedicated thread re-acquires the 5 s wakelock every 2 s for the whole run.
    if std::env::var("NO_WLHOLD").is_err() {
        if let Some(ref qb) = qbt {
            let wfd = qb.fd();
            std::thread::spawn(move || {
                let to: u32 = 5000;
                loop {
                    if WL_HOLD.load(std::sync::atomic::Ordering::Relaxed) {
                        unsafe { libc::ioctl(wfd, 107, &to as *const u32 as *mut libc::c_void); }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2000));
                }
            });
            println!("wakelock-holder thread started (AP stays awake through baseline build + captures)");
        }
    }

    // CONCURRENT qbt_ipc SERVICER (the HAL's QfpThread/readDevice). strace of the
    // real qfp-daemon shows a DEDICATED thread blocked on read(/dev/qbt_ipc) that
    // consumes secure-firmware doorbell events ("\3\0\0\0" etc) CONCURRENTLY while
    // other threads drive openFramework (0x17b). Our single-threaded enroll sends
    // openFramework then polls serially, so when the TA signals qbt_ipc during the
    // framework load nobody reads it and the load stalls (instant false-ready,
    // ev=-140). Spawn a thread that blocks on qbt_ipc and drains events so the TA's
    // async framework load can proceed. NO_SERVICER disables it.
    if std::env::var("NO_SERVICER").is_err() {
        if let Some(ref qb) = qbt {
            let ipc_fd = qb.ipc_fd();
            let qsrv = q.clone();
            std::thread::spawn(move || {
                let mut count = 0u64;
                loop {
                    // HAL parity: during a capture the QfpThread (our capture loop)
                    // owns qbt_ipc and ppolls it itself for the frame-ready signal.
                    // If this servicer consumes that doorbell, the capture never sees
                    // its frame. We ALWAYS drain the doorbell here (ack-only, no mutex)
                    // so the sensor FIFO never backs up during a capture's ~3 s buf1
                    // write -> no -248. CAPTURING only gates the mutex-holding
                    // retrieveIPC below (which would starve the capture).
                    // readDevice: POLL (non-blocking) so a late CAPTURING flip can't
                    // strand us in a blocking read holding the sensor doorbell.
                    let mut pfd = libc::pollfd { fd: ipc_fd, events: libc::POLLIN, revents: 0 };
                    let pn = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if pn <= 0 { continue; }
                    let mut w = [0u8; 4];
                    let got = unsafe { libc::read(ipc_fd, w.as_mut_ptr() as *mut libc::c_void, 4) };
                    if got as isize != 4 { continue; }
                    count += 1;
                    let _ = i32::from_le_bytes(w);
                    // CRITICAL (2026-11-29): only ACK the /dev/qbt_ipc doorbell (the
                    // blocking read above already consumed it) and loop for the next
                    // one — WITHOUT the Qfs mutex. The old code did retrieveIPC
                    // (0x15c) here, which locks the Qfs channel; during a capture the
                    // 0x142 send holds that lock ~3 s while the TA images the frame,
                    // so the servicer blocked on the lock and STOPPED acking sensor
                    // doorbells. The sensor firmware's doorbell FIFO then backed up,
                    // the sensor stalled, and the TA's capture timed out (-248). The
                    // chroot drains qbt_ipc CONCURRENTLY during the capture. The frame
                    // itself crosses on the secure SPI, not tipc, so the AP only has
                    // to keep the kernel doorbell drained — no tipc, no mutex here.
                    // handleIPCRetrieval (DEFAULT ON, skipped only mid-capture):
                    // pull the TA's queued IPC message after each sensor doorbell.
                    // The async framework load advances ONLY when these are drained
                    // AND acted on: a 0x1d "re-init" message means the HAL must
                    // re-run openFramework, which is what finally flips the framework
                    // ACTIVE (0x139 events stop returning -140 / frames gain features).
                    // Our old servicer discarded the message, so the load never
                    // completed. NO_SRV_RETRIEVE disables; SRV_RETRIEVE kept as no-op.
                    if std::env::var("NO_SRV_RETRIEVE").is_err()
                        && PREAMBLE_DONE.load(std::sync::atomic::Ordering::Relaxed)
                        && !CAPTURING.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        // retrieveIPCVer: 0x15c.s2 (request) then 0x15c.s1 (read msg)
                        let mut c2 = vec![0u8; 12];
                        c2[0..4].copy_from_slice(&0x15cu32.to_le_bytes());
                        c2[4] = 2;
                        c2[8..12].copy_from_slice(&tok32().to_le_bytes());
                        let _ = { qsrv.lock().unwrap().send_raw(&c2, 0x2000) };
                        let (st, resp) = { qsrv.lock().unwrap().send_raw(&unhex("5c01000001"), 0x2000) };
                        let nz = resp.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                        if st == 0 && nz > 4 {
                            // IPC msg = [u32 0][u32 0][u32 count][u8 type]; type 0x1d
                            // (ReadResultBiometricCBGE) sits at the TRAILING byte, not as
                            // [1d,0,0,0]. Detect it at the message-type position.
                            let has_1d = (nz >= 13 && resp[12] == 0x1d)
                                || (nz >= 1 && resp[nz - 1] == 0x1d);
                            eprintln!(
                                "  [servicer] IPC msg #{count} [{nz}B]={} 1d={has_1d}",
                                hex(&resp[..nz.min(40)])
                            );
                            if has_1d {
                                // The HAL's handleIPCRetrieval queues this CBGE reminder
                                // (type 0xa) and checkProcessBGE runs the calib task; it
                                // does NOT re-openFramework. Our old re-open returns -402
                                // and may be STALLING the TA. Default action now: feed the
                                // BGE vfs files to the TA (updateFromvfs = 0x139 push, the
                                // HAL's real read path) so the calib can proceed, then
                                // leave the TA to continue. SRV_1D=reopen restores the old
                                // path; SRV_1D=none does nothing.
                                let mode = std::env::var("SRV_1D").unwrap_or_else(|_| "calib".into());
                                if mode == "reopen" {
                                    let mut s3 = unhex("7b01000003000000010000000000000000000000000000000000000000000000000001");
                                    s3[32..34].copy_from_slice(&tok().to_le_bytes());
                                    s3[34] = 0x01;
                                    let (ost, _) = { qsrv.lock().unwrap().send_raw(&s3, 0x1000) };
                                    eprintln!("  [servicer] 0x1d -> re-openFramework st={ost}");
                                } else if mode == "calib" {
                                    // ### ReadResultBiometricCBGE = the TA captured a finger-free
                                    // acoustic frame and has a CBGE result ready. RETRIEVE it via the
                                    // calib data-retrieval poll (P2=0x10 P3=0x10c, 25B) — this is how
                                    // the chroot advances calibrationBgeStep (recipe: cbge-full.bin).
                                    // Event-driven (one step per 0x1d), NOT hammered. Builds the
                                    // acoustic baseline -> updFromvfs st=0 -> setPath st=0 -> captures
                                    // accept. Runs only when !CAPTURING (finger off), matching
                                    // checkProcessBGEIPCMessageTypes "skip CBGE if finger placed".
                                    // checkProcessBGEIPCMessageTypes runs QfpThread::execute = the WHOLE
                                    // QfpCalibTarget cycle per 0x1d (not one poll). Full cbge-full.bin
                                    // cycle: simple0 + rich x16 + simple1. Retrieving the full result
                                    // re-triggers the TA to capture the next frame -> next 0x1d.
                                    let rich = unhex("4f0100000100000001000000100000000c0100000b00000001");
                                    let simple0 = unhex("4f010000010000000100000000000000040000000b000000");
                                    let simple1 = unhex("4f010000010000000100000001000000040000000b000000");
                                    let _ = { qsrv.lock().unwrap().send_raw(&simple0, 0x81000) };
                                    let mut lastrich = 0i32;
                                    for _ in 0..16 { lastrich = { qsrv.lock().unwrap().send_raw(&rich, 0x81000).0 }; }
                                    let _ = { qsrv.lock().unwrap().send_raw(&simple1, 0x81000) };
                                    eprintln!("  [servicer] 0x1d CBGE -> ran full calib cycle (rich_last={lastrich})");
                                } else if mode == "feed" {
                                    for fid in [1u8, 3u8, 6u8] {
                                        let mut push = vec![0u8; 342];
                                        push[0..4].copy_from_slice(&0x139u32.to_le_bytes());
                                        push[4] = 1; push[8] = 1; push[12] = fid; push[16] = 2; push[20] = 1;
                                        let _ = qsrv.lock().unwrap().send_raw(&push, 0x1000);
                                    }
                                    eprintln!("  [servicer] 0x1d -> fed vfs files (updateFromvfs)");
                                } else {
                                    eprintln!("  [servicer] 0x1d -> no-op");
                                }
                            }
                        }
                    }
                    if count <= 8 || count % 64 == 0 {
                        eprintln!("  [servicer] drained qbt_ipc doorbell #{count}");
                    }
                }
            });
            println!("  concurrent qbt_ipc servicer (readDevice->readEvent->updateFromVfs) started");
        }
    }

    // readEvent DRAIN thread (HAL thread 170/172 parity). The real HAL keeps a
    // thread continuously draining the TA's event channel (0x139) — ~171 reads
    // across a single enroll. The framework only advances / stays active while a
    // reader is continuously consuming events; our old occasional reads missed the
    // delivery window, leaving 0x139 pinned at -140 and the captured frames
    // uncalibrated. Run a concurrent drain from startup through the whole enroll
    // (preamble + captures). It yields during a capture's long buf1 fill so it does
    // not starve the capture. NO_READEVENT disables.
    if std::env::var("NO_READEVENT").is_err() {
        let qre = q.clone();
        std::thread::spawn(move || {
            let mut events = 0u64;
            loop {
                if CAPTURING.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(8));
                    continue;
                }
                for ev in [4u8, 1u8, 6u8, 3u8] {
                    let mut c = unhex("390100000100000001000000040000000200000001");
                    c[12] = ev;
                    let (st, r) = qre.lock().unwrap().send_raw(&c, 0x2000);
                    let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                    if st == 0 && nz > 4 {
                        events += 1;
                        if events <= 12 {
                            eprintln!("  [readEvent] *** 0x139 ev{ev} EVENT st={st} [{nz}B]={}", hex(&r[..nz.min(56)]));
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        println!("readEvent drain thread started (continuous 0x139 ev1/3/4/6)");
    }

    // The chroot sends 0x17b FIRST — BEFORE OPEN_DEVICE (0x180) — as the session/
    // framework init that establishes the "container 0 handle 0" context. Our
    // enrollseq extraction started at 0x180 and MISSED this. Without it the
    // framework context is never set up, so the enroll never activates
    // (0x139/0x16f/ev6 return -140). s3 (prepare, 35B) then s1 (result).
    {
        let mut s3 = unhex("7b01000003000000010000000000000000000000000000000000000000000000000001");
        // chroot bytes: 7b010000 03000000 01000000 <24B zero> <tok u16@32> <01@34>
        let n = s3.len();
        if n >= 35 {
            s3[32..34].copy_from_slice(&tok().to_le_bytes());
            s3[34] = 0x01;
        }
        let (st3, r3) = q.lock().unwrap().send_raw(&s3, 0x1000);
        let (st1, _) = q.lock().unwrap().send_raw(&unhex("7b01000001"), 0x1000);
        let nz = r3.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
        println!("  0x17b session-init s3={st3} s1={st1} r3[{nz}]={}", hex(&r3[..nz.min(20)]));
        // SENSOR READINESS WAIT: the chroot polls 0x17b.s1 ~1234x over ~3.5s until
        // it returns st=0 with the sensor info string ("QFP Sensor:100x110 ...
        // ASIC ID:..."), i.e. the ultrasonic sensor finished its HW handshake, and
        // ONLY THEN does OPEN_DEVICE + CBGE. Without this wait the framework is
        // never ready and every readEvent (0x139) returns -140. Poll until ready.
        if std::env::var("NO_WAIT_READY").is_err() {
            let wait_secs: u64 = std::env::var("READY_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(12);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
            let mut ready = false;
            let mut polls = 0u32;
            while std::time::Instant::now() < deadline {
                let (st, r) = q.lock().unwrap().send_raw(&unhex("7b01000001"), 0x1000);
                polls += 1;
                let rnz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                if st == 0 && rnz > 40 {
                    if !ready {
                        let asc: String = r[..rnz.min(96)].iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
                        println!("  0x17b.s1 SENSOR READY after {polls} polls [{rnz}B]: {asc}");
                    }
                    ready = true;
                    // FORCE_POLL: keep the session alive polling (like the HAL's 3.5s)
                    // instead of racing ahead; interleave ev1 to catch a transition.
                    if std::env::var("FORCE_POLL").is_err() {
                        break;
                    }
                    let mut e1 = unhex("390100000100000001000000010000000200000001");
                    e1[12] = 1;
                    let (es, er) = q.lock().unwrap().send_raw(&e1, 0x1000);
                    let enz = er.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                    if es == 0 && enz > 4 {
                        println!("  >>> ev1 ACTIVATED during sustained poll #{polls} (st=0 [{enz}B]) <<<");
                        break;
                    }
                    if polls % 300 == 0 { println!("    sustained poll #{polls}: ev1 st={es}"); }
                }
                if polls <= 2 || polls % 400 == 0 {
                    println!("    0x17b.s1 poll#{polls} st={st} nz={rnz}");
                }
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            if !ready {
                println!("  0x17b.s1 sensor NEVER reported ready in {wait_secs}s ({polls} polls) — sensor HW not initializing");
            }
        }
    }

    // CLEAR STALE preEnroll. A preEnroll (0x150) left open by a prior run PERSISTS in the
    // TA across soft reboots (its s3 returns -402 "already prepared", and the baseline
    // then returns -200 with a stale result=1 instead of building status=0 result=0->1
    // like the chroot). postEnroll (0x153) is the close of the preEnroll pair;
    // enrollCancel (0x13d) cancels any open enroll. Send them first so the new preEnroll
    // starts clean and actually BUILDS. NO_CLEAR_STALE disables.
    if std::env::var("NO_CLEAR_STALE").is_err() {
        let mut pe = unhex("53010000020000000000");
        pe[8..10].copy_from_slice(&tok().to_le_bytes());
        let (p3, _) = q.lock().unwrap().send_raw(&pe, 0x1000);
        let (p1, _) = q.lock().unwrap().send_raw(&unhex("5301000001"), 0x1000);
        let mut ec = unhex("3d010000020000000000");
        ec[8..10].copy_from_slice(&tok().to_le_bytes());
        let (e3, _) = q.lock().unwrap().send_raw(&ec, 0x1000);
        let (e1c, _) = q.lock().unwrap().send_raw(&unhex("3d01000001"), 0x1000);
        println!("  clear-stale: postEnroll 0x153 s3={p3} s1={p1} | enrollCancel 0x13d s3={e3} s1={e1c}");
    }

    // qfp_init (PARITY with the HAL's startup, device-captured): after openFramework
    // (0x17b above), the HAL runs loadBGEBins -> updateFromVfs -> postEvent. We were
    // skipping loadBGEBins (NO_RETRY_INIT), and loadBGEBins is what loads the sensor
    // UNIT'S factory Background-Estimation bins — the per-pixel calibration the TA
    // needs to CALIBRATE each raw ultrasonic frame. Without it every captured frame
    // is uncalibrated and the TA extracts NO fingerprint features (all captures come
    // back "nofeat" [8]=0x00 instead of the chroot's "acquired" [8]=0x02). The HAL's
    // loadBGEBins returns -110 (async) but still triggers the load. Default-on.
    if std::env::var("NO_QFPINIT").is_err() {
        // loadBGEBinsVer: [0x180][sub u32][uptime-ms token u32][0 u32] (16 B).
        // CRITICAL PARITY FIX: the HAL's ACTIVATION loadBGEBins uses sub=2 (the
        // "load stored per-unit CBGE from secure storage" variant), NOT sub=0.
        // Device-verified from the cold-activation trusty dump: sub=0 returns -110
        // (timeout, no load) while the HAL's sub=2 completes cleanly (no -110 ack
        // near it) -> the TA actually loads the factory Background-Estimation /
        // CBGE calibration. The 3rd u32 is a live uptime-ms token (HAL sent
        // 0x0ba511 ~= 12.7 min of uptime). Without the CBGE load every frame is
        // uncalibrated -> nofeat. Gate QFPINIT_SUB lets us A/B it (default 2).
        let sub: u32 = std::env::var("QFPINIT_SUB").ok().and_then(|s| s.parse().ok()).unwrap_or(2);
        // loadBGEBins is RETRIED with progress tracking (HAL strings: "BGE load
        // attempts exhausted, Bge Bin Loading Progress:%u"). It returns -110 (async /
        // in-progress); the HAL re-issues it, feeding the BGE vfs files via
        // updateFromvfs (0x139 push) each round, until status=0 (loaded). We sent it
        // ONCE -> BGE never loaded -> preEnroll returns -200 (BGE missing) forever.
        let bge_retry: u32 = std::env::var("BGE_RETRY").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
        let bge_delay: u64 = std::env::var("BGE_DELAY_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(50);
        let mut lst = -110i32;
        for attempt in 0..bge_retry {
            let mut lb = vec![0u8; 16];
            lb[0..4].copy_from_slice(&0x180u32.to_le_bytes());
            lb[4..8].copy_from_slice(&sub.to_le_bytes());
            lb[8..12].copy_from_slice(&tok32().to_le_bytes());
            let (st, r) = q.lock().unwrap().send_raw(&lb, 0x2000);
            lst = st;
            // feed the BGE vfs files so the async load can make progress
            for fid in [1u8, 3u8, 6u8] {
                let mut push = vec![0u8; 342];
                push[0..4].copy_from_slice(&0x139u32.to_le_bytes());
                push[4] = 1; push[8] = 1; push[12] = fid; push[16] = 2; push[20] = 1;
                q.lock().unwrap().send_raw(&push, 0x1000);
            }
            if attempt < 4 || st == 0 || attempt == bge_retry - 1 {
                let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                println!("  loadBGE attempt {attempt}: st={st} resp[{nz}B]={}", hex(&r[..nz.min(24)]));
            }
            if st == 0 { break; }
            std::thread::sleep(std::time::Duration::from_millis(bge_delay));
        }
        // postEventVer: [0x160][2][1][5][token]
        let mut pe = vec![0u8; 52];
        pe[0..4].copy_from_slice(&0x160u32.to_le_bytes());
        pe[4] = 2;
        pe[8] = 1;
        pe[12] = 5;
        pe[48..52].copy_from_slice(&tok32().to_le_bytes());
        let (pst, _) = q.lock().unwrap().send_raw(&pe, 0x1000);
        println!("  qfp_init: loadBGEBins st={lst} postEvent st={pst} (factory BGE calibration load triggered)");
    }

    // qfp_init RETRY. The HAL's log: qfp_init FAILS -402 the first time (openFramework
    // -402, loadBGEBins -110, updateFromVfs magic error), then "instantiate: Retrying
    // Count: 1" re-runs it while the concurrent QfpThread (our servicer) pulls the
    // secure-firmware IPC (retrieveIPCVer 0x15c) on qbt_ipc events — and the RETRY
    // succeeds (getSensorProps version 2, preEnroll -> baseline ready). Re-run the
    // init (openFramework + loadBGEBins) a few times, checking ev1, so the retry lands
    // after the servicer has advanced the async framework load.
    // SERVICER_DRIVE: after the initial openFramework, STEP BACK and let the
    // concurrent servicer drive the HAL's QfpThread loop (readDevice -> retrieveIPC
    // -> handleIPCRetrieval: on a 0x1d IPC message it re-runs openFramework). The
    // main thread must NOT hold the Qfs lock or it starves the servicer, so just
    // sleep and briefly poll ev1 until the servicer activates the framework.
    if std::env::var("SERVICER_DRIVE").is_ok() {
        // Full qfp_init FIRST (openFramework already sent above): loadBGEBins +
        // updateFromVfs (per file) + postEvent. This is what the HAL does and what
        // makes the TA emit the 0x1d "re-init" IPC message that the servicer then
        // handles (re-openFramework), self-sustaining until the framework loads.
        {
            let mut lb = vec![0u8; 16];
            lb[0..4].copy_from_slice(&0x180u32.to_le_bytes());
            let (lst, _) = q.lock().unwrap().send_raw(&lb, 0x1000);
            for fid in [1u8, 3u8, 6u8] {
                let mut push = vec![0u8; 342];
                push[0..4].copy_from_slice(&0x139u32.to_le_bytes());
                push[4..8].copy_from_slice(&1u32.to_le_bytes());
                push[8..12].copy_from_slice(&1u32.to_le_bytes());
                push[12] = fid;
                push[16..20].copy_from_slice(&2u32.to_le_bytes());
                push[20..24].copy_from_slice(&1u32.to_le_bytes());
                let _ = q.lock().unwrap().send_raw(&push, 0x1000);
            }
            // postEventVer (0x160.s2): [0x160][2][1][5][token]
            let mut pe = vec![0u8; 52];
            pe[0..4].copy_from_slice(&0x160u32.to_le_bytes());
            pe[4..8].copy_from_slice(&2u32.to_le_bytes());
            pe[8..12].copy_from_slice(&1u32.to_le_bytes());
            pe[12..16].copy_from_slice(&5u32.to_le_bytes());
            pe[48..52].copy_from_slice(&tok32().to_le_bytes());
            let (pst, _) = q.lock().unwrap().send_raw(&pe, 0x1000);
            println!("  SERVICER_DRIVE qfp_init: loadBGE={lst} postEvent={pst} — now letting servicer drive the 0x1d loop");
        }
        let secs: u64 = std::env::var("DRIVE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        let mut active = false;
        while std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let (e1, r1) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x1000);
            let n1 = r1.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            if e1 == 0 && n1 > 4 {
                println!("  *** FRAMEWORK ACTIVE (servicer-driven) *** ev1[{n1}B]={}", hex(&r1[..n1.min(80)]));
                let asc: String = r1[..n1.min(96)].iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
                println!("      ascii: {asc}");
                active = true;
                break;
            }
        }
        if !active {
            println!("  servicer-drive: ev1 still -140 after {secs}s");
        }
        return;
    }
    if std::env::var("NO_RETRY_INIT").is_err() {
        // BASELINE BUILD (from our kernel's SHM_TX dump of the working chroot): the HAL
        // drives the TA's async framework load + CBGE baseline by HAMMERING these in
        // tight no-delay loops -> openFramework(0x17b) ~1237x, setPath(0x154) ~699x,
        // preEnroll(0x150) ~203x. We were doing each ~8x with a 400ms sleep and giving
        // up ~150x too early, so the async load never completed and the TA never built
        // the baseline (-> raw-frame dumps / nofeat). Replicate the tight high-count poll.
        let n: u32 = std::env::var("RETRY_N").ok().and_then(|s| s.parse().ok()).unwrap_or(1400);
        let delay_ms: u64 = std::env::var("RETRY_DELAY_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let mut activated = false;
        // PREPARE openFramework ONCE (s3), then POLL with s1. The HAL sends s3 ~2x then
        // hammers s1 (7b01000001) ~1235x. Re-sending s3 each poll returns -402 (can't
        // re-prepare an already-prepared framework) — THAT was the bug.
        {
            let mut s3 = unhex("7b01000003000000010000000000000000000000000000000000000000000000000001");
            s3[32..34].copy_from_slice(&tok().to_le_bytes());
            s3[34] = 0x01;
            let (pst, _) = q.lock().unwrap().send_raw(&s3, 0x1000);
            println!("  openFw prepare s3={pst}, polling s1 x{n}");
        }
        for attempt in 1..=n {
            // openFramework POLL: s1 (7b01000001) is the actual poll/continue command.
            let (os1, osr) = q.lock().unwrap().send_raw(&unhex("7b01000001"), 0x1000);
            let osnz = osr.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            // periodically check if the framework went active (0x139 ev1 != -140).
            // CHROOT DIFF: the chroot polls openFw.1 x1234 PURE — no readEv interleaved.
            // We injected 0x139 every 25 polls, which disrupts the async framework load
            // (dump diff: chroot openFw.1x1234 straight vs our openFw.1x25/readEv/...).
            // PURE_OPENFW (default ON) skips the interleave so the load completes clean.
            if std::env::var("NO_PURE_OPENFW").is_ok() && (attempt <= 3 || attempt % 25 == 0) {
                let (e1, r1) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x1000);
                let n1 = r1.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                if attempt <= 3 || attempt % 200 == 0 {
                    println!("  openFw poll #{attempt}: s1={os1} resp[{osnz}B]={} ev1={e1}[{n1}B]", hex(&osr[..osnz.min(40)]));
                }
                if e1 == 0 && n1 > 4 {
                    println!("  *** FRAMEWORK ACTIVE after {attempt} openFw polls *** ev1={}", hex(&r1[..n1.min(48)]));
                    activated = true;
                    break;
                }
            }
            if delay_ms > 0 { std::thread::sleep(std::time::Duration::from_millis(delay_ms)); }
        }
        println!("  openFw poll loop done (activated={activated})");

        // CHROOT ORDER FIX: the chroot does openFw x1237 FIRST, THEN loadBGEBins (the
        // BGE/CBGE load needs the framework LOADED). We were loading BGE in qfp_init
        // BEFORE openFw -> -110, CBGE never set up. Load it HERE, framework-loaded, so
        // preEnroll can actually run the CBGE. sub=2 (activation CBGE-load variant) +
        // updateFromVfs per file + postEvent, matching the chroot's post-openFw block.
        if std::env::var("NO_POST_OPENFW_BGE").is_err() {
            let mut lb = vec![0u8; 16];
            lb[0..4].copy_from_slice(&0x180u32.to_le_bytes());
            lb[4..8].copy_from_slice(&2u32.to_le_bytes());
            lb[8..12].copy_from_slice(&tok32().to_le_bytes());
            let (lst, lr) = q.lock().unwrap().send_raw(&lb, 0x1000);
            let lnz = lr.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            for fid in [1u8, 3u8, 6u8] {
                let mut push = vec![0u8; 342];
                push[0..4].copy_from_slice(&0x139u32.to_le_bytes());
                push[4] = 1; push[8] = 1; push[12] = fid; push[16] = 2; push[20] = 1;
                let _ = q.lock().unwrap().send_raw(&push, 0x1000);
            }
            let mut pe = vec![0u8; 52];
            pe[0..4].copy_from_slice(&0x160u32.to_le_bytes());
            pe[4] = 2; pe[8] = 1; pe[12] = 5;
            pe[48..52].copy_from_slice(&tok32().to_le_bytes());
            let (pst, _) = q.lock().unwrap().send_raw(&pe, 0x1000);
            println!("  post-openFw loadBGEBins st={lst} resp[{lnz}B]={} postEvent st={pst}", hex(&lr[..lnz.min(24)]));
        }
        // COLD CALIBRATION — QfpErieController::QfpCalibTarget::execute. On a cold device
        // the baseline preEnroll returns -200 ("calibration needed"). The HAL runs the
        // calib target: init calibAndTest (0x14f) -> calibrate -> updateTovfs (0x158 write
        // vfs_bge.dat) -> updateFromvfs -> "calibration completed". Our native never ran
        // this, so the BGE was never built and preEnroll stuck at -200/-11. Run it here.
        if std::env::var("NO_CALIB").is_err() {
            // ### BGE CALIBRATION (finger-free CBGE build) — the cold-activation native was
            // missing entirely. Recipe from cbge-full.bin (chroot cold enroll, finger off):
            // the HAL runs calibrationBgeStep by HAMMERING the calib DATA-RETRIEVAL poll
            // 0x14f.s1 with P2=0x10 P3=0x10c (25B) ~76x, interleaved with status polls
            // P2=0/1 P3=4 (21B). This builds the acoustic baseline -> updFromvfs returns
            // st=0 (was -140) -> setPath returns st=0 (was -300) -> framework active ->
            // captures ACCEPT (resp[8]=0x02). Native only ever sent the status poll (P2=0)
            // once, so the TA no-opped and the CBGE never built. [24:28] of the init IS a
            // token (f5320000 cold vs 0b330200 warm), so tok32() there is correct.
            // MUST run FINGER-OFF (checkProcessBGEIPCMessageTypes skips CBGE if finger
            // placed); this runs before the capture loop, so the sensor is clear.
            // RECIPE CORRECTION (cbge-full.bin full flow): the CBGE build does NOT run
            // here (before setPath/enrollBegin). The chroot does only a short calib here
            // (0x132 + calib.2 + calib.1 x2) then setPath; the real CBGE build (calib
            // loop, calibrationBgeStep 1-14) runs AFTER enrollBegin, finger off, driven by
            // 0x1d. So here just send 0x132 (native skipped it) + the short calib init +
            // 2 status polls, matching the chroot's pre-setPath sequence.
            let mut p132s2 = unhex("3201000002000000010000002c0000001b0000002100000000000000030000000c000000ea07000004000000500100000000000000000000f432");
            let n132 = p132s2.len(); p132s2[n132-2..n132].copy_from_slice(&tok().to_le_bytes());
            let (s132b, _) = q.lock().unwrap().send_raw(&p132s2, 0x1000);
            let (s132a, _) = q.lock().unwrap().send_raw(&unhex("3201000001000000010000002d0000001b0000002100000000000000030000000c000000ea070000040000005001"), 0x1000);
            let mut c2 = unhex("4f0100000200000001000000000000000400000000000000ffff0000000000000b000000");
            c2[24..28].copy_from_slice(&tok32().to_le_bytes());
            let (cs, _cr0) = q.lock().unwrap().send_raw(&c2, 0x81000);
            let (p0, _) = q.lock().unwrap().send_raw(&unhex("4f010000010000000100000000000000040000000b000000"), 0x81000);
            let (p1, _) = q.lock().unwrap().send_raw(&unhex("4f010000010000000100000001000000040000000b000000"), 0x81000);
            println!("  pre-setPath: 0x132 s2={s132b}/s1={s132a}  calib init={cs} p0={p0} p1={p1}");
        }
    }

    // MINIMAL: reproduce the chroot's exact minimal activation path — after the
    // 0x17b readiness wait, just OPEN_DEVICE then ev1 should already be active
    // (st=0, VFS event), with NO enroll preamble. Tests whether our big preamble
    // is what breaks the framework.
    let minimal = std::env::var("MINIMAL").is_ok();
    if minimal {
        // OPEN_DEVICE (0x180.s2) TIMES OUT (-110) until the ultrasonic sensor has
        // physically spun up. The chroot's 0x17b.s1 stayed pending ~3.5s (sensor
        // warmup) before OPEN_DEVICE succeeded; our static readiness string returns
        // instantly, so we must RETRY OPEN_DEVICE with warmup time until it opens.
        let open_secs: u64 = std::env::var("OPEN_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(20);
        let od_deadline = std::time::Instant::now() + std::time::Duration::from_secs(open_secs);
        let mut sto = -110;
        let mut tries = 0u32;
        while std::time::Instant::now() < od_deadline {
            let mut od = vec![0u8; 12];
            od[0..4].copy_from_slice(&0x180u32.to_le_bytes());
            od[4..8].copy_from_slice(&2u32.to_le_bytes());
            od[8..12].copy_from_slice(&tok32().to_le_bytes());
            let (st, _) = q.lock().unwrap().send_raw(&od, 0x1000);
            tries += 1;
            sto = st;
            if st != -110 {
                println!("  MINIMAL OPEN_DEVICE(0x180.s2) st={st} after {tries} tries");
                break;
            }
            // also drain a sensor frame to help the sensor advance, and wait.
            let _ = qbt.as_ref().and_then(|qb| qb.wait_ipc(500));
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        if sto == -110 {
            println!("  MINIMAL OPEN_DEVICE still -110 after {tries} tries ({open_secs}s) — sensor never spun up");
        }
        for ev in [1u8, 3u8, 6u8] {
            let mut e = unhex("390100000100000001000000010000000200000001");
            e[12] = ev;
            let (st, r) = q.lock().unwrap().send_raw(&e, 0x1000);
            let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            let asc: String = r[..nz.min(48)].iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
            println!("  MINIMAL ev{ev} after OPEN st={st} nz={nz} {asc}");
        }
    }
    // ### FAITHFUL VERBATIM REPLAY of the chroot's complete AP->TA command stream with
    // its inter-command TIMING (REPLAY_SEQ=<file>, records [u32 gap_ms][u16 len][bytes]
    // extracted from chroot-trusty.bin up to the finger wait). This replaces the
    // hand-assembled preamble entirely: every command, exact bytes, exact order, exact
    // timing — so any remaining divergence from the chroot cannot be a missed/mis-timed
    // command. Stale tokens/HAT are sent as-is first (tokens are telemetry; 0x152 does
    // not validate the HAT HMAC per the RE). REPLAY_GAPCAP caps each sleep (ms).
    // Finger ID minted by enrollBegin (0x12d.2 resp: ASCII id at @12, e.g. "169"). Each
    // 0x12d.2 poll mints a fresh incrementing id; the template is recorded under the
    // LAST one minted before the captures (most likely binding). Persisted on commit to
    // $QBT_UDFPS_STATE/enrolled-fingers so MGR=delete:<id> has something to target.
    let mut minted_finger: Option<String> = None;
    // ### BRING-UP: computed by bringup.rs (the stock HAL's QfpCommand requests with
    // live timestamps / wall clock and real poll loops). REPLAY_SEQ=<file> instead
    // replays a captured .seq recording ([u32 gap_ms][u16 len][bytes] records), for
    // debugging only. INIT=enroll|identify|mgr picks the builder sequence (default
    // from the mode: IDENTIFY -> identify, MGR -> mgr, else enroll).
    let replay_file = std::env::var("REPLAY_SEQ").ok();
    let replaying = true; // the bring-up below always runs (builders or REPLAY_SEQ)
    {
        let gapcap: u64 = std::env::var("REPLAY_GAPCAP").ok().and_then(|s| s.parse().ok()).unwrap_or(1000);
        let init_gap: u64 = std::env::var("INIT_GAP_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
        let poll_gap: u64 = std::env::var("INIT_POLL_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
        let mut n = 0u32;
        let replay_verbose = std::env::var("REPLAY_VERBOSE").is_ok();
        let full_polls = std::env::var("REPLAY_FULL_POLLS").is_ok();
        let mut last_setpath_ok = false;
        let mut last_cmd: Vec<u8> = Vec::new();
        let mut skipped_polls = 0u32;
        let rmax: u32 = std::env::var("REPLAY_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(u32::MAX);
        let steps: Vec<(u64, bringup::Step)> = if let Some(path) = &replay_file {
            let data = std::fs::read(path).expect("read REPLAY_SEQ");
            let mut v = Vec::new();
            let mut off = 0usize;
            while off + 6 <= data.len() && (v.len() as u32) < rmax {
                let gap = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as u64;
                let len = u16::from_le_bytes(data[off + 4..off + 6].try_into().unwrap()) as usize;
                off += 6;
                if off + len > data.len() || len < 4 {
                    break;
                }
                v.push((gap.min(gapcap), bringup::Step { name: "replay", cmd: data[off..off + len].to_vec(), poll: bringup::Poll::Once }));
                off += len;
            }
            println!("  bring-up: replaying {} recorded commands from {path}", v.len());
            v
        } else {
            let mode = std::env::var("INIT").unwrap_or_else(|_| {
                if std::env::var("IDENTIFY").is_ok() { "identify".into() }
                else if std::env::var("MGR").is_ok() { "mgr".into() }
                else { "enroll".into() }
            });
            let cycles: u32 = std::env::var("INIT_CAL_CYCLES").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            let seq = match mode.as_str() {
                "identify" => bringup::identify(cycles),
                "mgr" => bringup::enroll(true),
                _ => bringup::enroll(false),
            };
            println!("  bring-up: {} computed steps ({mode})", seq.len());
            seq.into_iter().map(|st| (init_gap, st)).collect()
        };
        for (gap, step) in steps {
            let cmd = step.cmd.clone();
            let len = cmd.len();
            let cid_ = u32::from_le_bytes([cmd[0], cmd[1], cmd[2], cmd[3]]);
            let sub_ = if len > 4 { cmd[4] } else { 0 };
            let mut sends = 0u32;
            loop {
            // ADAPTIVE setPath poll: the capture repeats the identical setPath.1 poll
            // 541x (~30 s in the chroot, a timeout-bound wait), but on-device trace
            // shows EVERY poll returns st=0/empty from the FIRST one — the remaining
            // ~540 cost ~247 ms each (~2 min of startup). Once a setPath.1 poll has
            // returned 0, skip further identical ones. REPLAY_FULL_POLLS=1 restores
            // the full captured hammer.
            if replay_file.is_some() && !full_polls && cid_ == 0x154 && sub_ == 1 && last_setpath_ok && cmd == last_cmd {
                skipped_polls += 1;
                n += 1;
                break;
            }
            if n > 0 {
                let wait = if sends == 0 { gap } else { poll_gap };
                std::thread::sleep(std::time::Duration::from_millis(wait));
            }
            // The ONLY genuinely-dynamic command: 0x152 verifyEnroll carries a HAT bound
            // to THIS session's fresh 0x135 challenge. The dump's stale HAT -> -1. Patch
            // it with a fresh HAT (minted from the challenge the replayed 0x135 just
            // returned); everything else is replayed verbatim.
            let (st, r) = if cid_ == 0x152 && hat68.is_some() {
                let h = hat68.as_ref().unwrap().clone();
                let blen = if sub_ == 2 { 91 } else { 88 };
                let mut c = vec![0u8; blen];
                c[0..4].copy_from_slice(&0x152u32.to_le_bytes());
                c[4..8].copy_from_slice(&(sub_ as u32).to_le_bytes());
                if h.len() >= 68 {
                    c[16..44].copy_from_slice(&h[0..28]);
                    c[48..88].copy_from_slice(&h[28..68]);
                }
                if sub_ == 2 {
                    c[88..90].copy_from_slice(&tok().to_le_bytes());
                    c[90] = 0x01;
                }
                q.lock().unwrap().send_raw(&c, 0x8000)
            } else {
                q.lock().unwrap().send_raw(&cmd, 0x8000)
            };
            // capture this session's fresh challenge from 0x135.s1 -> mint the HAT
            if cid_ == 0x135 && sub_ == 1 {
                let nz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                println!("  REPLAY #{n} 0x135.s1 st={st} nz={nz} resp={}", hex(&r[..nz.min(24)]));
                if nz >= 16 {
                    let ch_bytes = &r[8..16];
                    let challenge = u64::from_le_bytes(ch_bytes.try_into().unwrap());
                    if challenge_handle.is_none() {
                        challenge_handle = Some(ch_bytes.to_vec());
                    }
                    match trusty::gatekeeper::mint_hat(challenge) {
                        Ok(full) => {
                            if sid.is_none() && full.len() >= 17 {
                                sid = Some(full[9..17].to_vec());
                            }
                            hat68 = Some(full[skip_ver..].to_vec());
                            println!("  REPLAY #{n} 0x135 challenge={} -> fresh HAT {}B", hex(ch_bytes), full.len());
                        }
                        Err(e) => println!("  REPLAY #{n} 0x135 HAT mint FAILED: {e}"),
                    }
                }
            }
            if cid_ == 0x152 && sub_ == 1 && st == 0 {
                let nz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                if nz >= 16 {
                    handle = Some(r[8..16].to_vec());
                }
            }
            if cid_ == 0x154 && sub_ == 1 {
                last_setpath_ok = st == 0;
            }
            if cid_ == 0x12d && sub_ == 2 && st == 0 && r.len() > 12 {
                let id: String = r[12..r.len().min(12 + 16)]
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as char)
                    .collect();
                if !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric()) {
                    minted_finger = Some(id);
                }
            }
            last_cmd = cmd.clone();
            let benign = matches!(st, 0 | -110 | -140 | -200 | -402);
            if replay_verbose {
                // REPLAY_VERBOSE: per-command status trace (evidence for replacing the
                // captured-byte replay with computed builders + real poll loops)
                let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                println!("  RTRACE #{n} {cid_:#06x}.{sub_} st={st} resp[{nz}B]={}", hex(&r[..nz.min(24)]));
            } else if !benign || matches!(cid_, 0x152 | 0x12d | 0x16f | 0x143 | 0x136) {
                println!("  REPLAY #{n} cmd={cid_:#06x}.{sub_} st={st}");
            }
            n += 1;
            sends += 1;
            let again = match step.poll {
                bringup::Poll::Once => false,
                bringup::Poll::UntilOk(max) => st != 0 && sends < max,
                bringup::Poll::WhileOk(max) => st == 0 && sends < max,
            };
            if !again {
                if sends > 1 || !matches!(step.poll, bringup::Poll::Once) {
                    if replay_verbose || sends > 1 {
                        println!("  STEP {:<34} sent x{sends} -> st={st}", step.name);
                    }
                }
                break;
            }
            }
        }
        println!("  REPLAY done: {n} commands ({skipped_polls} redundant setPath.1 polls skipped)");
        if let Some(id) = &minted_finger {
            println!("  enrollBegin minted finger id {id:?} (recorded on commit)");
        }
    }

    // ### MGR: enrollment management (list / delete) — exits after the op. ###
    // Command IDs + layouts RE'd from libqfp-service.so QfpCommand::*Ver builders:
    //   0x155 enumEnrollments   (no args; response = enrolled finger-ID strings)
    //   0x147 deleteFinger      [u32 cmd][u32 sub][enrollee char[37] @8][finger char[16] @45]
    //   0x148 deleteAllEnrollees
    // All two-phase like the rest (s2 = prepare -> -402, s1 = result). Run after the
    // init replay so the TA has reloadDatabase'd the store:
    //   REPLAY_SEQ=.../chroot-preamble.seq REPLAY_MAX=570 MGR=list
    //   ... MGR=delete:<fingerid> [MGR_USER=0]
    //   ... MGR=deleteall MGR_CONFIRM=yes
    if let Ok(op) = std::env::var("MGR") {
        let user = std::env::var("MGR_USER").unwrap_or_else(|_| "0".into());
        let list = |q: &std::sync::Arc<std::sync::Mutex<Qfs>>| {
            let mut c = vec![0u8; 0x60];
            c[0..4].copy_from_slice(&0x155u32.to_le_bytes());
            let (s2, s1, r) = mgr_two_phase(q, c);
            mgr_dump("enumEnrollments(0x155) [no enrollee] -> enrollees", s2, s1, &r);
            // Probe: same command with the enrollee filled in at @8 — may return that
            // enrollee's finger IDs (the AIDL onEnumerate yields (enrollee, int[] ids)).
            let user = std::env::var("MGR_USER").unwrap_or_else(|_| "0".into());
            let mut c = vec![0u8; 0x60];
            c[0..4].copy_from_slice(&0x155u32.to_le_bytes());
            c[8..8 + user.len().min(36)].copy_from_slice(&user.as_bytes()[..user.len().min(36)]);
            let (s2, s1, r) = mgr_two_phase(q, c);
            mgr_dump(&format!("enumEnrollments(0x155) [enrollee {user:?} @8]"), s2, s1, &r);
            // retrieveEnrollee = 0x145 (QfpCommand::retrieveEnrolleeVer): [cmd][phase]
            // [enrollee char[37] @8], 51 B as the stock HAL sends it; reply = status/phase
            // + enroll_record (136 B @8) for that enrollee.
            let mut c = vec![0u8; 51];
            c[0..4].copy_from_slice(&0x145u32.to_le_bytes());
            c[8..8 + user.len().min(36)].copy_from_slice(&user.as_bytes()[..user.len().min(36)]);
            let (s2, s1, r) = mgr_two_phase(q, c);
            mgr_dump(&format!("retrieveEnrollee(0x145) [{user:?}] -> enroll_record"), s2, s1, &r);
            for (i, row) in r.chunks(32).enumerate() {
                println!("      @{:3} {}", i * 32, hex(row));
            }
            // machine-readable: the TA's persisted finger ids for this enrollee
            println!("FINGERS {}", enrolled_fingers(q, &user).join(" "));
            let reg = trusty::gatekeeper::state_dir().join("enrolled-fingers");
            match std::fs::read_to_string(&reg) {
                Ok(t) => println!("  local finger registry ({}), id/epoch/user:\n{}", reg.display(), t.trim_end()),
                Err(_) => println!("  local finger registry: none yet ({})", reg.display()),
            }
        };
        match op.as_str() {
            "list" => list(&q),
            "tielist" => {
                // retrieveEnrolleeTiedFingerList = 0x176 (RE'd from
                // QfpCommand::retrieveEnrolleeTiedFingerListVer): cmd@0, phase@4, the
                // same helper value again @8, enrollee char[37] @12. @8's meaning is
                // ambiguous in the disasm, so try both layouts (read-only).
                for (tag, eoff, dup) in [("A enrollee@12 phase-dup@8", 12usize, true), ("B enrollee@8", 8usize, false)] {
                    let mut c = vec![0u8; 64];
                    c[0..4].copy_from_slice(&0x176u32.to_le_bytes());
                    let n = user.len().min(36);
                    c[eoff..eoff + n].copy_from_slice(&user.as_bytes()[..n]);
                    // mgr_two_phase writes the phase at @4; mirror it at @8 for layout A
                    c[4..8].copy_from_slice(&2u32.to_le_bytes());
                    if dup { c[8..12].copy_from_slice(&2u32.to_le_bytes()); }
                    let (s2, _) = q.lock().unwrap().send_raw(&c, 0x8000);
                    c[4..8].copy_from_slice(&1u32.to_le_bytes());
                    if dup { c[8..12].copy_from_slice(&1u32.to_le_bytes()); }
                    let (mut s1, mut r) = (-402, Vec::new());
                    for _ in 0..60 {
                        let (st, rr) = q.lock().unwrap().send_raw(&c, 0x8000);
                        s1 = st; r = rr;
                        if st != -402 { break; }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    mgr_dump(&format!("tiedFingerList(0x176) [{tag}] user={user}"), s2, s1, &r);
                }
            }
            "deleteall" => {
                if std::env::var("MGR_CONFIRM").as_deref() != Ok("yes") {
                    println!("MGR deleteall refused: set MGR_CONFIRM=yes (wipes EVERY enrollment)");
                } else {
                    let mut c = vec![0u8; 64];
                    c[0..4].copy_from_slice(&0x148u32.to_le_bytes());
                    let (s2, s1, r) = mgr_two_phase(&q, c);
                    mgr_dump("deleteAllEnrollees(0x148)", s2, s1, &r);
                    list(&q);
                }
            }
            o if o.starts_with("delete:") => {
                let fid = &o["delete:".len()..];
                if fid.is_empty() || fid.len() > 15 || user.len() > 36 {
                    println!("MGR delete: bad finger id {fid:?} (1-15 chars) or user {user:?}");
                    std::process::exit(2);
                }
                let before = enrolled_fingers(&q, &user);
                if !before.iter().any(|f| f == fid) {
                    // Already gone is what a delete wants: report it done,
                    // and send the application nothing. Failing here left
                    // the caller's record of the finger and the
                    // application's out of step for good.
                    println!("MGR delete: finger {fid:?} not enrolled for {user:?} (have {before:?}); nothing to do");
                    println!("DELETED {fid}");
                    return;
                }
                // deleteFinger 0x147 (QfpCommand::deleteFingerVer): 64 B,
                // [cmd][phase][enrollee char[37] @8][finger char[16] @45]
                let mut c = vec![0u8; 64];
                c[0..4].copy_from_slice(&0x147u32.to_le_bytes());
                c[8..8 + user.len()].copy_from_slice(user.as_bytes());
                c[45..45 + fid.len()].copy_from_slice(fid.as_bytes());
                let (s2, s1, r) = mgr_two_phase(&q, c);
                mgr_dump(&format!("deleteFinger(0x147) user={user} finger={fid}"), s2, s1, &r);
                let after = enrolled_fingers(&q, &user);
                println!("  fingers: before {before:?} -> after {after:?}");
                if after.iter().any(|f| f == fid) {
                    println!("MGR delete: finger {fid:?} still present");
                    std::process::exit(1);
                }
                println!("DELETED {fid}");
            }
            other => println!("MGR: unknown op {other:?} (list | delete:<id> | deleteall)"),
        }
        return;
    }

    let mut sent_init = false;
    for &i in &order {
        if minimal || replaying { break; }
        if i >= preamble_end {
            continue;
        }
        let c = &PREAMBLE[i];
        let id = cid(c);
        let sub = unhex(c.d)[4];
        // Establish the enroll session (0x12c.s4) just before the first challenge,
        // matching the live qfp-daemon flow, so verifyEnroll has a valid context.
        if id == 0x135 && !sent_init {
            sent_init = true;
            // ### CBGE BASELINE BUILD — must run BEFORE challenge/verifyEnroll/
            // enrollBegin, NOT after. The trustydump ordered-command correlation
            // (chroot vs native, finger off) shows the live qfp-daemon runs:
            //   preEnroll -> retrIPC -> 0x132 -> CALIB x17 -> challenge ->
            //   verifyEnroll -> enrollBegin -> captures
            // i.e. the acoustic baseline is built as a STRAIGHT 17-poll calib run
            // wedged between preEnroll and the first challenge. Our old code ran it
            // AFTER enrollBegin, event-driven on 0x1d, so the TA only ever advanced
            // one calibrationBgeStep (1 x 0x1d) then stalled (ev1 -140). Replicate
            // the chroot exactly: one 0x132 (s2+s1) then simple0 + rich x16 here.
            if std::env::var("NO_CBGE_PRECHAL").is_err() {
                // EXACT chroot CBGE build (trustydump idx570-587, wedged between
                // preEnroll and the challenge): ONE 0x132 sub=1 with the calib-context
                // header (0c 10 13 01 0d 0c .. 5a01) — NOT the pre-setPath 0x132 variant
                // (2c 1b 21 ..) I was wrongly replaying — then simple0 + rich x15 +
                // simple1. The wrong 0x132 set up the wrong calib context so the polls
                // ran (st=0) but the TA built no baseline (framework stayed -140).
                let p132 = unhex("3201000001000000010000000c0000001000000013000000010000000d0000000c000000ea070000000000005a01");
                let (c1, _) = q.lock().unwrap().send_raw(&p132, 0x1000);
                let simple0 = unhex("4f010000010000000100000000000000040000000b000000");
                let rich = unhex("4f0100000100000001000000100000000c0100000b00000001");
                let simple1 = unhex("4f010000010000000100000001000000040000000b000000");
                let (s0, _) = q.lock().unwrap().send_raw(&simple0, 0x81000);
                // The chroot spaces its calib polls ~50-110ms apart — that gap is the
                // AOC imaging a background acoustic frame + the TA processing it. Our old
                // back-to-back polls all returned -200 ("no frame yet") instantly, so no
                // frame was ever averaged into the baseline (hollow CBGE -> framework
                // -140). Pace the polls (~85ms) and keep going until the baseline builds
                // (rich stops returning -200) or a cap, logging the status distribution.
                let polls: u32 = std::env::var("CBGE_POLLS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
                let gap_ms: u64 = std::env::var("CBGE_GAP_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(85);
                let mut lastrich = 0i32;
                let mut n200 = 0u32;
                let mut nother = 0u32;
                let mut first_non200 = String::new();
                for _ in 0..polls {
                    lastrich = q.lock().unwrap().send_raw(&rich, 0x81000).0;
                    if lastrich == -200 {
                        n200 += 1;
                    } else {
                        nother += 1;
                        if first_non200.is_empty() {
                            first_non200 = format!("{lastrich}");
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(gap_ms));
                }
                let (s1v, _) = q.lock().unwrap().send_raw(&simple1, 0x81000);
                println!("  pre-challenge CBGE build: 0x132={c1} simple0={s0} rich: {n200}x(-200) {nother}x(other,first={first_non200}) last={lastrich} simple1={s1v} (paced {gap_ms}ms)");
            }
            if std::env::var("SKIP_INIT").is_err() {
                let mut blob = unhex(ENROLL_INIT_12C);
                // freshen the uptime-ms token embedded at offset 140 (was captured stale)
                if std::env::var("FRESH_INIT").is_ok() && blob.len() > 142 {
                    blob[140..142].copy_from_slice(&tok().to_le_bytes());
                }
                let (sti, _) = q.lock().unwrap().send_raw(&blob, 0x1000);
                println!("  -> 0x12c.s4 enroll-init sent: st={sti}");
            } else {
                println!("  -> 0x12c.s4 enroll-init SKIPPED");
            }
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
            // s2 = 91B: ...[token2@88][stage=0x01@90]; s1 = 88B (ends at HMAC).
            let len = if sub == 2 { 91 } else { 88 };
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
                // s2 session token @88 (2B) + stage byte 0x01 @90
                cmd[88..90].copy_from_slice(&tok().to_le_bytes());
                cmd[90] = 0x01;
                println!("       SENT 0x152 s2 [91] = {}", hex(&cmd));
            } else {
                println!("       SENT 0x152 s1 [88] = {}", hex(&cmd));
            }
            q.lock().unwrap().send_raw(&cmd, c.b1)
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
                if std::env::var("NO_STAGE").is_err() && c.tok + 2 == data.len() {
                    data.push(0x01);
                }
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
            // The HAL PREPARES setPath (s2) then POLLS the s1 ~696x (device-captured:
            // 697 setPath cmds over 189ms) until the TA has fully committed the data
            // path — it is a poll-to-completion like openFramework/preEnroll, not a
            // one-shot. We were sending the s1 ONCE; the path never finished binding,
            // so the CBGE had nowhere to persist (persist/nsp stayed 0 B) and preEnroll
            // sat at EAGAIN. Poll the s1 to completion (SETPATH_N, default 696).
            if data.get(4) == Some(&1) {
                // setActiveStoragePath returns -302 = SAP_RETRY_NEEDED (the HAL strings:
                // "setActiveStoragePath failed, retry after %lld ms" / "Retrying
                // setActiveStoragePath, retry count"). The storage isn't ready instantly;
                // the HAL re-issues it with a DELAY until status=0. We polled rapidly
                // (0 delay) -> stuck at -302 -> preEnroll never leaves -200. Retry with a
                // delay, re-sending BOTH the s2 prepare (fresh token) and the s1.
                let retry_n: u32 = std::env::var("SAP_RETRY").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
                let delay: u64 = std::env::var("SAP_DELAY_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(100);
                // reconstruct the s2 prepare (previous PREAMBLE entry), same path rewrite
                let mk_s2 = || {
                    let mut s2 = unhex(PREAMBLE[i - 1].d);
                    let t = PREAMBLE[i - 1].tok;
                    if t != 9999 && t + 2 <= s2.len() { s2[t..t + 2].copy_from_slice(&tok().to_le_bytes()); }
                    if let Some(p) = s2.windows(needle.len()).position(|w| w == needle) { s2[p + 11] = su.as_bytes()[0]; }
                    s2
                };
                let mut res = q.lock().unwrap().send_raw(&data, c.b1);
                let mut tries = 0u32;
                while res.0 != 0 && tries < retry_n {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                    let s2 = mk_s2();
                    let _ = q.lock().unwrap().send_raw(&s2, PREAMBLE[i - 1].b1);
                    res = q.lock().unwrap().send_raw(&data, c.b1);
                    tries += 1;
                }
                println!("  #{i:2} 0x0154 setPath retry x{tries} -> st={}", res.0);
                res
            } else {
                q.lock().unwrap().send_raw(&data, c.b1)
            }
        } else if id == 0x135 && sub == 2 {
            // generateChallenge s2: our enrollseq ships a STALE token here
            // (tok:9999, no patch) -> returns -402, while the chroot sends a
            // FRESH uptime-ms token and gets st=0. Freshen the u16 @8.
            let mut d = unhex(c.d);
            if d.len() >= 10 {
                d[8..10].copy_from_slice(&tok().to_le_bytes());
            }
            q.lock().unwrap().send_raw(&d, c.b1)
        } else if id == 0x150 && sub == 2 {
            // Poll preEnroll (0x150 s2) to COMPLETION (st=0, result 1) before the
            // preamble continues. The HAL completes the baseline CBGE (~201 polls)
            // BEFORE verifyEnroll/enrollBegin; running those while preEnroll is still
            // -200/building leaves the enroll handle unminted (handle=None) and
            // enrollBegin returns -160. Poll up to PE_POLL_N (default 400, ~4-6s).
            let pe_n: u32 = std::env::var("PE_POLL_N").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
            let mut res = q.lock().unwrap().send(c, None);
            let mut tries = 0u32;
            while res.0 != 0 && tries < pe_n {
                std::thread::sleep(std::time::Duration::from_millis(12));
                res = q.lock().unwrap().send_raw(&unhex("5001000002"), c.b1);
                tries += 1;
            }
            println!("  #{i:2} 0x0150 preEnroll polled -> st={} after {tries} polls", res.0);
            res
        } else {
            q.lock().unwrap().send(c, None)
        };
        if std::env::var("LOG_ALL").is_ok() || matches!(id, 0x135 | 0x152 | 0x12d | 0x144) {
            let nz = r.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
            println!("  #{i:2} {id:#06x} s{sub} st={st:<5} RESP[{nz}B]={}", hex(&r[..nz.min(40)]));
            if id == 0x135 && sub == 1 && nz >= 16 {
                let ch_bytes = &r[8..16];
                let challenge = u64::from_le_bytes(ch_bytes.try_into().unwrap());
                println!("       challenge = {} ({challenge:#018x})", hex(ch_bytes));
                if challenge_handle.is_none() {
                    challenge_handle = Some(ch_bytes.to_vec());
                }
                match trusty::gatekeeper::mint_hat(challenge) {
                    Ok(full) => {
                        println!("       native HAT minted: {} bytes = {}", full.len(), hex(&full));
                        if sid.is_none() && full.len() >= 17 {
                            sid = Some(full[9..17].to_vec()); // [ver1][challenge8][sid8]
                        }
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
        // Interleave an ev6 readEvent after each init command — like the chroot's
        // concurrent readEvent thread — so the TA can deliver framework events as
        // it processes the init, not only after everything is sent.
        if std::env::var("INTERLEAVE").is_ok() {
            let (est, er) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000060000000200000001"), 0x2000);
            let enz = er.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
            if est == 0 && enz > 4 {
                println!("  >>> ev6 EVENT after #{i} {id:#06x}: st={est} [{enz}B]={}", hex(&er[..enz.min(48)]));
            }
        }
    }
    println!("preamble done (hat_off={hat_off}, skip_ver={skip_ver}). handle = {:?}", handle.as_ref().map(|h| hex(h)));

    // CBGE BASELINE BUILD. Chrono-confirmed from our kernel's SHM_TX dump of the working
    // chroot: after createSession/setPath the HAL polls preEnroll (0x150) ~203x over
    // ~3.5s. Each poll lets the TA accumulate another background frame from the
    // continuously-imaging sensor into the BGE, until "calibration: baseline ready".
    // We were sending it ONCE. Loop it. REQUIRES the transducer clock ON (sensor must
    // image the background). NO_BASELINE_LOOP disables.
    if std::env::var("NO_BASELINE_LOOP").is_err() {
        let bn: u32 = std::env::var("BASELINE_N").ok().and_then(|s| s.parse().ok()).unwrap_or(250);
        let mut bactive = false;
        // PREPARE preEnroll ONCE (s3), then POLL with s2 (5001000002) — the HAL sends
        // s3 ~2x then hammers s2 ~201x. Re-sending s3 each poll returns -402.
        {
            // HAL preEnroll s3 = 50010000 03000000 <2B token> 01 — ours omitted the
            // trailing 01. It may be enable_cbge: without it the TA returns "result 1"
            // instantly (no CBGE run); with it preEnroll should block and run the CBGE.
            let mut pe3 = unhex("5001000003000000ffff01");
            pe3[8..10].copy_from_slice(&tok().to_le_bytes());
            let (p3, p3r) = q.lock().unwrap().send_raw(&pe3, 0x1000);
            let p3nz = p3r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            println!("  preEnroll prepare s3={p3} resp[{p3nz}B]={}, polling s2 x{bn}", hex(&p3r[..p3nz.min(24)]));
        }
        for i in 1..=bn {
            let (p2, p2r) = q.lock().unwrap().send_raw(&unhex("5001000002"), 0x1000);
            let p2nz = p2r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            // -200 IS the HAL's BASELINE-READY signal, not an error. Device-proven
            // against the working chroot (2026-12-02): its own bridge logs
            //   "calibration: finished (-200)" -> "calibration: baseline ready"
            // and QfpThreadPreEnroll::execute logs "preEnrollV2 failed with result
            // -200" on the SAME successful enroll. The whole -200 chase was a red
            // herring: the cached acoustic baseline is ready. status 0 w/ result=1
            // is the fresh-build-complete variant. Either -> ready, stop polling.
            let result = if p2nz >= 9 { p2r[8] } else { 0 };
            if p2 == -200 || (p2 == 0 && result == 1) {
                println!("  *** BASELINE READY after {i} preEnroll polls (s2={p2} result={result}) — matches chroot 'baseline ready' ***");
                bactive = true;
                break;
            }
            if i <= 3 || i % 25 == 0 {
                let (e1, r1) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x2000);
                let n1 = r1.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                if i <= 3 || i % 50 == 0 {
                    println!("  preEnroll baseline #{i}: s2={p2} resp[{p2nz}B]={} ev1={e1}[{n1}B]", hex(&p2r[..p2nz.min(40)]));
                }
                if e1 == 0 && n1 > 4 {
                    println!("  *** BASELINE/FRAMEWORK ACTIVE after {i} preEnroll polls *** ev1={}", hex(&r1[..n1.min(56)]));
                    bactive = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        println!("  preEnroll baseline loop done (active={bactive})");
    }

    // ============================================================
    // CAPTURE + FINALIZE — exact working-enroll protocol, device-
    // captured 2026-11-29 (trustydump + strace of the chroot HAL's
    // successful enroll id 119).  createSession (0x154 + 0x17d lockout
    // clear) + enrollBegin (0x12d) ran in the preamble above.  Here:
    // per finger-down send 0x142 capture then the per-frame reads
    // 0x139 ev4 / 0x16f / 0x17f / 0x13e.  The TA bumps a good-frame
    // counter at response offset 24 for acquired-good events
    // (resp[12]==0x00670957).  When enough frames are in: buildTemplate
    // (0x143.s2 + 0x143.s1 poll) -> 0x158 -> commit (0x136) -> 0x132/0x14f.
    // ============================================================
    let _ = (&handle, &COMMIT, &hat68);
    let sidv = sid.clone().unwrap_or_default();
    let chv = challenge_handle.clone().unwrap_or_default();
    if (sidv.len() < 8 || chv.len() < 8) && std::env::var("IDENTIFY").is_err() {
        println!("ABORT: preamble did not yield SID({}) / challenge({})", sidv.len(), chv.len());
        return;
    }
    if std::env::var("IDENTIFY").is_ok() {
        // identify has no 0x135 challenge / SID (no HAT) — that's expected; go straight
        // to the capture loop (identifyCapture 0x12c per finger press).
        println!("IDENTIFY: skipping SID/challenge requirement (not needed for auth)");
    }
    if sidv.len() >= 8 && chv.len() >= 8 {
        println!("SID={}  challenge={}", hex(&sidv[..8]), hex(&chv[..8]));
    }

    // PROBE_EXIT: finger-free — right after enrollBegin, read every event channel
    // and the queued IPC, dump full responses, then exit. Lets us diff OUR TA
    // state against the chroot's at the identical point without a finger press.
    if std::env::var("PROBE_EXIT").is_ok() {
        println!("== PROBE (finger-free enroll-state readback) ==");
        // SENSOR_WAIT: main thread goes IDLE (no mutex) for N seconds so the concurrent
        // servicer (readDevice) runs FREE — draining qbt_ipc + retrieveIPC-processing
        // each background frame, feeding the TA's CBGE baseline, exactly like the
        // chroot's readDevice threads. Then re-check ev1. If the sensor is imaging
        // continuously the servicer logs many doorbells here.
        let sw: u64 = std::env::var("SENSOR_WAIT").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        if sw > 0 {
            println!("  SENSOR_WAIT: main idle {sw}s, servicer drives baseline...");
            let dl = std::time::Instant::now() + std::time::Duration::from_secs(sw);
            while std::time::Instant::now() < dl {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let (e1, r1) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x2000);
                let n1 = r1.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                if e1 == 0 && n1 > 4 {
                    println!("  *** FRAMEWORK ACTIVE (sensor-wait) *** ev1[{n1}B]={}", hex(&r1[..n1.min(64)]));
                    break;
                }
            }
        }
        // ACTIVATION WAIT (finger-free): the preamble's preEnroll has kicked off the
        // baseline imaging; now give the concurrent servicer time to drain qbt_ipc
        // doorbells, retrieveIPC, and re-run openFramework on each 0x1d, driving the
        // async framework load to ACTIVE. CAPTURING stays false so the servicer keeps
        // retrieveIPC-ing. We also re-poll preEnroll (0x150) periodically to keep the
        // baseline imaging running (the HAL polls it until the baseline is ready).
        let wsecs: u64 = std::env::var("ACT_WAIT").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        if wsecs > 0 {
            // BASELINE IMAGING: send 0x142 captures with NO finger (x=y=0) to make the
            // sensor image the background. The TA accumulates these frames to build the
            // per-unit CBGE background model — without it, every real (finger) frame is
            // uncalibrated -> nofeat. Each capture also raises a qbt_ipc doorbell the
            // servicer then retrieveIPC/0x1d-services, driving the async load to ACTIVE.
            let nbase: u32 = std::env::var("BASE_N").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
            // open the capture stream once (0x142.s3)
            {
                let mut s3 = unhex(CAPTURE[0].d);
                if s3.len() >= 36 { s3[28..36].fill(0); }
                let (ost, _) = q.lock().unwrap().send_raw(&s3, 0x81000);
                println!("  baseline: 0x142.s3 open st={ost}, firing {nbase} background frames");
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wsecs);
            let mut active = false;
            let mut good_base = 0u32;
            for frame in 0..nbase {
                if std::time::Instant::now() >= deadline { break; }
                if let Some(qb) = qbt.as_ref() { qb.acquire_wakelock(5000); }
                // 0x142.s2 baseline frame, x=y=0 (no finger)
                let mut cap = unhex("42010000020000000100000000000000000000000100000001000000000000000000000000000000000000000000000000005be3");
                let n = cap.len();
                cap[n - 2..n].copy_from_slice(&tok().to_le_bytes());
                let (cst, cr) = q.lock().unwrap().send_raw(&cap, 0x81000);
                let acq = cr.get(8).copied().unwrap_or(0);
                if acq != 0 { good_base += 1; }
                // read progress/event channels after each baseline frame
                let (e1, r1) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x2000);
                let n1 = r1.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                if frame < 6 || frame % 8 == 0 {
                    println!("  baseline frame #{frame}: cap st={cst} acq=0x{acq:02x} | ev1 st={e1} [{n1}B]");
                }
                if e1 == 0 && n1 > 4 {
                    println!("  *** FRAMEWORK ACTIVE after {frame} baseline frames *** ev1[{n1}B]={}", hex(&r1[..n1.min(80)]));
                    active = true;
                    break;
                }
            }
            println!("  baseline done: good_base={good_base} active={active}");
        }
        // UPDATE-TO-VFS (cmd 0x158): the HAL's QfpCommand::updateToVfsInternal PERSISTS
        // the CBGE calib result (vfs_bge.dat) via 0x158 — the VFS WRITE our native never
        // did, so vfs_bge stayed EMPTY -> TA uncalibrated -> raw frames -> nofeat. The TA
        // returns the file bytes in buf1; we write them to disk. s2 prepare = `58010000
        // 02000000 <uptime-tok>`, s1 poll = `58010000 01000000`. Log first to learn fmt.
        if std::env::var("UPDATE_VFS").is_ok() {
            let mut s2 = vec![0u8; 12];
            s2[0..4].copy_from_slice(&0x158u32.to_le_bytes());
            s2[4] = 2;
            s2[8..12].copy_from_slice(&tok32().to_le_bytes());
            let (p2, pr) = q.lock().unwrap().send_raw(&s2, 0x81000);
            let pnz = pr.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            println!("  0x158.s2 updateTovfs prepare st={p2} buf1[{pnz}B]={}", hex(&pr[..pnz.min(80)]));
            for i in 0..16 {
                let (st, r) = q.lock().unwrap().send_raw(&unhex("5801000001"), 0x81000);
                let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                println!("  0x158.s1 poll #{i} st={st} buf1[{nz}B]={}", hex(&r[..nz.min(80)]));
                if st != 0 && st != -11 { break; }
            }
        }
        let probes: &[(&str, &str, u32)] = &[
            ("0x139 ev1", "390100000100000001000000010000000200000001", 0x2000),
            ("0x139 ev3", "390100000100000001000000030000000200000001", 0x2000),
            ("0x139 ev4", "390100000100000001000000040000000200000001", 0x2000),
            ("0x139 ev6", "390100000100000001000000060000000200000001", 0x2000),
            ("0x16f.s2 ", "6f010000020000000100000000000000ffff", 0x2000),
            ("0x16f.s1 ", "6f0100000100000001", 0x2000),
            ("0x15c.s2 ", "5c01000002000000ffff", 0x2000),
            ("0x15c.s1 ", "5c01000001", 0x2000),
            ("0x17f.s1 ", "7f01000001", 0x1000),
            ("0x13e.s1 ", "3e01000001", 0x1000),
            ("0x142 cap", "42010000020000000100000000000000000000000100000001000000c7020000b60800000000000000000000000000005be3", 0x81000),
        ];
        for round in 0..6 {
            for (name, d, b1) in probes {
                let (st, r) = q.lock().unwrap().send_raw(&unhex(d), *b1);
                let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
                let asc: String = r[..nz.min(48)].iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
                println!("  r{round} {name} st={st:<6} [{nz:3}B] {} |{asc}", hex(&r[..nz.min(40)]));
            }
            println!("  ---");
        }
        return;
    }

    // HAL parity: CONFIGURE the AoI now (the HAL does it before the finger) but
    // DEFER ENABLE_FD until the ultrasonic (qbt_ipc) reports first contact. Arming
    // finger-detect up front holds the sensor in the wrong mode for imaging.
    let hal_detect = std::env::var("NO_HAL_DETECT").is_err();
    let mut fd_enabled = false;
    if ipc_only {
        if let Some(qb) = qbt.as_ref() {
            // Enable FD up front (touch finger-detect must be on for qbt_fd to fire).
            // The HAL-detect value is in the DUAL-poll below (drain qbt_ipc so the
            // sensor FIFO never backs up -> no -248), not in deferring ENABLE_FD.
            match qb.configure_fd() {
                Ok(_) => { println!("qbt: configure_fd + ENABLE_FD armed (dual-poll qbt_fd+qbt_ipc)"); fd_enabled = true; }
                Err(e) => println!("qbt: configure_fd FAILED: {e}"),
            }
        }
    } else {
        fd_enabled = true; // full arm() already enabled FD
    }

    // ### ENROLL-ACTIVATION POLL — the chroot sends enrollBegin as 0x12d sub=3 (begin)
    // then sub=2 polled x11 rapidly (chroot-trusty.bin: twelve 0x12d right after
    // verifyEnroll, before the finger wait). Our trimmed preamble sends 0x12d once, so
    // the enroll session may never flip active (0x16f framework-state stays -140 through
    // every capture). Replicate the s3 + s2 x11 burst here, immediately after the
    // preamble's begin. NO_ENROLL_POLL disables.
    if !replaying && std::env::var("NO_ENROLL_POLL").is_err() {
        let beg3 = unhex("2d01000003000000010000000000000030000000");
        let beg2 = unhex("2d01000002000000010000000000000030000000");
        let (b3, _) = q.lock().unwrap().send_raw(&beg3, 0x1000);
        let mut lastb = 0i32;
        for _ in 0..11 {
            lastb = q.lock().unwrap().send_raw(&beg2, 0x1000).0;
        }
        println!("  enroll-activation poll: 0x12d s3={b3} + s2 x11 last={lastb}");
    }

    // ### CBGE BUILD (finger OFF) — runs AFTER enrollBegin, BEFORE the captures, exactly
    // as the chroot does (cbge-full.bin: enrollBegin -> armCap -> commit -> the calib loop
    // calibrationBgeStep 1-14, then the captures). The TA, now in enroll mode, captures
    // finger-free acoustic frames and emits 0x1d ReadResultBiometricCBGE per frame; the
    // servicer (SRV_1D=calib) runs the full calib cycle per 0x1d, advancing the steps.
    // We WAIT here (finger off) until the baseline is built: the TA stops emitting 0x1d
    // (ev1 goes st=0) or a fixed window elapses. This is what makes captures ACCEPT.
    if !replaying && std::env::var("NO_CBGE").is_err() {
        let wait_secs: u64 = std::env::var("CBGE_WAIT").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
        println!("\n== BUILDING BASELINE (CBGE) — KEEP FINGER OFF the sensor (~{wait_secs}s) ==");
        let ev1 = unhex("390100000100000001000000010000000200000001");
        let t0 = std::time::Instant::now();
        let mut st0_streak = 0u32;
        while t0.elapsed().as_secs() < wait_secs {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let (e, _) = q.lock().unwrap().send_raw(&ev1, 0x2000);
            if e == 0 { st0_streak += 1; } else { st0_streak = 0; }
            if t0.elapsed().as_millis() % 5000 < 520 {
                println!("  CBGE build: ev1 st={e} ({}s)", t0.elapsed().as_secs());
            }
            // built once ev1 has been st=0 for a few consecutive polls (baseline settled)
            if st0_streak >= 4 { println!("  *** CBGE BASELINE BUILT (ev1 st=0 stable) after {}s ***", t0.elapsed().as_secs()); break; }
        }
    }

    // IDENTIFY (auth) mode: the identify preamble (0x145 begin + CBGE, NO HAT/verifyEnroll —
    // replayed via REPLAY_SEQ=identify-preamble.seq) has run; now capture a finger via the
    // SAME proven qbt_fd path as enroll, and after each frame poll 0x15e (the match query).
    let identify = std::env::var("IDENTIFY").is_ok();
    // IDENT_SERVE=1 (komodo-fp-bridge): after each verdict keep the TA session and wait
    // on stdin for the next AUTH (or CANCEL / QUIT), instead of exiting.
    let serve = identify && std::env::var("IDENT_SERVE").is_ok();
    if identify {
        // the preamble/baseline needed the AP held awake; waiting for a finger does not
        WL_HOLD.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    // target = percent-done (the TA's enroll progress reaches ~95-100 at completion).
    let target: u32 = std::env::var("WANT_GOOD").ok().and_then(|s| s.parse().ok()).unwrap_or(if identify { 250 } else { 100 });
    let max_rounds: u32 = std::env::var("FRAMES").ok().and_then(|s| s.parse().ok()).unwrap_or(4000);
    // Preamble + pre-challenge CBGE build are done: now let the servicer serve the TA's
    // IPC-retrieval requests between captures (it stayed doorbell-ack-only until here).
    PREAMBLE_DONE.store(true, std::sync::atomic::Ordering::Relaxed);
    println!("\n== CAPTURE LOOP: press+lift your finger, repositioning slightly, until done (target {target}%) ==");

    // ASYNC_CAP: match the Android HAL's capture model exactly (strace-verified):
    //   acquire_wakelock; alloc buf0=4096 + buf1=4096; send 0x142 (32B doorbell);
    //   read "ABCD" (4B ack); free; release_wakelock; ppoll([qbt_fd,eventfd,qbt_ipc])
    //   for the frame-ready signal; THEN another thread reads the acquisition event
    //   (0x139). The key deltas from our old model: buf1 is 4096 (0x1000) NOT 0x81000
    //   (the 516 KB frame crosses the secure SPI, the AP never sees it), and the
    //   result is signalled on qbt_ipc AFTER the ack — we must wait for it before
    //   reading 0x139, instead of treating the synchronous 0x142 reply as the frame.
    let async_cap = std::env::var("ASYNC_CAP").is_ok();
    if async_cap { println!("ASYNC_CAP: HAL-parity capture (buf1=0x1000, qbt_ipc-gated, ev-read result)"); }
    let mut first = true;
    let mut prepared = false;
    let mut good = 0u32;
    let mut round = 0u32;
    let mut ident_n = 0u32;
    let mut ident_fails = 0u32;
    while good < target && round < max_rounds {
        round += 1;
        // Hold a PM wakelock so the AP stays awake through the TA's secure
        // ultrasonic read — the HAL wraps every capture in QBT_ACQUIRE/RELEASE
        // _WAKELOCK (ioctl 0x6b/0x6c on qbt_fd). Without it the sensor delivers
        // no frame (0x142 -> -248) and the enroll session reports no progress
        // (0x16f -> -140). Re-acquired each loop so the 5 s timeout never lapses.
        // HAL detection model: THIS thread owns qbt_ipc for the whole capture loop
        // and drains it itself (so the sensor FIFO never backs up -> no -248), while
        // also using it as the acoustic first-contact trigger. Servicer stays paused.
        CAPTURING.store(true, std::sync::atomic::Ordering::Relaxed);
        // Enroll keeps the AP awake for its whole (interactive, short) run. Identify can
        // wait indefinitely — the lock screen keeps a verify open the whole time the
        // phone is locked — so it takes the wakelock per capture only (below), leaving
        // the AP free to suspend while nobody touches the sensor.
        if !identify {
            if let Some(qb) = qbt.as_ref() {
                qb.acquire_wakelock(5000);
            }
        }
        // SERVE: a "CANCEL" line on stdin abandons the current attempt
        if serve && stdin_line_ready() {
            let mut l = String::new();
            let _ = std::io::stdin().read_line(&mut l);
            match l.trim() {
                "CANCEL" => {
                    println!("IDENT CANCELLED");
                    if !serve_wait(&qbt) {
                        std::process::exit(0);
                    }
                    ident_n = 0;
                    ident_fails = 0;
                    round = 0;
                    println!("== CAPTURE LOOP: press+lift your finger (identify, serve mode) ==");
                    continue;
                }
                "QUIT" | "" => std::process::exit(0),
                _ => {}
            }
        }
        let (x, y, state) = if hal_detect {
            // ppoll qbt_fd + qbt_ipc together. First contact arrives on qbt_ipc
            // (ultrasonic); enable FD then, and read the touch (x,y) off qbt_fd.
            let (ipc_fired, ev) = qbt.as_ref().map(|qb| qb.wait_either(200)).unwrap_or((false, None));
            if ipc_fired && !fd_enabled {
                if let Some(qb) = qbt.as_ref() {
                    let _ = qb.enable_fd();
                }
                fd_enabled = true;
                println!("  qbt_ipc first contact -> ENABLE_FD");
            }
            match ev {
                Some(e) if e.2 != qbt::FINGER_UP => e,
                _ => continue,
            }
        } else {
            let ev = qbt.as_ref().and_then(|qb| qb.poll_event(150).ok().flatten());
            match ev {
                Some(e) if e.2 != qbt::FINGER_UP => e,
                _ => continue,
            }
        };
        // ### IDENTIFY: the real auth capture is identifyCapture = 0x12c (RE'd from
        // QfpCommand::identifyCaptureVer: writes 0x12c, sub=2 -> -402 check -> sub=1),
        // NOT enroll's 0x142 (which images but never runs the matcher -> nofeat).
        // Layout from a REAL captured 0x12c (the chroot enroll's duplicate-check pass,
        // ENROLL_INIT_12C, 217 B): @8 int=1, @80 enrollee "0", @148 X, @152 Y,
        // @168 uptime-ms token, @216 stage 0x02. Response = match_response (decoded
        // empirically from this dump).
        if identify {
            // identifyCaptureVer (libqfp-service.so): @4 is the COMMAND VERSION. v2 carries
            // qfp_touchinfo[2] @0x88 (x, y, touch time); v1 has no touch info at all. The
            // HAL sends ONE request at its version and only falls back on -402 (version
            // unsupported). We used to follow every v2 capture with a v1 capture — a
            // second, touch-less capture whose LOW_COVERAGE / FALSE_TOUCH / -1 verdicts
            // were noise and, worse, counted towards IDENT_FAILS. Every SUCCESS seen on
            // device came from the v2 request.
            let capture = |ver: u32| -> (i32, Vec<u8>) {
                let mut ic = unhex(ENROLL_INIT_12C);
                ic[4..8].copy_from_slice(&ver.to_le_bytes());
                ic[148..152].copy_from_slice(&(x as u32).to_le_bytes());
                ic[152..156].copy_from_slice(&(y as u32).to_le_bytes());
                // qfp_touchinfo[0]+32 = u64 touch time, CLOCK_MONOTONIC ms (stock
                // QfpThread::getTimeMs and the qbt finger-event clock)
                ic[168..176].copy_from_slice(&mono_ms().to_le_bytes());
                q.lock().unwrap().send_raw(&ic, 0x8000)
            };
            let verdict = |r: &[u8]| -> i32 {
                if r.len() >= 12 { i32::from_le_bytes([r[8], r[9], r[10], r[11]]) } else { 0 }
            };
            // the frame is only taken under a wakelock, like the HAL's per-capture
            // QBT_ACQUIRE/RELEASE_WAKELOCK
            if let Some(qb) = qbt.as_ref() { qb.acquire_wakelock(5000); }
            let (mut st, mut r) = capture(2);
            if st == -402 {
                // TA without v2: fall back exactly once, as the HAL does
                let (s1, r1) = capture(1);
                st = s1;
                r = r1;
                println!("       0x12c v2 unsupported (-402) -> v1 st={st}");
            }
            // HOLD_FINGER_ON_SENSOR (-16): the finger is still settling; take a fresh frame
            // while it stays down rather than giving up on the press
            let hold_retries: u32 = std::env::var("IDENT_HOLD_RETRIES").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
            let mut tries = 0;
            while st == 0 && verdict(&r) == -16 && tries < hold_retries {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(80));
                let (s2, r2) = capture(2);
                st = s2;
                r = r2;
            }
            if let Some(qb) = qbt.as_ref() { qb.release_wakelock(); }
            let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            println!("r{round:4} IDENT ({x},{y}) 0x12c st={st} [{nz}B]{}", if tries > 0 { format!(" after {tries} hold re-capture(s)") } else { String::new() });
            if std::env::var("IDENT_DUMP").is_ok() {
                for o in (0..nz).step_by(32) {
                    let e = (o + 32).min(nz);
                    if r[o..e].iter().any(|&b| b != 0) {
                        println!("         @{o:3} {}", hex(&r[o..e]));
                    }
                }
            }
            // match_response = reply[8..400] (identifyCaptureVer memcpy 0x188): @0 i32
            // status (1 SUCCESS, -1 FAILURE = no match, -3 LOW_COVERAGE,
            // -16 HOLD_FINGER_ON_SENSOR, -100 FALSE_TOUCH ...), @4 enrollee char[37],
            // @41 finger id char[16].
            let v = verdict(&r);
            let cstr = |a: usize, n: usize| -> String {
                r.get(a..(a + n).min(r.len())).unwrap_or(&[]).iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()
            };
            let (user, finger) = (cstr(12, 37), cstr(49, 16));
            println!("       verdict: {} (status {v}){}", qfp_status_name(v),
                if v == 1 { format!(" user={user:?} finger={finger:?}") } else { String::new() });
            if v == -1 {
                ident_fails += 1;
            }
            ident_n += 1;
            let ident_max: u32 = std::env::var("IDENT_FRAMES").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
            // IDENT_FAILS=n: give up after n definitive no-match verdicts (-1), not
            // counting frames that never reached the matcher (low coverage etc.)
            let fails_max: u32 = std::env::var("IDENT_FAILS").ok().and_then(|v| v.parse().ok()).unwrap_or(u32::MAX);
            let done = if v == 1 {
                println!("\n*** MATCH: user {user:?} finger {finger:?} ***");
                std::env::var("IDENT_CONTINUE").is_err()
            } else if ident_n >= ident_max || ident_fails >= fails_max {
                println!("\n=== IDENTIFY: {ident_n} frames captured ===");
                println!("=== IDENTIFY done: no match ===");
                true
            } else {
                false
            };
            if done {
                if !serve {
                    // exit status is the verdict: 0 = matched, 1 = no match
                    std::process::exit(if v == 1 { 0 } else { 1 });
                }
                // SERVE: keep the TA session and wait for the next request
                if !serve_wait(&qbt) {
                    std::process::exit(0);
                }
                ident_n = 0;
                ident_fails = 0;
                round = 0;
                println!("== CAPTURE LOOP: press+lift your finger (identify, serve mode) ==");
            }
            continue;
        }
        // The ultrasonic FRAME (~516 KB) is written by the TA into the shared reply
        // buffer; the chroot allocates a 0x81000 (528384 B) dma-buf per capture.
        let cap_b1: u32 = std::env::var("CAP_B1").ok().and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(if async_cap { 0x1000 } else { 0x81000 });
        // PARITY: the chroot sends 0x142.s3 (open capture) then 0x142.s2 (first
        // frame) BACK-TO-BACK on the first finger-down; we were sending s3 on one
        // finger-down and the first s2 on the NEXT, breaking the open/first-frame
        // pairing. Send s3 then s2 immediately; every later frame is s2.
        // enrollCaptureVer = 0x142 (libqfp-service.so): 64-byte request
        //   @0 cmd  @4 version  @8 u32 arg  @16 qfp_touchinfo (40 B)  @56 u64 time-ms (v>=3)
        // qfp_touchinfo: +4 =1, +8 =1, +12 x, +16 y, +32 u64 TIMESTAMP (ms) of the touch.
        // The first capture goes out as v3 (the TA answers -402 = version unsupported and
        // the HAL drops to v2 for every later frame), exactly as the stock daemon did.
        //
        // BUG this replaces: both requests were replayed captured bytes. The v3 one kept
        // the recording's touch timestamp (0x033702 = 210.7 s uptime) forever; the v2
        // ones carried `tok()` = ms & 0xffff plus a constant 0x01 at @50 — that byte was
        // never a "commit flag", it is byte 2 of the recording's timestamp (0x01e35b =
        // 123.7 s). So the TA was told every touch happened at a bogus time (correct only
        // for uptimes 65-131 s), which plausibly pairs the touch with the wrong
        // ultrasonic frames: captures were "accepted" yet the template never matched.
        // Identify always sent a real timestamp in the same field — and identify works.
        let now = mono_ms();
        let touch = |ver: u32| -> Vec<u8> {
            let mut c = vec![0u8; 64];
            c[0..4].copy_from_slice(&0x142u32.to_le_bytes());
            c[4..8].copy_from_slice(&ver.to_le_bytes());
            c[8..12].copy_from_slice(&1u32.to_le_bytes());
            c[20..24].copy_from_slice(&1u32.to_le_bytes());
            c[24..28].copy_from_slice(&1u32.to_le_bytes());
            c[28..32].copy_from_slice(&(x as u32).to_le_bytes());
            c[32..36].copy_from_slice(&(y as u32).to_le_bytes());
            c[48..56].copy_from_slice(&now.to_le_bytes());
            if ver >= 3 {
                c[56..64].copy_from_slice(&mono_ms().to_le_bytes());
            }
            c
        };
        if first {
            q.lock().unwrap().send_raw(&touch(3), cap_b1);
            first = false;
        }
        let cap = touch(2);
        let (cst, cresp) = q.lock().unwrap().send_raw(&cap, cap_b1);

        if async_cap {
            // HAL parity: the 0x142 only triggers. Release the wakelock (the HAL does,
            // right after the ABCD ack), then ppoll qbt_ipc for the sensor firmware's
            // frame-ready doorbell before reading the acquisition event. CAPTURING is
            // set, so the servicer is paused and this thread owns qbt_ipc.
            if let Some(qb) = qbt.as_ref() { qb.release_wakelock(); }
            let ipc = qbt.as_ref().and_then(|qb| qb.wait_ipc(2500));
            // read the acquisition event (0x139 ev4 then ev1) + progress (0x16f.s1)
            let (e4s, e4r) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000040000000200000001"), 0x2000);
            let e4nz = e4r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            let (e1s, e1r) = q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x2000);
            let e1nz = e1r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            let (pfs, pfr) = q.lock().unwrap().send_raw(&unhex("6f0100000100000001"), 0x2000);
            let pfnz = pfr.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            // acquisition can show up in the 0x142 reply (cresp[8]==0x02) OR in a real
            // 0x139 event now that we waited for the frame. Track both.
            // @8 is the capture status byte: 0x02 = ENROLLMENT_PARTIAL (accepted, more
            // needed); the frame that completes the enrollment is expected to report
            // SUCCESS (0x01) or ENROLL_CAPTURE_COMPLETE (-18 = 0xee) instead — count it,
            // and treat it as 100% (progress was only ever seen in 5% steps up to 95).
            let ccomplete = cresp.len() >= 11 && (cresp[8] == 0x01 || cresp[8] == 0xee);
            if ccomplete {
                println!("    capture reports enrollment COMPLETE (status byte {:#04x}, prog {})", cresp[8], cresp[10]);
                good = 100;
            }
            let cacq = cresp.len() >= 11 && (cresp[8] == 0x02 || ccomplete);
            let eacq = e4s == 0 && e4nz > 8 && e4r.get(8) == Some(&0x02);
            let prog = if cresp.len() >= 11 { cresp[10] as u32 } else { 0 };
            if (cacq || eacq) && prog > good && prog <= 100 { good = prog; }
            let tag = if cacq || eacq { "ACQ" } else if cresp.get(8) == Some(&0xfe) { "rej" } else { "nofeat" };
            println!("r{round:4} ASYNC ({x},{y}) cap={cst} {tag} cresp8={:02x?} prog={prog} good={good} | ipc={ipc:?} ev4={e4s}[{e4nz}]={} ev1={e1s}[{e1nz}]={} 16f={pfs}[{pfnz}]={}",
                cresp.get(8), hex(&e4r[..e4nz.min(28)]), hex(&e1r[..e1nz.min(28)]), hex(&pfr[..pfnz.min(24)]));
            continue;
        }

        // per-frame reads (exact order): 0x139 ev4, [s2 prepares once], 0x16f.s1, 0x17f.s1, 0x13e.s1
        q.lock().unwrap().send_raw(&unhex("390100000100000001000000040000000200000001"), 0x2000);
        if !prepared {
            let mut a = unhex("6f010000020000000100000000000000ffff");
            let n = a.len();
            a[n - 2..n].copy_from_slice(&tok().to_le_bytes());
            q.lock().unwrap().send_raw(&a, 0x2000);
            let mut b = unhex("7f01000002000000ffff");
            let n = b.len();
            b[n - 2..n].copy_from_slice(&tok().to_le_bytes());
            q.lock().unwrap().send_raw(&b, 0x1000);
            let mut c = unhex("3e010000020000000000000000000000ffff");
            let n = c.len();
            c[n - 2..n].copy_from_slice(&tok().to_le_bytes());
            q.lock().unwrap().send_raw(&c, 0x1000);
            prepared = true;
        }
        let (pst, _pr) = q.lock().unwrap().send_raw(&unhex("6f0100000100000001"), 0x2000);
        q.lock().unwrap().send_raw(&unhex("7f01000001"), 0x1000);
        q.lock().unwrap().send_raw(&unhex("3e01000001"), 0x1000);
        // PARITY: the chroot's readEvent thread does a SECOND drain round per frame
        // and reads 0x139 ev1 (the enroll acquired-event channel) — not just ev4.
        // Draining ev1 + the second round is what lets the TA advance each frame's
        // acquisition instead of leaving it in the "no-feature" (resp[8]=0) state.
        q.lock().unwrap().send_raw(&unhex("390100000100000001000000040000000200000001"), 0x2000);
        q.lock().unwrap().send_raw(&unhex("390100000100000001000000010000000200000001"), 0x2000);
        q.lock().unwrap().send_raw(&unhex("6f0100000100000001"), 0x2000);

        // Progress is in the 0x142 CAPTURE RESPONSE, not 0x16f (which returns -140
        // here). Device-verified vs the chroot (ENROLL-working2): a good acquisition
        // is resp[8]==0x02 with resp[10] = percent-done (5,10,15,...,95); resp[8]==0xfe
        // (fefd) is a rejected frame (too fast/duplicate); resp[8]==0x00 is a frame
        // captured with NO fingerprint features (bad acoustic baseline). We track the
        // max percent-done and finish near 100.
        let _ = pst;
        let complete = cresp.len() >= 11 && (cresp[8] == 0x01 || cresp[8] == 0xee);
        if complete {
            println!("    capture reports enrollment COMPLETE (status byte {:#04x}, prog {})", cresp[8], cresp[10]);
            good = 100;
        }
        let acq = cresp.len() >= 11 && (cresp[8] == 0x02 || complete);
        let prog = if cresp.len() >= 11 { cresp[10] as u32 } else { 0 };
        if acq && prog > good && prog <= 100 {
            good = prog;
        }
        let tag = if acq { "ACQ" } else if cresp.len() >= 9 && cresp[8] == 0xfe { "rej" } else { "nofeat" };
        println!("r{round:4}: finger=({x},{y}) st={state} cap={cst} {tag} prog={prog} good={good}");
    }
    if identify {
        println!("\n=== IDENTIFY done: no match ===");
        std::process::exit(1);
    }
    println!("\ncaptured good={good} frames -> finalize");

    // Finalize, per the stock HAL (QfpThreadEnroll::execute, libqfp-service.so):
    //   complete  -> enrollCommitVer(sid) = 0x143 [cmd][ver][u64 secure user id]
    //                [u64 uptime-ms] (24 B, 12 B reply), log "commit result %d";
    //   otherwise -> enrollCancel 0x144.
    // then the framework revokes the challenge: revokeChallenge 0x136.
    // History: the finalize used to be the chroot capture 0x144 -> 0x16f -> 0x136, i.e.
    // enrollCancel + getAdditionalLogging + revokeChallenge — the stock path for an
    // enrollment that did NOT complete. It "succeeded" (0x136 = revoke returns 0) and
    // nothing was ever persisted: retrieveEnrollee 0x145 kept listing only the old
    // chroot-era finger.
    let fingers_before = enrolled_fingers(&q, "0");
    let complete = good >= 100;
    let mut committed = false;
    if complete {
        let mut c = Vec::with_capacity(24);
        // The u64 is QfpThreadEnroll's copy of the enroll HAT at +0x10 (verifyAndEnroll
        // memcpys the 0x50-byte aligned auth_token to thread+0x40; execute passes
        // [thread+0x50]). In that layout +0x10 is user_id, the secure user id: the
        // stock verifyEnroll 0x152 capture carries the same struct at @8 with the SID
        // at @24. So the template is committed to the SID.
        let mut sid8 = [0u8; 8];
        if sidv.len() >= 8 {
            sid8.copy_from_slice(&sidv[..8]);
        }
        c.extend_from_slice(&0x143u32.to_le_bytes());
        c.extend_from_slice(&2u32.to_le_bytes());
        c.extend_from_slice(&sid8);
        c.extend_from_slice(&mono_ms().to_le_bytes());
        let (cs2, cs1, cr) = mgr_two_phase(&q, c);
        println!("  enrollCommit 0x143: s2={cs2} s1={cs1} reply={}  (sid {})", hex(&cr), hex(&sid8));
        committed = cs1 == 0 || (cs2 == 0 && cs1 == -402);
    } else {
        println!("  enrollment not complete (progress {good}/100) -> enrollCancel");
    }
    if !committed {
        let mut c = unhex("4401000002000000ffff");
        let n = c.len();
        c[n - 2..n].copy_from_slice(&tok().to_le_bytes());
        let (c2, _) = q.lock().unwrap().send_raw(&c, 0x1000);
        let (c1, _) = q.lock().unwrap().send_raw(&unhex("4401000001"), 0x1000);
        println!("  enrollCancel 0x144: s2={c2} s1={c1}");
    }
    // revokeChallenge 0x136 [cmd][ver][u64 challenge][token]
    let mut m2 = Vec::new();
    m2.extend_from_slice(&0x136u32.to_le_bytes());
    m2.extend_from_slice(&2u32.to_le_bytes());
    m2.extend_from_slice(&chv[..8]);
    m2.extend_from_slice(&tok().to_le_bytes());
    m2.push(0x01);
    let (rs2, _) = q.lock().unwrap().send_raw(&m2, 0x1000);
    let mut m1 = Vec::new();
    m1.extend_from_slice(&0x136u32.to_le_bytes());
    m1.extend_from_slice(&1u32.to_le_bytes());
    m1.extend_from_slice(&chv[..8]);
    let (rs1, _) = q.lock().unwrap().send_raw(&m1, 0x1000);
    println!("  revokeChallenge 0x136: s2={rs2} s1={rs1}");

    // Proof, not status codes: the enrollee's finger list must have grown.
    let fingers_after = enrolled_fingers(&q, "0");
    println!("  fingers for enrollee \"0\": before {fingers_before:?} -> after {fingers_after:?}");
    let new: Vec<&String> = fingers_after.iter().filter(|f| !fingers_before.contains(f)).collect();
    if let Some(id) = new.first() {
        println!("\n*** ENROLL SAVED — new finger id {id:?} persisted in the TA ***");
        let reg = trusty::gatekeeper::state_dir().join("enrolled-fingers");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|t| t.as_secs()).unwrap_or(0);
        let _ = std::fs::create_dir_all(trusty::gatekeeper::state_dir());
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&reg) {
            use std::io::Write;
            let _ = writeln!(f, "{id}\t{now}\tuser=0");
        }
        let _ = &minted_finger;
    } else {
        println!("\nenroll NOT saved (progress {good}/100, committed={committed})");
        std::process::exit(1);
    }
    println!("done.");
}

/// MGR helper: send a two-phase qfs command. s2 (prepare) normally returns -402;
/// then s1 (same args) is polled until it stops returning -402 (fetch-pending).
fn mgr_two_phase(q: &std::sync::Arc<std::sync::Mutex<Qfs>>, mut cmd: Vec<u8>) -> (i32, i32, Vec<u8>) {
    cmd[4..8].copy_from_slice(&2u32.to_le_bytes());
    let (s2, _) = q.lock().unwrap().send_raw(&cmd, 0x8000);
    cmd[4..8].copy_from_slice(&1u32.to_le_bytes());
    let (mut s1, mut r) = (-402, Vec::new());
    for _ in 0..60 {
        let (st, rr) = q.lock().unwrap().send_raw(&cmd, 0x8000);
        s1 = st;
        r = rr;
        if st != -402 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    (s2, s1, r)
}

/// MGR helper: print status + hex + ASCII of a response (finger IDs are ASCII).
fn mgr_dump(tag: &str, s2: i32, s1: i32, r: &[u8]) {
    let nz = r.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
    let asc: String = r[..nz.min(512)]
        .iter()
        .map(|&b| if (32..127).contains(&b) { b as char } else { '.' })
        .collect();
    println!("  {tag}: s2={s2} s1={s1} resp[{nz}B]={}", hex(&r[..nz.min(256)]));
    println!("      ascii: {asc}");
}

/// QfpThreadService status map, emulated out of libqfp-service.so's static initializer.
fn qfp_status_name(st: i32) -> &'static str {
    match st {
        1 => "SUCCESS",
        -1 => "FAILURE (no match)",
        2 => "ENROLLMENT_PARTIAL",
        -2 => "NO_FINGER_DETECTED",
        -3 => "LOW_COVERAGE",
        -5 => "LOW_QUALITY",
        -6 => "DIRTY_SURFACE",
        -11 => "FILTERED_LOW_QUALITY",
        -12 => "LIVENESS_FAILURE",
        -14 => "MOVE_FINGER",
        -15 => "LIFT_FINGER",
        -16 => "HOLD_FINGER_ON_SENSOR",
        -17 => "FINGERPRINT_EXISTS",
        -18 => "ENROLL_CAPTURE_COMPLETE",
        -19 => "FINGER_DETECTED",
        -20 => "FINGER_REMOVED",
        -21 => "ENROLL_DIFFICULT",
        -22 => "FINGER_EXISTS",
        -100 => "ERR_FALSE_TOUCH",
        0 => "UNABLE_TO_PROCESS",
        _ => "?",
    }
}

/// Finger ids the TA has persisted for `enrollee`: retrieveEnrollee 0x145
/// ([cmd][ver][enrollee char[37] @8], 51 B) -> enroll_record @8. Each finger is a
/// 16 B id string from record offset 48 (reply @56) at a 16 B stride; the count is
/// the u32 at reply @136. Verified: one finger -> "13" @56, count 1.
fn enrolled_fingers(q: &std::sync::Arc<std::sync::Mutex<Qfs>>, enrollee: &str) -> Vec<String> {
    let mut c = vec![0u8; 51];
    c[0..4].copy_from_slice(&0x145u32.to_le_bytes());
    let n = enrollee.len().min(36);
    c[8..8 + n].copy_from_slice(&enrollee.as_bytes()[..n]);
    let (_, s1, r) = mgr_two_phase(q, c);
    if s1 != 0 || r.len() < 140 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([r[136], r[137], r[138], r[139]]).min(5) as usize;
    (0..count)
        .map(|i| {
            let a = 56 + 16 * i;
            r[a..(a + 16).min(136)].iter().take_while(|&&b| b != 0).map(|&b| b as char).collect()
        })
        .collect()
}


/// CLOCK_MONOTONIC in ms: the clock the qbt driver stamps finger events with
/// (ktime_get_ts64), used for qfp_touchinfo timestamps.
fn mono_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

/// Non-blocking: is a line (or EOF) waiting on stdin?
fn stdin_line_ready() -> bool {
    let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut pfd, 1, 0) > 0 }
}

/// SERVE mode idle: the TA session stays open, nothing is captured and no wakelock
/// is held (the AP may suspend). Blocks until the bridge sends the next request.
/// Returns true for AUTH (resume identifying), false for QUIT / EOF.
fn serve_wait(qbt: &Option<qbt::Qbt>) -> bool {
    CAPTURING.store(false, std::sync::atomic::Ordering::Relaxed);
    if let Some(qb) = qbt.as_ref() {
        qb.release_wakelock();
    }
    println!("IDENT IDLE");
    loop {
        let mut l = String::new();
        match std::io::stdin().read_line(&mut l) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        match l.trim() {
            "AUTH" => break,
            "QUIT" => return false,
            _ => continue, // a CANCEL that raced the verdict: already idle
        }
    }
    // drop finger events queued while idle, so a stale press cannot start a capture
    if let Some(qb) = qbt.as_ref() {
        while let Ok(Some(_)) = qb.poll_event(0) {}
    }
    CAPTURING.store(true, std::sync::atomic::Ordering::Relaxed);
    true
}
