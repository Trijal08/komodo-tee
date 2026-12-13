// SPDX-License-Identifier: Apache-2.0
//! Computed qfs.app bring-up sequences (replacing the captured-byte `.seq` replays).
//!
//! Every command below is the stock HAL's `QfpCommand::*Ver` request (layouts from
//! libqfp-service.so), with live fields computed instead of replayed:
//!
//! * `@4` is the COMMAND VERSION, not a phase. The HAL first sends the highest
//!   version it knows; a TA that does not support it answers -402 with the version
//!   it does support in reply `@4`, and the HAL resends at that version. The probes
//!   are kept (another device's TA may accept a higher version), and they carry the
//!   HAL's `getTimeMs()` u64 (CLOCK_MONOTONIC ms) at the end of the request — the
//!   recordings showed it as a 2-3 byte "token" only because trailing zeros were
//!   trimmed.
//! * `setTS` (0x132) carries a broken-down UTC wall-clock time.
//! * Poll runs are bounded by the recorded repeat count but stop on the TA's real
//!   exit condition (storage path: until 0; calibration: until it reports -200 with
//!   its result), and enrollBegin is sent once (the recording's 11 repeats each
//!   minted a new finger id).
//!
//! Requests are trimmed of trailing zero bytes, as the recorded (and proven)
//! requests were. `tests` proves each builder reproduces the recordings byte for
//! byte outside the live fields.

/// When to resend a step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Poll {
    Once,
    /// resend until the TA returns 0, at most n sends
    UntilOk(u32),
    /// resend while the TA returns 0 (calibration still running), at most n sends
    WhileOk(u32),
}

pub struct Step {
    pub name: &'static str,
    pub cmd: Vec<u8>,
    pub poll: Poll,
}

/// CLOCK_MONOTONIC ms, the clock of the HAL's QfpThread::getTimeMs.
pub fn mono_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

const ENROLLEE: &str = "0";
const STORAGE_PATH: &str = "/data/vendor_de/0/fpdata";

fn trim(mut v: Vec<u8>) -> Vec<u8> {
    while v.len() > 5 && *v.last().unwrap() == 0 {
        v.pop();
    }
    v
}

fn put32(v: &mut Vec<u8>, off: usize, x: u32) {
    if v.len() < off + 4 {
        v.resize(off + 4, 0);
    }
    v[off..off + 4].copy_from_slice(&x.to_le_bytes());
}

fn put_str(v: &mut Vec<u8>, off: usize, s: &str) {
    if v.len() < off + s.len() {
        v.resize(off + s.len(), 0);
    }
    v[off..off + s.len()].copy_from_slice(s.as_bytes());
}

/// [u32 cmd][u32 version] header
fn hdr(cid: u32, ver: u32) -> Vec<u8> {
    let mut v = vec![0u8; 8];
    put32(&mut v, 0, cid);
    put32(&mut v, 4, ver);
    v
}

/// Append the HAL's getTimeMs() u64 at `off` (the probes' last field).
fn timed(mut v: Vec<u8>, off: usize) -> Vec<u8> {
    v.resize(off + 8, 0);
    v[off..off + 8].copy_from_slice(&mono_ms().to_le_bytes());
    trim(v)
}

/// The many requests that are just [cmd][ver] (low version) / [cmd][ver][u64 time @8].
fn simple(cid: u32, ver: u32, with_time: bool) -> Vec<u8> {
    if with_time { timed(hdr(cid, ver), 8) } else { trim(hdr(cid, ver)) }
}

// ---- the commands -------------------------------------------------------------

/// openFrameworkVer (0x17b): v3 = [@8 u32 1][@32 u64 time]; v1 = header only.
pub fn open_framework(ver: u32) -> Vec<u8> {
    if ver >= 3 {
        let mut v = hdr(0x17b, ver);
        put32(&mut v, 8, 1);
        timed(v, 32)
    } else {
        simple(0x17b, ver, false)
    }
}

/// loadBGEBinsVer (0x180): [@8 u64 time].
pub fn load_bge_bins() -> Vec<u8> {
    simple(0x180, 2, true)
}

/// updateFromVfs (0x139): ask the TA to sync VFS file `id` ([@8 1][@12 id][@16 2][@20 1]).
pub fn update_from_vfs(id: u32) -> Vec<u8> {
    let mut v = hdr(0x139, 1);
    put32(&mut v, 8, 1);
    put32(&mut v, 12, id);
    put32(&mut v, 16, 2);
    put32(&mut v, 20, 1);
    trim(v)
}

/// updateFromVfs (0x139), the 17-byte form ([@8 1][@12 2][@16 3]).
pub fn update_from_vfs_short() -> Vec<u8> {
    let mut v = hdr(0x139, 1);
    put32(&mut v, 8, 1);
    put32(&mut v, 12, 2);
    put32(&mut v, 16, 3);
    trim(v)
}

/// getConfigValue (0x8a, legacy): [u32 cmd][key @4].
pub fn get_config_value(key: &str) -> Vec<u8> {
    let mut v = vec![0u8; 4];
    put32(&mut v, 0, 0x8a);
    put_str(&mut v, 4, key);
    v
}

/// getConfigValueVersioned (0x130): [u32 cmd][u8 version][key @5][@264 u64 time (v2)].
pub fn get_config_versioned(ver: u8, key: &str) -> Vec<u8> {
    let mut v = vec![0u8; 5];
    put32(&mut v, 0, 0x130);
    v[4] = ver;
    put_str(&mut v, 5, key);
    if ver >= 2 { timed(v, 264) } else { trim(v) }
}

/// postEventVer (0x160): [@8 1][@12 5][@48 u64 time].
pub fn post_event() -> Vec<u8> {
    let mut v = hdr(0x160, 2);
    put32(&mut v, 8, 1);
    put32(&mut v, 12, 5);
    timed(v, 48)
}

/// retrieveIPCVer (0x15c)
pub fn retrieve_ipc(ver: u32) -> Vec<u8> {
    simple(0x15c, ver, ver >= 2)
}

/// getSensorPropsVer (0x134)
pub fn get_sensor_props(ver: u32) -> Vec<u8> {
    simple(0x134, ver, ver >= 5)
}

/// setTSVer (0x132): broken-down UTC time [@8 1][@12 ms][@16 sec][@20 min][@24 hour]
/// [@28 mday][@32 mon 1-12][@36 year][@40 wday][@44 yday] (+ v2: [@56 u64 time]).
pub fn set_ts(ver: u32) -> Vec<u8> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::gmtime_r(&ts.tv_sec, &mut tm) };
    let mut v = hdr(0x132, ver);
    put32(&mut v, 8, 1);
    put32(&mut v, 12, (ts.tv_nsec / 1_000_000) as u32);
    put32(&mut v, 16, tm.tm_sec as u32);
    put32(&mut v, 20, tm.tm_min as u32);
    put32(&mut v, 24, tm.tm_hour as u32);
    put32(&mut v, 28, tm.tm_mday as u32);
    put32(&mut v, 32, (tm.tm_mon + 1) as u32);
    put32(&mut v, 36, (tm.tm_year + 1900) as u32);
    put32(&mut v, 40, tm.tm_wday as u32);
    put32(&mut v, 44, tm.tm_yday as u32);
    if ver >= 2 { timed(v, 56) } else { trim(v) }
}

/// calibAndTestVer (0x14f) probe: v2 [@8 1][@16 4][@24 u64 time][@32 0x0b].
pub fn calib_probe() -> Vec<u8> {
    let mut v = hdr(0x14f, 2);
    put32(&mut v, 8, 1);
    put32(&mut v, 16, 4);
    v.resize(33, 0);
    v[24..32].copy_from_slice(&mono_ms().to_le_bytes());
    v[32] = 0x0b;
    v
}

/// calibAndTestVer (0x14f) v1 stage marker: [@8 1][@12 stage 0=begin 1=end][@16 4][@20 0x0b].
pub fn calib_stage(stage: u32) -> Vec<u8> {
    let mut v = hdr(0x14f, 1);
    put32(&mut v, 8, 1);
    put32(&mut v, 12, stage);
    put32(&mut v, 16, 4);
    put32(&mut v, 20, 0x0b);
    trim(v)
}

/// calibAndTestVer (0x14f) v1 step: [@8 1][@12 0x10][@16 0x10c][@20 0x0b][@24 1]. Returns 0
/// while the calibration runs and -200 with its 101-byte result when done.
pub fn calib_step() -> Vec<u8> {
    let mut v = hdr(0x14f, 1);
    put32(&mut v, 8, 1);
    put32(&mut v, 12, 0x10);
    put32(&mut v, 16, 0x10c);
    put32(&mut v, 20, 0x0b);
    put32(&mut v, 24, 1);
    trim(v)
}

/// setActiveStoragePathVer (0x154): [enrollee char[37] @8][path @45][@304 u64 time (v2)].
pub fn set_storage_path(ver: u32) -> Vec<u8> {
    let mut v = hdr(0x154, ver);
    put_str(&mut v, 8, ENROLLEE);
    put_str(&mut v, 45, STORAGE_PATH);
    if ver >= 2 { timed(v, 304) } else { trim(v) }
}

/// getLockoutInfoVer (0x17d)
pub fn get_lockout_info(ver: u32) -> Vec<u8> {
    simple(0x17d, ver, ver >= 2)
}

/// preEnrollVer (0x150)
pub fn pre_enroll(ver: u32) -> Vec<u8> {
    simple(0x150, ver, ver >= 3)
}

/// getAdditionalLoggingVer (0x16f): [@8 1][@16 u64 time (v2)].
pub fn get_additional_logging(ver: u32) -> Vec<u8> {
    let mut v = hdr(0x16f, ver);
    put32(&mut v, 8, 1);
    if ver >= 2 { timed(v, 16) } else { trim(v) }
}

/// generateChallengeVer (0x135)
pub fn generate_challenge(ver: u32) -> Vec<u8> {
    simple(0x135, ver, ver >= 2)
}

/// verifyEnrollVer (0x152): header only; the engine fills in this session's HAT.
pub fn verify_enroll(ver: u32) -> Vec<u8> {
    hdr(0x152, ver)
}

/// enrollBeginVer (0x12d): [@8 1][enrollee @16][@136 u64 time (v3)].
pub fn enroll_begin(ver: u32) -> Vec<u8> {
    let mut v = hdr(0x12d, ver);
    put32(&mut v, 8, 1);
    put_str(&mut v, 16, ENROLLEE);
    if ver >= 3 { timed(v, 136) } else { trim(v) }
}

/// retrieveEnrolleeVer (0x145): [enrollee char[37] @8][@48 u64 time (v2)].
pub fn retrieve_enrollee(ver: u32) -> Vec<u8> {
    let mut v = hdr(0x145, ver);
    put_str(&mut v, 8, ENROLLEE);
    if ver >= 2 { timed(v, 48) } else { trim(v) }
}

// ---- sequences ----------------------------------------------------------------

fn s(name: &'static str, cmd: Vec<u8>) -> Step {
    Step { name, cmd, poll: Poll::Once }
}
fn sp(name: &'static str, cmd: Vec<u8>, poll: Poll) -> Step {
    Step { name, cmd, poll }
}

/// One background-calibration cycle (the HAL runs one per CBGE request).
fn calib_cycle(out: &mut Vec<Step>, polls: u32) {
    out.push(s("retrieveIPC", retrieve_ipc(1)));
    out.push(s("setTS", set_ts(1)));
    out.push(s("calibAndTest begin", calib_stage(0)));
    out.push(sp("calibAndTest step", calib_step(), Poll::WhileOk(polls)));
    out.push(s("calibAndTest end", calib_stage(1)));
}

/// What the stock HAL sends to bring the TA up for an enrollment (the recording in
/// captures/chroot-preamble.seq). `stop_after_preenroll` = the MGR subset.
pub fn enroll(stop_after_preenroll: bool) -> Vec<Step> {
    let mut o = Vec::new();
    o.push(s("openFramework v3", open_framework(3)));
    o.push(s("openFramework", open_framework(1)));
    o.push(s("loadBGEBins", load_bge_bins()));
    o.push(s("updateFromVfs 1", update_from_vfs(1)));
    o.push(s("updateFromVfs 3", update_from_vfs(3)));
    o.push(s("getConfigValue TZ_API_VERSION", get_config_value("TZ_API_VERSION")));
    o.push(s("getConfigValueVersioned v2 TEAV", get_config_versioned(2, "TEAV")));
    o.push(s("getConfigValueVersioned TEAV", get_config_versioned(1, "TEAV")));
    o.push(s("postEvent v2", post_event()));
    o.push(s("getConfigValueVersioned WOF_API_V", get_config_versioned(1, "WOF_API_V")));
    o.push(s("retrieveIPC v2", retrieve_ipc(2)));
    o.push(s("retrieveIPC", retrieve_ipc(1)));
    o.push(s("getSensorProps v5", get_sensor_props(5)));
    o.push(s("setTS v2", set_ts(2)));
    o.push(s("setTS", set_ts(1)));
    o.push(s("calibAndTest v2", calib_probe()));
    o.push(s("retrieveIPC", retrieve_ipc(1)));
    o.push(s("calibAndTest begin", calib_stage(0)));
    o.push(s("calibAndTest end", calib_stage(1)));
    o.push(sp("getSensorProps", get_sensor_props(2), Poll::UntilOk(2)));
    o.push(s("setActiveStoragePath v2", set_storage_path(2)));
    o.push(sp("setActiveStoragePath", set_storage_path(1), Poll::UntilOk(541)));
    o.push(s("updateFromVfs 6", update_from_vfs(6)));
    o.push(s("getConfigValueVersioned LO_TA_E", get_config_versioned(1, "LO_TA_E")));
    o.push(s("getLockoutInfo v2", get_lockout_info(2)));
    o.push(s("getLockoutInfo", get_lockout_info(1)));
    o.push(s("preEnroll v3", pre_enroll(3)));
    o.push(s("preEnroll", pre_enroll(2)));
    if stop_after_preenroll {
        o.push(s("retrieveIPC", retrieve_ipc(1)));
        return o;
    }
    calib_cycle(&mut o, 15);
    o.push(s("getAdditionalLogging v2", get_additional_logging(2)));
    o.push(s("getAdditionalLogging", get_additional_logging(1)));
    o.push(s("generateChallenge v2", generate_challenge(2)));
    o.push(s("generateChallenge", generate_challenge(1)));
    o.push(s("verifyEnroll v2", verify_enroll(2)));
    o.push(s("verifyEnroll", verify_enroll(1)));
    o.push(s("enrollBegin v3", enroll_begin(3)));
    o.push(s("enrollBegin", enroll_begin(2)));
    o
}

/// What the stock HAL sends to bring the TA up for authentication (the recording in
/// captures/identify-preamble.seq). The recording also holds three calibration
/// cycles the idle HAL ran ~30 s apart as CBGE maintenance before retrieveEnrollee;
/// `maintenance_cycles` (0-3) keeps how many of those to run. The last cycle, after
/// retrieveEnrollee, is always kept.
pub fn identify(maintenance_cycles: u32) -> Vec<Step> {
    let mut o = Vec::new();
    o.push(s("openFramework v3", open_framework(3)));
    o.push(s("openFramework", open_framework(1)));
    o.push(s("loadBGEBins", load_bge_bins()));
    o.push(s("updateFromVfs 1", update_from_vfs(1)));
    o.push(s("updateFromVfs 3", update_from_vfs(3)));
    o.push(s("getConfigValue TZ_API_VERSION", get_config_value("TZ_API_VERSION")));
    o.push(s("getConfigValueVersioned v2 TEAV", get_config_versioned(2, "TEAV")));
    o.push(s("getConfigValueVersioned TEAV", get_config_versioned(1, "TEAV")));
    o.push(s("postEvent v2", post_event()));
    o.push(s("getSensorProps v5", get_sensor_props(5)));
    o.push(s("getSensorProps", get_sensor_props(2)));
    o.push(s("getConfigValueVersioned WOF_API_V", get_config_versioned(1, "WOF_API_V")));
    o.push(s("retrieveIPC v2", retrieve_ipc(2)));
    o.push(s("retrieveIPC", retrieve_ipc(1)));
    o.push(s("getSensorProps", get_sensor_props(2)));
    o.push(s("retrieveIPC", retrieve_ipc(1)));
    o.push(s("setTS v2", set_ts(2)));
    o.push(s("setTS", set_ts(1)));
    o.push(s("calibAndTest v2", calib_probe()));
    o.push(s("calibAndTest begin", calib_stage(0)));
    // the first calibration runs interleaved with the rest of the bring-up
    o.push(sp("calibAndTest step", calib_step(), Poll::WhileOk(1)));
    o.push(s("setActiveStoragePath v2", set_storage_path(2)));
    o.push(sp("setActiveStoragePath", set_storage_path(1), Poll::UntilOk(541)));
    o.push(sp("calibAndTest step", calib_step(), Poll::WhileOk(2)));
    o.push(s("updateFromVfs 6", update_from_vfs(6)));
    o.push(sp("calibAndTest step", calib_step(), Poll::WhileOk(1)));
    o.push(s("getConfigValueVersioned LO_TA_E", get_config_versioned(1, "LO_TA_E")));
    o.push(s("getLockoutInfo v2", get_lockout_info(2)));
    o.push(s("getLockoutInfo", get_lockout_info(1)));
    o.push(sp("calibAndTest step", calib_step(), Poll::WhileOk(1)));
    o.push(s("updateFromVfs 2/3", update_from_vfs_short()));
    o.push(s("calibAndTest end", calib_stage(1)));
    o.push(s("getAdditionalLogging v2", get_additional_logging(2)));
    o.push(s("getAdditionalLogging", get_additional_logging(1)));
    o.push(s("preEnroll v3", pre_enroll(3)));
    o.push(s("preEnroll", pre_enroll(2)));
    for _ in 0..maintenance_cycles.min(3) {
        calib_cycle(&mut o, 15);
        o.push(s("getAdditionalLogging", get_additional_logging(1)));
    }
    o.push(s("retrieveEnrollee v2", retrieve_enrollee(2)));
    o.push(s("retrieveEnrollee", retrieve_enrollee(1)));
    calib_cycle(&mut o, 15);
    o.push(sp("getAdditionalLogging", get_additional_logging(1), Poll::UntilOk(2)));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(name: &str) -> Vec<Vec<u8>> {
        let p = format!("{}/../captures/{name}", env!("CARGO_MANIFEST_DIR"));
        let d = std::fs::read(&p).expect("read capture");
        let (mut o, mut out) = (0usize, Vec::new());
        while o + 6 <= d.len() {
            let l = u16::from_le_bytes([d[o + 4], d[o + 5]]) as usize;
            o += 6;
            out.push(d[o..o + l].to_vec());
            o += l;
        }
        out
    }

    /// The recording collapsed into runs of identical consecutive requests.
    fn runs(cmds: &[Vec<u8>]) -> Vec<(Vec<u8>, u32)> {
        let mut r: Vec<(Vec<u8>, u32)> = Vec::new();
        for c in cmds {
            match r.last_mut() {
                Some((p, n)) if p == c => *n += 1,
                _ => r.push((c.clone(), 1)),
            }
        }
        r
    }

    /// Byte ranges that are live (computed) in a request: the getTimeMs u64 and the
    /// setTS wall clock. Everything else must match the recording exactly.
    fn live(c: &[u8]) -> Vec<std::ops::Range<usize>> {
        let cid = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let ver = if c.len() > 4 { c[4] } else { 0 };
        let t = |o: usize| o..o + 8;
        match (cid, ver) {
            (0x132, 2) => vec![12..48, t(56)],
            (0x132, _) => vec![12..48],
            (0x17b, 3) => vec![t(32)],
            (0x130, 2) => vec![t(264)],
            (0x160, _) => vec![t(48)],
            (0x14f, 2) => vec![t(24)],
            (0x154, 2) => vec![t(304)],
            (0x16f, 2) => vec![t(16)],
            (0x12d, 3) => vec![t(136)],
            (0x145, 2) => vec![t(48)],
            (0x152, _) => vec![8..c.len().max(96)], // HAT: filled in by the engine
            (0x180, _) | (0x15c, 2) | (0x134, 5) | (0x17d, 2) | (0x150, 3) | (0x135, 2) => vec![t(8)],
            _ => vec![],
        }
    }

    fn same(built: &[u8], rec: &[u8]) -> bool {
        let mask = live(rec);
        let n = built.len().max(rec.len());
        (0..n).all(|i| {
            mask.iter().any(|r| r.contains(&i))
                || built.get(i).copied().unwrap_or(0) == rec.get(i).copied().unwrap_or(0)
        })
    }

    fn check(steps: &[Step], rec: &[(Vec<u8>, u32)]) {
        assert_eq!(steps.len(), rec.len(), "step count vs recorded runs");
        for (i, (st, (rc, n))) in steps.iter().zip(rec.iter()).enumerate() {
            assert!(same(&st.cmd, rc), "step {i} {}:\n built {:02x?}\n rec   {:02x?}", st.name, st.cmd, rc);
            let bound = match st.poll {
                Poll::Once => 1,
                Poll::UntilOk(m) | Poll::WhileOk(m) => m,
            };
            // enrollBegin is deliberately sent once (each recorded repeat minted an id)
            let expect = if st.name == "enrollBegin" { 1 } else { *n };
            assert_eq!(bound, expect, "step {i} {} poll bound", st.name);
        }
    }

    #[test]
    fn enroll_matches_recording() {
        check(&enroll(false), &runs(&load("chroot-preamble.seq")));
    }

    #[test]
    fn mgr_is_the_recorded_prefix() {
        let steps = enroll(true);
        let rec = runs(&load("chroot-preamble.seq"));
        check(&steps, &rec[..steps.len()]);
    }

    #[test]
    fn identify_matches_recording() {
        // all three maintenance cycles kept = the full recording
        check(&identify(3), &runs(&load("identify-preamble.seq")));
    }

    #[test]
    fn live_fields_are_live() {
        // a probe's time field must be current, not a recording's 2-byte token
        let c = load_bge_bins();
        let t = u64::from_le_bytes({
            let mut b = [0u8; 8];
            b[..c.len() - 8].copy_from_slice(&c[8..]);
            b
        });
        assert!(t.abs_diff(mono_ms()) < 1000);
        // setTS: the year field is this year's
        let ts = set_ts(1);
        assert!(u32::from_le_bytes([ts[36], ts[37], ts[38], ts[39]]) >= 2026);
    }
}
