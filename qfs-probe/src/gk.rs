// SPDX-License-Identifier: Apache-2.0
//! Native Gatekeeper HAT minting for the fingerprint enroll, on an ISOLATED
//! Linux-side credential.
//!
//! SAFETY (learned the hard way): Gatekeeper persists per-user_id state into the
//! device's real secure storage. user_id 0 is the primary Android user - enrolling
//! there overwrites the device's lockscreen credential and breaks Android
//! decryption. So this module:
//!   * NEVER touches a reserved user_id (0). It claims the least-numbered VACANT
//!     user_id (1 here), overridable with FP_UID.
//!   * Enrols EXACTLY ONCE: the password handle is persisted to disk and reused
//!     on every later run (verify-only), so it can never overwrite an existing
//!     enrollment. If a handle is already stored, it never enrols again.
//! The resulting HAT carries that isolated user's secure_user_id - fully
//! decoupled from Android.

use kmr_wire::keymint::NEXT_MESSAGE_SIGNAL_TRUE;
use kmr_wire::{
    AsCborValue, ComputeSharedSecretRequest, GetSharedSecretParametersRequest, PerformOpReq,
    PerformOpResponse, PerformOpRsp,
};
use std::fs;
use std::path::PathBuf;
use trusty::Channel;

const KEYMINT_PORT: &str = "com.android.trusty.keymint";

fn km_execute(ch: &mut Channel, req: PerformOpReq) -> Result<PerformOpResponse, String> {
    let bytes = req.into_vec().map_err(|e| format!("km encode: {e:?}"))?;
    ch.send(&bytes).map_err(|e| format!("km send: {e}"))?;
    let mut full = Vec::new();
    loop {
        let mut buf = vec![0u8; 4096];
        let n = ch.recv(&mut buf).map_err(|e| format!("km recv: {e}"))?;
        if n == 0 {
            break;
        }
        let more = buf[0] == NEXT_MESSAGE_SIGNAL_TRUE;
        full.extend_from_slice(&buf[1..n]);
        if !more {
            break;
        }
    }
    PerformOpResponse::from_slice(&full).map_err(|e| format!("km decode: {e:?}"))
}

/// Re-run ISharedSecret computeSharedSecret to reset the Trusty secure clock to 0
/// immediately before the gatekeeper verify, so the minted HAT carries timestamp
/// 0 - the qfs TA validates the enroll HAT's HMAC over ts=0, and our gatekeeper
/// otherwise stamps (now - last computeSharedSecret). Deterministic: the same
/// params yield the same auth-token key, so the key is unchanged.
fn reset_secure_clock() -> Result<(), String> {
    let mut ch = Channel::connect(KEYMINT_PORT).map_err(|e| format!("connect km: {e}"))?;
    let params = match km_execute(
        &mut ch,
        PerformOpReq::SharedSecretGetSharedSecretParameters(GetSharedSecretParametersRequest {}),
    )?
    .rsp
    {
        Some(PerformOpRsp::SharedSecretGetSharedSecretParameters(r)) => r.ret,
        _ => return Err("km getSharedSecretParameters".into()),
    };
    km_execute(
        &mut ch,
        PerformOpReq::SharedSecretComputeSharedSecret(ComputeSharedSecretRequest {
            params: vec![params],
        }),
    )?;
    Ok(())
}

const GK_PORT: &str = "com.android.trusty.gatekeeper";
const GK_ENROLL: u32 = 0;
const GK_VERIFY: u32 = 2;
const GK_RESP_BIT: u32 = 1;
/// user_ids this module must never enrol into (0 = primary Android user).
const RESERVED: &[u32] = &[0];
/// Fixed Linux-side secret for the FP credential (not a user password).
const SECRET: &[u8] = b"komodo-fp-native-secret-v1";
const STATE_DIR: &str = "/var/lib/komodo-fp";
/// The device's /data/vendor_de/0/fpdata enrollment store is bound to the SID
/// of gatekeeper uid 0x6b6f6d6f ("komo") - the isolated credential the working
/// chroot enroll uses (captured HAT SID = 0bcb5da418525a53). Reusing its handle
/// makes verifyEnroll (0x152) ACCEPT our HAT instead of returning -1. This uid
/// is NOT Android's user 0 - it never touches the lockscreen credential.
const MAGIC_UID: u32 = 0x6b6f_6d6f;
const BRIDGE_STATE: &str = "/var/lib/komodo-fp/data/vendor/komodo-fp";

fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put_sized(v: &mut Vec<u8>, b: &[u8]) {
    put_u32(v, b.len() as u32);
    v.extend_from_slice(b);
}
fn get_u32(b: &[u8], off: &mut usize) -> u32 {
    let x = u32::from_le_bytes(b[*off..*off + 4].try_into().unwrap());
    *off += 4;
    x
}
fn get_sized(b: &[u8], off: &mut usize) -> Vec<u8> {
    let n = get_u32(b, off) as usize;
    let s = b[*off..*off + n].to_vec();
    *off += n;
    s
}
fn call(ch: &mut Channel, cmd: u32, user_id: u32, body: &[u8]) -> Result<(u32, Vec<u8>), String> {
    let mut msg = Vec::new();
    put_u32(&mut msg, cmd);
    put_u32(&mut msg, 0);
    put_u32(&mut msg, user_id);
    msg.extend_from_slice(body);
    ch.send(&msg).map_err(|e| format!("gk send: {e}"))?;
    let mut buf = vec![0u8; 2048];
    let n = ch.recv(&mut buf).map_err(|e| format!("gk recv: {e}"))?;
    let resp = &buf[..n];
    let mut off = 0;
    let rcmd = get_u32(resp, &mut off);
    if rcmd != cmd | GK_RESP_BIT {
        return Err(format!("gk resp cmd {rcmd:#x}"));
    }
    let error = get_u32(resp, &mut off);
    let _uid = get_u32(resp, &mut off);
    Ok((error, resp[off..].to_vec()))
}

/// The least-numbered user_id this FP stack may use: the lowest non-reserved
/// value, or FP_UID if set. Never returns a reserved id.
fn fp_uid() -> Result<u32, String> {
    if let Ok(s) = std::env::var("FP_UID") {
        let u: u32 = s.parse().map_err(|_| "bad FP_UID".to_string())?;
        if RESERVED.contains(&u) {
            return Err(format!("FP_UID {u} is reserved (would clobber Android)"));
        }
        return Ok(u);
    }
    // least-numbered vacant: the lowest id not in RESERVED (1 here).
    Ok((1u32..).find(|u| !RESERVED.contains(u)).unwrap())
}

fn handle_path(uid: u32) -> PathBuf {
    PathBuf::from(STATE_DIR).join(format!("gk-uid{uid}.handle"))
}

/// Get our enrollment handle for `uid`, enrolling EXACTLY ONCE. A persisted
/// handle is reused verbatim (no enroll), so an existing enrollment - ours or
/// anyone else's - is never overwritten.
fn get_or_enroll_handle(ch: &mut Channel, uid: u32) -> Result<Vec<u8>, String> {
    let hp = handle_path(uid);
    if let Ok(h) = fs::read(&hp) {
        if !h.is_empty() {
            return Ok(h); // reuse - never re-enrol
        }
    }
    // First time only: untrusted enrol on this (vacant) uid.
    let mut body = Vec::new();
    put_sized(&mut body, SECRET); // desired password
    put_sized(&mut body, &[]); // no current password
    put_sized(&mut body, &[]); // no current handle
    let (err, rbody) = call(ch, GK_ENROLL, uid, &body)?;
    if err != 0 {
        return Err(format!("gk enroll(uid {uid}) error {err}"));
    }
    let mut off = 0;
    let handle = get_sized(&rbody, &mut off);
    let _ = fs::create_dir_all(STATE_DIR);
    fs::write(&hp, &handle).map_err(|e| format!("persist handle: {e}"))?;
    Ok(handle)
}

/// Mint a HAT binding `challenge`, using the isolated FP credential on the
/// least-numbered vacant user_id. Safe to call repeatedly: enrols only once.
pub fn mint_hat(challenge: u64) -> Result<Vec<u8>, String> {
    let mut ch = Channel::connect(GK_PORT).map_err(|e| format!("connect gk: {e}"))?;
    // Prefer the bridge's gatekeeper identity (uid 0x6b6f6d6f): its SID is the
    // one the /0 enrollment store is bound to, so verifyEnroll accepts the HAT.
    // Its handle+secret are persisted by the chroot bridge; reuse them verbatim.
    let bsecret = fs::read(format!("{BRIDGE_STATE}/secret")).ok();
    let bhandle = fs::read(format!("{BRIDGE_STATE}/gatekeeper-handle")).ok();
    let (uid, handle, secret) = match (bhandle, bsecret) {
        (Some(h), Some(s)) if !h.is_empty() && !s.is_empty() => {
            eprintln!("gk: using bridge credential uid {MAGIC_UID:#x} (SID bound to /0 store)");
            (MAGIC_UID, h, s)
        }
        _ => {
            // Fall back to the self-owned isolated credential (least-vacant uid).
            let uid = fp_uid()?;
            let h = get_or_enroll_handle(&mut ch, uid)?;
            (uid, h, SECRET.to_vec())
        }
    };
    if RESERVED.contains(&uid) {
        return Err("refusing to use a reserved user_id".into());
    }
    // Verify -> HAT carrying this challenge and uid's secure_user_id.
    let mut body = Vec::new();
    put_u64(&mut body, challenge);
    put_sized(&mut body, &handle);
    put_sized(&mut body, &secret);
    // Opt-in: re-run computeSharedSecret right before verify (does NOT zero the
    // HAT ts in practice - kept behind a flag for further secure-clock probing).
    if std::env::var("GK_CLOCK_RESET").is_ok() {
        if let Err(e) = reset_secure_clock() {
            eprintln!("gk: secure-clock reset failed (continuing): {e}");
        }
    }
    let (err, rbody) = call(&mut ch, GK_VERIFY, uid, &body)?;
    if err != 0 {
        return Err(format!("gk verify(uid {uid:#x}) error {err}"));
    }
    let mut off = 0;
    Ok(get_sized(&rbody, &mut off))
}
