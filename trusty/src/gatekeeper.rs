// SPDX-License-Identifier: Apache-2.0
//! Native Gatekeeper credential + HAT minting for the fingerprint stack.
//!
//! The fingerprint TA's verifyEnroll (0x152) needs a HardwareAuthToken from the
//! Trusty Gatekeeper, bound to the challenge it issued. This module owns ONE
//! self-contained credential record — `{user_id, password handle, secret}` —
//! persisted in the stack's own state directory, and mints HATs from it.
//!
//! Nothing is hardcoded to a particular device or to the old chroot:
//!   * state dir: `$QBT_UDFPS_STATE`, default `/var/lib/qbt-udfps` (moved there
//!     from `/var/lib/komodo-fp-native`, the old package's dir, on first use)
//!   * user_id:   whatever the record holds; for a fresh record `$FP_UID` or the
//!     least-numbered non-reserved id (never 0 — see SAFETY)
//!   * secret:    32 random bytes generated when the credential is first
//!     enrolled (not a compiled-in string), stored 0600 in the record
//!
//! SAFETY: Gatekeeper state lives in the device's real secure storage. user_id 0
//! is the primary Android user; enrolling there overwrites the lockscreen
//! credential and breaks Android decryption. user_id 0 is refused everywhere.
//! A credential is enrolled AT MOST ONCE per record: if a record exists it is
//! only ever verified against, never re-enrolled, so an existing Gatekeeper
//! enrollment is never overwritten.
//!
//! One-time legacy import: earlier builds borrowed the chroot `komodo-fp-bridge`
//! credential (handle + secret under `/var/lib/komodo-fp/data/vendor/komodo-fp`,
//! Gatekeeper user_id 0x6b6f6d6f). Fingerprint enrollments made with it are bound
//! to that credential's secure-user-id, so when no native record exists yet but
//! that legacy credential does, it is copied into the native record once
//! (read-only: no Gatekeeper write) and the legacy location is never read again.

use crate::Channel;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

const GK_PORT: &str = "com.android.trusty.gatekeeper";
const GK_ENROLL: u32 = 0;
const GK_VERIFY: u32 = 2;
const GK_RESP_BIT: u32 = 1;

/// Gatekeeper user_ids that must never be used (0 = primary Android user).
pub const RESERVED_UIDS: &[u32] = &[0];

const DEFAULT_STATE_DIR: &str = "/var/lib/qbt-udfps";
/// Where the komodo-fp-native package kept the same files; migrated on first use.
const OLD_STATE_DIR: &str = "/var/lib/komodo-fp-native";
const CRED_FILE: &str = "gatekeeper.cred";
const CRED_MAGIC: &[u8; 4] = b"KFGK";
const CRED_VERSION: u32 = 1;
const SECRET_LEN: usize = 32;

/// Legacy chroot-bridge credential layout (import source only; see module doc).
const LEGACY_BRIDGE_DIR: &str = "/var/lib/komodo-fp/data/vendor/komodo-fp";
const LEGACY_BRIDGE_UID: u32 = 0x6b6f_6d6f;

/// A persisted Gatekeeper credential.
#[derive(Clone)]
pub struct Credential {
    pub uid: u32,
    pub handle: Vec<u8>,
    pub secret: Vec<u8>,
    /// Where it came from on this run (for logging).
    pub origin: &'static str,
}

/// The state directory (`$QBT_UDFPS_STATE` or the default). The first time the
/// default is used and it does not exist yet, the old package's directory is moved
/// into place, so an existing credential (and the fingerprints bound to it) is kept.
pub fn state_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("QBT_UDFPS_STATE") {
        return PathBuf::from(d);
    }
    let dir = PathBuf::from(DEFAULT_STATE_DIR);
    if !dir.exists() && std::path::Path::new(OLD_STATE_DIR).is_dir() {
        match fs::rename(OLD_STATE_DIR, &dir) {
            Ok(()) => eprintln!("gk: moved {OLD_STATE_DIR} -> {DEFAULT_STATE_DIR}"),
            Err(e) => eprintln!("gk: could not move {OLD_STATE_DIR} to {DEFAULT_STATE_DIR}: {e}"),
        }
    }
    dir
}

fn cred_path() -> PathBuf {
    state_dir().join(CRED_FILE)
}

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
fn get_u32(b: &[u8], off: &mut usize) -> Option<u32> {
    let x = u32::from_le_bytes(b.get(*off..*off + 4)?.try_into().ok()?);
    *off += 4;
    Some(x)
}
fn get_sized(b: &[u8], off: &mut usize) -> Option<Vec<u8>> {
    let n = get_u32(b, off)? as usize;
    let s = b.get(*off..*off + n)?.to_vec();
    *off += n;
    Some(s)
}

/// Record format: [magic "KFGK"][u32 version][u32 uid][sized handle][sized secret]
fn encode(c: &Credential) -> Vec<u8> {
    let mut v = CRED_MAGIC.to_vec();
    put_u32(&mut v, CRED_VERSION);
    put_u32(&mut v, c.uid);
    put_sized(&mut v, &c.handle);
    put_sized(&mut v, &c.secret);
    v
}

fn decode(b: &[u8]) -> Option<Credential> {
    if b.get(..4)? != CRED_MAGIC {
        return None;
    }
    let mut off = 4;
    if get_u32(b, &mut off)? != CRED_VERSION {
        return None;
    }
    let uid = get_u32(b, &mut off)?;
    let handle = get_sized(b, &mut off)?;
    let secret = get_sized(b, &mut off)?;
    if handle.is_empty() || secret.is_empty() {
        return None;
    }
    Some(Credential { uid, handle, secret, origin: "native record" })
}

/// Load the native credential record, if present and well-formed.
pub fn load() -> Option<Credential> {
    decode(&fs::read(cred_path()).ok()?)
}

/// Persist atomically (tmp + rename), dir 0700, file 0600.
fn save(c: &Credential) -> io::Result<()> {
    let dir = state_dir();
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let tmp = dir.join(format!("{CRED_FILE}.tmp"));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&encode(c))?;
        f.sync_all()?;
    }
    fs::rename(&tmp, cred_path())
}

fn import_legacy() -> Option<Credential> {
    let handle = fs::read(format!("{LEGACY_BRIDGE_DIR}/gatekeeper-handle")).ok()?;
    let secret = fs::read(format!("{LEGACY_BRIDGE_DIR}/secret")).ok()?;
    if handle.is_empty() || secret.is_empty() {
        return None;
    }
    Some(Credential {
        uid: LEGACY_BRIDGE_UID,
        handle,
        secret,
        origin: "imported from legacy chroot-bridge credential",
    })
}

/// user_id for a brand-new credential: `$FP_UID`, else the least non-reserved id.
fn fresh_uid() -> Result<u32, String> {
    if let Ok(s) = std::env::var("FP_UID") {
        let u: u32 = s.trim().parse().map_err(|_| format!("bad FP_UID {s:?}"))?;
        if RESERVED_UIDS.contains(&u) {
            return Err(format!("FP_UID {u} is reserved (would clobber Android)"));
        }
        return Ok(u);
    }
    Ok((1u32..).find(|u| !RESERVED_UIDS.contains(u)).unwrap())
}

fn random_secret() -> Result<Vec<u8>, String> {
    let mut s = vec![0u8; SECRET_LEN];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut s))
        .map_err(|e| format!("urandom: {e}"))?;
    Ok(s)
}

fn call(ch: &mut Channel, cmd: u32, uid: u32, body: &[u8]) -> Result<(u32, Vec<u8>), String> {
    let mut msg = Vec::new();
    put_u32(&mut msg, cmd);
    put_u32(&mut msg, 0);
    put_u32(&mut msg, uid);
    msg.extend_from_slice(body);
    ch.send(&msg).map_err(|e| format!("gk send: {e}"))?;
    let mut buf = vec![0u8; 2048];
    let n = ch.recv(&mut buf).map_err(|e| format!("gk recv: {e}"))?;
    let resp = &buf[..n];
    let mut off = 0;
    let rcmd = get_u32(resp, &mut off).ok_or("gk resp too short")?;
    if rcmd != cmd | GK_RESP_BIT {
        return Err(format!("gk resp cmd {rcmd:#x}"));
    }
    let error = get_u32(resp, &mut off).ok_or("gk resp too short")?;
    let _uid = get_u32(resp, &mut off).ok_or("gk resp too short")?;
    Ok((error, resp[off..].to_vec()))
}

/// Enroll a brand-new credential (fresh uid, random secret) and persist it.
/// Only reached when there is no native record and no legacy credential.
fn enroll_new(ch: &mut Channel) -> Result<Credential, String> {
    let uid = fresh_uid()?;
    let secret = random_secret()?;
    let mut body = Vec::new();
    put_sized(&mut body, &secret); // desired password
    put_sized(&mut body, &[]); // no current password
    put_sized(&mut body, &[]); // no current handle
    let (err, rbody) = call(ch, GK_ENROLL, uid, &body)?;
    if err != 0 {
        return Err(format!("gk enroll(uid {uid}) error {err}"));
    }
    let handle = get_sized(&rbody, &mut 0).ok_or("gk enroll: short handle")?;
    let c = Credential { uid, handle, secret, origin: "newly enrolled" };
    save(&c).map_err(|e| format!("persist credential: {e}"))?;
    // The credential record lives on the rootfs, but fingerprint templates live in
    // the TEE's secure storage and survive a reflash. Templates enrolled under a
    // PREVIOUS credential are now orphaned: they no longer verify, and they make
    // re-enrolling the same finger fail the TA's duplicate check (~45% wall).
    eprintln!(
        "gk: WARNING created a NEW Gatekeeper credential (uid {uid}). Any fingerprint \
         templates enrolled before (e.g. prior to a reflash) are orphaned — list them \
         with `enroll MGR=list` and wipe with `MGR=deleteall MGR_CONFIRM=yes`."
    );
    Ok(c)
}

/// The credential to use: native record > one-time legacy import > fresh enroll.
pub fn credential(ch: &mut Channel) -> Result<Credential, String> {
    let c = if let Some(c) = load() {
        c
    } else if let Some(c) = import_legacy() {
        save(&c).map_err(|e| format!("persist imported credential: {e}"))?;
        c
    } else {
        enroll_new(ch)?
    };
    if RESERVED_UIDS.contains(&c.uid) {
        return Err(format!("credential uses reserved user_id {}", c.uid));
    }
    Ok(c)
}

/// Mint a HAT (the Gatekeeper's 69-byte hw_auth_token) binding `challenge`.
pub fn mint_hat(challenge: u64) -> Result<Vec<u8>, String> {
    let mut ch = Channel::connect(GK_PORT).map_err(|e| format!("connect gk: {e}"))?;
    let c = credential(&mut ch)?;
    eprintln!("gk: credential uid {:#x} ({})", c.uid, c.origin);
    let mut body = Vec::new();
    put_u64(&mut body, challenge);
    put_sized(&mut body, &c.handle);
    put_sized(&mut body, &c.secret);
    let (err, rbody) = call(&mut ch, GK_VERIFY, c.uid, &body)?;
    if err != 0 {
        return Err(format!("gk verify(uid {:#x}) error {err}", c.uid));
    }
    get_sized(&rbody, &mut 0).ok_or_else(|| "gk verify: short auth token".into())
}
