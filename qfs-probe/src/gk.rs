// SPDX-License-Identifier: Apache-2.0
//! Native Gatekeeper HAT minting for the fingerprint enroll. Uses a self-owned
//! Linux-side credential (NOT the Android user password): we enrol our own
//! secret into the Gatekeeper TA and verify it against the fingerprint TA's
//! challenge, yielding a hardware auth token whose HMAC the GK TA signs with the
//! root key it shares with qfs.app - so qfs.app accepts it, with no Android
//! coupling whatsoever.

use trusty::Channel;

const GK_PORT: &str = "com.android.trusty.gatekeeper";
const GK_ENROLL: u32 = 0;
const GK_VERIFY: u32 = 2;
const GK_RESP_BIT: u32 = 1;
/// A fixed Linux-side secret, enrolled once into Gatekeeper for the FP stack.
const SECRET: &[u8] = b"komodo-fp-native-secret-v1";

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
fn call(ch: &mut Channel, cmd: u32, body: &[u8]) -> (u32, Vec<u8>) {
    let mut msg = Vec::new();
    put_u32(&mut msg, cmd);
    put_u32(&mut msg, 0);
    put_u32(&mut msg, 0);
    msg.extend_from_slice(body);
    ch.send(&msg).expect("gk send");
    let mut buf = vec![0u8; 2048];
    let n = ch.recv(&mut buf).expect("gk recv");
    let resp = &buf[..n];
    let mut off = 0;
    let rcmd = get_u32(resp, &mut off);
    assert_eq!(rcmd, cmd | GK_RESP_BIT, "gk resp cmd {rcmd:#x}");
    let error = get_u32(resp, &mut off);
    let _uid = get_u32(resp, &mut off);
    (error, resp[off..].to_vec())
}

/// Mint a HAT binding `challenge` (the fingerprint TA's enroll challenge).
/// Returns the raw 69-byte hw_auth_token the GK TA produced.
pub fn mint_hat(challenge: u64) -> Result<Vec<u8>, String> {
    let mut ch = Channel::connect(GK_PORT).map_err(|e| format!("connect gk: {e}"))?;
    // Enrol our secret (idempotent enough: a fresh handle each time is fine).
    let mut body = Vec::new();
    put_sized(&mut body, SECRET);
    put_sized(&mut body, &[]);
    put_sized(&mut body, &[]);
    let (err, rbody) = call(&mut ch, GK_ENROLL, &body);
    if err != 0 {
        return Err(format!("gk enroll error {err}"));
    }
    let mut off = 0;
    let handle = get_sized(&rbody, &mut off);
    // Verify to get a HAT carrying this challenge.
    let mut body = Vec::new();
    put_u64(&mut body, challenge);
    put_sized(&mut body, &handle);
    put_sized(&mut body, SECRET);
    let (err, rbody) = call(&mut ch, GK_VERIFY, &body);
    if err != 0 {
        return Err(format!("gk verify error {err}"));
    }
    let mut off = 0;
    Ok(get_sized(&rbody, &mut off))
}
