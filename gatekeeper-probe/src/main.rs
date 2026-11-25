// SPDX-License-Identifier: Apache-2.0
//! Native Gatekeeper client over tipc. Enrols a secret and verifies it to get a
//! hardware auth token (HAT) - the token the fingerprint TA's enrol requires.
//! No binder, no Android HAL service, no chroot.
//!
//! Wire format (reimplemented from AOSP system/gatekeeper + the trusty IPC):
//!   tipc msg  = [u32 cmd][u32 error=0][u32 user_id][body]
//!   response  = [u32 cmd|1][u32 error][u32 user_id][body]
//!   SizedBuffer = [u32 len][bytes]
//!   Enroll body  = provided_pw, enrolled_pw, password_handle   (3 SizedBuffers)
//!   Verify body  = [u64 challenge] password_handle, provided_pw
//!   EnrollResp   = password_handle (SizedBuffer)
//!   VerifyResp   = auth_token (SizedBuffer) [+ request_reenroll]

use trusty::Channel;

const GK_PORT: &str = "com.android.trusty.gatekeeper";
const GK_ENROLL: u32 = 0;
const GK_VERIFY: u32 = 2;
const GK_RESP_BIT: u32 = 1;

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

/// Send a gatekeeper command; returns (error, body-after-header).
fn call(ch: &mut Channel, cmd: u32, user_id: u32, body: &[u8]) -> (u32, Vec<u8>) {
    let mut msg = Vec::new();
    put_u32(&mut msg, cmd);
    put_u32(&mut msg, 0); // error = NONE for a request
    put_u32(&mut msg, user_id);
    msg.extend_from_slice(body);
    ch.send(&msg).expect("send");

    let mut buf = vec![0u8; 2048];
    let n = ch.recv(&mut buf).expect("recv");
    let resp = &buf[..n];
    let mut off = 0;
    let rcmd = get_u32(resp, &mut off);
    assert_eq!(rcmd, cmd | GK_RESP_BIT, "unexpected response cmd {rcmd:#x}");
    let error = get_u32(resp, &mut off);
    let _uid = get_u32(resp, &mut off);
    (error, resp[off..].to_vec())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let mut ch = Channel::connect(GK_PORT).expect("connect to Gatekeeper TA");
    println!("connected to {GK_PORT}");

    // A random secret of our own (NOT a user password); the fingerprint HAL
    // enrols one just to get a HAT.
    let secret = b"komodo-fp-native-secret-v1";

    // ENROLL (fresh): provided_pw = the password to enrol (the secret);
    // enrolled_pw = old password (none); handle = current handle (none).
    let mut body = Vec::new();
    put_sized(&mut body, secret);
    put_sized(&mut body, &[]);
    put_sized(&mut body, &[]);
    let (err, rbody) = call(&mut ch, GK_ENROLL, 0, &body);
    if err != 0 {
        println!("enroll failed: error {err}");
        return;
    }
    let mut off = 0;
    let handle = get_sized(&rbody, &mut off);
    println!("enrolled: password_handle = {} bytes", handle.len());

    // VERIFY: challenge + handle + provided_pw(secret) -> HAT.
    let mut body = Vec::new();
    put_u64(&mut body, 0xdead_beef);
    put_sized(&mut body, &handle);
    put_sized(&mut body, secret);
    let (err, rbody) = call(&mut ch, GK_VERIFY, 0, &body);
    if err != 0 {
        println!("verify failed: error {err}");
        return;
    }
    let mut off = 0;
    let hat = get_sized(&rbody, &mut off);
    println!(
        "VERIFIED natively - HAT = {} bytes, first 16: {}",
        hat.len(),
        hex(&hat[..hat.len().min(16)])
    );
}
