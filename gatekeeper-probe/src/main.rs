// SPDX-License-Identifier: Apache-2.0
//! Native Gatekeeper client over tipc, used to verify the native GK path works.
//!
//! SAFETY: Gatekeeper persists per-user_id state into the device's real secure
//! storage. user_id 0 is the primary Android user; enrolling there overwrites
//! the device's lockscreen credential and breaks Android decryption. This probe
//! therefore NEVER touches a reserved user_id, claims the least-numbered vacant
//! one (1), and enrols EXACTLY ONCE (persisted handle, reused thereafter).

use std::fs;
use std::path::PathBuf;
use trusty::Channel;

const GK_PORT: &str = "com.android.trusty.gatekeeper";
const GK_ENROLL: u32 = 0;
const GK_VERIFY: u32 = 2;
const GK_RESP_BIT: u32 = 1;
const RESERVED: &[u32] = &[0];
const SECRET: &[u8] = b"komodo-fp-native-secret-v1";
const STATE_DIR: &str = "/var/lib/komodo-fp";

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
fn call(ch: &mut Channel, cmd: u32, uid: u32, body: &[u8]) -> (u32, Vec<u8>) {
    let mut msg = Vec::new();
    put_u32(&mut msg, cmd);
    put_u32(&mut msg, 0);
    put_u32(&mut msg, uid);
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
    let uid: u32 = std::env::var("FP_UID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| (1u32..).find(|u| !RESERVED.contains(u)).unwrap());
    if RESERVED.contains(&uid) {
        eprintln!("REFUSING user_id {uid}: reserved (would clobber Android). Aborting.");
        std::process::exit(1);
    }

    let mut ch = Channel::connect(GK_PORT).expect("connect to Gatekeeper TA");
    println!("connected to {GK_PORT}; using isolated user_id {uid}");

    let hp = PathBuf::from(STATE_DIR).join(format!("gk-uid{uid}.handle"));
    let handle = if let Ok(h) = fs::read(&hp) {
        if !h.is_empty() {
            println!("reusing persisted handle ({} bytes) - NOT re-enrolling", h.len());
            h
        } else {
            enroll_once(&mut ch, uid, &hp)
        }
    } else {
        enroll_once(&mut ch, uid, &hp)
    };

    // VERIFY -> HAT.
    let mut body = Vec::new();
    put_u64(&mut body, 0xdead_beef);
    put_sized(&mut body, &handle);
    put_sized(&mut body, SECRET);
    let (err, rbody) = call(&mut ch, GK_VERIFY, uid, &body);
    if err != 0 {
        println!("verify failed: error {err}");
        return;
    }
    let mut off = 0;
    let hat = get_sized(&rbody, &mut off);
    println!(
        "VERIFIED natively (uid {uid}) - HAT = {} bytes, first 16: {}",
        hat.len(),
        hex(&hat[..hat.len().min(16)])
    );
}

fn enroll_once(ch: &mut Channel, uid: u32, hp: &PathBuf) -> Vec<u8> {
    let mut body = Vec::new();
    put_sized(&mut body, SECRET);
    put_sized(&mut body, &[]);
    put_sized(&mut body, &[]);
    let (err, rbody) = call(ch, GK_ENROLL, uid, &body);
    if err != 0 {
        eprintln!("enroll failed: error {err}");
        std::process::exit(1);
    }
    let mut off = 0;
    let handle = get_sized(&rbody, &mut off);
    let _ = fs::create_dir_all(STATE_DIR);
    fs::write(hp, &handle).expect("persist handle");
    println!("enrolled once on uid {uid}: handle {} bytes (persisted)", handle.len());
    handle
}
