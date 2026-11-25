// SPDX-License-Identifier: Apache-2.0
//! Talk to the Trusty KeyMint TA directly over tipc using the AOSP `kmr-wire`
//! message types - no binder, no Android HAL service, no chroot.
//!
//! This is the proof that the "reuse the AOSP crate over a native tipc
//! transport" path works: `GetHardwareInfo` is a no-argument KeyMint op, so a
//! correct name/version in the reply means the CBOR round-trip to the real
//! secure-world KeyMint succeeded from a native musl binary.

use kmr_wire::keymint::NEXT_MESSAGE_SIGNAL_TRUE;
use kmr_wire::{AsCborValue, GetHardwareInfoRequest, PerformOpReq, PerformOpResponse, PerformOpRsp};
use trusty::Channel;

const KEYMINT_PORT: &str = "com.android.trusty.keymint";

/// Send one `PerformOpReq` and reassemble the chunked response. Each response
/// tipc message is `[more_flag_byte][cbor_chunk]` (see kmr_hal::extract_rsp).
fn execute(ch: &mut Channel, req: PerformOpReq) -> PerformOpResponse {
    let bytes = req.into_vec().expect("encode request");
    ch.send(&bytes).expect("send");

    let mut full = Vec::new();
    loop {
        let mut buf = vec![0u8; 4096];
        let n = ch.recv(&mut buf).expect("recv");
        assert!(n >= 1, "empty response message");
        let more = buf[0] == NEXT_MESSAGE_SIGNAL_TRUE;
        full.extend_from_slice(&buf[1..n]);
        if !more {
            break;
        }
    }
    PerformOpResponse::from_slice(&full).expect("decode response")
}

fn main() {
    let mut ch = Channel::connect(KEYMINT_PORT).expect("connect to KeyMint TA");
    println!("connected to {KEYMINT_PORT}");
    let rsp = execute(
        &mut ch,
        PerformOpReq::DeviceGetHardwareInfo(GetHardwareInfoRequest {}),
    );
    if rsp.error_code != 0 {
        println!("KeyMint returned error_code {}", rsp.error_code);
        return;
    }
    match rsp.rsp {
        Some(PerformOpRsp::DeviceGetHardwareInfo(info)) => {
            println!("KeyMint says: {:#?}", info.ret)
        }
        _ => println!("unexpected or empty response"),
    }
}
