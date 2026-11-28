// SPDX-License-Identifier: Apache-2.0
//! Drive the Trusty KeyMint TA directly over tipc using the AOSP `kmr-wire`
//! message types - no binder, no Android HAL service, no chroot.
//!
//! Proves two things natively (musl, all Android userspace stopped):
//!   1. GetHardwareInfo  - a basic CBOR round-trip to the secure world.
//!   2. ISharedSecret    - get the shared-secret params and compute the shared
//!      secret, i.e. establish the auth-token HMAC key the fingerprint TA's
//!      session needs. On Trusty, KeyMint is the sole participant.

use kmr_wire::keymint::NEXT_MESSAGE_SIGNAL_TRUE;
use kmr_wire::{
    AsCborValue, ComputeSharedSecretRequest, EarlyBootEndedRequest, GetHardwareInfoRequest,
    GetSharedSecretParametersRequest, PerformOpReq, PerformOpResponse, PerformOpRsp,
    SetHalInfoRequest, SetHalVersionRequest,
};
use trusty::Channel;

const KEYMINT_PORT: &str = "com.android.trusty.keymint";

/// Send one `PerformOpReq`, reassemble the chunked `[more_flag][cbor]` reply,
/// and decode the `PerformOpResponse` wrapper.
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
    let rsp = PerformOpResponse::from_slice(&full).expect("decode response");
    assert_eq!(rsp.error_code, 0, "KeyMint returned error_code {}", rsp.error_code);
    rsp
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let mut ch = Channel::connect(KEYMINT_PORT).expect("connect to KeyMint TA");
    println!("connected to {KEYMINT_PORT}");

    // 1. Hardware info.
    match execute(&mut ch, PerformOpReq::DeviceGetHardwareInfo(GetHardwareInfoRequest {})).rsp {
        Some(PerformOpRsp::DeviceGetHardwareInfo(i)) => println!(
            "hw: {:?} / {:?}  v{} {:?}",
            i.ret.key_mint_name, i.ret.key_mint_author_name, i.ret.version_number, i.ret.security_level
        ),
        _ => println!("unexpected hardware-info response"),
    }

    // 1b. Start-of-day HAL->TA ops the Android keymint HAL sends (captured from
    // the chroot bridge boot via trustydump); our probe skipped them. These
    // initialize the TA's HAL/OS state so the gatekeeper auth-token path behaves
    // like Android's (notably the secure timestamp). Values are the device's.
    let _ = execute(
        &mut ch,
        PerformOpReq::SetHalInfo(SetHalInfoRequest {
            os_version: 0x29810,         // 170000
            os_patchlevel: 0x31773,      // 202611 (YYYYMM)
            vendor_patchlevel: 0x135288d, // 20261005 (YYYYMMDD)
        }),
    );
    let _ = execute(
        &mut ch,
        PerformOpReq::SetHalVersion(SetHalVersionRequest { aidl_version: 500 }),
    );
    println!("start-of-day: SetHalInfo + SetHalVersion sent");

    // 2. ISharedSecret: get params, then compute the shared secret.
    let params = match execute(
        &mut ch,
        PerformOpReq::SharedSecretGetSharedSecretParameters(GetSharedSecretParametersRequest {}),
    )
    .rsp
    {
        Some(PerformOpRsp::SharedSecretGetSharedSecretParameters(r)) => r.ret,
        _ => {
            println!("unexpected GetSharedSecretParameters response");
            return;
        }
    };
    println!(
        "shared-secret params: seed {} B, nonce {} B",
        params.seed.len(),
        params.nonce.len()
    );

    let check = match execute(
        &mut ch,
        PerformOpReq::SharedSecretComputeSharedSecret(ComputeSharedSecretRequest {
            params: vec![params],
        }),
    )
    .rsp
    {
        Some(PerformOpRsp::SharedSecretComputeSharedSecret(r)) => r.ret,
        _ => {
            println!("unexpected ComputeSharedSecret response");
            return;
        }
    };
    println!(
        "shared secret AGREED natively - sharing check = {} ({} B)",
        hex(&check),
        check.len()
    );

    // 3. EarlyBootEnded: the HAL signals early boot is over. The chroot bridge
    // does this; skipping it may leave the TA in an early-boot state that makes
    // the gatekeeper stamp a live timestamp instead of 0.
    let _ = execute(&mut ch, PerformOpReq::DeviceEarlyBootEnded(EarlyBootEndedRequest {}));
    println!("earlyBootEnded sent");
}
