// SPDX-License-Identifier: Apache-2.0
//! Native Gatekeeper check: mint a HAT from the fingerprint stack's credential
//! (see `trusty::gatekeeper` for the credential model and its SAFETY rules —
//! user_id 0 is never used, and a credential is enrolled at most once).
//!
//! Usage: gatekeeper-probe [challenge-hex]   (default challenge 0xdeadbeef)

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let challenge = std::env::args()
        .nth(1)
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0xdead_beef);
    println!("state dir: {}", trusty::gatekeeper::state_dir().display());
    match trusty::gatekeeper::mint_hat(challenge) {
        Ok(hat) => println!(
            "VERIFIED natively - HAT = {} bytes for challenge {challenge:#x}: {}",
            hat.len(),
            hex(&hat)
        ),
        Err(e) => {
            eprintln!("gatekeeper HAT mint FAILED: {e}");
            std::process::exit(1);
        }
    }
}
