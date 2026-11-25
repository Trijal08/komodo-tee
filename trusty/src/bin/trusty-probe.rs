// SPDX-License-Identifier: Apache-2.0
//! Connect to one or more Trusty ports natively and report which answer.
//! Proves native-musl secure-world access with no Android userspace.
//!
//!   trusty-probe <port> [<port> ...]        just connect to each
//!   trusty-probe <port> --send <hexbytes>   connect, send, print the reply

use std::env;
use trusty::Channel;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: trusty-probe <port> [<port>...] | <port> --send <hex>");
        std::process::exit(2);
    }

    // Single port + --send: connect and do one round-trip.
    if args.len() == 3 && args[1] == "--send" {
        let port = &args[0];
        let bytes: Vec<u8> = (0..args[2].len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(args[2].get(i..i + 2)?, 16).ok())
            .collect();
        match Channel::connect(port) {
            Ok(mut ch) => {
                println!("connected to {port}");
                if let Err(e) = ch.send(&bytes) {
                    println!("send failed: {e}");
                    std::process::exit(1);
                }
                let mut buf = [0u8; 4096];
                match ch.recv(&mut buf) {
                    Ok(n) => println!(
                        "recv {n} bytes: {}",
                        buf[..n].iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ),
                    Err(e) => println!("recv failed: {e}"),
                }
            }
            Err(e) => {
                println!("connect to {port} FAILED: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Otherwise: connect to each port and report.
    let mut ok = 0;
    for port in &args {
        match Channel::connect(port) {
            Ok(_ch) => {
                println!("OK    {port}");
                ok += 1;
            }
            Err(e) => println!("FAIL  {port}  ({e})"),
        }
    }
    println!("--- {ok}/{} ports connected natively ---", args.len());
}
