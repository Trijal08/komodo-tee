// SPDX-License-Identifier: Apache-2.0
//! komodo-fp-bridge: serves the fingerprint line protocol that tee-fprintd's
//! komodo backend speaks (originally implemented by the chroot's
//! omamobile-fp-bridge.c), on top of the native stack.
//!
//!   -> ENROLL | AUTH | LIST | DELETE <id> | CANCEL
//!   <- READY <x> <y> <r>   on connect
//!      FINGER NEEDED | PROGRESS <id> <remaining> | ENROLLED <id>
//!      MATCH <id> | NOMATCH | LIST [<id>...] | DELETED <id>
//!      OK | ERROR <code>   (5: canceled, 2: unable to process)
//!
//! Each request runs the `enroll` tool once (it owns the qfs.app session for
//! its lifetime) and translates its output. qfs.app takes a single client, so
//! requests are strictly sequential; CANCEL or a client hang-up terminates the
//! running tool.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const ERR_UNABLE_TO_PROCESS: i32 = 2;
const ERR_CANCELED: i32 = 5;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

struct Config {
    dir: PathBuf,
    enroll_seq: String,
    identify_seq: String,
    sensor: String,
}

impl Config {
    fn load() -> Config {
        let dir = PathBuf::from(env_or("KOMODO_FP_DIR", "/usr/lib/komodo-fp-native"));
        let enroll_seq = env_or(
            "KOMODO_FP_ENROLL_SEQ",
            &dir.join("chroot-preamble.seq").to_string_lossy(),
        );
        let identify_seq = env_or(
            "KOMODO_FP_IDENTIFY_SEQ",
            &dir.join("identify-preamble.seq").to_string_lossy(),
        );
        Config {
            dir,
            enroll_seq,
            identify_seq,
            // only informational for tee-fprintd (it waits for READY, ignores the
            // values); centre of the UDFPS area in panel pixels as seen in captures
            sensor: env_or("KOMODO_FP_SENSOR", "700 2280 100"),
        }
    }

    fn tool(&self, envs: &[(&str, String)]) -> io::Result<Child> {
        self.tool_io(envs, false)
    }

    fn tool_io(&self, envs: &[(&str, String)], piped_stdin: bool) -> io::Result<Child> {
        let mut cmd = Command::new(self.dir.join("enroll"));
        cmd.current_dir(&self.dir)
            .env("REPLAY_GAPCAP", "40")
            .env("RETRY_N", "1")
            .env("ASYNC_CAP", "1")
            .env("CBGE_WAIT", "2")
            .stdin(if piped_stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.spawn()
    }
}

enum Op {
    Enroll,
    Auth,
    List,
    Delete(String),
}

/// What a line of the tool's output means for the client.
fn translate(op: &Op, line: &str, state: &mut OpState) -> Option<String> {
    if line.contains("== CAPTURE LOOP") {
        return matches!(op, Op::Enroll | Op::Auth).then(|| "FINGER NEEDED".to_owned());
    }
    match op {
        Op::Enroll => {
            if let Some(rest) = line.split("minted finger id \"").nth(1) {
                state.id = rest.split('"').next().unwrap_or("0").to_owned();
            }
            if let Some(rest) = line.split("new finger id \"").nth(1) {
                let id = rest.split('"').next().unwrap_or("0").to_owned();
                state.done = Some(format!("ENROLLED {id}"));
                return None;
            }
            if let Some(g) = line
                .split(" good=")
                .nth(1)
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse::<u32>().ok())
            {
                if g > state.progress {
                    state.progress = g.min(100);
                    let id = if state.id.is_empty() { "0" } else { &state.id };
                    return Some(format!("PROGRESS {id} {}", 100 - state.progress));
                }
            }
        }
        Op::Auth => {
            if let Some(rest) = line.strip_prefix("*** MATCH:") {
                let id = rest.split("finger \"").nth(1).and_then(|v| v.split('"').next()).unwrap_or("0");
                state.done = Some(format!("MATCH {id}"));
            }
        }
        Op::List => {
            if let Some(ids) = line.strip_prefix("FINGERS") {
                let ids: Vec<&str> = ids.split_whitespace().collect();
                state.done = Some(if ids.is_empty() { "LIST".to_owned() } else { format!("LIST {}", ids.join(" ")) });
            }
        }
        Op::Delete(_) => {
            if let Some(id) = line.strip_prefix("DELETED ") {
                state.done = Some(format!("DELETED {}", id.trim()));
            }
        }
    }
    None
}

#[derive(Default)]
struct OpState {
    id: String,
    progress: u32,
    done: Option<String>,
}

struct Client {
    stream: UnixStream,
    buf: Vec<u8>,
}

impl Client {
    fn reply(&mut self, line: &str) -> io::Result<()> {
        eprintln!("bridge: <- {line}");
        self.stream.write_all(format!("{line}\n").as_bytes())
    }

    fn take_line(&mut self) -> Option<String> {
        let pos = self.buf.iter().position(|&b| b == b'\n')?;
        let line: Vec<u8> = self.buf.drain(..=pos).collect();
        Some(String::from_utf8_lossy(&line[..line.len() - 1]).trim().to_owned())
    }

    /// Ok(false) on EOF.
    fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 512];
        match self.stream.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Ok(true),
            Err(e) => Err(e),
        }
    }
}

fn poll2(a: i32, b: i32, timeout_ms: i32) -> (bool, bool) {
    let mut fds = [
        libc::pollfd { fd: a, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: b, events: libc::POLLIN, revents: 0 },
    ];
    let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
    if n <= 0 {
        return (false, false);
    }
    (fds[0].revents != 0, fds[1].revents != 0)
}

fn terminate(child: &mut Child) {
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    for _ in 0..30 {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// The identify tool kept alive between AUTH requests (IDENT_SERVE=1): it holds the
/// qfs.app session, so a new AUTH costs one stdin line instead of a ~10 s session
/// bring-up and preamble replay. Idle, it captures nothing and holds no wakelock.
struct Warm {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: BufReader<std::process::ChildStdout>,
    fd: i32,
}

/// Stop the warm identify tool (qfs.app takes one client: enroll/list/delete need it).
fn warm_quit(warm: &mut Option<Warm>) {
    if let Some(mut w) = warm.take() {
        let _ = writeln!(w.stdin, "QUIT");
        for _ in 0..30 {
            if let Ok(Some(_)) = w.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        terminate(&mut w.child);
    }
}

/// AUTH on the warm tool (spawned on first use). Ok(false) when the client went away.
fn run_auth(cfg: &Config, client: &mut Client, warm: &mut Option<Warm>) -> io::Result<bool> {
    // reuse the warm tool if it is still alive and takes the request
    let mut reused = false;
    if let Some(w) = warm.as_mut() {
        if matches!(w.child.try_wait(), Ok(None)) && writeln!(w.stdin, "AUTH").is_ok() {
            reused = true;
        }
    }
    if !reused {
        warm_quit(warm);
        let envs: Vec<(&str, String)> = vec![
            ("REPLAY_SEQ", cfg.identify_seq.clone()),
            ("IDENTIFY", "1".into()),
            ("IDENT_SERVE", "1".into()),
            ("IDENT_FAILS", env_or("KOMODO_FP_IDENT_FAILS", "2")),
            ("IDENT_FRAMES", "100000".into()),
            ("FRAMES", "100000000".into()),
        ];
        let mut child = match cfg.tool_io(&envs, true) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("bridge: cannot start enroll tool: {e}");
                client.reply(&format!("ERROR {ERR_UNABLE_TO_PROCESS}"))?;
                return Ok(true);
            }
        };
        let stdin = child.stdin.take().expect("piped stdin");
        let out = child.stdout.take().expect("piped stdout");
        let fd = out.as_raw_fd();
        *warm = Some(Warm { child, stdin, lines: BufReader::new(out), fd });
        eprintln!("bridge: started a warm identify session");
    } else {
        eprintln!("bridge: AUTH on the warm identify session");
    }
    let op = Op::Auth;
    let mut state = OpState::default();
    let mut cancel_at: Option<std::time::Instant> = None;
    let mut hung_up = false;
    loop {
        let w = warm.as_mut().expect("warm tool");
        while let Some(cmd) = client.take_line() {
            eprintln!("bridge: -> {cmd} (during operation)");
            if cmd == "CANCEL" && cancel_at.is_none() {
                let _ = writeln!(w.stdin, "CANCEL");
                cancel_at = Some(std::time::Instant::now());
            } else if cmd != "CANCEL" {
                client.reply(&format!("ERROR {ERR_UNABLE_TO_PROCESS}"))?;
            }
        }
        if let Some(t) = cancel_at {
            if t.elapsed() > Duration::from_secs(5) {
                eprintln!("bridge: warm tool did not acknowledge CANCEL, stopping it");
                terminate(&mut w.child);
                *warm = None;
                if hung_up {
                    return Ok(false);
                }
                client.reply(&format!("ERROR {ERR_CANCELED}"))?;
                return Ok(true);
            }
        }
        let cfd = if hung_up { -1 } else { client.stream.as_raw_fd() };
        let (cin, oin) = poll2(cfd, w.fd, 200);
        if cin && !client.fill()? {
            eprintln!("bridge: client hung up mid-AUTH, cancelling the attempt");
            hung_up = true;
            if cancel_at.is_none() {
                let _ = writeln!(w.stdin, "CANCEL");
                cancel_at = Some(std::time::Instant::now());
            }
        }
        if !oin {
            continue;
        }
        let mut idle = false;
        let mut eof = false;
        loop {
            let mut line = String::new();
            match w.lines.read_line(&mut line) {
                Ok(0) | Err(_) => {
                    eof = true;
                    break;
                }
                Ok(_) => {
                    let line = line.trim_end();
                    eprintln!("tool: {line}");
                    if line == "IDENT IDLE" {
                        idle = true;
                        break;
                    } else if line.starts_with("=== IDENTIFY done: no match") {
                        state.done = Some("NOMATCH".into());
                    } else if line == "IDENT CANCELLED" {
                        state.done = Some(format!("ERROR {ERR_CANCELED}"));
                    } else if let Some(reply) = translate(&op, line, &mut state) {
                        if !hung_up && cancel_at.is_none() {
                            client.reply(&reply)?;
                        }
                    }
                }
            }
            if w.lines.buffer().is_empty() {
                break;
            }
        }
        if eof {
            let _ = w.child.wait();
            *warm = None;
            eprintln!("bridge: warm identify tool exited");
        }
        if idle || eof {
            if hung_up {
                return Ok(false);
            }
            let reply = match (state.done, cancel_at) {
                (_, Some(_)) => format!("ERROR {ERR_CANCELED}"),
                (Some(done), None) => done,
                (None, None) => format!("ERROR {ERR_UNABLE_TO_PROCESS}"),
            };
            client.reply(&reply)?;
            return Ok(true);
        }
    }
}

/// Run one request to completion. Ok(false) when the client went away.
fn run(cfg: &Config, client: &mut Client, op: Op) -> io::Result<bool> {
    let envs: Vec<(&str, String)> = match &op {
        Op::Enroll => vec![("REPLAY_SEQ", cfg.enroll_seq.clone()), ("FRAMES", "100000".into())],
        Op::Auth => vec![
            ("REPLAY_SEQ", cfg.identify_seq.clone()),
            ("IDENTIFY", "1".into()),
            ("IDENT_FAILS", env_or("KOMODO_FP_IDENT_FAILS", "2")),
            ("IDENT_FRAMES", "100000".into()),
            ("FRAMES", "100000".into()),
        ],
        Op::List => vec![
            ("REPLAY_SEQ", cfg.enroll_seq.clone()),
            ("REPLAY_MAX", "570".into()),
            ("MGR", "list".into()),
        ],
        Op::Delete(id) => vec![
            ("REPLAY_SEQ", cfg.enroll_seq.clone()),
            ("REPLAY_MAX", "570".into()),
            ("MGR", format!("delete:{id}")),
        ],
    };
    let mut child = match cfg.tool(&envs) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("bridge: cannot start enroll tool: {e}");
            client.reply(&format!("ERROR {ERR_UNABLE_TO_PROCESS}"))?;
            return Ok(true);
        }
    };
    let out = child.stdout.take().expect("piped stdout");
    let out_fd = out.as_raw_fd();
    let mut lines = BufReader::new(out);
    let mut state = OpState::default();
    let mut out_open = true;
    loop {
        // client first: a CANCEL or hang-up wins over further output
        while let Some(cmd) = client.take_line() {
            eprintln!("bridge: -> {cmd} (during operation)");
            if cmd == "CANCEL" {
                terminate(&mut child);
                client.reply(&format!("ERROR {ERR_CANCELED}"))?;
                return Ok(true);
            }
            client.reply(&format!("ERROR {ERR_UNABLE_TO_PROCESS}"))?;
        }
        if !out_open {
            break;
        }
        let (cin, oin) = poll2(client.stream.as_raw_fd(), out_fd, 500);
        if cin && !client.fill()? {
            eprintln!("bridge: client hung up mid-operation, stopping the tool");
            terminate(&mut child);
            return Ok(false);
        }
        if oin {
            // one read() can pull several lines into the BufReader, and poll() on the
            // fd can't see those: keep going while any are already buffered
            loop {
                let mut line = String::new();
                match lines.read_line(&mut line) {
                    Ok(0) => {
                        out_open = false;
                        break;
                    }
                    Ok(_) => {
                        // keep the tool's own account (frames, verdicts, commit) in the
                        // journal: it is the only record of what the TA said
                        eprintln!("tool: {}", line.trim_end());
                        if let Some(reply) = translate(&op, line.trim_end(), &mut state) {
                            client.reply(&reply)?;
                        }
                    }
                    Err(_) => {
                        out_open = false;
                        break;
                    }
                }
                if lines.buffer().is_empty() {
                    break;
                }
            }
        }
    }
    let status = child.wait()?;
    let reply = match (state.done, &op) {
        (Some(done), _) => done,
        (None, Op::Auth) if status.code() == Some(1) => "NOMATCH".to_owned(),
        (None, _) => {
            eprintln!("bridge: tool ended without a result ({status})");
            format!("ERROR {ERR_UNABLE_TO_PROCESS}")
        }
    };
    client.reply(&reply)?;
    Ok(true)
}

fn serve(cfg: &Config, stream: UnixStream, warm: &mut Option<Warm>) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut client = Client { stream, buf: Vec::new() };
    client.reply(&format!("READY {}", cfg.sensor))?;
    loop {
        let cmd = loop {
            if let Some(l) = client.take_line() {
                break l;
            }
            let (cin, _) = poll2(client.stream.as_raw_fd(), -1, -1);
            if cin && !client.fill()? {
                return Ok(());
            }
        };
        eprintln!("bridge: -> {cmd}");
        let mut words = cmd.split_whitespace();
        let op = match (words.next(), words.next()) {
            (Some("ENROLL"), None) => Op::Enroll,
            (Some("AUTH"), None) => Op::Auth,
            (Some("LIST"), None) => Op::List,
            (Some("DELETE"), Some(id)) if !id.is_empty() && id.len() <= 15 && id.bytes().all(|c| c.is_ascii_alphanumeric()) => {
                Op::Delete(id.to_owned())
            }
            (Some("CANCEL"), None) => {
                client.reply("OK")?;
                continue;
            }
            _ => {
                client.reply(&format!("ERROR {ERR_UNABLE_TO_PROCESS}"))?;
                continue;
            }
        };
        let alive = if matches!(op, Op::Auth) {
            run_auth(cfg, &mut client, warm)?
        } else {
            warm_quit(warm);
            run(cfg, &mut client, op)?
        };
        if !alive {
            return Ok(());
        }
    }
}

fn main() -> io::Result<()> {
    let cfg = Config::load();
    let sock = PathBuf::from(env_or("KOMODO_FP_BRIDGE_SOCK", "/run/komodo-fp/sock/bridge.sock"));
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    // tee-fprintd runs as root; nobody else may drive enrolment
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    eprintln!("bridge: listening on {} (tool {})", sock.display(), cfg.dir.join("enroll").display());
    if !Path::new(&cfg.dir.join("enroll")).exists() {
        eprintln!("bridge: WARNING enroll tool missing");
    }
    let mut warm: Option<Warm> = None;
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                if let Err(e) = serve(&cfg, stream, &mut warm) {
                    eprintln!("bridge: client error: {e}");
                }
            }
            Err(e) => eprintln!("bridge: accept: {e}"),
        }
    }
    Ok(())
}
