// SPDX-License-Identifier: Apache-2.0
//! Native-Linux client for Trusty IPC (tipc).
//!
//! This is the normal-world transport every Trusty service rides on - KeyMint,
//! Gatekeeper, secure storage, the fingerprint TA. It mirrors AOSP's libtrusty
//! (system/core/trusty/libtrusty) but builds natively against glibc or musl,
//! with no bionic or other Android dependency: it is just an ioctl on the
//! kernel's /dev/trusty-ipc-devN character device plus read()/write().
//!
//! tipc preserves message boundaries, so one write() is one message to the TA
//! and one read() returns one whole message from it.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

/// The first (and usually only) Trusty IPC device the kernel exposes.
pub const DEFAULT_DEVICE: &str = "/dev/trusty-ipc-dev0";

// uapi/linux/trusty/ipc.h:
//   #define TIPC_IOC_MAGIC   'r'
//   #define TIPC_IOC_CONNECT _IOW(TIPC_IOC_MAGIC, 0x80, char *)
// _IOW('r', 0x80, char*) = (WRITE<<30)|(sizeof(char*)<<16)|('r'<<8)|0x80
//                        = (1<<30)|(8<<16)|(0x72<<8)|0x80 = 0x4008_7280
const TIPC_IOC_CONNECT: libc::c_ulong = 0x4008_7280;

/// One connected channel to a Trusty service (TA) port.
pub struct Channel {
    file: File,
}

impl Channel {
    /// Open the default device and connect to a named port, e.g.
    /// `"com.android.trusty.keymint"`.
    pub fn connect(port: &str) -> io::Result<Channel> {
        Channel::connect_on(Path::new(DEFAULT_DEVICE), port)
    }

    /// Connect to `port` on a specific tipc device node.
    pub fn connect_on(device: &Path, port: &str) -> io::Result<Channel> {
        let file = OpenOptions::new().read(true).write(true).open(device)?;
        let name = CString::new(port)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "port name has a NUL"))?;
        // The ioctl argument is a pointer to the NUL-terminated service name.
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                TIPC_IOC_CONNECT as libc::Ioctl,
                name.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Channel { file })
    }

    /// Send one message. tipc is message-oriented, so the whole slice is one
    /// message to the TA.
    pub fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        self.file.write_all(msg)
    }

    /// Receive one message into `buf`, returning its length. A message longer
    /// than `buf` is truncated, so size `buf` to the protocol's maximum.
    pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl AsRawFd for Channel {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}
