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
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

pub mod gatekeeper;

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

    /// Like recv, but poll()s the fd with a timeout first so a non-responding TA
    /// command (no completion message) can't block the caller forever. Returns
    /// ErrorKind::TimedOut on timeout. Used by the command replayer so one bad
    /// command can't wedge the whole sequence.
    pub fn recv_timeout(&mut self, buf: &mut [u8], ms: i32) -> io::Result<usize> {
        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, ms) };
        if r <= 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "recv timeout"));
        }
        self.file.read(buf)
    }
}

impl AsRawFd for Channel {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

// --- Shared-memory (dma-buf) transfer, for the apploader and large capture
// buffers (the fingerprint TA passes its ~516 KB capture over shared memory).

const DMA_HEAP: &str = "/dev/dma_heap/system";
// _IOWR('H', 0, struct dma_heap_allocation_data) (24 bytes)
const DMA_HEAP_IOCTL_ALLOC: libc::c_ulong = 0xC018_4800;
// _IOW('r', 0x81, struct tipc_send_msg_req) (32 bytes)
const TIPC_IOC_SEND_MSG: libc::c_ulong = 0x4020_7281;

/// transfer_kind TRUSTY_SHARE: mapped nonsecure, shared with Trusty.
pub const TRUSTY_SHARE: u32 = 0;
/// transfer_kind TRUSTY_LEND: transitioned Secure, lent to Trusty.
pub const TRUSTY_LEND: u32 = 1;

#[repr(C)]
struct DmaHeapAllocData {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64,
}

#[repr(C)]
struct TrustyShm {
    fd: i32,
    transfer: u32,
}

#[repr(C)]
struct TipcSendMsgReq {
    iov: u64,
    shm: u64,
    iov_cnt: u64,
    shm_cnt: u64,
}

/// Allocate a dma-buf from the system heap and fill it with `data`.
pub fn dmabuf_with(data: &[u8]) -> io::Result<OwnedFd> {
    let heap = OpenOptions::new().read(true).open(DMA_HEAP)?;
    let mut alloc = DmaHeapAllocData {
        len: data.len() as u64,
        fd: 0,
        fd_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
        heap_flags: 0,
    };
    let rc = unsafe {
        libc::ioctl(heap.as_raw_fd(), DMA_HEAP_IOCTL_ALLOC as libc::Ioctl, &mut alloc)
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(alloc.fd as RawFd) };
    if !data.is_empty() {
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                data.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), p as *mut u8, data.len());
            libc::munmap(p, data.len());
        }
    }
    Ok(fd)
}

impl Channel {
    /// Send a message built from iovec slices, transferring dma-buf fds as
    /// shared memory (TIPC_IOC_SEND_MSG). `shm` pairs are (fd, transfer_kind).
    pub fn send_msg(&mut self, iov: &[&[u8]], shm: &[(RawFd, u32)]) -> io::Result<()> {
        let iovs: Vec<libc::iovec> = iov
            .iter()
            .map(|s| libc::iovec {
                iov_base: s.as_ptr() as *mut libc::c_void,
                iov_len: s.len(),
            })
            .collect();
        let shms: Vec<TrustyShm> = shm
            .iter()
            .map(|&(fd, transfer)| TrustyShm { fd, transfer })
            .collect();
        let req = TipcSendMsgReq {
            iov: iovs.as_ptr() as u64,
            shm: shms.as_ptr() as u64,
            iov_cnt: iovs.len() as u64,
            shm_cnt: shms.len() as u64,
        };
        let rc = unsafe {
            libc::ioctl(self.file.as_raw_fd(), TIPC_IOC_SEND_MSG as libc::Ioctl, &req)
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// A dma-buf kept mapped, so the AP can write a command into it and read the
/// TA's response back out of it (the fingerprint TA's MSFQ command/data rings).
pub struct DmaBuf {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
}

impl DmaBuf {
    /// Allocate a zeroed, mapped dma-buf of `len` bytes from the system heap.
    pub fn alloc(len: usize) -> io::Result<DmaBuf> {
        let heap = OpenOptions::new().read(true).open(DMA_HEAP)?;
        let mut req = DmaHeapAllocData {
            len: len as u64,
            fd: 0,
            fd_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
            heap_flags: 0,
        };
        if unsafe {
            libc::ioctl(heap.as_raw_fd(), DMA_HEAP_IOCTL_ALLOC as libc::Ioctl, &mut req)
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(req.fd as RawFd) };
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let b = DmaBuf { fd, ptr: ptr as *mut u8, len };
        b.clear();
        Ok(b)
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&self) {
        unsafe { std::ptr::write_bytes(self.ptr, 0, self.len) };
    }

    /// Overwrite the start of the buffer with `data`.
    pub fn write(&self, data: &[u8]) {
        let n = data.len().min(self.len);
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr, n) };
    }

    /// Read `len` bytes from offset 0.
    pub fn read(&self, len: usize) -> Vec<u8> {
        let n = len.min(self.len);
        let mut v = vec![0u8; n];
        unsafe { std::ptr::copy_nonoverlapping(self.ptr, v.as_mut_ptr(), n) };
        v
    }
}

impl Drop for DmaBuf {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len) };
    }
}
