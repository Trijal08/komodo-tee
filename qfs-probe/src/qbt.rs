// SPDX-License-Identifier: Apache-2.0
//! AP-side Qualcomm ultrasonic finger-detect relay (/dev/qbt_fd, /dev/qbt_ipc).
//!
//! The fingerprint sensor lives on a TrustZone-owned SPI bus invisible to Linux;
//! the qbt driver is only a doorbell/relay. To make the qfs TA actually capture
//! a frame we must, exactly like the Android HAL:
//!   1. QBT_CONFIGURE_TOUCH_FD_V3 - program the under-display AoI so touches on
//!      the sensor are turned into finger-detect events (with display-space x,y).
//!   2. QBT_ENABLE_FD  - arm touch-derived finger detect.
//!   3. QBT_ENABLE_IPC - arm the secure-firmware data-ready IRQ.
//! Then read /dev/qbt_fd for finger-down events; their (x,y) feed ENROLL_CAPTURE
//! (0x142) at offsets 28/32. Without this the TA sees no finger -> -402.
//!
//! Coordinate quirk (drivers/misc/qcom-qbt-handler.c): the driver scales touch
//! units by dw = cfg.left + cfg.right (used as the display width), so left+right
//! MUST equal the panel width (1344) for x,y to land in HAL display space. We
//! therefore centre the AoI on x = 1344/2.

use std::io;
use std::os::unix::io::RawFd;

const QBT_IS_WUHB_CONNECTED: libc::c_int = 100;
const QBT_ENABLE_IPC: libc::c_int = 102;
const QBT_ENABLE_FD: libc::c_int = 104;
const QBT_GET_TOUCH_FD_VERSION: libc::c_int = 109;
const QBT_ACQUIRE_WAKELOCK: libc::c_int = 107;
const QBT_RELEASE_WAKELOCK: libc::c_int = 108;
const QBT_CONFIGURE_TOUCH_FD_V3: libc::c_int = 112;

// EXACT AoI the stock HAL programs into CONFIGURE_TOUCH_FD_V3, captured live via a
// kprobe on qbt_ioctl (the struct is a bare _IO pointer, invisible to strace/
// trustydump/gsadump). The HAL uses a TIGHT 231x231 box centred on the sensor with
// the radius/stability filter ON (rad_x=rad_y=10) — NOT our sloppy wide box. Our
// old 472/1950/872/2400 + radf=0 fed the TA off-centre/unstable touches -> nofeat.
const AOI_LEFT: i32 = 557;
const AOI_RIGHT: i32 = 788; // left+right = 1345 (HAL's dw)
const AOI_TOP: i32 = 2118;
const AOI_BOTTOM: i32 = 2349;
const AOI_RAD: i32 = 10; // rad_x / rad_y movement-stability filter threshold

// struct qbt_fd_event: timestamp(16) x@16 y@20 id@24 state@28 touch_valid@32,
// padded to 40 (align 8). qbt_fd_userspace_buf: num_events@0, pad, events@8.
const EV_STRIDE: usize = 40;
const EV_BASE: usize = 8;
const MAX_EVENTS: usize = 128;
const FD_BUF_LEN: usize = EV_BASE + MAX_EVENTS * EV_STRIDE;

pub const FINGER_UP: i32 = 0;
pub const FINGER_DOWN: i32 = 1;
pub const FINGER_MOVE: i32 = 2;

pub struct Qbt {
    fd_dev: RawFd,
    ipc_dev: RawFd,
}

fn opendev(path: &str) -> io::Result<RawFd> {
    let c = std::ffi::CString::new(path).unwrap();
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

impl Qbt {
    /// Open the relay, program the AoI and arm finger-detect + IPC.
    pub fn arm() -> io::Result<Qbt> {
        let fd_dev = opendev("/dev/qbt_fd")?;
        let ipc_dev = opendev("/dev/qbt_ipc")?;
        let q = Qbt { fd_dev, ipc_dev };
        q.configure_touch()?;
        q.ioctl(QBT_ENABLE_FD, std::ptr::null_mut())?;
        q.ioctl(QBT_ENABLE_IPC, std::ptr::null_mut())?;
        Ok(q)
    }

    /// Activation-phase arm: ENABLE_IPC only, exactly like the HAL does at
    /// startup. Chroot ftrace shows it calls ENABLE_IPC (0x66) and the sensor
    /// signals immediately; it does NOT touch finger-detect (ENABLE_FD) nor
    /// CONFIGURE_TOUCH_FD_V3 until ~5s later at capture time. Arming finger-detect
    /// up front appears to hold the sensor in the wrong mode for bring-up.
    pub fn arm_ipc_only() -> io::Result<Qbt> {
        let fd_dev = opendev("/dev/qbt_fd")?;
        let ipc_dev = opendev("/dev/qbt_ipc")?;
        let q = Qbt { fd_dev, ipc_dev };
        q.ioctl(QBT_ENABLE_IPC, std::ptr::null_mut())?;
        Ok(q)
    }

    /// Program the AoI + arm finger-detect — deferred to capture time.
    pub fn configure_fd(&self) -> io::Result<()> {
        self.configure_touch()?;
        self.ioctl(QBT_ENABLE_FD, std::ptr::null_mut())?;
        Ok(())
    }

    /// Program the AoI only (CONFIGURE_TOUCH_FD_V3) WITHOUT enabling finger-detect.
    /// HAL parity: it CONFIGUREs the AoI early (before the finger) but defers
    /// ENABLE_FD until the ultrasonic (qbt_ipc) reports first contact.
    pub fn configure_aoi(&self) -> io::Result<()> {
        self.configure_touch()
    }

    /// Enable touch finger-detect (QBT_ENABLE_FD) — issued on first qbt_ipc contact.
    pub fn enable_fd(&self) -> io::Result<()> {
        self.ioctl(QBT_ENABLE_FD, std::ptr::null_mut())
    }

    /// QBT_GET_TOUCH_FD_VERSION (0x6d) — the HAL queries this during init (before the
    /// baseline), then uses CONFIGURE_TOUCH_FD_V3. Fills a small struct we ignore.
    pub fn get_touch_fd_version(&self) -> io::Result<()> {
        let mut buf = [0u8; 16];
        self.ioctl(QBT_GET_TOUCH_FD_VERSION, buf.as_mut_ptr() as *mut libc::c_void)
    }

    /// QBT_IS_WUHB_CONNECTED (0x64) — the HAL checks the under-display sensor is present
    /// during init. Returns the connected flag (driver fills the struct).
    pub fn is_wuhb_connected(&self) -> io::Result<i32> {
        let mut buf = [0u8; 8];
        self.ioctl(QBT_IS_WUHB_CONNECTED, buf.as_mut_ptr() as *mut libc::c_void)?;
        Ok(i32::from_le_bytes(buf[0..4].try_into().unwrap()))
    }

    /// HAL detection model (thread 172 ppoll): wait on BOTH qbt_fd (touch) and
    /// qbt_ipc (ultrasonic acoustic detect) together. Drains any qbt_ipc doorbell
    /// (keeps the sensor FIFO from backing up -> no -248) and reports whether the
    /// ultrasonic fired, plus the latest qbt_fd finger event. The HAL's first
    /// contact comes from qbt_ipc, NOT qbt_fd.
    pub fn wait_either(&self, timeout_ms: i32) -> (bool, Option<(i32, i32, i32)>) {
        let mut pfds = [
            libc::pollfd { fd: self.fd_dev, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: self.ipc_dev, events: libc::POLLIN, revents: 0 },
        ];
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
        if n <= 0 {
            return (false, None);
        }
        let mut ipc_fired = false;
        if pfds[1].revents & libc::POLLIN != 0 {
            loop {
                let mut w = [0u8; 4];
                let got = unsafe { libc::read(self.ipc_dev, w.as_mut_ptr() as *mut libc::c_void, 4) };
                if got as isize != 4 {
                    break;
                }
                ipc_fired = true;
                let mut p = libc::pollfd { fd: self.ipc_dev, events: libc::POLLIN, revents: 0 };
                if unsafe { libc::poll(&mut p, 1, 0) } <= 0 {
                    break;
                }
            }
        }
        let mut ev = None;
        if pfds[0].revents & libc::POLLIN != 0 {
            ev = self.poll_event(0).ok().flatten();
        }
        (ipc_fired, ev)
    }

    fn ioctl(&self, req: libc::c_int, arg: *mut libc::c_void) -> io::Result<()> {
        let r = unsafe { libc::ioctl(self.fd_dev, req, arg) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn configure_touch(&self) -> io::Result<()> {
        // struct qbt_touch_config_v3, built byte-exact (36 bytes).
        let mut c = [0u8; 36];
        c[0..4].copy_from_slice(&3i32.to_le_bytes()); // version = 3
        c[4] = 1; // touch_fd_enable
        c[5] = 1; // rad_filter_enable (HAL parity: ON)
        c[8..12].copy_from_slice(&AOI_LEFT.to_le_bytes());
        c[12..16].copy_from_slice(&AOI_TOP.to_le_bytes());
        c[16..20].copy_from_slice(&AOI_RIGHT.to_le_bytes());
        c[20..24].copy_from_slice(&AOI_BOTTOM.to_le_bytes());
        c[24..28].copy_from_slice(&AOI_RAD.to_le_bytes()); // rad_x = 10
        c[28..32].copy_from_slice(&AOI_RAD.to_le_bytes()); // rad_y = 10
        c[32] = 0; // intr2_enable
        self.ioctl(QBT_CONFIGURE_TOUCH_FD_V3, c.as_ptr() as *mut libc::c_void)
    }

    /// Wait up to `timeout_ms` for finger-detect traffic, then drain /dev/qbt_fd.
    /// Returns the most recent (x, y, state) event, or None on timeout.
    pub fn poll_event(&self, timeout_ms: i32) -> io::Result<Option<(i32, i32, i32)>> {
        let mut pfd = libc::pollfd {
            fd: self.fd_dev,
            events: libc::POLLIN,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(None);
        }
        let mut buf = vec![0u8; FD_BUF_LEN];
        let got = unsafe { libc::read(self.fd_dev, buf.as_mut_ptr() as *mut libc::c_void, FD_BUF_LEN) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        let num = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        let mut last = None;
        for i in 0..num.min(MAX_EVENTS) {
            let b = EV_BASE + i * EV_STRIDE;
            if b + 32 > buf.len() {
                break;
            }
            let x = i32::from_le_bytes(buf[b + 16..b + 20].try_into().unwrap());
            let y = i32::from_le_bytes(buf[b + 20..b + 24].try_into().unwrap());
            let state = i32::from_le_bytes(buf[b + 28..b + 32].try_into().unwrap());
            last = Some((x, y, state));
        }
        Ok(last)
    }

    /// Raw /dev/qbt_ipc fd, for a concurrent servicer thread that blocks on the
    /// secure-firmware doorbell (the HAL dedicates a thread to this — readDevice).
    pub fn ipc_fd(&self) -> RawFd {
        self.ipc_dev
    }

    /// Hold a PM wakelock on /dev/qbt_fd (QBT_ACQUIRE_WAKELOCK, struct
    /// qbt_wakelock_timeout{u32 timeout_ms} -> __pm_wakeup_event). The HAL wraps
    /// EVERY TA capture (0x142 tipc send) in acquire/release: without it the AP
    /// idles during the secure-world ultrasonic read, the sensor delivers no
    /// frame, 0x142 returns -248 and 0x16f stays -140. Verified from the working
    /// enroll strace (ioctl 0x6b before each capture, 0x6c after).
    pub fn acquire_wakelock(&self, timeout_ms: u32) {
        let to = timeout_ms;
        unsafe { libc::ioctl(self.fd_dev, QBT_ACQUIRE_WAKELOCK, &to as *const u32 as *mut libc::c_void); }
    }
    pub fn release_wakelock(&self) {
        unsafe { libc::ioctl(self.fd_dev, QBT_RELEASE_WAKELOCK, 0); }
    }

    /// Raw /dev/qbt_fd, for a dedicated wakelock-holder thread that keeps the AP
    /// awake across the WHOLE enroll (incl. the preEnroll baseline build — the HAL
    /// holds the wakelock there too; without it the AP idles during the baseline
    /// imaging and the acoustic baseline comes out noisy, so no fingerprint
    /// features are extracted from any capture).
    pub fn fd(&self) -> RawFd {
        self.fd_dev
    }

    /// BLOCK up to `timeout_ms` for the sensor's secure-firmware IPC doorbell
    /// (/dev/qbt_ipc), then read one event. This is the HAL's readDevice(timeout
    /// -1): the framework only advances once the sensor firmware signals, so we
    /// wait on it before querying the TA. Returns the event, or None on timeout.
    pub fn wait_ipc(&self, timeout_ms: i32) -> Option<i32> {
        let mut pfd = libc::pollfd { fd: self.ipc_dev, events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if n <= 0 {
            return None;
        }
        let mut w = [0u8; 4];
        let got = unsafe { libc::read(self.ipc_dev, w.as_mut_ptr() as *mut libc::c_void, 4) };
        if got as isize == 4 {
            Some(i32::from_le_bytes(w))
        } else {
            None
        }
    }

    /// Drain any pending /dev/qbt_ipc firmware events (non-blocking); returns them.
    pub fn drain_ipc(&self) -> Vec<i32> {
        let mut out = Vec::new();
        loop {
            let mut pfd = libc::pollfd { fd: self.ipc_dev, events: libc::POLLIN, revents: 0 };
            let n = unsafe { libc::poll(&mut pfd, 1, 0) };
            if n <= 0 {
                break;
            }
            let mut w = [0u8; 4];
            let got = unsafe { libc::read(self.ipc_dev, w.as_mut_ptr() as *mut libc::c_void, 4) };
            if got as isize != 4 {
                break;
            }
            out.push(i32::from_le_bytes(w));
        }
        out
    }
}

impl Drop for Qbt {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd_dev);
            libc::close(self.ipc_dev);
        }
    }
}
