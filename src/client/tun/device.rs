//! The TUN device itself.

use std::ffi::CStr;
use std::io::{self, IoSlice, IoSliceMut};
#[cfg(target_os = "macos")]
use std::os::fd::FromRawFd;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

/// What macOS puts before each packet: the family of its addresses.
const PREFIX: usize = if cfg!(target_os = "macos") { 4 } else { 0 };

/// One end of it. The system has the other one.
pub struct Device(OwnedFd);

impl Device {
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: the descriptor is ours, and the call takes no memory.
        let done = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        check(done).map(|_| Device(fd))
    }

    /// Takes the next packet that the system sends.
    pub fn read(&self, packet: &mut [u8]) -> io::Result<usize> {
        let mut prefix = [0; PREFIX];
        let mut parts = [IoSliceMut::new(&mut prefix), IoSliceMut::new(packet)];
        // SAFETY: `IoSliceMut` has the layout of `iovec`, and the parts
        // outlive the call.
        let n = unsafe { libc::readv(self.0.as_raw_fd(), parts.as_mut_ptr().cast(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((n as usize).saturating_sub(PREFIX))
    }

    /// Hands a packet to the system. As on any network, it can get lost.
    pub fn write(&self, packet: &[u8]) {
        let family = match packet.first().map(|byte| byte >> 4) {
            Some(6) => libc::AF_INET6,
            _ => libc::AF_INET,
        };
        let prefix = &(family as u32).to_be_bytes()[..PREFIX];
        let parts = [IoSlice::new(prefix), IoSlice::new(packet)];
        // SAFETY: `IoSlice` has the layout of `iovec`, and the parts outlive
        // the call.
        unsafe { libc::writev(self.0.as_raw_fd(), parts.as_ptr().cast(), 2) };
    }
}

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

/// Makes a device with a name of its own. It exists for as long as somebody
/// has the descriptor. Only the administrator may do this.
#[cfg(target_os = "linux")]
pub fn create() -> io::Result<(OwnedFd, String)> {
    use std::fs::OpenOptions;

    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    // SAFETY: all-zero is a valid `ifreq`.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(b"northstar%d") {
        *to = *from as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: it reads and writes one `ifreq`.
    check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &raw mut request) })?;
    // SAFETY: the system ends the name with a zero.
    let name = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) };
    Ok((file.into(), name.to_string_lossy().into_owned()))
}

#[cfg(target_os = "macos")]
pub fn create() -> io::Result<(OwnedFd, String)> {
    // SAFETY: the call takes no memory.
    let fd = check(unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) })?;
    // SAFETY: it was just opened, and nobody else has it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: the call takes no memory.
    check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    let mut info = libc::ctl_info {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (to, from) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
        *to = *from as libc::c_char;
    }
    // SAFETY: it reads and writes one `ctl_info`.
    check(unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &raw mut info) })?;
    let address = libc::sockaddr_ctl {
        sc_len: size_of::<libc::sockaddr_ctl>() as libc::c_uchar,
        sc_family: libc::AF_SYSTEM as libc::c_uchar,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        // The first free one.
        sc_unit: 0,
        sc_reserved: [0; 5],
    };
    // SAFETY: a valid address of the stated size.
    check(unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const address).cast(),
            size_of_val(&address) as libc::socklen_t,
        )
    })?;
    let mut name = [0_u8; libc::IFNAMSIZ];
    let mut length = name.len() as libc::socklen_t;
    // SAFETY: a buffer and its length for the duration of the call.
    check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &raw mut length,
        )
    })?;
    let name = CStr::from_bytes_until_nul(&name).map_err(io::Error::other)?;
    Ok((fd, name.to_string_lossy().into_owned()))
}
