//! For the processes of `--unshare`.

use nix::libc;
use std::{io, net::Ipv4Addr, net::UdpSocket, os::fd::AsRawFd};

/// Turns on the loopback device, which is off in a new network namespace. Without it, nothing there can use 127.0.0.1.
pub(crate) fn turn_on_loopback() -> io::Result<()> {
    nix::ioctl_readwrite_bad!(get_flags, libc::SIOCGIFFLAGS, libc::ifreq);
    nix::ioctl_write_ptr_bad!(set_flags, libc::SIOCSIFFLAGS, libc::ifreq);

    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // Safety: all of its fields are numbers or arrays of them.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (place, byte) in request.ifr_name.iter_mut().zip(b"lo") {
        *place = *byte as libc::c_char;
    }
    // Safety: both calls only access the request, which has a name that ends with a zero. The first one fills in the flags.
    unsafe {
        get_flags(socket.as_raw_fd(), &mut request)?;
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        set_flags(socket.as_raw_fd(), &request)?;
    }
    Ok(())
}
