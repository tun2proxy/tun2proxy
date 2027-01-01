//! For the processes of `--unshare`.

use nix::{
    libc,
    sys::{
        prctl::set_pdeathsig,
        signal::{Signal, kill},
    },
    unistd::{Pid, getpid, getppid},
};
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    os::{fd::AsRawFd, unix::process::ExitStatusExt},
    process::ExitStatus,
    time::Duration,
};
use tokio::process::{Child, Command};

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

/// Lets the process of `command` get this signal when the current one has ended, in whatever way.
///
/// To be exact, the kernel sends it at the end of the thread that starts the process. The threads of a runtime last as long as it does.
pub fn end_with_this_process(command: &mut Command, signal: Signal) -> &mut Command {
    let parent = getpid();
    let prepare = move || {
        set_pdeathsig(signal)?;
        if getppid() == parent {
            Ok(())
        } else {
            Err(io::ErrorKind::BrokenPipe.into()) // It ended before the kernel knew about the signal.
        }
    };
    // Safety: in the new process, this only calls the kernel, and it does not allocate memory.
    unsafe { command.pre_exec(prepare) }
}

/// Asks a process to end. If it does not, it is killed.
pub async fn end(child: &mut Child) -> io::Result<ExitStatus> {
    /// It is more than what tun2proxy gives itself, see [`crate::FORCE_EXIT_TIMEOUT`].
    const TIMEOUT: Duration = Duration::from_secs(5);

    if let Some(pid) = child.id() {
        kill(Pid::from_raw(pid as i32), Signal::SIGTERM)?;
    }
    let status = match tokio::time::timeout(TIMEOUT, child.wait()).await {
        Ok(status) => status?,
        Err(_) => {
            log::warn!("A process does not end, so it is killed");
            child.kill().await?;
            child.wait().await?
        }
    };
    // At its start, a process does not handle the signal yet.
    let is_early = status.signal() == Some(Signal::SIGTERM as i32);
    Ok(if is_early { ExitStatus::default() } else { status })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn a_process_ends_when_it_is_asked_to() {
        let mut child = Command::new("sleep").arg("1000").kill_on_drop(true).spawn().unwrap();
        assert!(end(&mut child).await.unwrap().success());
    }

    #[tokio::test(start_paused = true)]
    async fn a_process_that_does_not_want_to_end_is_killed() {
        let mut command = Command::new("sh");
        command.args(["-c", "trap '' TERM; echo ready; exec sleep 1000"]);
        let mut child = command.stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        child.stdout.as_mut().unwrap().read_u8().await.unwrap();
        let status = end(&mut child).await.unwrap();
        assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
    }
}
