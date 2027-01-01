//! What `--unshare` does, with the real program.
//!
//! Each test runs in namespaces of its own, where it is root and has no network. So it needs no rights, nothing outside changes, and all
//! that it leaves behind ends with it. But not every system lets everybody have namespaces and TUN devices. Where this is not possible, the
//! tests are skipped, unless `TUN2PROXY_TESTS_NEED_NAMESPACES` is set.

#![cfg(all(target_os = "linux", feature = "unshare"))]

use std::{
    ffi::OsString,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Calls `test` in new namespaces, which is this program once more, with only the test that has this name.
fn sandbox(name: &str, test: impl FnOnce()) {
    const IS_INSIDE: &str = "TUN2PROXY_TESTS_SANDBOX";
    if std::env::var_os(IS_INSIDE).is_some() {
        run("ip", &["link", "set", "lo", "up"]);
        return test();
    }
    let unshare = |command: &[OsString]| {
        let options = "--user --map-root-user --net --mount --pid --fork --kill-child --".split(' ');
        Command::new("unshare").args(options).args(command).env(IS_INSIDE, "1").output()
    };
    let check = unshare(&["sh".into(), "-c".into(), "ip tuntap add name test mode tun".into()]);
    if !check.as_ref().is_ok_and(|output| output.status.success()) {
        let is_needed = std::env::var_os("TUN2PROXY_TESTS_NEED_NAMESPACES").is_some();
        assert!(!is_needed, "no new namespace with a TUN device: {check:?}");
        eprintln!("skipped, because there is no new namespace with a TUN device: {check:?}");
        return;
    }
    let program = std::env::current_exe().unwrap().into();
    let output = unshare(&[program, "--exact".into(), name.into(), "--nocapture".into()]).unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert!(output.status.success(), "{}{}", text(&output.stdout), text(&output.stderr));
}

fn run(program: &str, arguments: &[&str]) {
    let status = Command::new(program).args(arguments).status().unwrap();
    assert!(status.success(), "{program} {arguments:?}: {status}");
}

/// Starts tun2proxy with `--unshare`.
fn tun2proxy(arguments: &[&str]) -> Child {
    // Cargo also sets this variable when the tests run. They may have been copied since the program was built.
    let program = std::env::var_os("CARGO_BIN_EXE_tun2proxy-bin").unwrap_or_else(|| env!("CARGO_BIN_EXE_tun2proxy-bin").into());
    let mut command = Command::new(program);
    command.arg("--unshare").args(arguments).stdin(Stdio::null());
    command.spawn().unwrap()
}

/// Waits until `condition` returns something. That may take a while on a busy computer.
fn wait_for<T>(what: &str, mut condition: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(result) = condition() {
            return result;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "{what} takes too long");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A service manager has to know whether it was an error.
#[test]
fn the_status_tells_of_an_error_in_the_namespace() {
    sandbox("the_status_tells_of_an_error_in_the_namespace", || {
        let name = "longer_than_the_kernel_allows";
        let mut tunnel = tun2proxy(&["--setup", "--proxy", "socks5://127.0.0.1:1", "--tun", name]);
        let status = wait_for("the end", || tunnel.try_wait().unwrap());
        assert_eq!(status.code(), Some(1));
    });
}
