//! What `--unshare` does, with the real program.
//!
//! Each test runs in namespaces of its own, where it is root and has no network. So it needs no rights, nothing outside changes, and all
//! that it leaves behind ends with it. But not every system lets everybody have namespaces and TUN devices. Where this is not possible, the
//! tests are skipped, unless `TUN2PROXY_TESTS_NEED_NAMESPACES` is set.

#![cfg(all(target_os = "linux", feature = "unshare"))]

use nix::{
    errno::Errno,
    sys::{
        signal::{Signal, kill},
        wait::{WaitPidFlag, waitpid},
    },
    unistd::Pid,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    net::{TcpListener, UdpSocket},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// In the sandbox, this is a file system of its own in memory. So what tun2proxy puts there also ends with the test.
const SPACE: &str = "/tmp";

/// In the sandbox, this is the program to test.
const PROGRAM: &str = "/tmp/tun2proxy";

/// Calls `test` in new namespaces, which is this program once more, with only the test that has this name.
fn sandbox(name: &str, test: impl FnOnce()) {
    const IS_INSIDE: &str = "TUN2PROXY_TESTS_SANDBOX";
    if std::env::var_os(IS_INSIDE).is_some() {
        // Cargo also sets this variable when the tests run. They may have been copied since the program was built.
        let program = std::env::var_os("CARGO_BIN_EXE_tun2proxy-bin").unwrap_or_else(|| env!("CARGO_BIN_EXE_tun2proxy-bin").into());
        run("ip", &["link", "set", "lo", "up"]);
        run("mount", &["-t", "tmpfs", "tests", "/mnt"]);
        File::create("/mnt/tun2proxy").unwrap();
        run("mount", &["--bind", program.to_str().unwrap(), "/mnt/tun2proxy"]);
        // Only now, because the program may come from there.
        run("mount", &["--move", "/mnt", SPACE]);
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
    let mut command = Command::new(PROGRAM);
    command.arg("--unshare").args(arguments).stdin(Stdio::null()).current_dir("/");
    command.spawn().unwrap()
}

/// Starts tun2proxy with these options and a proxy on this host. Runs a script of the shell behind the tunnel, which has to look up a name,
/// and waits for the requests to connect to these targets, one within the other.
fn ask_through_the_tunnel(options: &[&str], host: &str, script: &str, targets: &[&str]) {
    let is_ipv6 = host.starts_with('[');
    let listener = TcpListener::bind(if is_ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
    listener.set_nonblocking(true).unwrap();
    let proxy = format!("http://{host}:{}", listener.local_addr().unwrap().port());
    let further_options = ["--setup", "--dns", "over-tcp", "--proxy", &proxy, "--", "sh", "-c", script];
    let mut tunnel = tun2proxy(&[options, &further_options].concat());
    let (mut connection, _) = wait_for("the connection", || {
        assert!(tunnel.try_wait().unwrap().is_none_or(|status| status.success()));
        listener.accept().ok()
    });
    connection.set_nonblocking(false).unwrap();
    connection.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    for target in targets {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            connection.read_exact(&mut byte).unwrap();
            request.extend(byte);
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with(&format!("CONNECT {target} ")), "{target}: {request}");
        connection.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
    }
}

/// Makes the system look up names at 127.0.0.1, and answers all questions there with this address.
fn serve_names() {
    for (path, text) in [
        ("/etc/resolv.conf", "nameserver 127.0.0.1\n"),
        ("/etc/nsswitch.conf", "hosts: dns\n"),
    ] {
        if Path::new(path).exists() {
            let own = format!("{SPACE}/{}", path.replace('/', "-"));
            std::fs::write(&own, text).unwrap();
            run("mount", &["--bind", &own, path]);
        }
    }
    let socket = UdpSocket::bind("127.0.0.1:53").unwrap();
    std::thread::spawn(move || {
        loop {
            let mut query = [0; 512];
            let (len, client) = socket.recv_from(&mut query).unwrap();
            // Behind the header comes the name, then its type and class.
            let end = 12 + query[12..len].iter().position(|byte| *byte == 0).unwrap() + 5;
            let is_ipv4 = query[end - 4..end - 2] == [0, 1];
            let mut answer = [&query[..2], &[0x81, 0x80, 0, 1, 0, is_ipv4.into(), 0, 0, 0, 0], &query[12..end]].concat();
            if is_ipv4 {
                answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
            }
            socket.send_to(&answer, client).unwrap();
        }
    });
}

/// Runs a script of the shell behind the tunnel, and returns what it prints.
fn output_behind_the_tunnel(script: &str) -> String {
    let (script, result) = (
        format!("({script}) >{SPACE}/out 2>&1; mv {SPACE}/out {SPACE}/result"),
        format!("{SPACE}/result"),
    );
    let mut tunnel = tun2proxy(&["--setup", "--proxy", "socks5://127.0.0.1:1", "--", "sh", "-c", &script]);
    wait_for("the script", || {
        assert_eq!(tunnel.try_wait().unwrap(), None);
        std::fs::read_to_string(&result).ok()
    })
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

/// Only the first process can look it up, because there is no network in the new namespace yet.
#[test]
fn the_proxy_can_have_a_name() {
    sandbox("the_proxy_can_have_a_name", || {
        serve_names();
        ask_through_the_tunnel(&[], "proxy.test", "getent hosts target.test", &["8.8.8.8:53"]);
    });
}

/// A name can also lead there. The programs behind the tunnel do not need IPv6 for that.
#[test]
fn the_proxy_can_have_an_ipv6_address() {
    sandbox("the_proxy_can_have_an_ipv6_address", || {
        ask_through_the_tunnel(&[], "[::1]", "getent hosts target.test", &["8.8.8.8:53"]);
    });
}

/// For example, Tor listens at 127.0.0.1, and a second tun2proxy can be its client.
#[test]
fn programs_can_talk_to_each_other() {
    sandbox("programs_can_talk_to_each_other", || {
        // The kernel only has an entry for this address while the device is on.
        let entries = output_behind_the_tunnel("grep 127.0.0.1 /proc/net/fib_trie");
        assert!(entries.contains("127.0.0.1"), "{entries}");
    });
}

/// The client of a VPN does that, for example.
#[test]
fn programs_can_write_to_resolv_conf() {
    sandbox("programs_can_write_to_resolv_conf", || {
        let output = output_behind_the_tunnel("echo nameserver 192.0.2.53 >/etc/resolv.conf && cat /etc/resolv.conf");
        assert_eq!(output, "nameserver 192.0.2.53\n");
    });
}

/// Like this, all connections take two hops.
#[test]
fn a_second_tunnel_can_run_behind_the_first_one() {
    sandbox("a_second_tunnel_can_run_behind_the_first_one", || {
        // The parent of the last script is the second tunnel.
        let second = format!("{PROGRAM} --unshare --setup --proxy socks5://127.0.0.1:1 -- sh -c 'cat /etc/resolv.conf; kill $PPID'");
        let output = output_behind_the_tunnel(&second);
        assert!(output.contains("\nnameserver 10.0.0.1\n"), "{output}");
    });
}

/// The second one answers the questions for names, and its connections go through the first one.
#[test]
fn two_tunnels_can_be_in_the_same_namespace() {
    sandbox("two_tunnels_can_be_in_the_same_namespace", || {
        let script = format!(
            "{PROGRAM} --setup --dns over-tcp --proxy http://192.0.2.80:8080 &
            until grep -q 10.0.1.1 /etc/resolv.conf; do sleep 0.1; done
            getent hosts target.test"
        );
        ask_through_the_tunnel(&[], "127.0.0.1", &script, &["192.0.2.80:8080", "8.8.8.8:53"]);
    });
}

/// Nobody has to know which processes there are, and no part of a chain goes on without the others.
#[test]
fn nothing_is_left_after_a_signal_to_the_first_process() {
    sandbox("nothing_is_left_after_a_signal_to_the_first_process", || {
        let started = format!("{SPACE}/started");
        let command = format!("touch {started}; exec sleep 1000");
        for signal in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGKILL] {
            let mut tunnel = tun2proxy(&["--setup", "--proxy", "socks5://127.0.0.1:1", "--", "sh", "-c", &command]);
            wait_for("the command", || std::fs::remove_file(&started).ok());
            kill(Pid::from_raw(tunnel.id() as i32), signal).unwrap();
            let status = wait_for("the end", || tunnel.try_wait().unwrap());
            let is_killed = signal == Signal::SIGKILL;
            assert!(is_killed || status.success(), "{signal}: {status}");
            // This process is the first one of its namespace, so all that lose their parent become its children.
            wait_for("the end of the other processes", || {
                let result = waitpid(None, Some(WaitPidFlag::WNOHANG));
                (result == Err(Errno::ECHILD)).then_some(())
            });
        }
    });
}

/// Only the first process puts itself there. The other one has to remain its child.
#[cfg(feature = "daemonize")]
#[test]
fn it_can_run_in_the_background() {
    sandbox("it_can_run_in_the_background", || {
        // A process in the background works in this directory, where everybody can put files.
        std::fs::write(format!("{SPACE}/.env"), "FROM_SOMEBODY=1\n").unwrap();
        let script = "test -z \"$FROM_SOMEBODY\" && getent hosts target.test";
        ask_through_the_tunnel(&["--daemonize"], "127.0.0.1", script, &["8.8.8.8:53"]);
    });
}
