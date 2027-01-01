use crate::Args;
use std::os::raw::{c_char, c_int, c_ushort};

/// # Safety
/// Run the tun2proxy component with command line arguments
/// Parameters:
/// - cli_args: The command line arguments,
///   e.g. `tun2proxy-bin --setup --proxy socks5://127.0.0.1:1080 --bypass 98.76.54.0/24 --dns over-tcp --verbosity trace`
/// - tun_mtu: The MTU of the TUN device, e.g. 1500
/// - packet_information: Packet-header mode for Apple platforms. Linux always uses IFF_NO_PI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tun2proxy_run_with_cli_args(cli_args: *const c_char, tun_mtu: c_ushort, packet_information: bool) -> c_int {
    let Ok(cli_args) = unsafe { std::ffi::CStr::from_ptr(cli_args) }.to_str() else {
        log::error!("Failed to convert CLI arguments to string");
        return -5;
    };
    let Some(args) = shlex::split(cli_args) else {
        log::error!("Failed to split CLI arguments");
        return -6;
    };
    let Ok(args) = <Args as ::clap::Parser>::try_parse_from(args) else {
        log::error!("Failed to parse CLI arguments");
        return -7;
    };
    general_run_for_api(args, tun_mtu, packet_information)
}

static TUN_QUIT: std::sync::Mutex<Option<tokio_util::sync::CancellationToken>> = std::sync::Mutex::new(None);

struct RunTokenGuard;

impl Drop for RunTokenGuard {
    fn drop(&mut self) {
        match TUN_QUIT.lock() {
            Ok(mut lock) => {
                lock.take();
            }
            Err(err) => log::error!("failed to clear tun2proxy quit token: {err}"),
        }
    }
}

pub(crate) fn tun2proxy_stop_internal() -> c_int {
    if let Ok(lock) = TUN_QUIT.lock()
        && let Some(shutdown_token) = lock.as_ref()
    {
        shutdown_token.cancel();
        return 0;
    }
    -1
}

pub fn general_run_for_api(args: Args, tun_mtu: u16, packet_information: bool) -> c_int {
    log::set_max_level(args.verbosity);
    if let Err(err) = log::set_boxed_logger(Box::<crate::dump_logger::DumpLogger>::default()) {
        log::debug!("set logger error: {err}");
    }

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    if let Ok(mut lock) = TUN_QUIT.lock() {
        if lock.is_some() {
            log::error!("tun2proxy already started");
            return -1;
        }
        *lock = Some(shutdown_token.clone());
    } else {
        log::error!("failed to lock tun2proxy quit token");
        return -2;
    }
    let _run_token_guard = RunTokenGuard;

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread().enable_all().build() else {
        log::error!("failed to create tokio runtime with");
        return -3;
    };
    let args_clone = args.clone();
    let (timer_cancel_tx, timer_cancel_rx) = std::sync::mpsc::channel();
    let (res, timer_handle) = rt.block_on(async move {
        let ret = general_run_async(args_clone, tun_mtu, packet_information, shutdown_token).await;
        // Spawn a std thread to force exit after timeout so it isn't cancelled
        // when the tokio runtime is dropped.
        let timer_handle = std::thread::spawn(move || {
            if timer_cancel_rx.recv_timeout(crate::FORCE_EXIT_TIMEOUT).is_err() {
                // Delay some seconds then try to exit current process if not exited yet, normally this case should not happen
                log::info!("Forcing exit now.");
                std::process::exit(-1);
            }
            log::info!("Exit timer cancelled. Exiting normally without forcing exit.");
        });
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;
        (ret, timer_handle)
    });
    drop(rt);
    let _ = timer_cancel_tx.send(());
    let _ = timer_handle.join();
    log::info!("General run for API exiting normally.");

    match res {
        Ok(sessions) => {
            log::debug!("tun2proxy exited normally, current session count: {sessions}");
            0
        }
        Err(e) => {
            log::error!("failed to run tun2proxy with error: {e:?}");
            -4
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn tun_settings(args: &Args) -> std::io::Result<tproxy_config::TproxyArgs> {
    use std::io::{Error, ErrorKind::InvalidInput};
    let mut settings = tproxy_config::TproxyArgs::new();
    #[cfg(target_os = "linux")]
    if args.dhcp && !args.tap {
        return Err(Error::new(InvalidInput, "--dhcp requires --tap"));
    }
    let (ip, gateway) = match (args.tun_ip, args.tun_gateway) {
        (None, None) if args.tun_netmask.is_none() => return Ok(settings),
        (Some(ip), Some(gateway)) => (ip, gateway),
        _ => return Err(Error::new(InvalidInput, "provide both --tun-ip and --tun-gateway")),
    };
    if let Some(mask) = args.tun_netmask {
        settings = settings.tun_netmask(mask.into());
    }
    let std::net::IpAddr::V4(mask) = settings.tun_netmask else {
        return Err(Error::new(InvalidInput, "expected an IPv4 netmask"));
    };
    let mask = u32::from(mask);
    if mask == 0 || mask.trailing_zeros() + mask.count_ones() != 32 {
        return Err(Error::new(InvalidInput, "expected a contiguous, nonzero IPv4 netmask"));
    }
    let network = u32::from(ip) & mask;
    if ip == gateway || network != u32::from(gateway) & mask {
        return Err(Error::new(
            InvalidInput,
            "TUN address and gateway must be distinct and in the same subnet",
        ));
    }
    for addr in [ip, gateway] {
        let host = u32::from(addr) & !mask;
        let has_network_and_broadcast_addresses = !mask > 1;
        let is_network_or_broadcast = host == 0 || host == !mask;
        // Both endpoints are usable on a /31 point-to-point link.
        if addr.is_unspecified()
            || addr.is_multicast()
            || addr.is_broadcast()
            || (has_network_and_broadcast_addresses && is_network_or_broadcast)
        {
            return Err(Error::new(InvalidInput, "invalid TUN host address"));
        }
    }
    #[cfg(target_os = "linux")]
    if args.dhcp && !mask < 7 {
        return Err(Error::new(InvalidInput, "--dhcp requires a subnet of at least 8 addresses"));
    }
    Ok(settings.tun_ip(ip.into()).tun_gateway(gateway.into()))
}

/// Returns the gateway to act as on the TAP device.
#[cfg(target_os = "linux")]
pub(crate) fn tap_gateway(args: &Args, mtu: u16) -> std::io::Result<crate::tap::Gateway> {
    use std::net::IpAddr::V4;
    let settings = tun_settings(args)?;
    let (V4(tap_ip), V4(gateway), V4(netmask)) = (settings.tun_ip, settings.tun_gateway, settings.tun_netmask) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "expected IPv4 settings"));
    };
    let dhcp = args.dhcp.then(|| crate::dhcp::DhcpServer::new(gateway, tap_ip, netmask, mtu));
    Ok(crate::tap::Gateway::new(gateway, netmask, dhcp))
}

/// Even with one queue, the sessions can use all CPUs, see [`crate::crew`]. But only one thread at a time reads its packets, and
/// that is the limit for uploads. With more than 4 queues, nobody has measured it.
#[cfg(target_os = "linux")]
fn default_queues() -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    cpus.div_ceil(2).min(4)
}

/// Forgets what has arrived while the queues were opened. Each further queue changes where the kernel puts a connection. So
/// a stack could accept one that later continues in another queue, whose stack does not know it and resets it. Now it is as
/// if tun2proxy had started a moment later, and whoever has sent these packets repeats them.
#[cfg(target_os = "linux")]
fn discard_early_packets(queues: &[tun::Device]) {
    const MAX_PACKETS: usize = 10_000; // Only if new ones keep arriving, there can be more.
    let mut buf = [0; 64]; // The rest of each packet is lost as well.
    for queue in queues {
        let mut discard_one = || queue.recv_timeout(&mut buf, std::time::Duration::ZERO).is_ok();
        let count = (0..MAX_PACKETS).take_while(|_| discard_one()).count();
        log::debug!("Packets that were too early for their queue: {count}");
    }
}

/// Returns the address for the TUN device, and the one of the gateway behind it, which is also the name server of `--setup`.
///
/// Another tunnel in the same network namespace has the usual ones already. If they were the same, it would get the questions for names.
/// So a network is skipped if another device has an address there.
#[cfg(target_os = "linux")]
fn tun_addresses(others: &[std::net::Ipv4Addr]) -> (std::net::Ipv4Addr, std::net::Ipv4Addr) {
    let is_free = |number: &u8| !others.iter().any(|other| other.octets().starts_with(&[10, 0, *number]));
    let number = (0..=u8::MAX).find(is_free).unwrap_or(0);
    ([10, 0, number, 33].into(), [10, 0, number, 1].into())
}

/// Returns the IPv4 addresses of all network devices but the one with this name.
#[cfg(target_os = "linux")]
fn addresses_of_other_devices(name: Option<&str>) -> Vec<std::net::Ipv4Addr> {
    let addresses = nix::ifaddrs::getifaddrs().inspect_err(|err| log::warn!("The addresses of other devices are unknown: {err}"));
    addresses
        .into_iter()
        .flatten()
        .filter(|device| Some(device.interface_name.as_str()) != name)
        .filter_map(|device| Some(device.address?.as_sockaddr_in()?.ip()))
        .collect()
}

/// Run the tun2proxy component with some arguments.
///
/// To stop it, cancel `shutdown_token`, and wait until this returns. Then the TUN device is closed. If the runtime is shut down
/// instead, that can happen a moment later, because the threads for the queues of the device have to notice it first.
pub async fn general_run_async(
    args: Args,
    tun_mtu: u16,
    _packet_information: bool,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> std::io::Result<usize> {
    let mut args = args;
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    if args.socket_transfer_fd.is_some() {
        // This is the process in the new namespace.
        if let Err(err) = crate::unshare::turn_on_loopback() {
            log::warn!("127.0.0.1 cannot be used in the new namespace: {err}");
        }
        args.proxy.addr = args.proxy_addr.map(Into::into).or(args.proxy.addr);
    }
    let _proxy_addr = if !crate::proxy_over_vsock(&args)
        && let Some(addr) = args.proxy.addr.as_ref()
        && let Some(addr) = addr.resolve_using_tokio().await?.next()
    {
        args.proxy.addr = Some(addr.into());
        Some(addr)
    } else {
        None
    };

    // Without `--setup`, others make the routes, and with a file descriptor, they have also set the address.
    #[cfg(target_os = "linux")]
    if args.setup && args.tun_fd.is_none() && (args.tun_ip, args.tun_gateway, args.tun_netmask) == (None, None, None) {
        let (ip, gateway) = tun_addresses(&addresses_of_other_devices(args.tun.as_deref()));
        // The gateway on a TAP device gets its address from here as well.
        (args.tun_ip, args.tun_gateway) = (Some(ip), Some(gateway));
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    let mut tproxy_args = tun_settings(&args)?;
    let mut tun_config = tun::Configuration::default();

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        tun_config
            .address(tproxy_args.tun_ip)
            .netmask(tproxy_args.tun_netmask)
            .mtu(tun_mtu)
            .up();
        #[cfg(target_os = "linux")]
        let is_tap = args.tap;
        #[cfg(not(target_os = "linux"))]
        let is_tap = false;
        if is_tap {
            tun_config.layer(tun::Layer::L2);
        } else {
            // Only point-to-point links have a destination address.
            tun_config.destination(tproxy_args.tun_gateway);
        }
    }

    #[cfg(unix)]
    if let Some(fd) = args.tun_fd {
        tun_config.raw_fd(fd);
        if let Some(v) = args.close_fd_on_drop {
            tun_config.close_fd_on_drop(v);
        };
    } else if let Some(ref tun) = args.tun {
        tun_config.tun_name(tun);
    }
    #[cfg(windows)]
    if let Some(ref tun) = args.tun {
        tun_config.tun_name(tun);
    }

    #[cfg(target_os = "linux")]
    let queues = if args.tap {
        if args.queues.is_some_and(|queues| queues > 1) {
            log::warn!("A TAP device only has one queue");
        }
        // The TAP adapter learns the MAC addresses of the hosts from their packets, which could be in any queue.
        1
    } else {
        args.queues.unwrap_or_else(default_queues)
    };

    #[cfg(target_os = "linux")]
    tun_config.platform_config(|cfg| {
        // Linux's /dev/net/tun interface can optionally prepend a 4-byte PI header.
        // tun2proxy accepts raw IP/Ethernet packets only, so always request IFF_NO_PI.
        // This is especially important for --tun-fd: the descriptor must be opened
        // with IFF_NO_PI by its owner before it is passed to tun2proxy.
        #[allow(deprecated)]
        cfg.packet_information(false);
        // The header for large packets would come before that of the Ethernet frames, where the TAP adapter does not expect it.
        cfg.offload(!args.no_offload && !args.tap);
        cfg.multi_queue(queues > 1);
        cfg.ensure_root_privileges(args.setup);
    });

    #[cfg(target_os = "windows")]
    tun_config.platform_config(|cfg| {
        cfg.device_guid(12324323423423434234_u128);
    });

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    tun_config.platform_config(|cfg| {
        cfg.packet_information(_packet_information);
    });

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        tproxy_args = tproxy_args
            .tun_dns(args.dns_addr)
            .proxy_addr(_proxy_addr.unwrap_or_else(|| (std::net::Ipv4Addr::UNSPECIFIED, 0).into()))
            .bypass_ips(&args.bypass)
            .ipv6_default_route(args.ipv6_enabled);
    }

    // When running as the `--unshare` child, proxy connections use sockets transferred from the
    // parent namespace, so the (otherwise empty) routing table of the new namespace is never used
    // to reach the proxy. The routing loop check would always fail there, so skip it.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    {
        tproxy_args = tproxy_args.skip_routing_loop_check(args.socket_transfer_fd.is_some());
    }

    #[cfg(all(target_os = "linux", feature = "vsock"))]
    if args.proxy_vsock.is_some() {
        tproxy_args = tproxy_args.skip_routing_loop_check(true);
    }

    let device = tun::create(&tun_config)?;
    let vnet_hdr = tun::AbstractDevice::vnet_hdr(&device);
    #[cfg(target_os = "linux")]
    if args.tap && vnet_hdr {
        let error = "a TAP device passed by --tun-fd must have been opened without IFF_VNET_HDR";
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, error));
    }
    #[cfg(target_os = "linux")]
    log::info!(
        "Segmentation offloads of the TUN device: {}",
        if vnet_hdr && !args.no_offload { "on" } else { "off" }
    );

    #[allow(unused_mut)]
    let mut devices = vec![device];
    // The kernel would move connections to other queues if more were opened later.
    #[cfg(target_os = "linux")]
    {
        while devices.len() < queues {
            match devices[0].new_queue() {
                Ok(queue) => devices.push(queue),
                Err(err) => {
                    // By default, this is only an attempt.
                    let level = args.queues.map_or(log::Level::Debug, |_| log::Level::Warn);
                    log::log!(level, "The TUN device cannot have more queues: {err}");
                    break;
                }
            }
        }
        if devices.len() > 1 {
            // The kernel first chooses the queue for a packet, and then puts it there. If the sender was interrupted
            // between the two, the packet is still on its way to a queue that was right before.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            discard_early_packets(&devices);
        }
        log::info!("Queues of the TUN device: {}", devices.len());
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if let Ok(tun_name) = tun::AbstractDevice::tun_name(&devices[0]) {
        // Above line is equivalent to: `use tun::AbstractDevice; if let Ok(tun_name) = device.tun_name() {`
        tproxy_args = tproxy_args.tun_name(&tun_name);
    }

    // TproxyState implements the Drop trait to restore network configuration,
    // so we need to assign it to a variable, even if it is not used.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    let mut restore: Option<tproxy_config::TproxyState> = None;

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if args.setup {
        restore = Some(tproxy_config::tproxy_setup(&tproxy_args).await?);
        // Only what runs in the new namespace can change the name server there, so it may.
        #[cfg(all(target_os = "linux", feature = "unshare"))]
        if args.socket_transfer_fd.is_some() {
            crate::unshare::make_resolv_conf_writable()?;
        }
    }

    #[cfg(all(target_os = "linux", feature = "unshare"))]
    {
        let mut admin_command_args = args.admin_command.iter();
        if let Some(command) = admin_command_args.next() {
            let mut command = tokio::process::Command::new(command);
            command.args(admin_command_args).kill_on_drop(true);
            let child = crate::unshare::end_with_this_process(&mut command, nix::sys::signal::Signal::SIGKILL).spawn();

            match child {
                Err(err) => {
                    log::warn!("Failed to start admin process: {err}");
                }
                Ok(mut child) => {
                    tokio::spawn(async move {
                        if let Err(err) = child.wait().await {
                            log::warn!("Admin process terminated: {err}");
                        }
                    });
                }
            };
        }
    }

    let join_handle = tokio::spawn(crate::run_with_queues(
        devices,
        tun_mtu,
        vnet_hdr,
        args.clone(),
        shutdown_token.clone(),
    ));

    match join_handle.await? {
        Ok(sessions) => {
            #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
            tproxy_config::tproxy_remove(restore).await?;

            let max_sessions = args.max_sessions;
            if args.exit_on_fatal_error && sessions >= max_sessions {
                let info = format!("Forced exit due to max sessions reached ({sessions}/{max_sessions})");
                return Err(std::io::Error::other(info));
            }
            Ok(sessions)
        }
        Err(err) => Err(std::io::Error::from(err)),
    }
}

/// # Safety
///
/// Shutdown the tun2proxy component.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tun2proxy_stop() -> c_int {
    tun2proxy_stop_internal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn the_tun_device_gets_a_network_of_its_own() {
        for (others, expected) in [
            (&[][..], 0),
            (&[[127, 0, 0, 1], [192, 168, 0, 2], [10, 0, 1, 33], [10, 8, 0, 2]], 0),
            (&[[10, 0, 0, 33]], 1),
            (&[[10, 0, 1, 33], [10, 0, 0, 7]], 2),
        ] {
            let others = others.iter().copied().map(Into::into).collect::<Vec<_>>();
            let (ip, gateway) = tun_addresses(&others);
            assert_eq!(
                (ip.octets(), gateway.octets()),
                ([10, 0, expected, 33], [10, 0, expected, 1]),
                "{others:?}"
            );
        }
        let (ip, gateway) = tun_addresses(&[]);
        assert_eq!((tproxy_config::TUN_IPV4, tproxy_config::TUN_GATEWAY), (ip.into(), gateway.into()));
    }

    #[test]
    fn run_token_guard_clears_global_state_after_stop() {
        let token = tokio_util::sync::CancellationToken::new();
        {
            let mut lock = TUN_QUIT.lock().unwrap();
            assert!(lock.is_none());
            *lock = Some(token.clone());
        }

        let guard = RunTokenGuard;
        assert_eq!(tun2proxy_stop_internal(), 0);
        assert!(token.is_cancelled());
        assert!(TUN_QUIT.lock().unwrap().is_some());

        drop(guard);
        assert!(TUN_QUIT.lock().unwrap().is_none());
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod tun_settings_tests {
    use super::*;
    use clap::Parser;

    fn parse(flags: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(
            ["tun2proxy-bin", "--setup", "--proxy", "socks5://127.0.0.1:1080"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
    }

    #[test]
    fn preserves_defaults() {
        let settings = tun_settings(&parse(&[]).unwrap()).unwrap();
        assert_eq!(settings.tun_ip, tproxy_config::TUN_IPV4);
        assert_eq!(settings.tun_gateway, tproxy_config::TUN_GATEWAY);
        assert_eq!(settings.tun_netmask, tproxy_config::TUN_NETMASK);
    }

    #[test]
    fn accepts_custom_subnet_and_optional_mask() {
        let mut flags = vec!["--tun-ip", "192.168.254.33", "--tun-gateway", "192.168.254.1"];
        let settings = tun_settings(&parse(&flags).unwrap()).unwrap();
        assert_eq!(settings.tun_ip.to_string(), "192.168.254.33");
        assert_eq!(settings.tun_gateway.to_string(), "192.168.254.1");
        assert_eq!(settings.tun_netmask, tproxy_config::TUN_NETMASK);
        flags.extend(["--tun-netmask", "255.255.255.192"]);
        assert_eq!(
            tun_settings(&parse(&flags).unwrap()).unwrap().tun_netmask.to_string(),
            "255.255.255.192"
        );
    }

    #[test]
    fn rejects_incomplete_or_ipv6_options() {
        for flag in ["--tun-ip", "--tun-gateway", "--tun-netmask"] {
            assert!(parse(&[flag, "192.0.2.1"]).is_err());
        }
        assert!(parse(&["--tun-ip", "::1", "--tun-gateway", "192.0.2.1"]).is_err());
    }

    #[test]
    fn accepts_point_to_point_slash31() {
        let args = parse(&[
            "--tun-ip",
            "192.0.2.0",
            "--tun-gateway",
            "192.0.2.1",
            "--tun-netmask",
            "255.255.255.254",
        ])
        .unwrap();
        let settings = tun_settings(&args).unwrap();
        assert_eq!(settings.tun_ip.to_string(), "192.0.2.0");
        assert_eq!(settings.tun_gateway.to_string(), "192.0.2.1");
        assert_eq!(settings.tun_netmask.to_string(), "255.255.255.254");
    }

    #[test]
    fn rejects_equal_endpoints_for_slash32() {
        let args = parse(&[
            "--tun-ip",
            "192.0.2.1",
            "--tun-gateway",
            "192.0.2.1",
            "--tun-netmask",
            "255.255.255.255",
        ])
        .unwrap();
        assert!(tun_settings(&args).is_err());
    }

    #[test]
    fn rejects_invalid_networks() {
        for (gateway, mask) in [
            ("192.0.2.33", "255.255.255.0"),
            ("192.0.3.1", "255.255.255.0"),
            ("192.0.2.0", "255.255.255.0"),
            ("192.0.2.255", "255.255.255.0"),
            ("192.0.2.1", "255.0.255.0"),
            ("192.0.2.1", "0.0.0.0"),
        ] {
            let args = parse(&["--tun-ip", "192.0.2.33", "--tun-gateway", gateway, "--tun-netmask", mask]).unwrap();
            assert!(tun_settings(&args).is_err(), "{gateway} {mask}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dhcp_requires_a_tap_device_and_addresses_to_lease() {
        assert!(parse(&["--dhcp"]).is_err());
        assert!(
            tun_settings(&Args {
                dhcp: true,
                ..Args::default()
            })
            .is_err()
        );
        assert!(tun_settings(&parse(&["--tap", "--dhcp"]).unwrap()).is_ok());
        for (mask, is_sufficient) in [("255.255.255.248", true), ("255.255.255.252", false)] {
            let subnet = ["--tun-ip", "192.0.2.2", "--tun-gateway", "192.0.2.1", "--tun-netmask", mask];
            let args = parse(&[&["--tap", "--dhcp"], &subnet[..]].concat()).unwrap();
            assert_eq!(tun_settings(&args).is_ok(), is_sufficient, "{mask}");
        }
    }
}
