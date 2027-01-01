use tun2proxy::{Args, BoxError};

/// The allocator of musl returns even small pieces of memory to the kernel, only to need them again for the next packets. That
/// can take almost half of the CPU time. This one keeps them.
#[cfg(all(feature = "mimalloc", target_env = "musl", target_pointer_width = "64"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> Result<(), BoxError> {
    let args = Args::parse_args();

    // With `--unshare`, there is another process with the same options later, in the new namespace. It has the environment of this one, and
    // is in the background with it. There, a file `.env` can be from anybody.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    let is_first = args.socket_transfer_fd.is_none();
    #[cfg(not(all(target_os = "linux", feature = "unshare")))]
    let is_first = true;

    if is_first {
        dotenvy::dotenv().ok();
    }

    #[cfg(all(unix, feature = "daemonize"))]
    if args.daemonize && is_first {
        let stdout = std::fs::File::create("/tmp/tun2proxy.out")?;
        let stderr = std::fs::File::create("/tmp/tun2proxy.err")?;
        let daemonize = daemonize::Daemonize::new()
            .working_directory("/tmp")
            // Everybody has to be able to read the /etc/resolv.conf of `--setup`.
            .umask(0o022)
            .stdout(stdout)
            .stderr(stderr)
            .privileged_action(|| "Executed before drop privileges");
        let _ = daemonize.start()?;
    }

    #[cfg(all(windows, feature = "daemonize"))]
    if args.daemonize {
        tun2proxy::win_svc::start_service()?;
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let (timer_cancel_tx, timer_cancel_rx) = std::sync::mpsc::channel();
    let (res, timer_handle) = rt.block_on(async move {
        let res = main_async(args).await;
        // Start a timer to force exit after FORCE_EXIT_TIMEOUT seconds. Use a std thread
        // so the timer is not cancelled when the tokio runtime is being shut down.
        let _h = std::thread::spawn(move || {
            log::info!("Starting {:?} exit timer", tun2proxy::FORCE_EXIT_TIMEOUT);
            if timer_cancel_rx.recv_timeout(tun2proxy::FORCE_EXIT_TIMEOUT).is_err() {
                // Delay some seconds then try to exit current process if not exited yet, normally this case should not happen
                log::info!("Forcing exit now.");
                std::process::exit(-1);
            }
            log::info!("Exit timer cancelled. Exiting normally without forcing exit.");
        });

        log::info!("Runtime.block_on exiting...");
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;

        (res, _h)
    });
    drop(rt);
    let _ = timer_cancel_tx.send(());
    let _ = timer_handle.join();
    log::info!("Main function exiting normally.");
    res
}

fn setup_logging(args: &Args) {
    let avoid_trace = match args.verbosity {
        log::LevelFilter::Trace => log::LevelFilter::Debug,
        _ => args.verbosity,
    };
    let default = format!(
        "{:?},hickory_proto=warn,ipstack={:?},netlink_proto={:?},netlink_sys={:?}",
        args.verbosity, avoid_trace, avoid_trace, avoid_trace
    );
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default)).init();
}

async fn main_async(args: Args) -> Result<(), BoxError> {
    setup_logging(&args);

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    let main_loop_handle = tokio::spawn({
        let args = args.clone();
        let shutdown_token = shutdown_token.clone();
        async move {
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            if args.unshare && args.socket_transfer_fd.is_none() {
                let status = namespace_proxy_main(args, shutdown_token).await.inspect_err(|err| {
                    log::error!("namespace proxy error: {err}");
                })?;
                if !status.success() {
                    // It has already said why.
                    return Err(std::io::Error::other(format!(
                        "the process in the new namespace ended with {status}"
                    )));
                }
                return Ok(0);
            }

            unsafe extern "C" fn traffic_cb(status: *const tun2proxy::TrafficStatus, _: *mut std::ffi::c_void) {
                let status = unsafe { &*status };
                log::debug!("Traffic: ▲ {} : ▼ {}", status.tx, status.rx);
            }
            unsafe { tun2proxy::tun2proxy_set_traffic_status_callback(1, Some(traffic_cb), std::ptr::null_mut()) };

            let mtu = args.mtu;
            let ret = tun2proxy::general_run_async(args, mtu, cfg!(target_os = "macos"), shutdown_token).await;
            if let Err(err) = &ret {
                log::error!("main loop error: {err}");
            }
            ret
        }
    });

    let ctrlc_fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ctrlc_fired_clone = ctrlc_fired.clone();
    let ctrlc_handel = ctrlc2::AsyncCtrlC::new(move || {
        log::info!("Ctrl-C received, exiting...");
        ctrlc_fired_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        shutdown_token.cancel();
        true
    })?;

    let _tasks = main_loop_handle.await??;

    if ctrlc_fired.load(std::sync::atomic::Ordering::SeqCst) {
        log::info!("Ctrl-C fired, waiting the handler to finish...");
        match tokio::time::timeout(std::time::Duration::from_secs(1), ctrlc_handel).await {
            Ok(Ok(())) => log::info!("Ctrl-C handler finished"),
            Ok(Err(e)) => log::warn!("Ctrl-C handler error: {e}"),
            Err(_) => log::warn!("Ctrl-C handler timeout, continuing..."),
        }
    }

    Ok(())
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
async fn namespace_proxy_main(
    args: Args,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> Result<std::process::ExitStatus, tun2proxy::Error> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::{signal::Signal, stat::Mode};
    use std::os::fd::AsRawFd;
    use tun2proxy::unshare;

    // The new namespace has no network yet, so the name of the proxy has to be looked up here.
    let proxy_addr = match &args.proxy.addr {
        Some(addr) => addr.resolve_using_tokio().await?.next(),
        None => None,
    };

    let (socket, remote_fd) = tun2proxy::socket_transfer::create_transfer_socket_pair().await?;

    let fd = open("/proc/self/exe", OFlag::O_PATH, Mode::empty())?;

    let mut command = tokio::process::Command::new("unshare");
    command
        .args("--user --map-current-user --net --mount --keep-caps".split(' '))
        .arg(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .arg("--socket-transfer-fd")
        .arg(remote_fd.as_raw_fd().to_string())
        .args(proxy_addr.map(|addr| format!("--proxy-addr={addr}")))
        .args(std::env::args().skip(1))
        .kill_on_drop(true);

    let mut child = match unshare::end_with_this_process(&mut command, Signal::SIGTERM).spawn() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            log::error!("`unshare(1)` executable wasn't located in PATH.");
            log::error!("Consider installing linux utils package: `apt install util-linux`");
            log::error!("Or similar for your distribution.");
            return Err(err.into());
        }
        child => child?,
    };

    let unshare_pid = child.id().unwrap_or(0);
    log::info!("The tun proxy is running in unprivileged mode. See `namespaces(7)`.");
    log::info!("");
    log::info!("If you need to run a process that relies on root-like capabilities (e.g. `openvpn`)");
    log::info!("Use `tun2proxy-bin --unshare --setup [...] -- openvpn --config [...]`");
    log::info!("");
    log::info!("To run a new process in the created namespace (e.g. a flatpak app)");
    log::info!("Use `nsenter --preserve-credentials --user --net --mount  --target {unshare_pid} /bin/sh`");
    log::info!("");
    if let Some(pidfile) = args.unshare_pidfile.as_ref() {
        log::info!("Writing unshare pid to {pidfile}");
        std::fs::write(pidfile, unshare_pid.to_string()).ok();
    }
    tokio::spawn(async move {
        // As long as the other process exists, it may need more sockets.
        if let Err(err) = tun2proxy::socket_transfer::process_socket_requests(&socket, Default::default()).await {
            log::error!("namespace proxy socket request handler error: {err}");
        }
    });

    Ok(tokio::select! {
        status = child.wait() => status?,
        () = shutdown_token.cancelled() => unshare::end(&mut child).await?,
    })
}
