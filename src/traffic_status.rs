use std::{
    os::raw::c_void,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify},
    time::Instant,
};

/// # Safety
///
/// set traffic status callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tun2proxy_set_traffic_status_callback(
    send_interval_secs: u32,
    callback: Option<unsafe extern "C" fn(*const TrafficStatus, *mut c_void)>,
    ctx: *mut c_void,
) {
    TRAFFIC.set_callback(send_interval_secs, TrafficStatusCallback(callback, ctx));
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct TrafficStatus {
    pub tx: u64,
    pub rx: u64,
}

struct TrafficStatusCallback(Option<unsafe extern "C" fn(*const TrafficStatus, *mut c_void)>, *mut c_void);

impl TrafficStatusCallback {
    unsafe fn call(&self, info: &TrafficStatus) {
        if let Some(cb) = self.0 {
            unsafe { cb(info, self.1) };
        }
    }
}

unsafe impl Send for TrafficStatusCallback {}

static TRAFFIC: Traffic = Traffic::new();

/// Counts what has been passed on, and reports it.
///
/// Every transfer counts, but only one task looks at the clock and calls the callback. And it only wakes up if there is
/// something to report.
struct Traffic {
    /// Nobody wants to know anything before the first callback is set.
    is_counting: AtomicBool,
    tx: AtomicU64,
    rx: AtomicU64,
    /// Whether something has been counted since the last report. All access to this and the counters is in one order
    /// for all threads, so whoever finds it set can rely on the report that follows.
    has_news: AtomicBool,
    /// Wakes the task that reports, when this has been set or the interval has changed.
    news: Notify,
    interval_secs: AtomicU64,
    /// Locked while the callback runs. So it never runs twice at the same time, and once another one is set, nobody uses
    /// the context of this one any more.
    callback: Mutex<Option<TrafficStatusCallback>>,
    /// Locked by the task that reports. If there are several tunnels, the others wait to take its place.
    reporter: AsyncMutex<()>,
}

impl Traffic {
    const fn new() -> Self {
        Self {
            is_counting: AtomicBool::new(false),
            tx: AtomicU64::new(0),
            rx: AtomicU64::new(0),
            has_news: AtomicBool::new(false),
            news: Notify::const_new(),
            interval_secs: AtomicU64::new(1),
            callback: Mutex::new(None),
            reporter: AsyncMutex::const_new(()),
        }
    }

    fn set_callback(&self, interval_secs: u32, callback: TrafficStatusCallback) {
        *self.callback.lock().unwrap_or_else(PoisonError::into_inner) = Some(callback);
        if interval_secs > 0 {
            self.interval_secs.store(interval_secs.into(), SeqCst);
            self.news.notify_one();
        }
        self.is_counting.store(true, SeqCst);
    }

    fn add(&self, tx: usize, rx: usize) {
        if !self.is_counting.load(SeqCst) {
            return;
        }
        for (counter, count) in [(&self.tx, tx), (&self.rx, rx)] {
            if count > 0 {
                counter.fetch_add(count as u64, SeqCst);
            }
        }
        // To look first is much cheaper than to write each time.
        if !self.has_news.load(SeqCst) && !self.has_news.swap(true, SeqCst) {
            self.news.notify_one();
        }
    }

    /// Calls the callback with the totals when they have changed, but not before the interval has passed since the last
    /// time.
    async fn report(&self) {
        let _only_one = self.reporter.lock().await;
        let mut last_report = Instant::now();
        loop {
            // Whoever did this before may have been stopped between the news and the report.
            if !self.has_news.load(SeqCst) {
                self.news.notified().await;
                continue;
            }
            let next_report = last_report + Duration::from_secs(self.interval_secs.load(SeqCst));
            if tokio::time::timeout_at(next_report, self.news.notified()).await.is_ok() {
                continue; // The interval may be another one now.
            }
            // First this and then the totals, or what is counted in between would never be reported.
            self.has_news.store(false, SeqCst);
            let status = TrafficStatus {
                tx: self.tx.load(SeqCst),
                rx: self.rx.load(SeqCst),
            };
            if let Some(callback) = &*self.callback.lock().unwrap_or_else(PoisonError::into_inner) {
                // SAFETY: whoever has set the callback vouches for it.
                unsafe { callback.call(&status) };
            }
            last_report = Instant::now();
        }
    }
}

/// Counts what has been passed on to the proxy (`tx`) and to the clients (`rx`).
pub(crate) fn traffic_status_update(delta_tx: usize, delta_rx: usize) {
    TRAFFIC.add(delta_tx, delta_rx);
}

/// Reports what is counted, as long as this runs.
pub(crate) async fn report_traffic() {
    TRAFFIC.report().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When a report came, and what it said.
    type Reports = Mutex<Vec<(u64, u64, u64)>>;

    unsafe extern "C" fn record(status: *const TrafficStatus, ctx: *mut c_void) {
        let (status, reports) = unsafe { (&*status, &*ctx.cast::<(Instant, Reports)>()) };
        reports
            .1
            .lock()
            .unwrap()
            .push((reports.0.elapsed().as_secs(), status.tx, status.rx));
    }

    fn callback(reports: &(Instant, Reports)) -> TrafficStatusCallback {
        TrafficStatusCallback(Some(record), std::ptr::from_ref(reports).cast_mut().cast())
    }

    /// The totals are reported soon after they have changed, but not more often than wanted, and not without a change.
    #[tokio::test(start_paused = true)]
    async fn changes_are_reported_at_intervals() {
        let (traffic, reports) = (Traffic::new(), (Instant::now(), Reports::default()));
        let script = async {
            let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
            traffic.add(1, 1);
            traffic.set_callback(2, callback(&reports));
            traffic.add(10, 0);
            traffic.add(0, 20);
            wait(2500).await;
            for _ in 0..10 {
                traffic.add(1, 2);
            }
            wait(60_000).await;
            traffic.add(100, 100);
            wait(1000).await;
            // The interval stays as it is.
            traffic.set_callback(0, callback(&reports));
            traffic.add(100, 100);
            wait(500).await;
            traffic.set_callback(0, TrafficStatusCallback(None, std::ptr::null_mut()));
            wait(5000).await;
        };
        tokio::select! {
            () = traffic.report() => unreachable!(),
            () = script => {}
        }
        // What came before the first callback does not count.
        assert_eq!(*reports.1.lock().unwrap(), [(2, 10, 20), (4, 20, 40), (62, 120, 140)]);
    }

    /// Whoever wants to know more often does not have to wait for the end of the old interval.
    #[tokio::test(start_paused = true)]
    async fn another_interval_counts_at_once() {
        let (traffic, reports) = (Traffic::new(), (Instant::now(), Reports::default()));
        let script = async {
            for (interval_secs, seconds) in [(60, 90), (2, 5), (60, 90)] {
                traffic.set_callback(interval_secs, callback(&reports));
                for _ in 0..seconds {
                    traffic.add(1, 0);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        tokio::select! {
            biased;
            () = traffic.report() => unreachable!(),
            () = script => {}
        }
        let times: Vec<_> = reports.1.lock().unwrap().iter().map(|report| report.0).collect();
        assert_eq!(times, [60, 90, 92, 94, 154]);
    }

    /// An app can stop the tunnel and start it again, or have several at the same time. There is always one task that
    /// reports, whatever the last one was doing when it was stopped.
    #[tokio::test(start_paused = true)]
    async fn the_reports_go_on_with_the_next_tunnel() {
        let (traffic, reports) = (Traffic::new(), (Instant::now(), Reports::default()));
        traffic.set_callback(2, callback(&reports));
        let use_tunnel = async |seconds: u64| {
            for _ in 0..seconds {
                traffic.add(1, 0);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        // The first one is stopped before the end of its interval, the second one after its first report.
        for seconds in [1, 3] {
            tokio::select! {
                biased;
                () = traffic.report() => unreachable!(),
                () = use_tunnel(seconds) => {}
            }
        }
        // Now there are two of them, and then only the one that has waited.
        {
            let mut other = std::pin::pin!(traffic.report());
            tokio::select! {
                biased;
                () = traffic.report() => unreachable!(),
                () = &mut other => unreachable!(),
                () = use_tunnel(5) => {}
            }
            tokio::select! {
                biased;
                () = &mut other => unreachable!(),
                () = use_tunnel(5) => {}
            }
        }
        let times: Vec<_> = reports.1.lock().unwrap().iter().map(|report| report.0).collect();
        assert_eq!(times, [3, 6, 8, 11, 13]);
    }

    /// However many threads count while a report is made, none of it is forgotten.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_last_change_is_reported() {
        const COUNT: usize = 20_000;
        static TRAFFIC: Traffic = Traffic::new();
        let reports = (Instant::now(), Reports::default());
        TRAFFIC.set_callback(1, callback(&reports));
        TRAFFIC.interval_secs.store(0, SeqCst);
        let reporter = tokio::spawn(TRAFFIC.report());
        let threads = [(); 3].map(|()| std::thread::spawn(|| (0..COUNT).for_each(|_| TRAFFIC.add(1, 2))));
        for thread in threads {
            tokio::task::spawn_blocking(|| thread.join().unwrap()).await.unwrap();
        }
        while reports.1.lock().unwrap().last().is_none_or(|report| report.1 < 3 * COUNT as u64) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        reporter.abort();
        _ = reporter.await;
        assert_eq!(TRAFFIC.rx.load(SeqCst), 6 * COUNT as u64);
    }
}
