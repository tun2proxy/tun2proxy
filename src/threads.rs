//! The threads for the queues of the device.
//!
//! Each queue has one with a runtime of its own, which also runs the sessions of this queue. Most of them have little to
//! do at a time: they pass on a small request or a few datagrams. A runtime with several threads wakes up another one for
//! that whenever two of them have something to do at the same time, and that costs more than the work itself.

use tokio::{runtime::Builder, sync::mpsc};
use tokio_util::sync::CancellationToken;

/// After so many tasks, a thread looks whether something has arrived from the network, even if there are more tasks. The
/// default of 61 is for short ones. But a task here can have some 100 KB to pass on, and the answer to a small request would
/// have to wait until 61 of them are done.
const EVENT_INTERVAL: u32 = 16;

/// Runs `serve` for each of `queues` in a thread of its own, and waits until all of them have ended. As soon as one has, or
/// nobody waits any more, `shutdown_token` tells the others. Returns the first error.
pub(crate) async fn run_each<Q, F, S>(queues: Vec<Q>, serve: F, shutdown_token: CancellationToken) -> crate::Result<()>
where
    Q: Send + 'static,
    F: Fn(Q) -> S + Clone + Send + 'static,
    S: Future<Output = crate::Result<()>>,
{
    let _guard = shutdown_token.clone().drop_guard();
    let (sender, mut results) = mpsc::unbounded_channel();
    let mut threads = Vec::new();
    let mut result = Ok(());
    for (index, queue) in queues.into_iter().enumerate() {
        let (serve, sender, token) = (serve.clone(), sender.clone(), shutdown_token.clone());
        let thread = std::thread::Builder::new().name(format!("tun-queue-{index}")).spawn(move || {
            // The other queues do not get the packets of this one, whether it ends with a result or a panic.
            let _guard = token.drop_guard();
            // If the receiver is gone, nobody waits any more.
            _ = sender.send(run(serve(queue)));
        });
        match thread {
            Ok(thread) => threads.push(thread),
            Err(err) => {
                shutdown_token.cancel();
                result = Err(err.into());
                break;
            }
        }
    }
    drop(sender);
    while let Some(next) = results.recv().await {
        result = result.and(next);
    }
    for thread in threads {
        // All that it still has to do is to end. So this takes no time.
        if let Err(panic) = thread.join() {
            std::panic::resume_unwind(panic);
        }
    }
    result
}

/// Runs a future in this thread. Afterwards, everything that it has started has ended as well.
fn run(future: impl Future<Output = crate::Result<()>>) -> crate::Result<()> {
    let runtime = Builder::new_current_thread().enable_all().event_interval(EVENT_INTERVAL).build()?;
    runtime.block_on(future)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    /// How the thread for a queue ends.
    #[derive(Clone, Copy)]
    enum End {
        /// When the others tell it to do so.
        Told,
        AtOnce,
        Error,
        Panic,
    }

    /// Counts for as long as it exists.
    struct Counted(Arc<AtomicUsize>);

    impl Counted {
        fn new(count: &Arc<AtomicUsize>) -> Self {
            count.fetch_add(1, Ordering::Relaxed);
            Self(count.clone())
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// The queues with some way to end, each together with a task that would never end. `count` tells how many tasks there are.
    async fn run_all(ends: &[End], count: &Arc<AtomicUsize>, token: &CancellationToken) -> crate::Result<()> {
        let (count, shutdown_token) = (count.clone(), token.clone());
        let serve = move |end| {
            let (count, shutdown_token) = (count.clone(), shutdown_token.clone());
            async move {
                let task = Counted::new(&count);
                tokio::spawn(async move {
                    let _task = task;
                    std::future::pending::<()>().await;
                });
                tokio::task::yield_now().await;
                match end {
                    End::Told => shutdown_token.cancelled().await,
                    End::AtOnce => {}
                    End::Error => return Err("no device".into()),
                    End::Panic => panic!("a mistake"),
                }
                Ok(())
            }
        };
        run_each(ends.to_vec(), serve, token.clone()).await
    }

    /// Whichever ends first, and for what reason, the others and all of their tasks end as well.
    #[tokio::test]
    async fn no_thread_stays_without_the_others() {
        let count = Arc::<AtomicUsize>::default();
        for ends in [vec![End::AtOnce], vec![End::Told, End::AtOnce, End::Told], vec![]] {
            let token = CancellationToken::new();
            run_all(&ends, &count, &token).await.unwrap();
            assert!(token.is_cancelled());
            assert_eq!(count.load(Ordering::Relaxed), 0);
        }
        let result = run_all(&[End::Told, End::Error, End::Told], &count, &CancellationToken::new()).await;
        assert_eq!(result.unwrap_err().to_string(), "no device");
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    /// The caller gets to know it as if there were no threads.
    #[tokio::test]
    async fn a_panic_does_not_get_lost() {
        let count = Arc::<AtomicUsize>::default();
        let task = {
            let count = count.clone();
            async move { run_all(&[End::Told, End::Panic], &count, &CancellationToken::new()).await }
        };
        let panic = tokio::spawn(task).await.unwrap_err().into_panic();
        assert_eq!(panic.downcast_ref(), Some(&"a mistake"));
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    /// Whoever does not wait for the end any more does not leave threads behind.
    #[tokio::test]
    async fn threads_end_if_nobody_waits_for_them() {
        let count = Arc::<AtomicUsize>::default();
        let token = CancellationToken::new();
        let mut all = Box::pin(run_all(&[End::Told, End::Told], &count, &token));
        let wait_for = async |expected| {
            while count.load(Ordering::Relaxed) != expected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            result = &mut all => panic!("this should not end: {result:?}"),
            () = wait_for(2) => {}
        }
        drop(all);
        assert!(token.is_cancelled());
        wait_for(0).await;
    }
}
