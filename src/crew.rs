//! The threads that run the stack and the sessions of a queue.
//!
//! One thread is the cheapest way to do that. Most sessions have little to do at a time: they pass on a small request or a
//! few datagrams. A runtime with several threads wakes up another one for that whenever two sessions have something to do at
//! the same time, and that costs more than the work itself.
//!
//! But all of them together can have too much to do for one thread. So there are others, which rest until those that do not are
//! busy all the time. Sessions do not belong to a thread, so whoever has nothing to do takes over some of what the others have
//! not got around to.
//!
//! A thread rests in a task that keeps it waiting. For the runtime, the thread is busy with that. So it does not wake it up,
//! and the other threads take what is left in its queue, unless they always have something else to do. Tasks that have used
//! up the time which the runtime gives them wait elsewhere, where nobody else can take them. [`Sessions`] prevents that, and any
//! other task gets its next turn before the thread rests. While the others are busy, no rest is long, and then the thread does what
//! was left for it.

use std::{
    future::poll_fn,
    io,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{
            AtomicU32, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::Notify,
    task::{JoinSet, coop},
};

/// After so many tasks, a thread looks whether something has arrived from the network, even if there are more tasks. The
/// default of 61 is for short ones. But a task here can have some 100 KB to pass on, and the answer to a small request would
/// have to wait until 61 of them are done.
const EVENT_INTERVAL: u32 = 16;

/// How often to look how busy the threads are, and how often while there is only one that has enough time for everything.
const INTERVAL: Duration = Duration::from_millis(10);
const CALM_INTERVAL: Duration = Duration::from_millis(40);

/// Threads that are busy for more than this part of the time need another one. With only a little less, they can still take on a lot
/// more: the more arrives, the more they find each time they look, and the less time they need for each packet.
const FULL: f64 = 0.98;

/// For fewer sessions than this, one thread is enough. Another one could only take over a part of the work for a single session,
/// and for that, each byte would have to go from one CPU to another.
const MIN_ACTIVE: usize = 2;

/// After how many intervals to try whether one thread less is enough: the lower one of these numbers at first, and twice as many each
/// time that it was not, up to the higher one.
const MIN_PATIENCE: u32 = 8;
const MAX_PATIENCE: u32 = 1024;

/// How long a thread rests before it looks whether something was left for it: the shorter one of these times as long as others
/// have something to do, and otherwise twice as long each time, up to the longer one.
const MIN_REST: Duration = Duration::from_millis(100);
const MAX_REST: Duration = Duration::from_secs(60);

/// The threads for one queue.
#[derive(Debug)]
pub(crate) struct Crew {
    size: usize,
    state: Mutex<State>,
    /// For the threads that rest: more of them are wanted, or everything has ended.
    more_wanted: Condvar,
    /// For the tasks that let threads rest: one has nothing to do, and fewer are wanted.
    fewer_wanted: Notify,
    /// For the thread that decides about that: several sessions have something to do, or everything has ended.
    news: Condvar,
    /// How many sessions have had something to do in this interval.
    active: AtomicUsize,
    /// The number of the interval.
    interval: AtomicU32,
}

#[derive(Debug)]
struct State {
    /// How many threads should run, and how many do. The others rest.
    wanted: usize,
    running: usize,
    has_ended: bool,
    /// How many threads have something to do right now.
    busy: usize,
    /// How long that was until `since`, for all of them together.
    busy_time: Duration,
    since: Instant,
    /// The last one that has had nothing to do and has gone on.
    last_idle: Option<ThreadId>,
    /// How long the next one rests that begins to do so.
    rest: Duration,
}

impl State {
    fn has_too_many(&self) -> bool {
        self.running > self.wanted && !self.has_ended
    }

    fn has_too_few(&self) -> bool {
        self.running < self.wanted || self.has_ended
    }

    fn busy_time(&mut self) -> Duration {
        let now = Instant::now();
        self.busy_time += (now - self.since) * self.busy as u32;
        self.since = now;
        self.busy_time
    }

    fn begin_pause(&mut self) {
        self.busy_time();
        self.busy -= 1;
    }

    fn end_pause(&mut self) {
        self.busy_time();
        self.busy += 1;
    }
}

/// How many threads a queue needs so that all of these queues together can use all CPUs.
pub(crate) fn size_for(queues: usize) -> usize {
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    cpus.div_ceil(queues.max(1))
}

/// Decides how many threads should run: one more if those that do have no time left.
///
/// For the same work, several threads need more CPU time than one, because each has less to do, and so they sleep and wake up more
/// often. Even if two of them are busy most of the time, one may be enough. The only way to find out is to try it.
#[derive(Debug)]
struct Choice {
    number: usize,
    /// How many of these threads were busy lately. The later an interval was, the more it counts.
    busy: f64,
    /// How many intervals ago that change was.
    age: u32,
    /// After how many to try whether one less is enough.
    patience: u32,
}

impl Choice {
    fn new() -> Self {
        Self {
            number: 1,
            busy: 0.0,
            age: 0,
            patience: MIN_PATIENCE,
        }
    }

    /// After an interval in which so many threads were busy on average. More than `max` cannot have anything to do.
    fn update(&mut self, busy: f64, max: usize) -> usize {
        self.busy = if self.is_calm() {
            busy
        } else {
            self.busy + (busy - self.busy) / 4.0
        };
        self.age = self.age.saturating_add(1);
        let number = self.number as f64;
        let next = if self.busy > number * FULL && self.number < max {
            // If this number was not enough for long, it has not been worth trying.
            let was_enough = self.age > self.patience;
            self.patience = if was_enough {
                MIN_PATIENCE
            } else {
                (2 * self.patience).min(MAX_PATIENCE)
            };
            self.number + 1
        } else if self.busy < (number - 1.0) * 0.8 || self.busy < number - 0.3 && self.age >= self.patience {
            self.number - 1
        } else {
            self.number
        };
        let next = next.min(max).max(1);
        if next != self.number {
            self.number = next;
            // Nobody knows yet whether that is enough. If it is not, a few intervals will show it.
            self.busy = next as f64 * 0.9;
            self.age = 0;
        }
        next
    }

    /// Whether one thread is enough and has time left. Then a look now and then will do, after an interval that is long enough to count
    /// on its own.
    fn is_calm(&self) -> bool {
        self.busy < 0.5
    }

    /// Until the next update.
    fn interval(&self) -> Duration {
        if self.is_calm() { CALM_INTERVAL } else { INTERVAL }
    }
}

/// How long the next thread rests, after one has done so for as long as it could. If all others have nothing to do now, nothing was
/// left for that one either, and there is no hurry the next time.
fn next_rest(rest: Duration, is_quiet: bool) -> Duration {
    if is_quiet { (rest * 2).min(MAX_REST) } else { MIN_REST }
}

impl Crew {
    pub(crate) fn new(size: usize) -> Self {
        let state = State {
            wanted: 1,
            running: size,
            has_ended: false,
            busy: size,
            busy_time: Duration::ZERO,
            since: Instant::now(),
            last_idle: None,
            rest: MIN_REST,
        };
        Self {
            size,
            state: Mutex::new(state),
            more_wanted: Condvar::new(),
            fewer_wanted: Notify::new(),
            news: Condvar::new(),
            active: AtomicUsize::new(0),
            interval: AtomicU32::new(1),
        }
    }

    /// How many threads there are, together with those that rest.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// Runs `work` in these threads, which get this name, and waits until it has ended. By then, everything that it has started has
    /// ended as well.
    pub(crate) fn run<F>(self: &Arc<Self>, name: &str, work: F) -> io::Result<F::Output>
    where
        F: Future<Output: Send> + Send + 'static,
    {
        let runtime = if self.size > 1 { self.runtime(name) } else { None };
        let Some(runtime) = runtime else {
            let runtime = Builder::new_current_thread().enable_all().event_interval(EVENT_INTERVAL).build()?;
            return Ok(runtime.block_on(work));
        };
        // A runtime ends when all of its threads have. So whatever happens, none may rest any more by then.
        let _end = End(self.clone());
        for _ in 1..self.size {
            runtime.spawn(self.clone().let_threads_rest());
        }
        let end = End(self.clone());
        let work = runtime.spawn(coop::unconstrained(async move {
            let _end = end;
            work.await
        }));
        self.supervise();
        match runtime.block_on(work) {
            Ok(output) => Ok(output),
            Err(err) => std::panic::resume_unwind(err.into_panic()),
        }
    }

    /// Returns `None` if the system does not allow so many threads.
    fn runtime(self: &Arc<Self>, name: &str) -> Option<Runtime> {
        let (before, after) = (self.clone(), self.clone());
        Builder::new_multi_thread()
            .worker_threads(self.size)
            .thread_name(name)
            .enable_all()
            .event_interval(EVENT_INTERVAL)
            .on_thread_park(move || before.begin_pause())
            .on_thread_unpark(move || after.end_pause())
            .build()
            .inspect_err(|err| log::warn!("Only one thread instead of {} for {name}: {err}", self.size))
            .ok()
    }

    /// Adapts how many of the threads run, until their work has ended.
    fn supervise(&self) {
        while self.wait_for_load() {
            let (mut choice, mut last_active) = (Choice::new(), MIN_ACTIVE);
            loop {
                let (start, busy_time) = (Instant::now(), self.busy_time());
                self.active.store(0, Relaxed);
                // Whoever sees the new number counts after this, and not before.
                self.interval.fetch_add(1, Release);
                thread::sleep(choice.interval());
                let busy = (self.busy_time() - busy_time).as_secs_f64() / start.elapsed().as_secs_f64();
                // A session may have had to wait for something, so the last interval counts as well.
                let active = self.active.load(Relaxed);
                let max = active.max(last_active).min(self.size);
                if !self.change_number(choice.update(busy, max)) {
                    return;
                }
                if max < MIN_ACTIVE {
                    break;
                }
                last_active = active;
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn busy_time(&self) -> Duration {
        self.lock().busy_time()
    }

    /// The runtime calls this in a thread that has nothing to do.
    fn begin_pause(&self) {
        let mut state = self.lock();
        state.begin_pause();
        if state.has_too_many() {
            self.fewer_wanted.notify_one();
        }
    }

    /// And this before the thread looks for something to do again.
    fn end_pause(&self) {
        let mut state = self.lock();
        state.end_pause();
        state.last_idle = Some(thread::current().id());
    }

    /// Lets a thread rest whenever one has nothing to do and fewer are wanted.
    async fn let_threads_rest(self: Arc<Self>) {
        loop {
            self.fewer_wanted.notified().await;
            // Another thread may have been faster to take this task, but if it is busy, its sessions would have to wait. Then the next
            // pause of any thread is another chance.
            let this_thread = thread::current().id();
            if self.lock().last_idle != Some(this_thread) {
                continue;
            }
            // A task that has used up its time waits where only this thread looks for it, so it gets its next turn first.
            tokio::task::yield_now().await;
            if thread::current().id() != this_thread {
                continue;
            }
            // Other threads can take everything from the queue of this one, except for the task that was woken last. The first of
            // these two takes the place of that task, and the second one the place of the first. So what stays here has nothing to
            // do. And another thread wakes up now if none was awake. When it finds nothing else to do, it is the one that waits for
            // the network, which may have been this one until now.
            for _ in 0..2 {
                tokio::spawn(async {});
            }
            self.rest();
        }
    }

    /// If there are too many threads, lets this one wait until it is wanted again, or until it is time to look whether something
    /// was left for it. Then it goes on like the others until one of them has nothing to do.
    fn rest(&self) {
        let mut state = self.lock();
        if !state.has_too_many() {
            return;
        }
        state.running -= 1;
        state.begin_pause();
        let rest = state.rest;
        let (mut state, result) = self
            .more_wanted
            .wait_timeout_while(state, rest, |state| !state.has_too_few())
            .unwrap_or_else(PoisonError::into_inner);
        if result.timed_out() {
            state.rest = next_rest(rest, state.busy == 0);
        }
        state.end_pause();
        state.running += 1;
    }

    /// Changes how many threads should run. Returns false if everything has ended.
    fn change_number(&self, wanted: usize) -> bool {
        let mut state = self.lock();
        if wanted != state.wanted {
            state.wanted = wanted;
            state.rest = MIN_REST;
            self.more_wanted.notify_all();
        }
        !state.has_ended
    }

    /// Waits until several sessions have something to do. Returns false if everything has ended.
    fn wait_for_load(&self) -> bool {
        let state = self
            .news
            .wait_while(self.lock(), |state| !state.has_ended && self.active.load(Relaxed) < MIN_ACTIVE)
            .unwrap_or_else(PoisonError::into_inner);
        !state.has_ended
    }

    /// Runs a session so that the crew knows when it has something to do, and any thread can go on with it at any time. When it has
    /// used up the time that the runtime gives it in a turn, it does not only wait where just its thread looks for it, but also in the
    /// queue, from which others can take it.
    fn run_session<F: Future>(self: Arc<Self>, session: F) -> impl Future<Output = F::Output> {
        let mut session = Box::pin(session);
        let mut last_interval = 0;
        poll_fn(move |cx| {
            let interval = self.interval.load(Acquire);
            if interval != last_interval {
                last_interval = interval;
                self.count_active();
            }
            let result = session.as_mut().poll(cx);
            if !coop::has_budget_remaining() {
                cx.waker().wake_by_ref();
            }
            result
        })
    }

    /// One more session has something to do in this interval.
    fn count_active(&self) {
        if self.active.fetch_add(1, Relaxed) + 1 == MIN_ACTIVE {
            // With the lock, nobody can have looked at the number before this and only start to wait after it.
            let _state = self.lock();
            self.news.notify_one();
        }
    }
}

/// From the time when this is dropped on, no thread rests any more, and nobody decides about them.
struct End(Arc<Crew>);

impl Drop for End {
    fn drop(&mut self) {
        self.0.lock().has_ended = true;
        self.0.more_wanted.notify_all();
        self.0.news.notify_one();
    }
}

/// The sessions of a stack. Each of them is a task.
#[derive(Debug)]
pub(crate) struct Sessions {
    pub(crate) tasks: JoinSet<()>,
    /// Without other threads, nobody needs to know what the sessions do.
    crew: Option<Arc<Crew>>,
}

impl Sessions {
    pub(crate) fn new(crew: Option<Arc<Crew>>) -> Self {
        Self {
            tasks: JoinSet::new(),
            crew: crew.filter(|crew| crew.size > 1),
        }
    }

    pub(crate) fn spawn(&mut self, session: impl Future<Output = ()> + Send + 'static) {
        match &self.crew {
            Some(crew) => self.tasks.spawn(crew.clone().run_session(session)),
            None => self.tasks.spawn(session),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicBool, Ordering::SeqCst},
        task::{Context, Poll, Wake, Waker},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{sleep, timeout},
    };

    /// Longer than anything here takes, even on a slow computer that has more to do.
    const LONG: Duration = Duration::from_secs(60);

    async fn wait_until(what: &str, mut is_true: impl FnMut() -> bool) {
        let start = Instant::now();
        while !is_true() {
            assert!(start.elapsed() < LONG, "{what}");
            sleep(Duration::from_millis(1)).await;
        }
    }

    /// Lets all other tasks run that this thread has in its queue. In contrast to `tokio::task::yield_now`, another thread can
    /// take over the task.
    async fn give_way() {
        let mut has_given_way = false;
        poll_fn(|cx| {
            if has_given_way {
                return Poll::Ready(());
            }
            has_given_way = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
    }

    /// Keeps the thread busy.
    fn spin(duration: Duration) {
        let start = Instant::now();
        while start.elapsed() < duration {
            std::hint::spin_loop();
        }
    }

    /// Runs `work`, which gets to know the threads, in so many of them.
    fn run<F: Future<Output: Send> + Send + 'static>(size: usize, work: impl FnOnce(Arc<Crew>) -> F) -> F::Output {
        let crew = Arc::new(Crew::new(size));
        crew.run("test", work(crew.clone())).unwrap()
    }

    /// The same, but all of them are wanted from the start. Otherwise, one of them could just be about to rest, and the task for that
    /// could wait where nobody but a thread looks for it that the test keeps busy.
    fn run_with_all<F: Future<Output: Send> + Send + 'static>(size: usize, work: impl FnOnce(Arc<Crew>) -> F) -> F::Output {
        run(size, |crew| {
            crew.change_number(size);
            work(crew)
        })
    }

    impl Crew {
        /// Waits until so many threads run, after saying how many are wanted.
        async fn change_to(&self, wanted: usize) {
            self.change_number(wanted);
            wait_until("the number of threads does not change", || self.lock().running == wanted).await;
        }
    }

    impl Choice {
        /// How many threads run after each interval. `load` is how many the work would keep busy if several of them did not need more
        /// time for it than one. But each further one makes it take half as long again.
        fn numbers(&mut self, intervals: usize, load: f64, max: usize) -> Vec<usize> {
            let update = |_| {
                let number = self.number as f64;
                self.update((load * (number + 1.0) / 2.0).min(number), max)
            };
            (0..intervals).map(update).collect()
        }

        /// How many of them run in the end, if so many were busy.
        fn after(&mut self, busy: &[f64]) -> usize {
            busy.iter().map(|&busy| self.update(busy, 4)).last().unwrap()
        }
    }

    /// Threads only run if one less is not enough, no matter how many are busy. To find that out does not take much of the time.
    #[test]
    fn the_number_follows_the_load() {
        let mut choice = Choice::new();
        for (load, max, expected) in [
            (0.0, 4, 1),
            (0.95, 4, 1),
            (1.1, 4, 2),
            (1.4, 4, 3),
            (4.0, 4, 4),
            (1.7, 8, 7),
            (4.0, 2, 2),
            (4.0, 1, 1),
            (4.0, 0, 1),
            (1.1, 4, 2),
        ] {
            let numbers = choice.numbers(2000, load, max);
            let right = numbers.iter().filter(|&&number| number == expected).count();
            assert!(right >= 1900, "for {load} of {max}, only {right} times {expected}");
        }
    }

    /// Only if the threads are busy for longer, there is one more. As soon as one less could do all of it, there is.
    #[test]
    fn the_number_does_not_follow_every_change() {
        let mut choice = Choice::new();
        assert_eq!(choice.after(&[0.9, 1.0, 1.0, 1.0, 0.9, 1.0, 1.0, 1.0, 0.8, 1.0, 1.0, 1.0]), 1);
        assert_eq!(choice.after(&[1.0; 4]), 2);
        assert_eq!(choice.after(&[1.9, 2.0, 2.0, 2.0, 1.8, 2.0, 2.0, 1.9]), 2);
        assert_eq!(choice.after(&[2.0; 6]), 3);
        let mut choice = Choice::new();
        assert_eq!([choice.after(&[1.0]), choice.after(&[0.6; 6]), choice.after(&[0.6])], [2, 2, 1]);
    }

    /// Whether one thread less is enough is tried again and again, but less and less often if it was not. If the threads hardly have
    /// any time left, there is no need to try.
    #[test]
    fn one_thread_less_gets_another_chance() {
        let mut choice = Choice::new();
        let time_until_one = |choice: &mut Choice| choice.numbers(5000, 0.85, 4).iter().position(|&number| number == 1).unwrap();
        assert!(choice.numbers(100, 4.0, 2).ends_with(&[2; 90]));
        assert!(time_until_one(&mut choice) <= 20, "that is the first attempt");
        assert!(choice.numbers(5000, 1.1, 4).ends_with(&[2; 5]));
        assert!((100..=1100).contains(&time_until_one(&mut choice)));
        choice.after(&[1.0; 10]);
        assert!(time_until_one(&mut choice) <= 10, "one was enough for a long time");
        choice.after(&[2.0; 6]);
        assert_eq!([1.75; 5000].map(|busy| choice.update(busy, 2)), [2; 5000]);
    }

    /// While one thread has enough time for everything, nobody has to look that often. But what is seen then counts more.
    #[test]
    fn a_thread_with_little_to_do_is_left_alone() {
        let mut choice = Choice::new();
        assert_eq!(choice.interval(), CALM_INTERVAL);
        for (busy, number, interval) in [
            (0.4, 1, CALM_INTERVAL),
            (0.6, 1, INTERVAL),
            (0.0, 1, CALM_INTERVAL),
            (1.0, 2, INTERVAL),
        ] {
            assert_eq!((choice.update(busy, 4), choice.interval()), (number, interval), "{busy} busy");
        }
    }

    /// Only the time counts in which a thread has something to do.
    #[test]
    fn pauses_are_not_busy_time() {
        let step = Duration::from_millis(20);
        let start = Instant::now();
        let crew = Crew::new(2);
        thread::sleep(step);
        crew.begin_pause();
        thread::sleep(step);
        crew.lock().end_pause();
        let (busy_time, most) = (crew.busy_time(), 2 * start.elapsed() - step);
        assert!((3 * step..=most).contains(&busy_time), "{busy_time:?} of {most:?}");
    }

    /// How long a thread rests depends on whether the others have something to do.
    #[test]
    fn rests_only_get_longer_while_there_is_nothing_to_do() {
        let next = |millis, is_quiet| next_rest(Duration::from_millis(millis), is_quiet).as_millis();
        assert_eq!([next(100, true), next(200, true), next(50_000, true)], [200, 400, 60_000]);
        assert_eq!([next(100, false), next(60_000, false)], [100, 100]);
    }

    /// All queues have the same number of threads, which is not higher than necessary to use all CPUs.
    #[test]
    fn the_queues_share_the_cpus() {
        let cpus = thread::available_parallelism().map_or(1, usize::from);
        assert_eq!([size_for(0), size_for(1), size_for(cpus), size_for(cpus + 1)], [cpus, cpus, 1, 1]);
        for queues in 1..cpus {
            let size = size_for(queues);
            assert!(size * queues >= cpus && (size - 1) * queues < cpus, "{size} for each of {queues}");
        }
    }

    /// A task that is only polled by the test, which gets to know how often it was woken.
    struct TestTask<F> {
        future: std::pin::Pin<Box<F>>,
        wakes: Arc<Wakes>,
    }

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    impl<F: Future> TestTask<F> {
        fn new(future: F) -> Self {
            Self {
                future: Box::pin(future),
                wakes: Arc::default(),
            }
        }

        /// Returns how often the task was woken since the last time.
        fn poll(&mut self) -> usize {
            let waker = Waker::from(self.wakes.clone());
            assert!(self.future.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            self.wakes.0.swap(0, Relaxed)
        }
    }

    /// Sessions count when they have something to do, and each of them once in an interval.
    #[test]
    fn sessions_with_something_to_do_are_counted() {
        let crew = Arc::new(Crew::new(2));
        let mut sessions = [(); 3].map(|()| TestTask::new(crew.clone().run_session(std::future::pending::<()>())));
        let active = || crew.active.load(Relaxed);
        sessions[0].poll();
        sessions[1].poll();
        assert_eq!(active(), 2, "each new one counts");
        sessions[0].poll();
        assert_eq!(active(), 2, "but not twice in the same interval");
        crew.active.store(0, Relaxed);
        crew.interval.fetch_add(1, Relaxed);
        for _ in 0..3 {
            sessions[1].poll();
        }
        assert_eq!(active(), 1, "the others had nothing to do");
        sessions[2].poll();
        assert_eq!(active(), 2);
    }

    /// A session that has used up its time waits in the queue for its next turn. One that waits for something else does not.
    #[tokio::test]
    async fn any_thread_can_go_on_with_a_session() {
        let crew = Arc::new(Crew::new(2));
        let mut waits = TestTask::new(crew.clone().run_session(std::future::pending::<()>()));
        assert_eq!(waits.poll(), 0, "it has nothing to do");
        let mut works = TestTask::new(crew.run_session(async {
            loop {
                coop::consume_budget().await;
            }
        }));
        assert_eq!(works.poll(), 1, "only its thread goes on with it");
    }

    /// The crew only has to know what the sessions do if it has more than one thread.
    #[tokio::test]
    async fn sessions_end_with_and_without_a_crew() {
        for (size, expected) in [(0, 0), (1, 0), (2, 3)] {
            let crew = Arc::new(Crew::new(size));
            let mut sessions = Sessions::new((size > 0).then(|| crew.clone()));
            for _ in 0..3 {
                sessions.spawn(tokio::task::yield_now());
            }
            while let Some(result) = sessions.tasks.join_next().await {
                result.unwrap();
            }
            assert_eq!(crew.active.load(Relaxed), expected);
        }
    }

    /// The other threads only look now and then whether there is something to do. Which ones rest can change.
    #[test]
    fn only_as_many_threads_run_as_are_wanted() {
        #[derive(Default)]
        struct Runs {
            by_thread: HashMap<ThreadId, usize>,
            /// How many tasks run right now, and how often there were more than threads that do not rest.
            now: usize,
            too_many: usize,
        }

        run(4, |crew| async move {
            // Something small to do for twice as many tasks as there are threads.
            let runs = Arc::<Mutex<Runs>>::default();
            let is_working = Arc::new(AtomicBool::new(true));
            let tasks = [(); 8].map(|()| {
                let (crew, runs, is_working) = (crew.clone(), runs.clone(), is_working.clone());
                tokio::spawn(async move {
                    while is_working.load(Relaxed) {
                        {
                            let mut runs = runs.lock().unwrap();
                            *runs.by_thread.entry(thread::current().id()).or_default() += 1;
                            runs.now += 1;
                            runs.too_many += usize::from(runs.now > crew.lock().running);
                        }
                        spin(Duration::from_micros(50));
                        runs.lock().unwrap().now -= 1;
                        sleep(Duration::from_millis(1)).await;
                    }
                })
            });
            for wanted in [1, 3, 4, 2, 1] {
                crew.change_to(wanted).await;
                runs.lock().unwrap().by_thread.clear();
                wait_until("not all threads do something", || {
                    let by_thread = &runs.lock().unwrap().by_thread;
                    by_thread.len() >= wanted && by_thread.values().sum::<usize>() > 2000
                })
                .await;
                assert_eq!(runs.lock().unwrap().too_many, 0, "one that rests has done something");
                // By now, the others have looked at least once whether there is something to do.
                wait_until("they do not rest again", || crew.lock().running == wanted).await;
            }
            is_working.store(false, Relaxed);
            for task in tasks {
                task.await.unwrap();
            }
            // When there is nothing to do, those that rest wake up less and less often.
            let start = Instant::now();
            while crew.lock().rest < 8 * MIN_REST {
                assert!(start.elapsed() < LONG, "they still wake up often");
                sleep(MIN_REST).await;
            }
        });
    }

    /// Otherwise, threads that are wanted would go on only when they look whether something was left for them.
    #[test]
    fn threads_do_not_rest_any_longer_when_they_are_wanted() {
        run(4, |crew| {
            crew.lock().rest = 10 * LONG;
            async move {
                wait_until("nobody rests", || crew.lock().running == 1).await;
                crew.change_to(4).await;
                assert_eq!(crew.lock().rest, MIN_REST, "something may be left for the next one that rests");
            }
        });
    }

    /// When a thread begins to rest, another one takes over what no other could take otherwise: the task that this one would have run
    /// next, and to wait for timers and for the network.
    #[test]
    fn others_take_over_from_a_thread_that_rests() {
        for is_timer in [false, true] {
            let crew = Arc::new(Crew::new(2));
            crew.lock().rest = 10 * LONG;
            let runtime = crew.runtime("test").unwrap();
            let (end, has_ended) = std::sync::mpsc::channel();
            let begins_to_rest = Duration::from_millis(100);
            let rests = runtime.spawn({
                let crew = crew.clone();
                async move {
                    if is_timer {
                        let end = end.clone();
                        tokio::spawn(async move {
                            sleep(2 * begins_to_rest).await;
                            end.send(()).unwrap();
                        });
                    }
                    // Meanwhile, no thread has anything to do. So this goes on in the one that waits for timers.
                    sleep(begins_to_rest).await;
                    if !is_timer {
                        tokio::spawn(async move { end.send(()).unwrap() });
                    }
                    crew.lock().last_idle = Some(thread::current().id());
                    crew.fewer_wanted.notify_one();
                    crew.let_threads_rest().await;
                }
            });
            let result = has_ended.recv_timeout(LONG);
            // The other task may have been faster than the thread that begins to rest.
            let start = Instant::now();
            while crew.lock().running > 1 && start.elapsed() < LONG {
                thread::sleep(Duration::from_millis(1));
            }
            let running = crew.lock().running;
            crew.change_number(2);
            rests.abort();
            assert_eq!(running, 1, "nobody rests");
            assert!(
                result.is_ok(),
                "nobody goes on with the {}",
                if is_timer { "timers" } else { "next task" }
            );
        }
    }

    /// Whatever a thread was doing before it rests, others go on with it, including to wait for the network.
    #[test]
    fn nobody_has_to_wait_for_a_thread_that_rests() {
        run(4, |crew| async move {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let is_changing = Arc::new(AtomicBool::new(true));
            let pairs: Vec<_> = (0..16)
                .map(|_| {
                    let is_changing = is_changing.clone();
                    tokio::spawn(async move {
                        let mut stream = TcpStream::connect(address).await.unwrap();
                        let (mut buffer, mut rest) = ([0; 100], 100);
                        while rest > 0 {
                            // This puts the task where no other thread can take it.
                            tokio::task::yield_now().await;
                            stream.write_all(&buffer).await.unwrap();
                            let answer = timeout(LONG, stream.read_exact(&mut buffer)).await;
                            answer.expect("somebody waits for a thread that rests").unwrap();
                            // The last ones come while most of the threads rest.
                            rest -= usize::from(!is_changing.load(Relaxed));
                        }
                    })
                })
                .collect();
            for _ in 0..pairs.len() {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
            for round in 0..300 {
                crew.change_number([1, 3, 1, 4, 2][round % 5]);
                sleep(Duration::from_millis(round as u64 % 4)).await;
            }
            crew.change_to(1).await;
            is_changing.store(false, Relaxed);
            for pair in pairs {
                pair.await.unwrap();
            }
        });
    }

    /// Keeps the other one of two threads busy until `is_done`. Then the task tells whether that was in time.
    async fn keep_other_thread_busy(is_done: &Arc<AtomicBool>) -> tokio::task::JoinHandle<bool> {
        let is_busy = Arc::new(AtomicBool::new(false));
        let other = tokio::spawn({
            let (is_busy, is_done) = (is_busy.clone(), is_done.clone());
            async move {
                is_busy.store(true, SeqCst);
                let start = Instant::now();
                while !is_done.load(SeqCst) && start.elapsed() < LONG {
                    std::hint::spin_loop();
                }
                is_done.load(SeqCst)
            }
        });
        // If the other task runs in this thread, the second thread takes over this one.
        while !is_busy.load(SeqCst) {
            give_way().await;
        }
        other
    }

    /// If all others are busy for a long time, nobody takes what is left in the queue of a thread that rests. So it soon
    /// does that itself.
    #[test]
    fn a_thread_goes_on_if_the_others_have_no_time() {
        run_with_all(2, |crew| async move {
            let is_done = Arc::new(AtomicBool::new(false));
            let other = keep_other_thread_busy(&is_done).await;
            // This one is in the queue of the thread now, and only the thread itself has time for it.
            tokio::spawn(async move { is_done.store(true, SeqCst) });
            crew.change_number(1);
            crew.rest();
            assert!(other.await.unwrap(), "nobody has done it");
        });
    }

    /// A task that has used up its time waits where only its thread looks for it. When that thread rests, nobody would go on with it.
    #[test]
    fn a_thread_that_rests_keeps_no_task_to_itself() {
        run_with_all(2, |crew| async move {
            let is_done = Arc::new(AtomicBool::new(false));
            let other = keep_other_thread_busy(&is_done).await;
            // This is more than it can do in one turn. It is no session, because others can always take these.
            let task = tokio::spawn(async {
                for _ in 0..200 {
                    coop::consume_budget().await;
                }
            });
            give_way().await;
            crew.change_number(1);
            {
                let mut state = crew.lock();
                state.last_idle = Some(thread::current().id());
                state.rest = 10 * LONG;
            }
            crew.fewer_wanted.notify_one();
            thread::spawn(move || {
                while crew.lock().running > 1 {
                    thread::sleep(Duration::from_millis(1));
                }
                // From now on, the other thread has time for everything.
                is_done.store(true, SeqCst);
            });
            timeout(LONG, task).await.expect("the task waits for a thread that rests").unwrap();
            assert!(other.await.unwrap(), "nobody rests");
        });
    }

    /// A thread that has something to do does not rest, even if it is the one that gets to know that there are too many.
    #[test]
    fn a_busy_thread_does_not_rest() {
        run_with_all(2, |crew| async move {
            let is_done = Arc::new(AtomicBool::new(false));
            let other = keep_other_thread_busy(&is_done).await;
            crew.change_number(1);
            {
                let mut state = crew.lock();
                state.last_idle = None;
                state.rest = 10 * LONG;
            }
            crew.fewer_wanted.notify_one();
            for _ in 0..3 {
                give_way().await;
            }
            is_done.store(true, SeqCst);
            assert!(other.await.unwrap(), "this thread has rested");
        });
    }

    /// Sessions that always have something to do get as many threads as there are CPUs for them. Afterwards, one is enough again.
    #[test]
    fn busy_threads_get_help() {
        for (sessions, expected) in [(5, 3), (2, 2), (1, 1)] {
            run(3, |crew| async move {
                let is_busy = Arc::new(AtomicBool::new(true));
                let mut all = Sessions::new(Some(crew.clone()));
                for _ in 0..sessions {
                    let is_busy = is_busy.clone();
                    all.spawn(async move {
                        while is_busy.load(Relaxed) {
                            spin(Duration::from_micros(500));
                            give_way().await;
                        }
                    });
                }
                wait_until("nobody helps", || crew.lock().wanted == expected).await;
                // While the computer does something else, some of the sessions do not run, and the others need fewer threads. And a
                // session that is interrupted while it is counted counts twice in the next interval. Then there is one thread too
                // many, but not for long.
                let start = Instant::now();
                loop {
                    let mut seen = Vec::new();
                    for _ in 0..40 {
                        sleep(INTERVAL).await;
                        let state = crew.lock();
                        assert!(state.rest <= 2 * MIN_REST, "something may be left for those that rest");
                        seen.push(state.wanted);
                    }
                    let too_many = seen.iter().filter(|wanted| **wanted > expected).count();
                    let enough = seen.iter().filter(|wanted| **wanted >= expected).count();
                    if enough >= 20 && too_many < 5 {
                        break;
                    }
                    assert!(
                        start.elapsed() < LONG,
                        "{sessions} sessions do not get {expected} threads: {seen:?}"
                    );
                }
                is_busy.store(false, Relaxed);
                while let Some(result) = all.tasks.join_next().await {
                    result.unwrap();
                }
                wait_until("the others do not rest", || crew.lock().running == 1).await;
                // Then nobody has to watch them any more.
                let start = Instant::now();
                loop {
                    let interval = crew.interval.load(Relaxed);
                    sleep(5 * CALM_INTERVAL).await;
                    if crew.interval.load(Relaxed) == interval {
                        break;
                    }
                    assert!(start.elapsed() < LONG, "somebody still watches them");
                }
            });
        }
    }

    /// Threads that rest do not keep anybody waiting for the end, whether that is a result or a panic.
    #[test]
    fn everything_ends_while_threads_rest() {
        let start = Instant::now();
        for size in 1..=4 {
            let result = run(size, |crew| {
                crew.lock().rest = 10 * LONG;
                async move {
                    if size > 1 {
                        wait_until("nobody rests", || crew.lock().running == 1).await;
                    }
                    7
                }
            });
            assert_eq!(result, 7);

            let fails = move || {
                run(size, |crew| {
                    crew.lock().rest = 10 * LONG;
                    async { panic!("a mistake") }
                })
            };
            let panic: Box<dyn std::any::Any + Send> = thread::spawn(fails).join().unwrap_err();
            assert_eq!(panic.downcast_ref(), Some(&"a mistake"));
        }
        assert!(start.elapsed() < LONG, "somebody was still resting");
    }
}
