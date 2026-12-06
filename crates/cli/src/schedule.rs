//! When each source of `nilperit run` is due.
//!
//! The schedule holds no clock. It gets the time as a [`Duration`] since the process started, so
//! that a test can run a day in a moment. A source is due at once when the process starts. After
//! a run, the next one is due one interval after the end of the run, so that a slow run never
//! makes runs pile up.

use std::time::Duration;

/// What to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Run the source with this index (the order of the configuration).
    Run(usize),
    /// Nothing is due. Wait this long (at most), and ask again.
    Wait(Duration),
}

/// The due times of the sources.
#[derive(Clone, Debug)]
pub struct Schedule {
    // For each source: its interval, and the time at which it is due.
    entries: Vec<(Duration, Duration)>,
}

impl Schedule {
    /// A schedule for sources with these intervals. Every source is due at the start.
    pub fn new(intervals: &[Duration]) -> Self {
        Self {
            entries: intervals.iter().map(|i| (*i, Duration::ZERO)).collect(),
        }
    }

    /// The source to run now: of the sources that are due, the one that was due first (and the
    /// first in the configuration when two were due together). When none is due, the time until
    /// the first one is.
    pub fn next(&self, now: Duration) -> Next {
        let due = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, (_, due))| *due <= now)
            .min_by_key(|(index, (_, due))| (*due, *index));
        match due {
            Some((index, _)) => Next::Run(index),
            None => Next::Wait(
                self.entries
                    .iter()
                    .map(|(_, due)| due.saturating_sub(now))
                    .min()
                    .unwrap_or(Duration::MAX),
            ),
        }
    }

    /// A run of this source has ended (in a success or not) at this time.
    pub fn done(&mut self, index: usize, now: Duration) {
        if let Some((interval, due)) = self.entries.get_mut(index) {
            *due = now.saturating_add(*interval);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn every_source_is_due_at_the_start_in_the_order_of_the_configuration() {
        let mut schedule = Schedule::new(&[secs(60), secs(30), secs(60)]);
        assert_eq!(schedule.next(secs(0)), Next::Run(0));
        schedule.done(0, secs(1));
        assert_eq!(schedule.next(secs(1)), Next::Run(1));
        schedule.done(1, secs(2));
        assert_eq!(schedule.next(secs(2)), Next::Run(2));
        schedule.done(2, secs(3));
        // Nothing is due. The first to be due is source 1, at 2 + 30.
        assert_eq!(schedule.next(secs(3)), Next::Wait(secs(29)));
    }

    #[test]
    fn the_next_run_is_one_interval_after_the_end_of_the_run() {
        let mut schedule = Schedule::new(&[secs(60)]);
        // The run takes 500 seconds. The next one is due at 560, and not at 60 or 120.
        schedule.done(0, secs(500));
        assert_eq!(schedule.next(secs(559)), Next::Wait(secs(1)));
        assert_eq!(schedule.next(secs(560)), Next::Run(0));
        // A late look at the schedule does not make two runs.
        schedule.done(0, secs(10_000));
        assert_eq!(schedule.next(secs(10_000)), Next::Wait(secs(60)));
    }

    #[test]
    fn of_two_due_sources_the_one_that_waited_longer_goes_first() {
        let mut schedule = Schedule::new(&[secs(100), secs(50)]);
        schedule.done(0, secs(0)); // due at 100
        schedule.done(1, secs(0)); // due at 50
        // At 200 both are due: source 1 was due first.
        assert_eq!(schedule.next(secs(200)), Next::Run(1));
        schedule.done(1, secs(200));
        assert_eq!(schedule.next(secs(200)), Next::Run(0));
    }

    #[test]
    fn no_source_means_a_wait_with_no_end() {
        assert_eq!(Schedule::new(&[]).next(secs(5)), Next::Wait(Duration::MAX));
    }

    #[test]
    fn a_huge_interval_does_not_overflow() {
        let mut schedule = Schedule::new(&[Duration::MAX]);
        schedule.done(0, secs(10));
        assert!(matches!(schedule.next(secs(11)), Next::Wait(_)));
        // An index that is not a source changes nothing.
        schedule.done(7, secs(0));
    }
}
