//! A request to stop, and a wait that it can end.

use std::sync::{Condvar, Mutex};
use std::time::Duration;

/// Shared between the signal handler and the loop of `nilperit run`.
#[derive(Debug, Default)]
pub struct Stop {
    requests: Mutex<u32>,
    changed: Condvar,
}

impl Stop {
    /// A stop that nobody has asked for.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks to stop. It returns how many times it has been asked, this one included.
    pub fn request(&self) -> u32 {
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        *requests = requests.saturating_add(1);
        self.changed.notify_all();
        *requests
    }

    /// Whether anyone asked to stop.
    pub fn requested(&self) -> bool {
        *self.requests.lock().unwrap_or_else(|e| e.into_inner()) > 0
    }

    /// Waits until the time is over or someone asks to stop. It returns whether a stop was asked
    /// for.
    pub fn wait(&self, time: Duration) -> bool {
        let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let (requests, _) = self
            .changed
            .wait_timeout_while(requests, time, |requests| *requests == 0)
            .unwrap_or_else(|e| e.into_inner());
        *requests > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn a_wait_ends_by_time_when_nobody_asks() {
        let stop = Stop::new();
        let start = Instant::now();
        assert!(!stop.wait(Duration::from_millis(30)));
        assert!(start.elapsed() >= Duration::from_millis(30));
        assert!(!stop.requested());
    }

    #[test]
    fn a_request_ends_a_wait_at_once_and_is_counted() {
        let stop = Arc::new(Stop::new());
        let other = Arc::clone(&stop);
        let waiting = std::thread::spawn(move || other.wait(Duration::from_secs(60)));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(stop.request(), 1);
        assert!(waiting.join().unwrap());
        assert_eq!(stop.request(), 2);
        assert!(stop.requested());
        // After a request, a wait does not wait.
        let start = Instant::now();
        assert!(stop.wait(Duration::from_secs(60)));
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
