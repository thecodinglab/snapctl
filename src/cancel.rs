//! The cancellation token (Ctrl-C) and interruptible waits.
//!
//! One [`Cancel`] belongs to an [`api::Client`](crate::api::Client) and is set
//! by the binary's Ctrl-C handler. What it stops (architecture §11):
//!
//! - foreground requests (the GETs of a flow): refused before any I/O once the
//!   token is set, and abandoned within about 100 ms while waiting for data;
//! - the waits of a flow ([`Cancel::sleep`]): they return early.
//!
//! State-changing requests (POSTs, including every cleanup step) never look at
//! the token; they are bounded by the transport's timeouts instead.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

/// How often a wait looks at the token.
pub const POLL: Duration = Duration::from_millis(100);

/// A shared cancellation flag. Clones share the flag.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Clears the flag, for the next operation of a long-running command.
    pub fn reset(&self) {
        self.0.store(false, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// `Err(Error::Cancelled)` once the flag is set.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Sleeps `d` in steps of at most [`POLL`]. Returns `false` if the token
    /// was set before the time was up.
    pub fn sleep(&self, d: Duration) -> bool {
        self.sleep_until(Instant::now() + d)
    }

    /// Sleeps until `deadline` (see [`Cancel::sleep`]).
    pub fn sleep_until(&self, deadline: Instant) -> bool {
        loop {
            if self.is_cancelled() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            std::thread::sleep((deadline - now).min(POLL));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_the_flag() {
        let a = Cancel::new();
        let b = a.clone();
        assert!(a.check().is_ok());
        b.cancel();
        assert!(a.is_cancelled());
        assert!(matches!(a.check(), Err(Error::Cancelled)));
        a.reset();
        assert!(!b.is_cancelled());
    }

    #[test]
    fn sleep_returns_early_when_cancelled() {
        let c = Cancel::new();
        assert!(c.sleep(Duration::from_millis(5)));
        let setter = {
            let c = c.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                c.cancel();
            })
        };
        let start = Instant::now();
        assert!(!c.sleep(Duration::from_secs(30)));
        assert!(start.elapsed() < Duration::from_secs(2));
        setter.join().unwrap();
    }
}
