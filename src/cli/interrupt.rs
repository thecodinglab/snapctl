//! Ctrl-C handling (architecture §11.1).
//!
//! One handler is installed at start-up. Outside a critical part the process
//! exits with 130 at once: nothing on the scanner needs cleaning up. Inside
//! one (a [`Critical`] guard is alive), the first Ctrl-C sets the client's
//! [`Cancel`] token and the running flow winds down through its normal
//! cleanup (unlock, job end, session delete); further presses only say that
//! this is still going on. Cleanup requests are bounded by the transport's
//! timeouts, so the process always terminates.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use snapctl::cancel::Cancel;

/// The exit code of an interrupted command.
pub const EXIT_INTERRUPTED: u8 = 130;

/// Owns the Ctrl-C token of the process.
#[derive(Clone, Debug, Default)]
pub struct Interrupt {
    cancel: Cancel,
    critical: Arc<AtomicBool>,
}

impl Interrupt {
    /// Installs the Ctrl-C handler. Call once per process.
    pub fn install() -> Interrupt {
        let interrupt = Interrupt::default();
        let handler = interrupt.clone();
        if let Err(e) = ctrlc::set_handler(move || handler.on_ctrl_c()) {
            tracing::warn!("no Ctrl-C handler, an interrupt can't clean up on the scanner: {e}");
        }
        interrupt
    }

    /// The token handed to every [`snapctl::api::Client`].
    pub fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Whether Ctrl-C was pressed during the current critical part.
    pub fn is_interrupted(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Marks a part that must clean up on the scanner when interrupted. The
    /// token is cleared on entry, so each scan of `listen` starts afresh.
    pub fn critical(&self) -> Critical<'_> {
        self.cancel.reset();
        self.critical.store(true, Ordering::SeqCst);
        Critical(self)
    }

    fn on_ctrl_c(&self) {
        if !self.critical.load(Ordering::SeqCst) {
            std::process::exit(EXIT_INTERRUPTED.into());
        }
        if self.cancel.is_cancelled() {
            eprintln!("snapctl: still cleaning up on the scanner, please wait");
        } else {
            self.cancel.cancel();
            eprintln!("snapctl: interrupted, cleaning up on the scanner");
        }
    }
}

/// See [`Interrupt::critical`].
#[must_use = "the critical part ends when the guard is dropped"]
pub struct Critical<'a>(&'a Interrupt);

impl Drop for Critical<'_> {
    fn drop(&mut self) {
        self.0.critical.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_c_inside_a_critical_part_sets_the_token() {
        let i = Interrupt::default();
        let guard = i.critical();
        i.on_ctrl_c();
        assert!(i.is_interrupted());
        i.on_ctrl_c();
        assert!(i.cancel().is_cancelled());
        drop(guard);
        assert!(!i.critical.load(Ordering::SeqCst));
        let _again = i.critical();
        assert!(
            !i.is_interrupted(),
            "a new critical part starts uncancelled"
        );
    }
}
