//! The two inputs of the flows that aren't on the wire: the clock and random
//! IDs.
//!
//! They show up in requests as the lock's `system_time` (protocol §8.1), the
//! ZIP timestamp of a profile upload and its new `prof_id` (protocol §7.3,
//! §7.4), and the random `local_id` used to read the scanner-wide profile count
//! (protocol §7.2). [`Env::system`] is the real thing; [`Env::fixed`] makes
//! flows reproducible in tests.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use jiff::ZonedDateTime;

use crate::types::LocalId;

type Clock = dyn Fn() -> ZonedDateTime + Send + Sync;
type Ids = dyn Fn() -> [u8; 16] + Send + Sync;

/// The clock and the source of random 16-byte IDs. Cheap to clone.
#[derive(Clone)]
pub struct Env {
    now: Arc<Clock>,
    random: Arc<Ids>,
}

impl Env {
    /// The local wall clock and UUID v4 bytes.
    pub fn system() -> Self {
        Env {
            now: Arc::new(ZonedDateTime::now),
            random: Arc::new(|| *uuid::Uuid::new_v4().as_bytes()),
        }
    }

    /// A clock that always says `now`, and IDs `5E 5E … 5E 01`, `… 02`, … in
    /// order (UUID v4 version and variant bits set, like real ones).
    pub fn fixed(now: ZonedDateTime) -> Self {
        let counter = Arc::new(AtomicU8::new(0));
        Env {
            now: Arc::new(move || now.clone()),
            random: Arc::new(move || {
                let n = counter.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
                let mut id = [0x5E; 16];
                id[6] = 0x4E; // version 4
                id[8] = 0x9E; // variant 10xx
                id[15] = n;
                id
            }),
        }
    }

    pub fn now(&self) -> ZonedDateTime {
        (self.now)()
    }

    /// 16 random bytes.
    pub fn random_bytes(&self) -> [u8; 16] {
        (self.random)()
    }

    /// A random `local_id` that owns nothing on the scanner.
    pub fn random_id(&self) -> LocalId {
        LocalId(self.random_bytes())
    }
}

impl Default for Env {
    fn default() -> Self {
        Env::system()
    }
}

impl fmt::Debug for Env {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Env")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_env_is_reproducible() {
        let now: ZonedDateTime = "2026-12-14T12:00:00+01:00[Europe/Berlin]".parse().unwrap();
        let env = Env::fixed(now.clone());
        assert_eq!(env.now(), now);
        let a = env.random_id();
        let b = env.random_id();
        assert_ne!(a, b);
        assert_eq!(a.to_hex(), "5E5E5E5E5E5E4E5E9E5E5E5E5E5E5E01");
        let other = Env::fixed(now);
        assert_eq!(other.random_id(), a);
    }

    #[test]
    fn system_ids_are_random() {
        let env = Env::system();
        assert_ne!(env.random_bytes(), env.random_bytes());
    }
}
