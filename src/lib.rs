//! snapctl: drive a Ricoh/PFU ScanSnap iX2500 over Wi-Fi.
//!
//! The protocol is specified in `docs/protocol.md`; `docs/architecture.md`
//! describes how this crate is organised around it. Section references like
//! "protocol §9.2" point into the protocol specification.
//!
//! The library is synchronous. Its layers, bottom up:
//!
//! - [`protocol`]: the wire formats, pure functions over bytes and JSON;
//! - [`transport`]: HTTP/1.1 over pinned TLS, and the in-process simulator,
//!   recorder and script used by `--dry-run` and the tests;
//! - [`net`]: UDP discovery and notifications;
//! - [`api`]: a typed client for the scanner's endpoints, with sessions;
//! - [`ops`]: the flows (pair, profiles, scan);
//! - [`output`]: JPEG pages to files;
//! - [`config`] and [`state`]: the host's files.

pub mod api;
pub mod cancel;
pub mod config;
pub mod env;
pub mod error;
pub mod net;
pub mod ops;
pub mod output;
pub mod protocol;
pub mod redact;
pub mod state;
pub mod transport;
pub mod types;

pub use error::{Error, Result};
