//! The device-level operations: the request sequences of protocol §6, §7 and
//! §9 on top of `api`.
//!
//! Every operation takes the [`Client`](crate::api::Client) or a
//! [`Session`](crate::api::Session) borrowed from it, so identity,
//! cancellation and the environment come from one owner. A session, a
//! settings lock and a scan job clean up after themselves on every path.

pub mod pair;
pub mod profile;
pub mod scan;

pub use crate::api::connector::HostInfo;
