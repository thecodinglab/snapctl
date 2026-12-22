//! The scanner's wire formats, without I/O: every datagram, JSON body, task,
//! archive and multipart body the protocol uses is built and parsed here.

pub mod discovery;
pub mod hw_status;
pub mod netfolder;
pub mod notification;
pub mod page;
pub mod profile;
pub mod sense;
pub mod task;
pub mod zip;
