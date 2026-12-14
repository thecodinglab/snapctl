//! The real transport: one TCP + TLS connection per request (protocol §3,
//! §4.1), pinned to the scanner's key.
//!
//! Every request is bounded twice: by an inactivity timeout for each wait
//! (the scanner's own client uses 50 s) and by a total deadline (120 s, or
//! the request's earlier one). A cancellable request (see
//! [`SendOptions::cancel`]) is refused before any I/O once cancelled, and
//! abandoned within about 100 ms of a cancel while it waits for data. The TCP
//! connect itself is not interruptible; it is bounded by the inactivity
//! timeout.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cancel::{self, Cancel};
use crate::error::{Error, Result};
use crate::transport::http1::{self, MAX_BODY};
use crate::transport::tls::{self, PinPolicy, PinnedVerifier};
use crate::transport::{Request, Response, SendOptions, Transport};

/// The inactivity timeout: connecting, and every wait for data.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(50);
/// The longest one request may take, however the peer paces its data.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(120);

/// The TCP socket under TLS, enforcing the deadline and the inactivity
/// timeout, and checking the cancel token at least every [`cancel::POLL`]
/// while a read waits.
struct DeadlineSocket<'a> {
    tcp: TcpStream,
    inactivity: Duration,
    deadline: Instant,
    cancel: Option<&'a Cancel>,
}

impl DeadlineSocket<'_> {
    /// How long the next blocking read may wait, or the error that ends it.
    fn budget(&self, since: Instant) -> std::io::Result<Duration> {
        if self.cancel.is_some_and(Cancel::is_cancelled) {
            return Err(std::io::Error::other("cancelled"));
        }
        let now = Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the request deadline passed",
            ));
        }
        let idle_end = since + self.inactivity;
        if now >= idle_end {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no data within the timeout",
            ));
        }
        let mut wait = (self.deadline - now).min(idle_end - now);
        if self.cancel.is_some() {
            wait = wait.min(cancel::POLL);
        }
        // A zero timeout is an error for the socket API.
        Ok(wait.max(Duration::from_millis(1)))
    }
}

impl Read for DeadlineSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let since = Instant::now();
        loop {
            let wait = self.budget(since)?;
            self.tcp.set_read_timeout(Some(wait))?;
            match self.tcp.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                other => return other,
            }
        }
    }
}

impl Write for DeadlineSocket<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the request deadline passed",
            ));
        }
        let wait = (self.deadline - now)
            .min(self.inactivity)
            .max(Duration::from_millis(1));
        self.tcp.set_write_timeout(Some(wait))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// HTTPS to the scanner, pinned with a [`PinPolicy`].
#[derive(Debug)]
pub struct HttpsTransport {
    addr: SocketAddr,
    pin: PinPolicy,
    timeout: Duration,
    deadline: Duration,
}

impl HttpsTransport {
    /// With [`DEFAULT_TIMEOUT`] and [`DEFAULT_DEADLINE`].
    pub fn new(addr: SocketAddr, pin: PinPolicy) -> Self {
        HttpsTransport {
            addr,
            pin,
            timeout: DEFAULT_TIMEOUT,
            deadline: DEFAULT_DEADLINE,
        }
    }

    /// The inactivity timeout (connect, and each wait for data).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The total time one request may take.
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn exchange(
        &self,
        req: &Request,
        deadline: Instant,
        cancel: Option<&Cancel>,
    ) -> Result<Response> {
        let addr = self.addr;
        let connect_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(self.timeout)
            .max(Duration::from_millis(1));
        let tcp = tls::connect_tcp(addr, connect_budget)?;
        let mut sock = DeadlineSocket {
            tcp,
            inactivity: self.timeout,
            deadline,
            cancel,
        };
        let verifier = Arc::new(PinnedVerifier::new(self.pin));
        let mut conn = tls::client_connection(addr, &verifier)?;
        tls::handshake(&mut conn, &mut sock, addr, &verifier)?;
        let mut stream = rustls::StreamOwned::new(conn, sock);
        let host = if addr.port() == 443 {
            addr.ip().to_string()
        } else {
            addr.to_string()
        };
        http1::write_request(req, &host, &mut stream).map_err(tls::exchange_error)?;
        let resp = http1::read_response(&mut stream, MAX_BODY)?;
        // The scanner closes after each response; say goodbye, ignore errors.
        stream.conn.send_close_notify();
        let _ = stream.conn.complete_io(&mut stream.sock);
        Ok(resp)
    }
}

impl Transport for HttpsTransport {
    fn send(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response> {
        req.validate().map_err(Error::InvalidArgument)?;
        let cancel = opts.cancel;
        if let Some(c) = cancel {
            c.check()?;
        }
        let mut deadline = Instant::now() + self.deadline;
        if let Some(d) = opts.deadline {
            deadline = deadline.min(d);
        }
        tracing::debug!("-> {} {}", req.method.as_str(), req.path);
        tracing::trace!("{}", req.dump());
        match self.exchange(req, deadline, cancel) {
            Ok(resp) => {
                tracing::debug!(
                    "<- {} ({} bytes) for {}",
                    resp.status,
                    resp.body.len(),
                    req.path
                );
                Ok(resp)
            }
            Err(_) if cancel.is_some_and(Cancel::is_cancelled) => {
                tracing::debug!(
                    "{} {}: abandoned after a cancel",
                    req.method.as_str(),
                    req.path
                );
                Err(Error::Cancelled)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_invalid_and_cancelled_requests_before_connecting() {
        // Nothing listens on 192.0.2.1 (TEST-NET-1); both refusals come first.
        let t = HttpsTransport::new("192.0.2.1:443".parse().unwrap(), PinPolicy::Capture);
        let bad = Request::get("/x\r\nEvil: 1", vec![]);
        assert!(matches!(
            t.send(&bad, &SendOptions::default()),
            Err(Error::InvalidArgument(_))
        ));
        let cancel = Cancel::new();
        cancel.cancel();
        let opts = SendOptions {
            cancel: Some(&cancel),
            deadline: None,
        };
        assert!(matches!(
            t.send(&Request::get("/x", vec![]), &opts),
            Err(Error::Cancelled)
        ));
    }
}
