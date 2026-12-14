//! The HTTP/1.1 codec (protocol §4.1): [`write_request`] and
//! [`read_response`], over any `Write` / `Read`.
//!
//! The scanner speaks HTTP/1.1 on port 443, one request per TLS connection,
//! answers with `Content-Length` (no chunking, no compression) and closes.
//! A request is the request line, `Host`, `Connection: close`, then
//! `Authorization: Bearer …` if there is a token, then `Content-Type` and
//! `Content-Length` for a body (`Content-Length: 0` for a body-less POST), a
//! blank line and the body. Queries are not URL-encoded.

use std::io::{ErrorKind, Read, Write};

use crate::error::{Error, Result};
use crate::transport::{Body, Method, Request, Response};

/// Upper bound on a response body (a page JPEG is a few MB).
pub const MAX_BODY: usize = 64 * 1024 * 1024;
/// Upper bound on the response head (status line and headers).
const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
const JSON_TYPE: &str = "application/json; charset=UTF-8";

/// Serializes `req` onto `w`. Refuses (`InvalidInput`) a request that fails
/// [`Request::validate`] and a `host` with anything but visible ASCII, so no
/// field can add a line.
pub fn write_request(req: &Request, host: &str, w: &mut dyn Write) -> std::io::Result<()> {
    let invalid = |msg: String| std::io::Error::new(ErrorKind::InvalidInput, msg);
    req.validate().map_err(invalid)?;
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid(format!("bad Host {host:?}")));
    }
    let body: Option<(&str, Vec<u8>)> = match &req.body {
        Body::None => None,
        // Compact, keys sorted (serde_json without `preserve_order`).
        Body::Json(v) => Some((
            JSON_TYPE,
            serde_json::to_vec(v).map_err(std::io::Error::other)?,
        )),
        Body::Form {
            content_type,
            bytes,
            ..
        } => Some((content_type.as_str(), bytes.clone())),
    };
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n",
        req.method.as_str(),
        req.target()
    );
    if let Some(token) = &req.bearer {
        head.push_str(&format!("Authorization: Bearer {}\r\n", token.expose()));
    }
    match &body {
        Some((content_type, bytes)) => {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
            head.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        None if req.method == Method::Post => head.push_str("Content-Length: 0\r\n"),
        None => {}
    }
    head.push_str("\r\n");
    let mut buf = head.into_bytes();
    if let Some((_, bytes)) = body {
        buf.extend_from_slice(&bytes);
    }
    w.write_all(&buf)?;
    w.flush()
}

/// A failed read: timeouts become `Error::Timeout`.
pub(crate) fn read_error(e: std::io::Error) -> Error {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            Error::Timeout(format!("reading the response: {e}"))
        }
        _ => Error::Io(e),
    }
}

/// One read, retrying on `Interrupted`.
fn read_some(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match r.read(buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Reads one response from `r`.
///
/// The head is parsed with `httparse`; interim 1xx responses are skipped;
/// `Transfer-Encoding` other than `identity` is refused. The body is
/// `Content-Length` bytes (anything after them is dropped), or without that
/// header everything up to an authenticated end of the stream (TLS
/// close_notify): an `UnexpectedEof` (a TCP close without close_notify) could
/// be a truncation and is an error. Bodies over `max_body` are refused.
pub fn read_response(r: &mut dyn Read, max_body: usize) -> Result<Response> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        let (status, headers, head_len) = loop {
            let mut slots = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut parsed = httparse::Response::new(&mut slots);
            match parsed.parse(&buf) {
                Ok(httparse::Status::Complete(len)) => {
                    let status = parsed.code.unwrap_or(0);
                    let headers: Vec<(String, String)> = parsed
                        .headers
                        .iter()
                        .map(|h| {
                            (
                                h.name.to_string(),
                                String::from_utf8_lossy(h.value).trim().to_string(),
                            )
                        })
                        .collect();
                    break (status, headers, len);
                }
                Ok(httparse::Status::Partial) => {
                    if buf.len() > MAX_HEAD {
                        return Err(Error::Http("response head too large".into()));
                    }
                }
                Err(e) => return Err(Error::Http(format!("bad response head: {e}"))),
            }
            let n = match read_some(r, &mut chunk) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => 0,
                Err(e) => return Err(read_error(e)),
            };
            if n == 0 {
                return Err(Error::Http(if buf.is_empty() {
                    "connection closed without a response".into()
                } else {
                    "connection closed inside the response head".into()
                }));
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let mut rest = buf.split_off(head_len);
        if (100..200).contains(&status) {
            buf = rest;
            continue;
        }
        let header = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        if let Some(te) = header("Transfer-Encoding")
            && !te.eq_ignore_ascii_case("identity")
        {
            return Err(Error::Http(format!("unsupported Transfer-Encoding: {te}")));
        }
        let body = if status == 204 || status == 304 {
            Vec::new()
        } else if let Some(cl) = header("Content-Length") {
            let len: usize = cl
                .parse()
                .map_err(|_| Error::Http(format!("bad Content-Length: {cl}")))?;
            if len > max_body {
                return Err(Error::Http(format!(
                    "response body of {len} bytes exceeds the limit of {max_body}"
                )));
            }
            while rest.len() < len {
                let want = (len - rest.len()).min(chunk.len());
                let n = match read_some(r, &mut chunk[..want]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => 0,
                    Err(e) => return Err(read_error(e)),
                };
                if n == 0 {
                    return Err(Error::Http(format!(
                        "connection closed after {} of {len} body bytes",
                        rest.len()
                    )));
                }
                rest.extend_from_slice(&chunk[..n]);
            }
            if rest.len() > len {
                tracing::debug!("ignoring {} bytes after the body", rest.len() - len);
                rest.truncate(len);
            }
            rest
        } else {
            loop {
                if rest.len() > max_body {
                    return Err(Error::Http(format!(
                        "response body exceeds the limit of {max_body} bytes"
                    )));
                }
                match read_some(r, &mut chunk) {
                    Ok(0) => break,
                    Ok(n) => rest.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        return Err(Error::Http(format!(
                            "connection closed without a TLS close_notify after {} body \
                             bytes and no Content-Length: the body may be truncated",
                            rest.len()
                        )));
                    }
                    Err(e) => return Err(read_error(e)),
                }
            }
            rest
        };
        return Ok(Response {
            status,
            headers,
            body,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Token;
    use serde_json::json;

    fn written(req: &Request, host: &str) -> String {
        let mut out = Vec::new();
        write_request(req, host, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn writes_get_request() {
        let r = Request::get(
            "/api/v2/device-info",
            vec![("inquiry".into(), "parsed".into())],
        )
        .with_bearer(&Token::new("tok"));
        assert_eq!(
            written(&r, "192.0.2.7"),
            "GET /api/v2/device-info?inquiry=parsed HTTP/1.1\r\nHost: 192.0.2.7\r\n\
             Connection: close\r\nAuthorization: Bearer tok\r\n\r\n"
        );
    }

    #[test]
    fn writes_post_request_with_json_body() {
        let r = Request::post("/api/v2/session/", json!({"mode": "delete"}));
        let body = r#"{"mode":"delete"}"#;
        assert_eq!(
            written(&r, "192.0.2.7"),
            format!(
                "POST /api/v2/session/ HTTP/1.1\r\nHost: 192.0.2.7\r\nConnection: close\r\n\
                 Content-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        );
        // Keys are sorted, whatever the order they were built in.
        let r = Request::post("/x/", json!({"z": 1, "a": {"y": 2, "b": 3}}));
        assert!(written(&r, "h").ends_with(r#"{"a":{"b":3,"y":2},"z":1}"#));
        let empty = Request {
            body: Body::None,
            ..Request::post("/x/", json!({}))
        };
        assert!(written(&empty, "h").ends_with("Content-Length: 0\r\n\r\n"));
    }

    #[test]
    fn writes_form_body_verbatim() {
        let req = Request {
            body: Body::Form {
                json: json!({"mode": "apply"}),
                content_type: "multipart/form-data; boundary=boundary".into(),
                bytes: b"\n\n--boundary\nX\r\n--boundary--\n".to_vec(),
            },
            ..Request::post("/api/v2/profiles/", json!({}))
        };
        assert_eq!(
            written(&req, "192.0.2.1"),
            "POST /api/v2/profiles/ HTTP/1.1\r\nHost: 192.0.2.1\r\nConnection: close\r\n\
             Content-Type: multipart/form-data; boundary=boundary\r\nContent-Length: 29\r\n\r\n\
             \n\n--boundary\nX\r\n--boundary--\n"
        );
    }

    #[test]
    fn refuses_injection() {
        let bad = Request::get("/x\r\nEvil: 1", vec![]);
        let err = write_request(&bad, "h", &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(write_request(&Request::get("/x", vec![]), "h\r\nX: 1", &mut Vec::new()).is_err());
    }

    /// Ends with an unauthenticated EOF (TCP close without close_notify), as
    /// rustls reports it.
    struct UncleanEof<'a>(&'a [u8]);
    impl Read for UncleanEof<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn close_delimited_body_needs_an_authenticated_end() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\r\n\xFF\xD8\xFF\xE0partial";
        assert!(matches!(
            read_response(&mut UncleanEof(raw), MAX_BODY),
            Err(Error::Http(_))
        ));
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(
            read_response(&mut UncleanEof(raw), MAX_BODY).unwrap().body,
            b"ok"
        );
    }

    #[test]
    fn reads_content_length_body_and_ignores_trailing_bytes() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n\
            Accept-Ranges: bytes\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}GARBAGE";
        let resp = read_response(&mut &raw[..], MAX_BODY).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{}");
        assert_eq!(resp.header("content-length"), Some("2"));
    }

    /// Hands out one byte per call.
    struct Trickle<'a>(&'a [u8]);
    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.0[0];
            self.0 = &self.0[1..];
            Ok(1)
        }
    }

    #[test]
    fn reads_byte_by_byte() {
        let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nhello";
        let resp = read_response(&mut Trickle(raw), MAX_BODY).unwrap();
        assert_eq!(resp.status, 404);
        assert_eq!(resp.body, b"hello");
    }

    #[test]
    fn reads_until_close_without_length() {
        let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<html>bye</html>";
        let resp = read_response(&mut &raw[..], MAX_BODY).unwrap();
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, b"<html>bye</html>");
    }

    #[test]
    fn skips_interim_responses() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
        let resp = read_response(&mut &raw[..], MAX_BODY).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"x");
    }

    #[test]
    fn framing_errors() {
        let cases: [(&[u8], usize); 8] = [
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
                MAX_BODY,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
                MAX_BODY,
            ),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", 10),
            (b"HTTP/1.1 200 OK\r\n\r\n0123456789abcdef", 4),
            (b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", MAX_BODY),
            (b"", MAX_BODY),
            (b"HTTP/1.1 200 OK\r\nContent-", MAX_BODY),
            (b"garbage\r\n\r\n", MAX_BODY),
        ];
        for (raw, max) in cases {
            assert!(
                matches!(read_response(&mut &raw[..], max), Err(Error::Http(_))),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn read_timeout_maps_to_timeout() {
        struct Stall;
        impl Read for Stall {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(ErrorKind::WouldBlock.into())
            }
        }
        assert!(matches!(
            read_response(&mut Stall, MAX_BODY),
            Err(Error::Timeout(_))
        ));
    }
}
