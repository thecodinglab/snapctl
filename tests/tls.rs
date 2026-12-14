//! TLS pinning (protocol §3.1) and HTTP framing (protocol §4.1) of the real
//! transport, against a local rustls server on 127.0.0.1 with a throw-away
//! P-384 certificate without a SAN, shaped like the scanner's. Nothing here
//! talks to a scanner.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ServerConfig, ServerConnection};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ProtocolVersion, StreamOwned, SupportedProtocolVersion};

use snapctl::api::Client;
use snapctl::cancel::Cancel;
use snapctl::error::{Delivery, Error};
use snapctl::transport::https::HttpsTransport;
use snapctl::transport::tls::{self, PinPolicy};
use snapctl::transport::{Request, Response, SendOptions, Transport};
use snapctl::types::{LocalId, Sha256};

const TIMEOUT: Duration = Duration::from_secs(5);

struct TestCert {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    spki: Sha256,
}

/// A self-signed P-384 certificate shaped like the scanner's: no SAN.
fn test_cert() -> TestCert {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CountryName, "JP");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Test");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ScanSnap");
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().clone();
    let spki = tls::spki_sha256(&der).unwrap();
    TestCert {
        cert: der,
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        spki,
    }
}

static TLS12_ONLY: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
static TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

fn versions(v: ProtocolVersion) -> &'static [&'static SupportedProtocolVersion] {
    match v {
        ProtocolVersion::TLSv1_2 => &TLS12_ONLY,
        _ => &TLS13_ONLY,
    }
}

fn server_config(c: &TestCert, version: ProtocolVersion) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(tls::crypto_provider())
        .with_protocol_versions(versions(version))
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![c.cert.clone()],
            PrivateKeyDer::Pkcs8(c.key.clone_key()),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// Presents `shown`'s certificate but signs the handshake with `signer`'s key:
/// a server that doesn't hold the pinned key.
fn impostor_config(
    shown: &TestCert,
    signer: &TestCert,
    version: ProtocolVersion,
) -> Arc<ServerConfig> {
    let provider = tls::crypto_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(signer.key.clone_key()))
        .unwrap();
    let certified = CertifiedKey::new(vec![shown.cert.clone()], signing_key);
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions(version))
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    Arc::new(cfg)
}

struct Served {
    /// The raw request head the client sent.
    request: String,
    alpn: Option<Vec<u8>>,
}

/// Serves exactly one connection: reads the request head, writes `response`,
/// then closes (cleanly with close_notify unless `unclean_close`).
fn serve_once(
    config: Arc<ServerConfig>,
    response: Vec<u8>,
    unclean_close: bool,
) -> (SocketAddr, JoinHandle<Result<Served, String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
        let conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, tcp);
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(0) => return Err("client closed".into()),
                Ok(_) => head.push(byte[0]),
                Err(e) => return Err(e.to_string()),
            }
        }
        let alpn = stream.conn.alpn_protocol().map(<[u8]>::to_vec);
        stream.write_all(&response).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        if !unclean_close {
            stream.conn.send_close_notify();
            let _ = stream.conn.complete_io(&mut stream.sock);
        }
        let _ = stream.sock.shutdown(std::net::Shutdown::Both);
        Ok(Served {
            request: String::from_utf8_lossy(&head).into_owned(),
            alpn,
        })
    });
    (addr, handle)
}

fn json_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n\
         Accept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn transport(addr: SocketAddr, policy: PinPolicy, timeout: Duration) -> HttpsTransport {
    HttpsTransport::new(addr, policy).with_timeout(timeout)
}

fn send(t: &HttpsTransport, req: &Request) -> snapctl::Result<Response> {
    t.send(req, &SendOptions::default())
}

#[test]
fn pinned_key_is_accepted_tls13() {
    let c = test_cert();
    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_3),
        json_response("{}"),
        false,
    );
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    let resp = send(
        &t,
        &Request::get(
            "/api/v2/device-info",
            vec![("system".into(), "parsed".into())],
        ),
    )
    .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"{}");
    let served = server.join().unwrap().unwrap();
    assert_eq!(
        served.request,
        format!(
            "GET /api/v2/device-info?system=parsed HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
    );
    assert_eq!(served.alpn.as_deref(), Some(&b"http/1.1"[..]));
}

#[test]
fn pinned_key_is_accepted_tls12() {
    let c = test_cert();
    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_2),
        json_response("[1]"),
        false,
    );
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    let resp = send(&t, &Request::get("/x", vec![])).unwrap();
    assert_eq!(resp.body, b"[1]");
    server.join().unwrap().unwrap();
}

#[test]
fn other_key_is_a_pin_mismatch() {
    let c = test_cert();
    let pinned = Sha256([0x42; 32]);
    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_3),
        json_response("{}"),
        false,
    );
    let t = transport(addr, PinPolicy::Pinned(pinned), TIMEOUT);
    let err = send(&t, &Request::get("/x", vec![])).unwrap_err();
    assert_eq!(err.delivery(), Delivery::NotSent);
    match err {
        Error::PinMismatch {
            scanner,
            pinned: p,
            presented,
        } => {
            assert_eq!(scanner, "127.0.0.1");
            assert_eq!(p, pinned);
            assert_eq!(presented, c.spki);
        }
        other => panic!("expected PinMismatch, got {other:?}"),
    }
    // The server never saw a request.
    assert!(server.join().unwrap().is_err());
}

/// The pinned certificate, but the server can't sign with its key: the
/// handshake signature check must fail, for both TLS versions.
#[test]
fn handshake_signature_is_verified() {
    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let shown = test_cert();
        let signer = test_cert();
        let (addr, server) = serve_once(
            impostor_config(&shown, &signer, version),
            json_response("{}"),
            false,
        );
        let t = transport(addr, PinPolicy::Pinned(shown.spki), TIMEOUT);
        match send(&t, &Request::get("/x", vec![])) {
            Err(Error::Tls(e)) => {
                let text = e.to_string();
                assert!(
                    text.contains("signature") || text.contains("Signature"),
                    "{version:?}: {text}"
                );
            }
            other => panic!("{version:?}: expected a TLS signature error, got {other:?}"),
        }
        assert!(server.join().unwrap().is_err());
    }
}

#[test]
fn content_length_framing_ignores_trailing_bytes() {
    let c = test_cert();
    let mut raw = json_response("{\"a\": 1}");
    raw.extend_from_slice(b"TRAILING GARBAGE");
    let (addr, server) = serve_once(server_config(&c, ProtocolVersion::TLSv1_3), raw, false);
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    let resp = send(&t, &Request::get("/x", vec![])).unwrap();
    assert_eq!(resp.body, b"{\"a\": 1}");
    assert_eq!(resp.header("accept-ranges"), Some("bytes"));
    server.join().unwrap().unwrap();
}

#[test]
fn close_framing_without_content_length() {
    // Clean close (close_notify): the body is complete.
    let c = test_cert();
    let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<html>403</html>".to_vec();
    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_3),
        raw.clone(),
        false,
    );
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    let resp = send(&t, &Request::get("/", vec![])).unwrap();
    assert_eq!(resp.status, 403);
    assert_eq!(resp.body, b"<html>403</html>");
    server.join().unwrap().unwrap();

    // TCP close without close_notify: the client can't tell a complete body from
    // a truncated one, so it refuses it.
    let (addr, server) = serve_once(server_config(&c, ProtocolVersion::TLSv1_3), raw, true);
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    let err = send(&t, &Request::get("/", vec![])).unwrap_err();
    assert!(matches!(err, Error::Http(_)), "{err:?}");
    server.join().unwrap().unwrap();
}

/// A server that sends the head of a 1000-byte response and then one body byte
/// every `pace`, so no single read ever times out.
fn trickle_server(c: &TestCert, pace: Duration) -> (SocketAddr, JoinHandle<()>) {
    let config = server_config(c, ProtocolVersion::TLSv1_3);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut stream = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
        let _ = stream.flush();
        for _ in 0..1000 {
            std::thread::sleep(pace);
            if stream
                .write_all(b"x")
                .and_then(|()| stream.flush())
                .is_err()
            {
                return;
            }
        }
    });
    (addr, handle)
}

/// The inactivity timeout never fires against a peer that trickles; the total
/// request deadline still ends the request.
#[test]
fn trickling_body_hits_the_request_deadline() {
    let c = test_cert();
    let (addr, server) = trickle_server(&c, Duration::from_millis(50));
    let t = transport(addr, PinPolicy::Pinned(c.spki), Duration::from_secs(2))
        .with_deadline(Duration::from_millis(600));
    let start = Instant::now();
    let err = send(&t, &Request::get("/", vec![])).unwrap_err();
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    server.join().unwrap();
}

/// A cancellable request in flight when the token is set is abandoned within
/// about 100 ms; one started after it is refused before connecting; a request
/// without a token (a POST, the cleanup) runs whatever the token says.
#[test]
fn cancel_abandons_or_refuses_cancellable_requests() {
    let c = test_cert();
    let (addr, server) = trickle_server(&c, Duration::from_millis(50));
    let cancel = Cancel::new();
    let t = transport(addr, PinPolicy::Pinned(c.spki), Duration::from_secs(5));
    let setter = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            cancel.cancel();
        })
    };
    let opts = SendOptions {
        cancel: Some(&cancel),
        deadline: None,
    };
    let start = Instant::now();
    let err = t.send(&Request::get("/", vec![]), &opts).unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    setter.join().unwrap();
    server.join().unwrap();

    // Refused before connecting: nobody listens there.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let t2 = transport(closed, PinPolicy::Pinned(c.spki), TIMEOUT);
    assert!(matches!(
        t2.send(&Request::get("/", vec![]), &opts),
        Err(Error::Cancelled)
    ));

    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_3),
        json_response("{}"),
        false,
    );
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    assert!(cancel.is_cancelled());
    let post = Request::post("/api/v2/scan-control/", serde_json::json!({"mode": "end"}));
    assert_eq!(send(&t, &post).unwrap().body, b"{}");
    server.join().unwrap().unwrap();
}

/// The request's own deadline ends it earlier than the transport's.
#[test]
fn an_earlier_deadline_ends_the_request() {
    let c = test_cert();
    let (addr, server) = trickle_server(&c, Duration::from_millis(50));
    let t = transport(addr, PinPolicy::Pinned(c.spki), Duration::from_secs(5));
    let start = Instant::now();
    let opts = SendOptions {
        cancel: None,
        deadline: Some(start + Duration::from_millis(400)),
    };
    let err = t.send(&Request::get("/", vec![]), &opts).unwrap_err();
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert!(start.elapsed() < Duration::from_secs(2));
    server.join().unwrap();
}

#[test]
fn truncated_body_is_an_error() {
    let c = test_cert();
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec();
    let (addr, server) = serve_once(server_config(&c, ProtocolVersion::TLSv1_3), raw, false);
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    assert!(matches!(
        send(&t, &Request::get("/", vec![])),
        Err(Error::Http(_))
    ));
    server.join().unwrap().unwrap();
}

/// A peer that accepts TCP and then says nothing: the handshake times out, and
/// the request was never sent.
#[test]
fn a_silent_server_is_a_connect_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let holder = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_secs(2));
        drop(s);
    });
    let t = transport(addr, PinPolicy::Capture, Duration::from_millis(300));
    let start = Instant::now();
    let err = send(&t, &Request::get("/", vec![])).unwrap_err();
    assert!(matches!(err, Error::Connect { .. }), "{err:?}");
    assert_eq!(err.delivery(), Delivery::NotSent);
    assert!(start.elapsed() < Duration::from_secs(2));
    holder.join().unwrap();
}

/// The response head arrives, the body never does.
#[test]
fn stalled_body_times_out() {
    let c = test_cert();
    let config = server_config(&c, ProtocolVersion::TLSv1_3);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut stream = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab");
        let _ = stream.flush();
        std::thread::sleep(Duration::from_secs(2));
    });
    let t = transport(addr, PinPolicy::Pinned(c.spki), Duration::from_millis(300));
    let err = send(&t, &Request::get("/", vec![])).unwrap_err();
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    server.join().unwrap();
}

#[test]
fn connection_refused_is_a_connect_failure() {
    // Bind and drop to get a port nobody listens on.
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let t = transport(addr, PinPolicy::Capture, TIMEOUT);
    assert!(matches!(
        send(&t, &Request::get("/", vec![])),
        Err(Error::Connect { .. })
    ));
}

#[test]
fn fetch_certificate_describes_the_leaf() {
    let c = test_cert();
    let config = server_config(&c, ProtocolVersion::TLSv1_3);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut conn = ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                break;
            }
        }
        // Wait for the client's close_notify; no HTTP request must arrive.
        let mut stream = StreamOwned::new(conn, tcp);
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        rest
    });
    let info = tls::fetch_certificate(addr, TIMEOUT).unwrap();
    assert_eq!(info.spki_sha256, c.spki);
    assert_eq!(info.cert_sha256, Sha256::digest(&c.cert));
    assert_eq!(info.subject, "C=JP, O=Test, CN=ScanSnap");
    assert_eq!(info.key_algorithm, "ECDSA P-384");
    assert!(!info.has_san);
    assert!(
        server.join().unwrap().is_empty(),
        "no application data expected"
    );
}

#[test]
fn a_client_over_https_reads_problem_bodies() {
    let c = test_cert();
    let body = "{\n\"error_code\": 0,\n\"instance\": \"/api/v2/init-function/connector-info\",\n\
                \"status\": 401,\n\"title\": \"no_session\",\n\"type\": \"about:blank\"\n}";
    let raw = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/problem+json; charset=UTF-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_3),
        raw.into_bytes(),
        false,
    );
    let client = Client::new(
        Arc::new(transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT)),
        LocalId([0x11; 16]),
    );
    let err = client.hardware_status().unwrap_err();
    let api = err.api().expect("an API error");
    assert_eq!(api.status, 401);
    assert_eq!(api.title(), Some("no_session"));
    assert_eq!(err.delivery(), Delivery::Refused);
    server.join().unwrap().unwrap();
}

/// A POST goes out with its compact JSON body and the bearer token.
#[test]
fn posts_carry_their_json_body() {
    let c = test_cert();
    let (addr, server) = serve_once(
        server_config(&c, ProtocolVersion::TLSv1_3),
        json_response("{}"),
        false,
    );
    let t = transport(addr, PinPolicy::Pinned(c.spki), TIMEOUT);
    let req = Request::post("/api/v2/session/", serde_json::json!({"mode": "delete"}))
        .with_bearer(&snapctl::types::Token::new("T0KEN"));
    send(&t, &req).unwrap();
    let served = server.join().unwrap().unwrap();
    assert_eq!(
        served.request,
        format!(
            "POST /api/v2/session/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
             Authorization: Bearer T0KEN\r\nContent-Type: application/json; charset=UTF-8\r\n\
             Content-Length: 17\r\n\r\n"
        )
    );
}
