# snapctl architecture

This is the design of snapctl: a Linux CLI and library that drive a Ricoh/PFU
ScanSnap iX2500 over Wi-Fi. The protocol itself is specified in
[protocol.md](protocol.md); this document says how the code is organised around
it and why. Section references like "protocol §9.2" point into protocol.md
(numbering fixed in section 1.2 below).

## 0. Principles

- **One synchronous library, one thin binary.** The protocol is strict
  request/response, one request per TLS connection, a few JPEGs per page
  (protocol §3, §4). Async buys nothing. Concurrency is limited to the session
  keep-alive thread and the optional UDP listener, both `std::thread`.
- **Wire formats are pure.** Every datagram, HTTP request, JSON body, ZIP and
  multipart body is built and parsed by functions without I/O (`protocol::*`,
  request builders in `api::*`). I/O sits behind two seams: the `Transport`
  trait (HTTPS) and the UDP sockets in `net::*`.
- **The types encode the protocol's rules.** Session-bound calls exist only on
  a `Session`; a session, a settings lock and a scan job clean up on drop;
  secrets (`AuthKey`, session token) cannot be printed by accident.
- **Comments explain the protocol.** They say what a field means and cite the
  protocol section (`// protocol §8.2: only the connector selected on the panel
  gets the scan lock`). Where the protocol has a real unknown, they cite
  protocol §15.
- **Wire compatibility is a tested contract.** Every byte that goes to the
  scanner is pinned by golden tests; changing one is a deliberate act that
  shows in the diff (section 13).

## 1. Documentation layout

```
README.md                  what snapctl is, install, usage, files, contributing rules
docs/protocol.md           the protocol specification (authoritative)
docs/architecture.md       this document
```

### 1.1 protocol.md content rules

protocol.md describes what the protocol **is**: formats, endpoints, sequences,
rules, error meanings. Where the official client and the device behave
differently it states the device's behaviour. It carries no source tags,
experiment numbers or dates (one "Sources" section at the top says how it
was learned), and no implementation plan. Genuine unknowns are collected in
§15 with one neutral sentence each.

### 1.2 protocol.md section numbering (fixed; code comments cite these)

| § | Title | Content |
|---|---|---|
| 1 | Overview | transports, ports, host identity, RED mode |
| 2 | Discovery | 2.1 probe (32 B), 2.2 reply (164 B), 2.3 sending rules (unicast, reply port, retries) |
| 3 | Transport and TLS | TLS versions, ALPN, certificate facts, 3.1 trust on first use (pin SPKI, verify handshake signature, ignore dates/SAN) |
| 4 | HTTP API conventions | 4.1 requests (paths, trailing slash on writes, `{"mode","parameters"}`, no URL encoding, headers, `connector_id`), 4.2 problem+json errors, 4.3 endpoint table |
| 5 | Read-only endpoints | 5.1 device-info (keys, app query), 5.2 hardware-status (48-byte layout), 5.3 network-config |
| 6 | Pairing | 6.1 `local_id`, 6.2 panel approval (auth-info create/poll/cancel, challenge response), 6.3 session create/delete, 6.4 connector registration (record, `selected`), 6.5 keep-alive, 6.6 unregister, 6.7 what persists where |
| 7 | Profiles and the panel's host list | 7.1 how the list is made, 7.2 `GET profiles`, 7.3 `apply` (multipart, ZIP), 7.4 the profile template, 7.5 the setup sequence (registration in the same session) |
| 8 | Device lock | 8.1 lock/unlock bodies, `system_time`, function types, 8.2 the selection rule (0x0999) |
| 9 | Scan job | 9.1 start (status check, lock, device-info, task, begin), 9.2 page loop (blocks, sides, which entries carry an image), 9.3 between batches, 9.4 end and cleanup, 9.5 host cancel |
| 10 | Scan task encoding | 10.1 SET WINDOW descriptors and window lengths, 10.2 MODE SELECT pages, 10.3 SCANNER CONTROL, 10.4 SEND gamma curve, 10.5 `edge_image_process`, 10.6 per-batch state |
| 11 | Pages | 11.1 `images/info` metadata fields, 11.2 image format (processed JPEG, long-page height), 11.3 orientation |
| 12 | Errors | 12.1 `error_code` values (per endpoint), 12.2 `detected` sense strings |
| 13 | Notifications | 13.1 the 68-byte datagram and commands, 13.2 polling fallback |
| 14 | Device state machine | |
| 15 | Open questions | unknowns, neutral wording |

## 2. Module layout

```
src/
  lib.rs              crate docs, module tree, re-exports (Error, Result)
  error.rs            Error, Delivery, ApiError, Problem
  types.rs            LocalId, MacAddr, Sha256, AuthKey, Token, Side, ScanMode
  cancel.rs           Cancel (Ctrl-C token, interruptible sleeps)
  env.rs              Env (clock and random IDs; fixed in tests)
  redact.rs           secret-key redaction, <LID> replacement, the dump's JSON layout
  protocol/           pure wire formats, no I/O
    mod.rs
    discovery.rs      Probe, Reply                       protocol §2
    notification.rs   Notification, Command               protocol §13.1
    hw_status.rs      HwStatus, HwFlags, Owner            protocol §5.2
    sense.rs          Detected, Sense, SenseKind, ErrorCode   protocol §12
    task.rs           ScanSettings, BatchState, build_task    protocol §10
    page.rs           PageMeta (images/info entries)      protocol §11.1
    profile.rs        profile.json, info.json, archive, multipart   protocol §7.3, §7.4
    netfolder.rs      network folder profiles, encoding of the login   protocol §7.6
    zip.rs            ZipOutputStream-compatible writer, reader      protocol §7.3
  transport/
    mod.rs            Request, Body, Response, Transport
    http1.rs          write_request, read_response (HTTP/1.1 framing)
    tls.rs            PinnedVerifier, PinPolicy, CertInfo, fetch_certificate   protocol §3
    https.rs          HttpsTransport (TCP + rustls, deadlines, cancel)
    sim.rs            Simulator, Recorder, Script
  api/                typed client for /api/v2, grouped by concern
    mod.rs            Client, Session, check(), body helpers
    device.rs         device-info, hardware-status, network-config     protocol §5
    auth.rs           panel approval                                   protocol §6.2
    session.rs        session create/delete, Session RAII, keep-alive  protocol §6.3, §6.5
    connector.rs      connector-info get/register/delete               protocol §6.4, §6.6
    lock.rs           lock, unlock, keep_alive, SettingsLock RAII      protocol §8
    scan.rs           task register, begin/cancel/notify/end, images/info, images, images delete, scan-profile   protocol §9
    profiles.rs       GET profiles, apply                              protocol §7.2, §7.3
  ops/                device-level operations (the flows)
    mod.rs            re-exports HostInfo
    pair.rs           pair, unpair
    profile.rs        install, install-folder, show, remove
    scan.rs           scan job: ScanOptions, Page, JobSummary
  net/
    discovery.rs      discover(), local_ip_for(), local_mac_for()      protocol §2.3
    listen.rs         UDP Listener + Dedup, HwPoller + poll loop       protocol §13
  output/
    jpeg.rs           SOF parse, height patch, EXIF orientation
    pdf.rs            JPEG pages → PDF
    orient.rs         Rotation, tesseract OSD
  config.rs           config.toml
  state.rs            state.json (+ the profile backup directory)
  main.rs             `mod cli; fn main()`
  cli/                binary-only modules
    mod.rs            Cli (clap), dispatch, exit codes
    context.rs        Ctx: paths, config, state, transport choice (live / dry-run)
    interrupt.rs      Ctrl-C handling
    render.rs         human / --json output helpers
    pages.rs          page output: height repair, rotation, PDF/JPEG files
    commands/         discover.rs cert.rs info.rs status.rs net.rs pair.rs
                      profile.rs scan.rs listen.rs
```

## 3. Core types (`types.rs`, `cancel.rs`, `env.rs`)

The value types:

- `LocalId([u8; 16])`: wire form 32 upper-case hex (protocol §6.1; lower case is
  rejected by the scanner). `redacted()` = first 4 hex digits + `…`.
  `non_zero()` maps the all-zero ID ("nobody / every host") to `None`.
- `MacAddr`, `Sha256` (pins and fingerprints; colon form for display, plain hex
  in state.json), `AuthKey` (secret: `Debug`/`Display` print `<redacted>`,
  `expose()` only for the wire and the state file), `Side` (front/back, window
  id 0x00/0x80), `ScanMode` (simplex/duplex, block step 1/2).

The service types:

- `Token`: the session token, a secret like `AuthKey` (redacted `Debug` and
  `Display`, `expose()` only for the `Authorization` header).
- `Cancel`: `Arc<AtomicBool>` newtype with `cancel()`, `reset()`,
  `is_cancelled()`, `check()` and `sleep(d)` (sleeps in ≤100 ms steps, returns
  `false` when cancelled). Owned by the `Client` (section 5.1); the binary's
  Ctrl-C handler holds a clone.
- `Env`: the clock and the source of random 16-byte IDs (the lock's
  `system_time`, the ZIP timestamp, a new `prof_id`, the random ID of the
  profile count). `Env::system()` by default, `Env::fixed(now)` in tests.

## 4. Transport (`transport/`)

### 4.1 Request, Body, Response

```rust
pub enum Method { Get, Post }
pub struct Request {
    pub method: Method,
    pub path: String,                    // absolute, "/api/v2/..."
    pub query: Vec<(String, String)>,    // ordered, joined without URL encoding (protocol §4.1)
    pub bearer: Option<Token>,           // Authorization: Bearer <token>
    pub body: Body,
}                                        // Debug = dump(): never shows a secret
pub enum Body {
    None,
    Json(serde_json::Value),             // Content-Type: application/json; charset=UTF-8
    Form { json: Value, content_type: String, bytes: Vec<u8> },
        // the profile upload: `bytes` go on the wire, `json` is its json_data part (for logs)
}
pub struct Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
pub struct SendOptions<'a> { pub cancel: Option<&'a Cancel>, pub deadline: Option<Instant> }
pub trait Transport: Send + Sync { fn send(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response>; }
```

`Request::validate()` (no CR/LF/space/`#`/`?`/`&` injection into the request
line or headers, a visible-ASCII token) runs in `write_request`.
`Request::dump()` is the human dump used by `-vv` and `--dry-run` (section
10); its format is frozen (section 13.2) and masks the
approval `response` (query and body). `SendOptions::cancel` makes a request
cancellable (section 11); `deadline` ends it earlier than the transport's own
deadline (the approval polls).

### 4.2 HTTP/1.1 codec (`http1.rs`)

`write_request` / `read_response`:

- Head: `<METHOD> <path>[?k=v&...] HTTP/1.1`, `Host: <ip>` (`<ip>:<port>` only
  if the port isn't 443), `Connection: close`, then `Authorization: Bearer …`
  if set, then for a body `Content-Type` and `Content-Length`, `Content-Length:
  0` for a body-less POST, blank line, body. CRLF line ends.
- JSON bodies are `serde_json::to_vec(&Value)`: compact, keys sorted
  (serde_json without `preserve_order`; this must stay so, section 13.1).
- Response: `httparse` head (≤64 KiB, ≤64 headers), interim 1xx skipped,
  chunked refused, `Content-Length` body (trailing bytes dropped), otherwise
  body to an authenticated EOF (TLS close_notify); body cap 64 MiB.

### 4.3 TLS pinning (`tls.rs`)

`PinnedVerifier` with `PinPolicy::Pinned(spki_sha256)` or
`PinPolicy::Capture`, created **per connection** (it records that
handshake's outcome); connections share only the `PinPolicy`. It ignores SAN, server name, dates and chain, records the
presented leaf, rejects another SPKI (and records `(pinned, presented)` so the
caller reports `Error::PinMismatch`), and **always verifies the handshake
signature** with the ring provider's `verify_tls12_signature` /
`verify_tls13_signature` (protocol §3.1). rustls with the ring provider,
TLS 1.3 + 1.2, ALPN `http/1.1`, SNI off. `fetch_certificate(addr, timeout)`
does a handshake only (capture policy) and returns `CertInfo` (subject, issuer, validity, key
algorithm, SAN presence, SPKI and certificate SHA-256).

### 4.4 HttpsTransport (`https.rs`)

`HttpsTransport::new(addr, PinPolicy)`, one TCP + TLS connection per request:

- inactivity timeout per connect/read/write (default 50 s, the scanner's own
  client's value, `with_timeout`) and a total deadline per request (default
  120 s, `with_deadline`, or the request's earlier `SendOptions::deadline`);
- a cancellable request (`SendOptions::cancel`) is refused with
  `Error::Cancelled` before any I/O once the token is set, and abandoned within
  about 100 ms while it waits for data; the TCP connect itself is not
  interruptible and is bounded by the inactivity timeout. Requests without a
  token (every POST, the cleanup) run to completion;
- failures before the request is written are "not sent" (section 9): TCP
  connect and handshake I/O failures are `Error::Connect`, a rejected key
  `Error::PinMismatch`, another handshake failure `Error::Tls`; afterwards
  socket timeouts are `Error::Timeout`, TLS failures `Error::Http`;
- `debug` log line per request and response (method, path, status, size),
  `trace` the redacted dump.

### 4.5 Simulator, Recorder, Script (`sim.rs`)

- `Simulator`: a deterministic in-process scanner answering every endpoint the
  ops use. Its fixed replies are: session
  token `DRY-RUN-SESSION`, challenge `00112233445566778899AABBCCDDEEFF`,
  approval status 0 with key `DRY-RUN-AUTH-KEY`, connector `result_code` 0,
  `begin` `detected` `success`, an all-zero hardware status, empty device-info,
  `images/info` with one entry per side of the requested mode and
  `end_of_scan` on the last, a 35-byte JPEG for `images`, `scan-profile` `{}`.
  It also keeps one piece of state: **profiles**. Before any `apply`, `GET profiles`
  answers HTTP 500 `error_code` 1 with `total_number` 0 for every ID. An
  `apply` stores the uploaded ZIP (extracted from the multipart
  body); afterwards `GET profiles?local_id=<us>` returns that ZIP (or the
  no-profiles answer if it holds none) and any other ID gets the no-profiles
  answer with `total_number` = the stored count. This lets the profile
  verification run unchanged under `--dry-run`: the ops have no dry-run
  switch, and the read-back GETs are always sent.
- `Recorder<T: Transport>`: wraps a transport. `Recorder::new` keeps every
  `Request` (`requests()`, `take()`; tests only), `Recorder::printing(inner,
  sink)` writes each `Request::dump()` to the sink and keeps nothing.
  `--dry-run` = `Recorder::printing(Simulator::new(), stdout)`.
- `Script`: a queue of replies (`push`, `push_json`, `push_err`, and
  `push_stall` for a peer that never answers until the request's own token is
  set), recording each request and whether it was sent cancellable
  (`sent()`), for error paths, cancellation and keep-alive tests.
- All three refuse a cancellable request whose token is set, like the real
  transport.

### 4.6 `--dry-run`

`--dry-run` is the honest answer to "what will this command send?" and the
instrument for comparing a command with the wire goldens (section 13.2). It is
only a different `Transport` (4.5), not a gate in the flows. Rules:

- applies to every command that uses the HTTPS API (`info`, `status`, `net`,
  `pair`, `unpair`, `profile *`, `scan`, `listen`); `discover` and `cert`
  reject it (usage error: they speak UDP / raw TLS, nothing to simulate);
- performs **no network I/O at all**: no discovery probe (RED mode assumed on),
  no TLS, no local route/MAC lookup (the connector record gets `0.0.0.0` and
  `00:00:00:00:00:00`);
- **creates and writes no files**: state is loaded if it exists, else a
  throw-away state with a fresh `local_id`; no state save, no backup, no scan
  output; `scan` ends with `dry run: N page(s)`;
- prints each request in the dump format on stdout, in order.

## 5. API client (`api/`)

### 5.1 Client and Session

```rust
#[derive(Clone)]
pub struct Client { transport: Arc<dyn Transport>, local_id: LocalId, cancel: Cancel, env: Env }

pub struct Session<'c> { client: &'c Client, token: Option<Token>, keepalive: Option<KeepAlive> }
```

- `Client::new(transport, local_id)` with `.with_cancel(Cancel)` and
  `.with_env(Env)`. The client is the one owner of identity, cancellation and
  environment; every session and flow borrows it.
- `Client` holds the session-less endpoints: `device_info`, `hardware_status`,
  `network_config`, the approval calls (`auth_create`, `auth_poll(response,
  deadline)`, `auth_cancel`, protocol §6.2: sent without a session) and
  `open_session(key: Option<&AuthKey>) -> Result<Session>`. A refusal for the
  key (401, or 400 `invalid_parameter` with `error_code` 0) is
  `Error::AuthKeyRequired { had_key }`.
- Every bearer-token call is a method on `Session` (`connector_info`,
  `register_connector(&HostInfo)`, `delete_connector`, `lock`, `unlock`,
  `keep_alive`, `register_task`, `begin`, `cancel_scan`, `notify`, `end`,
  `images_info`, `image`, `delete_images`, `scan_profile`, `profiles_of`,
  `total_profiles`, `apply_profiles`, plus `hardware_status` / `device_info`).
  A session-bound request without a session cannot be written.
- Request kinds (section 11): GETs are foreground requests, sent with the
  client's `Cancel`; POSTs change state and are never cancelled.
- `Session` is RAII: `close(self) -> Result<()>` stops the keep-alive and sends
  `session delete`, reporting errors; `Drop` does the same best-effort
  (warning on failure). `start_keepalive(period)` spawns the thread that sends
  `GET hardware-status` with the token every period (protocol §6.5; the scan
  command uses 10 s). The thread has its own stop token: stopping abandons a
  keep-alive request in flight, then the thread is joined, then the session
  is deleted.

### 5.2 Request builders and reply types

The builders are private functions next to their client methods
(`session::create_parameters`, `auth::parameters`, `connector::connector_info`,
`scan::begin_parameters`, `device::hardware_status_request`, …). The golden
tests reach every one of them through the public `Client`/`Session` API and a
`Recorder` (section 13.2). Bodies come from `api::body(mode, parameters)`
(`{"mode": ..}`, `parameters` omitted when null) and `api::connector_id`
(`{"local_id": "<HEX>"}`, never `account_id`). `begin` sends `other_info`
(`prof_id`, `manual_combine`, also when false) whenever the profile ID is
non-empty; a missing or empty `detected` in its reply is success.

Reply types stay lenient where the device is (numbers as strings, unknown
fields kept): `DeviceInfo` + `DeviceSummary`, `NetworkConfig` +
`NetworkSummary`, `ConnectorRecord`, `AuthStatus`, `PageInfo`,
`ProfilesRead` (+ the raw body in `ProfilesReply`).

### 5.3 Response checking

`api::check(&Request, Response) -> Result<Response>`: 2xx passes; anything
else becomes `Error::Api(ApiError)` (section 9) carrying the status, the path,
the parsed problem+json (if any) and a redacted excerpt. A refused credential
exchange (`/api/v2/session…`) keeps only the body's size and the problem's
allowlisted fields (`Problem::credential_safe`: the numbers, and the documented
`title`, `type` and `mode` values), since any string in it could echo a secret.
Non-2xx bodies are logged at `debug`, redacted. Contextual meanings of
`error_code` are applied at the endpoint: `images/info` retries 500/1,
`profiles_of` reads 500/1 as the "owns no profiles" answer with the counts of
its `extension` (protocol §7.2), the scan job maps a 500/0x0999 lock refusal.

### 5.4 Locks (`api/lock.rs`)

`lock_or_release(session, function)` is the one way the flows take a lock:
`lock`, and if that fails with `Delivery::Unknown` (sent, reply lost), an
`unlock` follows before the error is returned; a refusal or a lock never sent
needs none. `SettingsLock::acquire(session)` sends `GET hardware-status`
(locked → `Error::Busy`, whoever is selected, because bytes 24..39 are the
selection and not the lock holder, protocol §5.2), then `lock_or_release` 2;
`release()` unlocks and reports, `Drop` unlocks best-effort.

## 6. Device operations (`ops/`)

The flows take the `Client` or a `Session` borrowed from it; `HostInfo {
connector_name, device_name, ipv4, mac, notification_port }` describes this
host. The request sequences below are the contract (section 13). "Session"
means `Client::open_session(key)` and its `close()`/drop at the end.

### 6.1 pair (`ops::pair`)

```rust
pub struct PairOptions { pub host: HostInfo, pub profile_name: String, pub auth_key: Option<AuthKey>,
                         pub red_mode: bool, pub reapprove: bool,
                         pub approval_timeout: Duration, pub approval_poll: Duration }
pub trait PairEvents {                                   // implemented by the CLI
    fn approval_pending(&mut self, timeout: Duration);    // "approve this PC on the panel"
    fn approved(&mut self, key: &AuthKey) -> Result<()>;  // persist the key at once
    fn before_profile_change(&mut self, before: &[u8]) -> Result<()>;   // backup (8.3)
}
pub fn pair(client: &Client, opts: &PairOptions, ev: &mut dyn PairEvents) -> Result<PairOutcome>;
pub fn request_approval(client: &Client, timeout: Duration, poll: Duration) -> Result<AuthKey>;
```

Sequence (protocol §6.2–6.4, §7.5):

0. The profile name is validated (nothing is sent for a bad one).
1. If `red_mode` and (no stored key or `reapprove`): `request_approval`:
   `POST session/auth-info/` `create` (no token) → `GET
   session/auth-info?local_id&target=1&response` every `approval_poll` (1 s)
   until a final status or the timeout; each poll is bounded by the remaining
   monotonic deadline, so a poll reply lost at the deadline is our timeout.
   Approved → `ev.approved(key)` right away (so a later
   failure doesn't cost another approval). Denied / expired on the panel →
   `Error::ApprovalDenied` / `ApprovalExpired`, no cancel; our timeout
   (`ApprovalTimeout`), a cancel (also of a poll in flight), a failed poll or
   an unknown status first send `POST session/auth-info/` `cancel` with
   `target` and `response`.
2. Session with the key. A cancel is checked here (nothing registered yet).
3. `GET init-function/connector-info?local_id&detail=0`; `result_code` 1 = we
   are registered already (`newly_registered` is the opposite).
4. `POST init-function/connector-info/` `register`, `selected: 0`, record built
   from `HostInfo` (protocol §6.4; never `selected: 1`). `detail=0` returns
   only `result_code`, so a stored record is never reused.
5. Always: the profile check of `ops::profile` from its step 3 on (no second
   registration): installed if this host owns none, a no-op otherwise. So a
   pairing whose upload failed earlier is repaired by pairing again.
6. Session delete.

`PairOutcome { new_auth_key, newly_registered, profile: ProfileChange }`.

### 6.2 unpair

Session → `POST term-function/connector-info/` `delete` → session delete
(protocol §6.6). Profiles are left alone (whether the scanner drops them with
the connector is protocol §15); the README recommends `profile remove` first.

### 6.3 profile install / install-folder / show / remove (`ops::profile`)

`ProfileChange { applied, own_before, own_after, total_before, total_after,
profiles: Vec<ProfileSummary> }`; `ProfileListing { own, total, raw }`. A
`backup: &mut dyn FnMut(&[u8]) -> Result<()>` receives the raw `GET profiles`
reply from before a change, before the lock; its error aborts the change.

**install(session, host, name, backup)** (protocol §7.5):

1. `GET device-info/hardware-status`
2. `GET connector-info?detail=0`, `POST connector-info/ register` (`selected: 0`)
   (`pair` has done these already)
3. `GET profiles?local_id=<us>`; `total_before` from its
   `extension.total_number`, else from `GET profiles?local_id=<random>` (also
   on the no-op path); if we own profiles already → done (`applied: false`)
4. expected total = `total_before − own_before + count` (checked: own >
   total is `Error::Unexpected`); refuse above 100 before anything changes
5. `backup(pre-image)`; a cancel stops here
6. `SettingsLock::acquire`: `GET hardware-status` (locked → `Error::Busy`),
   `POST init-function/device/` `lock` `function_type` 2; a cancel between
   lock and upload unlocks and stops
7. `POST profiles/` `apply` (multipart: `json_data` + ZIP)
8. `unlock` `function_type` 2 (always, also after a failed or lost apply)
9. `GET profiles?local_id=<us>`, `GET profiles?local_id=<random>`; error
   `ProfileCheck` unless we own exactly `count` and the total is the expected
   one. This detects unexpected count changes; it can't prove the other hosts'
   profiles are unchanged.

**install_folder(session, host, spec, backup)**: the same steps for a network
folder profile (protocol §7.6), without the no-op: our other profiles are
uploaded again as the exact texts received (`profile::raw_profiles`), a folder
profile with the same name is replaced, another kind with that name is an error.
For its part `install` counts only profiles that aren't folder profiles, and
keeps those.

**show(session)**: `GET profiles?local_id=<us>`, plus `GET
profiles?local_id=<random>` for the total when the reply has none.

**remove(session, host, backup)**: `GET profiles?local_id=<us>`, the total as
in step 3; if we own none → done. Else steps 1–2 (registration in the same
session is required for `apply`, protocol §7.5), then 4–9 with an empty list
(`{"version":10}`, `info.json` `{"total_number":0}`); without the
registration the scanner refuses the `apply` with 0x0999.

### 6.4 scan job (`ops::scan`)

```rust
pub struct ScanOptions { pub settings: ScanSettings, pub prof_id: Option<String>,
                         pub continue_batches: bool, pub poll_interval: Duration }
pub struct Page { pub batch: u32, pub block: u32, pub side: Side, pub feed: Feed,
                  pub meta: PageMeta, pub jpeg: Vec<u8> }
pub enum JobEnd { Finished, HostCancel, PanelCancel }
pub struct JobSummary { pub batches: u32, pub pages: u32, pub end: JobEnd }
pub fn scan(session: &Session<'_>, opts: &ScanOptions,
            on_page: &mut dyn FnMut(Page) -> Result<()>) -> Result<JobSummary>;
```

A callback rather than an iterator: cleanup must send fallible requests whose
errors are reported, the batch loop interleaves hardware-status polling, and a
callback keeps "the job owns the lock" in one stack frame. A private
`Cleanup` (session, `began`, pages, done) runs the end-of-job plan once: from
`scan` with the outcome, or from its `Drop` with "error" if the job was left
early (a panic in the callback). This replaces `catch_unwind`.

Sequence (protocol §9):

1. `ScanSettings::validate`, build the first task (fails before anything is sent).
2. `GET hardware-status`. Locked while the selected host (bytes 24..39) isn't
   us → `Error::Busy`, nothing else sent. This is a heuristic: those bytes
   name the selected host, not the lock holder; with us selected the lock
   request decides. Cancelled (also: the read refused for a cancel) →
   `JobSummary { end: HostCancel, batches: 0 }`, nothing else sent.
3. `lock_or_release` with `function_type` 1. A 500 with `error_code` 0x0999
   while another host (or none) was selected → `Error::NotSelected { selected
   }` (protocol §8.2); with us selected the scanner's refusal is returned
   as is.
4. First batch only: `GET device-info?<before_scan query>`; failure is logged.
5. `POST scan-control/task/` `register` (`connector_id`, `task`).
6. `POST scan-control/` `begin` (`control_function` {`scan_mode` 3,
   `application_type` 1}, `other_info` with a non-empty `prof_id`). `began` is
   set unless the request was refused or never sent (`Error::delivery()`):
   a 200 with a sense, or a malformed or lost reply, still started the job. A
   sense ends the job with `Error::Sense`.
7. Page loop (protocol §9.2), one block cursor for the whole job (a later
   batch continues the numbering): `GET
   scan-control/images/info?local_id&mode&image_block_num` (retried up to 3
   times, 500 ms apart, on 500/`error_code` 1; the wait is interruptible).
   Every entry of the reply is handled before `end_of_scan` stops the loop:
   a sense in `detected` fails (a hopper-empty sense on the end-of-scan entry
   ends the batch quietly); an entry without `front`/`back` source carries no
   image; blank-flagged sides are skipped; `data_size` 0 means "not ready";
   every other side is fetched with `GET
   scan-control/images?local_id&image_block_num` (duplex back from N+1 if the
   reply's metadata has a front, also a skipped one, else N) and handed to
   `on_page`. An end-of-scan side whose fetch is refused (an error reply) or
   empty ends the batch with a warning; a transport failure stays an error.
   The block advances by 1 (simplex) / 2 (duplex) when a side was fetched,
   skipped as blank, or is an image-less end. Guards: 60 idle replies →
   `Error::Timeout`; block > 2000 → `Error::Unexpected`.
8. With `continue_batches`: poll `GET hardware-status` every
   `poll_interval` (protocol §9.3): end-scan → finish; cancel on the panel →
   `PanelCancel`; feed switch bits update the feed; scan button (or paper in
   manual feed) → next batch with `BatchState::continuation()` (and multifeed
   detection off if byte 21 bit 0x02) from step 5.
9. Cleanup, every step attempted (protocol §9.4, §9.5):
   - if `began`: host cancel → `cancel` (`notification_only` `"false"`) →
     `notify` (0xF010, pages + 1); error → `notify` (0xFFFF, pages); then
     `images/` `delete` (1..2000) → `end`;
   - always `unlock` `function_type` 1.
   The job's own error wins; cleanup errors are logged, and after a successful
   job the first cleanup error is returned. The session is closed by its
   owner afterwards.

A host cancel returns `Ok(JobSummary { end: HostCancel, .. })` with the pages
already delivered; a foreground request refused or abandoned for the cancel
(`Error::Cancelled`) counts as a host cancel.

## 7. Wire-format modules (`protocol/`)

### 7.1 Parsers and writers

`discovery.rs` (probe builder, 144/164-byte reply parser, RED mode = status
word top byte bit 0x08, RED flags 0x10, selected ID), `notification.rs`
(68-byte parser/serializer, `Command`, `is_for(us)`), `hw_status.rs` (48-byte
decoder, `HwFlags`, `locked()`, `selected()`, `selection(us)` → `Owner`; the
lock and the selection are separate facts, protocol §5.2), `sense.rs` (sense
parsing, kinds, user messages; fujitsu-table messages keep their "(fujitsu)"
suffix because they are not iX2500-specific), `page.rs` (lenient
`images/info` parser and accessors, `summary()` for `-v`), `profile.rs`
(hand-ordered `profile.json` in the template's key order, `info.json`,
archive, multipart and its inverse `multipart_zip`, `ProfilesRead`,
`validate_name`), `zip.rs` (deflate level 6 via miniz_oxide,
flags 0x0808, data descriptors; reader with CRC check and a 16 MiB limit on
all entries decoded together). `ProfilesRead::parse_zip` refuses a
`profile.json` whose `profiles` isn't a list of objects: an absent list means
none (protocol §7.3), a malformed one is an error, never "owns none".

### 7.2 Error codes (`sense.rs`)

`ErrorCode(i64)` is a newtype with associated constants rather than an enum,
because the same number means different things per endpoint
(protocol §12.1: 1 is "retry" for `images/info`, "no profiles" for `GET
profiles`, "busy" for `auth-info create`):

```rust
impl ErrorCode {
    pub const RETRY: Self = Self(1);          // images/info
    pub const NO_PROFILES: Self = Self(1);    // GET profiles
    pub const MULTIFEED: Self = Self(85);
    pub const JAM: Self = Self(86);
    pub const NOT_PERMITTED: Self = Self(0x0999);  // lock function 1 / apply: connector not selected / not registered in this session
    pub const DEVICE_ERROR: Self = Self(0xF001);
    pub const CANCEL_PRESSED: Self = Self(0xF010);
    pub const FATAL: Self = Self(0xF011);
    pub const FATAL_OTHER: Self = Self(0xFFFF);
    pub fn scan_message(self) -> Option<&'static str>;   // texts for the scan-control family
}
```

### 7.3 Task builder (`task.rs`)

Builds the scan task of protocol §10 byte for byte: window descriptors,
`transfer_length`, mode pages 0x3C, 0x38, 0x35, 0x3A, 0x2B, 0x32, 0x2F, SCANNER
CONTROL, the gamma-1.8 SEND table, `edge_image_process` with four identical
document types, and `BatchState` (first / continuation, multifeed and
paper-protection toggles).

- Whether the 500 mm window (24240) is used is a scanner capability (INQUIRY
  VPD byte 130 bit 0x02, protocol §10.1), and the iX2500 has it;
  `PaperLength::for_settings` returns 24240 for normal pages, so there is no
  setting for it. The 17828 variant is documented in protocol §10.1 but not
  coded.
- `ScanSettings` holds the user-facing fields: `duplex`, `color`,
  `resolution`, `feed`, `long_page`, `paper_size`, `blank_page_removal`,
  `reduce_bleed_through`, `multifeed_detection`, `manual_combine`,
  `compression` (1..=5 → 7, 5, 4, 2, 1), `paper_protection`.
- `build_task(&settings, &BatchState) -> Result<Value>` is the one entry point;
  `mode_selects` and `scanner_controls` take the batch state too.
- `ScanSettings` has no `Deserialize`: the config's `[scan]` table is decoded
  in `config.rs` (8.1).

## 8. Host state and configuration

### 8.1 config.toml (`config.rs`)

`$XDG_CONFIG_HOME/snapctl/config.toml`, or `<dir>/config.toml` with
`--state-dir <dir>`. Missing file = defaults; unknown keys are an error.

```toml
ip = "192.0.2.167"          # scanner IPv4 (else --ip)
connector_name = "snapctl@host" # default snapctl@<hostname>; device_name = the part after '@'
notification_port = 55265       # announced in the connector record; UDP listen port
discovery_port = 55274          # local discovery reply port
output_dir = "/home/u/scans"    # default directory for scan output
rotate = 0                      # 0 | 90 | 180 | 270, clockwise, lossless
auto_rotate = false             # tesseract OSD per page

[scan]                          # defaults for `scan` and `listen`; flags override
duplex = false
color = "auto"                  # auto | color | gray | bw
resolution = "auto"             # auto | dpi150 | dpi200 | dpi300 | dpi400
feed = "normal"                 # normal | continuous | manual
long_page = false
paper_size = "Auto"             # or { Fixed = <code> } (protocol §10.5)
blank_page_removal = false
reduce_bleed_through = false
multifeed_detection = true
manual_combine = false
compression = 3                 # 1..=5
paper_protection = false
```

Unknown keys, at the top level or in `[scan]`, are an error, and the `[scan]`
table is validated when the file is loaded. A legacy `up_to_500mm = true` is
accepted and ignored; `false` is an error naming the reason (the 17828 window
is not offered, 7.3). The CLI's vocabulary (`--dpi 300`, an output format) maps
onto the table in the binary.

### 8.2 state.json (`state.rs`)

`$XDG_STATE_HOME/snapctl/state.json` (or `<dir>/state.json`), format version
1:

```json
{
  "version": 1,
  "local_id": "<32 upper-case hex>",
  "scanners": {
    "<serial>": {
      "auth_key": "<secret>",
      "spki_sha256": "<64 hex>",
      "cert_sha256": "<64 hex>",
      "last_ip": "192.0.2.167",
      "connector_name": "snapctl@host",
      "notification_port": 55265,
      "registered": true
    }
  }
}
```

- Field order and pretty-printing (2-space, trailing newline) are fixed, so
  a load/save round trip of a file is byte-identical. Tests check that
  with synthetic fixtures (`tests/fixtures/state/`): a canonical file with two
  scanners round-trips byte for byte; files with missing fields and with
  `null`s decode to the same values (ID, key, pins) and re-save canonically.
- `local_id` is generated once (UUID v4 bytes) and never changed; a corrupt
  file or another version is an error, never a reset.
- Writes are atomic: exclusive temp file (0600, random name) + fsync + rename
  (first creation: hard link, so a concurrent first run can't overwrite);
  directory created 0700; a group/other-writable directory is refused.
- Loads refuse a state file group or others can read or write, and one in a
  group/other-writable directory (the file holds the keys and the pins).
- Lookups: per scanner by serial; `scanner_by_ip` (unique `last_ip` match);
  `set_last_ip` moves another scanner off a reused address.

### 8.3 Profile backups

Before a profile change (from the `backup` hook / `PairEvents::
before_profile_change` of 6.1 and 6.3, so before the lock and the upload) the
CLI writes the earlier `GET profiles` reply with
`state::write_profile_backup` to `<state dir>/backup/profiles-<UTC
stamp>-<what>.{zip,json}` (dir 0700, file 0600, never overwritten).
The earlier reply is written before anything changes, so a lost apply reply
or a failed read-back still leaves a backup. `--dry-run` writes none.

## 9. Error model (`error.rs`)

One `thiserror` enum for the library; the binary wraps it in `anyhow` for
context.

```rust
pub enum Error {
    // local
    Io(std::io::Error),
    InvalidArgument(String),
    State(String),                          // config.toml / state.json / paths
    // network
    Discovery(String),
    Connect { scanner: String, detail: String },   // TCP connect / TLS handshake I/O: not sent
    Tls(rustls::Error),                            // handshake: not sent
    NotPinned { scanner: String },          // run `snapctl cert --pin`
    PinMismatch { scanner, pinned: Sha256, presented: Sha256 },   // run `snapctl cert --repin`
    Http(String),                           // framing, or a failure after sending
    Timeout(String),
    Cancelled,
    // scanner replies
    Api(Box<ApiError>),                     // non-2xx
    Sense(Sense),                           // a `detected` sense string (protocol §12.2)
    Json(serde_json::Error),
    Malformed { what: &'static str, detail: String },   // reply doesn't parse
    Unexpected(String),                     // well-formed reply that breaks the protocol
    // decoded, actionable
    AuthKeyRequired { had_key: bool },      // session refused: `pair` (or `pair --reapprove`)
    ApprovalDenied, ApprovalExpired,        // panel status 1 / 2
    ApprovalTimeout { secs: u64 },          // nobody approved in time
    NotSelected { selected: Option<LocalId> },   // scan lock 0x0999 (protocol §8.2)
    Busy,                                   // locked (byte 19); the holder is not reported
    ProfileCheck { total_before, own_before, expected_total, expected_own, total, own },
}

pub enum Delivery { NotSent, Refused, Unknown }
impl Error { pub fn delivery(&self) -> Delivery; pub fn api(&self) -> Option<&ApiError>; }

pub struct ApiError { pub status: u16, pub path: String, pub problem: Option<Problem>, pub excerpt: String }
impl ApiError { pub fn code(&self) -> Option<ErrorCode>; pub fn title(&self) -> Option<&str>;
                pub fn is_device_code(&self, code: ErrorCode) -> bool; }   // HTTP 500 with that code
pub struct Problem { error_code: Option<i64>, instance, status: Option<u16>, title, kind ("type"),
                     mode: Option<String>, extension: Option<Value>, extra: Map }   // protocol §4.2
```

- `Error::delivery()` says whether a failed request may have taken effect:
  `NotSent` (`InvalidArgument`, `State`, `Discovery`, `Connect`, `Tls`,
  `NotPinned`, `PinMismatch`, `Cancelled`), `Refused` (`Api`: the scanner
  answered with an error) or `Unknown` (everything else: sent, the reply lost
  or unreadable). The flows key cleanup to the specific request: a lock whose
  delivery is `Unknown` is followed by `unlock`; a `begin` that wasn't
  `NotSent` or `Refused` (including a 200 with a sense) started the job.
- `Problem` decodes leniently: `error_code` and `status` may be numbers or
  numeric strings, or absent (then `None`, not 0); a body with any of
  `title`, `status`, `error_code` is a problem; secret-looking values in
  unknown fields are redacted at parse time.
- Decoding to the actionable variants happens where the context is known:
  `open_session` maps 401 and 400 `invalid_parameter` with `error_code` 0 to
  `AuthKeyRequired { had_key }`; the scan job maps a 500/0x0999 lock refusal
  to `NotSelected` when another host (or none) was selected; approval maps
  statuses; `SettingsLock` maps any lock, the job a lock with another host
  selected, to `Busy`.
- `Display` texts are user-facing and actionable (for example,
  NotSelected: "the scanner refused the scan lock: this PC isn't the host
  selected on the touch panel (selected: XXXX…). Select this PC on the panel,
  then scan again").
- Exit codes: 0 ok, 1 error, 2 usage (clap), 130 interrupted (`Cancelled`, or
  a scan that ended by host cancel).

## 10. Logging and redaction

`tracing` to stderr; `-v` = `snapctl=debug`, `-vv` = `snapctl=trace`,
`SNAPCTL_LOG` overrides; default `warn`. ANSI only on a terminal.

- `debug`: one line per request/response (method, path, status, bytes), one
  line per `images/info` side (`PageMeta::summary()`), job decisions (skipped
  blank side, feed switch), non-2xx bodies (redacted).
- `trace`: `Request::dump()` of every request, full `begin` / `images/info`
  replies, `profile.json` before upload (without the `user`, `password` and
  `domain` of network folder profiles).
- Redaction (`redact.rs`), applied to every dump and logged body:
  `Authorization` value → `Bearer <redacted>`; JSON keys `password`,
  `auth_key`, `session_id`, `response` in requests and the `response` query
  value; additionally `data`, `challenge`, `token` in replies (also inside a
  parsed `Problem`); our `local_id` → `<LID>` in logged replies and
  `profile.json`; a non-JSON reply is logged by its size only, and a non-JSON
  error body of a credential exchange is shown by its size only, its problem by
  allowlisted fields only; scanner MACs shown as OUI +
  `..` in human output. `AuthKey`, `Token`, `Request` and `Session` have
  redacted `Debug`s. The auth key is never printed or logged, not even as a
  fingerprint. Tests check `Debug`, dumps and error texts with sentinel
  secrets.
- The dump format (frozen, section 13.2): `METHOD target`, then `Authorization:
  Bearer <redacted>` if set, then the JSON body pretty-printed with two-space
  indent but scalar-only arrays on one line, then for a form body
  `<N bytes of multipart/form-data; boundary=boundary>`.

## 11. Cancellation and timeouts

### 11.1 Ctrl-C

`cli/interrupt.rs` installs one `ctrlc` handler at start-up and owns the
`Cancel` token. A command marks its critical part with `interrupt.critical()`
(an RAII guard; pair, unpair, profile writes, profile show, scan, each scan in
listen):

- outside a critical part: exit 130 at once (nothing to clean up);
- inside: first Ctrl-C sets the token and prints "interrupted, cleaning up on
  the scanner"; further ones print "still cleaning up, please wait". Cleanup
  requests have bounded timeouts (11.2), so it terminates.

Library reactions to the token: foreground requests (every
GET of a flow) are refused before any I/O once it is set, and abandoned within
about 100 ms while waiting for data (the TCP connect is bounded by its own
timeout instead); waits (`Cancel::sleep`: approval polls, `images/info`
retries, idle replies, between batches) return early. Approval polling then
sends `auth-info cancel` and returns `Cancelled`; pair stops before
registering; profile ops stop before the lock or between lock and apply
(unlock still sent); the scan job runs the host-cancel cleanup and returns
`JobEnd::HostCancel` (a panel cancel is `JobEnd::PanelCancel`, so the binary
can tell them apart). POSTs (every state change and every cleanup step,
including `session delete`) never look at the token. The keep-alive thread has
its own stop token (5.1). A scan whose cleanup or saving fails after a Ctrl-C
still ends as an interruption (the failure kept as its cause), so `listen`
stops.

### 11.2 Timeouts and periods

| What | Value | Source |
|---|---|---|
| TCP connect, per read/write inactivity | 50 s | protocol §3 (the app) |
| whole HTTPS request | 120 s | snapctl bound |
| discovery | 3 probes, 500 ms apart, 3 s total; unicast stops at the first answer | protocol §2.3 |
| `status` discovery probe | 2 probes, 1.5 s | |
| approval poll | 1 s, default timeout 120 s, at most 3600 s (`pair --timeout`; checked before the prompt is created) | protocol §6.2 |
| session keep-alive | `GET hardware-status` every 10 s | protocol §6.5 |
| `images/info` retry on `error_code` 1 | 3×, 500 ms | protocol §9.2 |
| idle `images/info` replies | 60, at `poll_interval` (1 s) | snapctl bound |
| between batches / `listen` polling | 1 s (never faster) | protocol §9.3, §13.2 |
| UDP notification de-dup | 2 s per command and scanner | protocol §13.1 |
| buffered page data per scan | 1 GiB | snapctl bound |

## 12. CLI

Global options: `--ip <IPv4>` (else config `ip`), `--state-dir <DIR>`,
`-v`/`-vv`, `--json`, `--dry-run` (section 4.6).

| Command | Behaviour |
|---|---|
| `discover` | UDP probe, unicast to `--ip`/config, else broadcast; prints IP, product, serial, name, RED mode, occupancy, selected host (redacted) |
| `cert [--pin \| --repin]` | handshake only, prints subject/issuer/validity/key/SAN/fingerprints. `--pin` stores SPKI + cert hash under the serial (read via `GET device-info` over a connection pinned to the key just seen) and sets `last_ip`; refuses to replace a different pin. `--repin` replaces it |
| `info` | `GET device-info` (inquiry, firmware, eep, system, parsed): model, firmware, name, serial, page counter, notification port |
| `status [--watch] [--interval S]` | `GET hardware-status` (sensors, lock, selected host us/other/none) plus one discovery probe (occupancy, RED mode); `--watch` repeats (≥1 s) |
| `net [--security]` | `GET network-config` summary |
| `pair [--name N] [--timeout S] [--reapprove]` | pins on first use if the IP has no pin (prints the fingerprint; never repins); discovery for RED mode; then 6.1; persists key, connector name, notification port, `registered`; prints "paired as …" and, after a first pairing or a profile install, "select "<name>" on the touch panel to scan from this PC" |
| `unpair` | 6.2; clears `registered`; reminds that the profile stays (`profile remove`) |
| `profile install [--name N]` | 6.3 install; name default = device name, ≤30 chars |
| `profile show [--save FILE]` | 6.3 show; `--save` writes the raw reply (0600, no overwrite) |
| `profile remove` | 6.3 remove |
| `scan [-o PATH] [--duplex\|--simplex] [--color C] [--dpi D] [--format pdf\|jpeg] [--blank-page-removal\|--keep-blank-pages] [--rotate 0\|90\|180\|270] [--auto-rotate\|--no-auto-rotate] [-f\|--force]` | session with key + keep-alive → 6.4 → session delete → write output. Every setting is optional: unset = config (`[scan]`, `rotate`, `auto_rotate`), else the default; opposite flag pairs let a flag undo a config value. `--format` defaults to jpeg when `-o` ends in `.jpg`/`.jpeg`, else pdf. Before the scan: refuses a missing output directory and, without `--force`, existing output (PDF file, or any `<stem>-NNN[-back].jpg`). A host cancel saves the pages received and exits 130 |
| `listen [--udp] [--exec CMD] [scan flags]` | waits for scan triggers and runs one scan per trigger, then `CMD <first output file>`. Default: session-less `GET hardware-status` every 1 s (button bit rising; first reading is the baseline, protocol §13.2). `--udp`: listen on the notification port for command 1 from the scanner's IP (needs UDP 55265 open from the scanner, protocol §13.1). `--dry-run` simulates one trigger |

Approval is step 1 of `pair`; there is no separate approve command.

Host values (`cli/context.rs`): the connector name is `--name`, else config
`connector_name`, else the name stored at pairing, else `snapctl@<hostname>`;
the notification port is config, else stored, else 55265; the profile name is
the device name (after `@`) cut to 30 characters. Commands that talk to a
paired scanner need its state (a missing state file is `NotPinned`); `pair`
and `cert --pin` create it.

Output (`cli/render.rs`): results on stdout, as text or with `--json` one
pretty-printed document; `status --watch` and `listen` print one line (JSON
Lines with `--json`) per event. Prompts, notes and warnings go to stderr.
Under `--dry-run` stdout is the request dumps only: results are not printed
(they would describe the simulator), except `scan`'s `dry run: N page(s)`.
Errors print as `snapctl: <error with context>`, plus a `hint:` line for
connection failures and sense errors. Other hosts' IDs appear shortened
(`ABCD…`), also in JSON.

Scan output: PDF (default) at `-o` or
`<output_dir or .>/scan-YYYYmmdd-HHMMSS.pdf`, JPEG pages unchanged as
`DCTDecode`, page size from `image_info` dpi, else JFIF density, else 300;
JPEG format writes
`<stem>-001.jpg`, `-002-back.jpg` …; files are never overwritten unless
`--force` (refused before the scan, and again by `create_new` at write
time for a file created meanwhile). Height repair comes first, per page,
before orientation detection or rendering: pages of a long-page scan or of
a manual-feed batch (`Page::feed`, which can differ per batch) get their
SOF height patched from `read80`, else `rtos_image_proc.image_height`
(protocol §11.2). Rotation: the device rotation is always 0; default host
rotation 0; `--rotate` (lossless: PDF `/Rotate`, JPEG EXIF orientation),
`--auto-rotate` runs `tesseract stdin - --psm 0` per page **after** the job
(the scanner is unlocked by then) and falls back to the fixed rotation for
pages it can't decide. A JPEG that already has EXIF is written unrotated,
and viewers that ignore EXIF show the stored orientation. `cli/pages.rs`
takes the detector as a parameter; its tests use a fake one and mixed-feed
pages. Pages received are written even if the job or its cleanup failed;
the error is still reported, naming the saved files. The Nix package
wraps a tesseract with the OSD data onto the end of `PATH`, so a user's
own tesseract wins.

## 13. Wire compatibility

What goes to the scanner is the contract that matters most: a changed byte can
break pairing, leave a lock held or be refused for a reason that only shows on
the device. It is pinned by tests, not by review.

### 13.1 Invariants (byte for byte)

- Request order and cleanup order of every flow in section 6.
- Paths (trailing `/` on POSTs, none on GETs), query keys and order, no URL
  encoding, header set and order (4.2).
- JSON bodies: serde_json `Value` serialization, compact, sorted keys (no
  `preserve_order` feature anywhere in the dependency graph); numbers and
  strings exactly as the protocol has them (`selected` 0,
  `notification_port` `"55265"`, `notification_only` `"false"`, `local_id`
  upper case); keys omitted exactly where the protocol omits them (`password`
  only with a key, `scan_method` only 1/2, `other_info` only with `prof_id`,
  no `application_type` in `unlock`, no `parameters` in `session delete`).
- `system_time` `YYYY-MM-DDTHH:MM:SS±HH:MM` in the local zone (`Z` for UTC).
- `profile.json` hand-ordered and compact; `info.json` `{"total_number":n}`;
  ZIP bytes (miniz_oxide at level 6, DOS time of `Env::now()` local time,
  entry order); the multipart framing byte for byte. A dependency update that
  changes the deflate output shows up as a golden diff.
- The task JSON for every `ScanSettings`/`BatchState`.

### 13.2 Golden tests

- `tests/golden/requests/<name>.http` holds the exact bytes of
  `transport::http1::write_request(req, "192.0.2.1", ..)` for 40 requests:
  every endpoint and mode, both lock types, four tasks, `begin` with no, an
  empty and a non-empty profile ID, with and without `manual_combine`, both
  `apply` archives. All use synthetic identifiers (`local_id`
  `E4B392AB509C48098959C1D9B3AC0187`, token `DRY-RUN-SESSION`, key
  `TEST-AUTH-KEY`) and a fixed `Env` (`now` =
  `2026-12-14T12:00:00+01:00[Europe/Berlin]`). `tests/requests.rs` drives each
  one through the public `Client`/`Session` API into `Recorder<Simulator>` and
  compares; every golden file must be covered by a test.
- `tests/golden/flows/<flow>.txt` holds `Request::dump()` of every request of a
  whole flow, in order. Seven flows run on the simulator (`pair`, `unpair`,
  `scan_color_300`, `scan_duplex_gray_200`, `scan_bw_400_blank`,
  `profile_install`, `profile_remove_none_owned`); five scripted scan flows
  (`scan_duplex_two_sheets`, `scan_host_cancel_after_page_1`,
  `scan_sense_at_begin`, `scan_lock_0999`, `scan_lost_lock_reply`) use `Script`
  for the replies and the cancel. Values the host picks at random are
  normalised in the files (`<RANDOM-ID>`, `<PROF-ID>`, the form size as `<N`).
  These are the sequences `snapctl --dry-run -vv <command>` prints, so a flow
  can also be compared by hand with the binary.
- Changing what goes to the scanner means changing a golden file in the same
  commit, deliberately. For a flow, `SNAPCTL_FLOW_DUMP_DIR=<dir> cargo test`
  writes the sequences the code produces to `<dir>/<flow>.txt`, to copy or
  diff; for a request, the failing test prints the golden and the sent bytes
  side by side.
- The task JSON is pinned the same way (`tests/task.rs`, section 14).

## 14. Test strategy

- **Unit tests per module**, next to the code: discovery probe golden vector
  and reply parsing (164/144 bytes, short/foreign), notification parse/round
  trip, de-dup, `HwPoller` edges, hardware-status decode of a recorded-shape
  sample, sense/ErrorCode messages, page metadata parsing (lenient numbers,
  `end_of_scan`, `detected`, `read80`), task internals (descriptors, mode
  pages, gamma = round(255·(i/255)^(1/1.8))), profile JSON/ZIP/multipart, ZIP
  round trip and CRC, JPEG header/patch/EXIF, PDF assembly, OSD parsing,
  redaction, `Request::validate`, HTTP framing (in-memory readers), config
  parsing, state atomic save/permissions/compat round trip.
- **`tests/requests.rs`**: every request, sent through the public
  `Client`/`Session` API into `Recorder<Simulator>`, against
  `tests/golden/requests/*.http` (full HTTP/1.1 bytes); every golden file
  must be covered.
- **`tests/flows.rs`**: the simulator flows against
  `tests/golden/flows/*.txt`; pair (first time with approval and the key
  stored before the session, key store failure, new key kept after a failed
  registration, repeat pairing as a no-op, repair after a failed upload,
  `--reapprove`, refused stored key, cancel before register, bad profile
  name); the approval (approved, panel denial and expiry without cancel, our
  timeout, unknown status, failed poll, cancel between polls and during a
  stalled poll, all with `auth-info cancel`); unpair; profiles (backup before
  the lock, no-op when owned, `ProfileCheck`, refused and lost `apply` still
  unlock, failed read-back, the 100-profile boundary, busy scanner, cancel
  before the lock, owned removal, show, owned > total).
- **`tests/scan_job.rs`**: the scripted scan goldens, plus simplex 3 sheets
  (also: GETs cancellable, POSTs not), image-less end-of-scan variants, a lost
  terminal image stays an error, hopper-empty before the end, blank skip,
  all-blank duplex sheet then a non-blank one, the duplex back block (alone;
  with a skipped front), idle and block-limit guards, next batch on the scan
  button continuing the block numbering with page 0x2F = 0, multifeed off,
  feed switch, panel cancel, cancel before the job, cancel of a stalled
  `images/info`, malformed and refused `begin`, callback error and panic,
  cleanup error after success, busy (another host or none selected), 0x0999
  while we are selected, invalid settings.
- **`tests/tls.rs`**: a local rustls server on 127.0.0.1 with an `rcgen`
  P-384 certificate without SAN: pin accepted (TLS 1.3 and 1.2), other key →
  `PinMismatch`, handshake signature verified (impostor with the pinned cert
  but another key fails), Content-Length and close framing, truncated body,
  silent server / stalled body timeouts, request deadline, cancel abandons a
  GET, connection refused, `fetch_certificate`, problem+json mapping over
  HTTPS.
- **`tests/task.rs`**: the app-default task against
  `tests/fixtures/task/default_color_300dpi_simplex.json` and insta snapshots
  for duplex, grey 150, long page duplex, manual feed with combine, plus "a
  continuation batch changes only page 0x2F".
- **CLI tests** (`src/cli`, unit): clap parsing of every command, flag/config
  merging, `--dry-run` writes no files and opens no sockets, output writing
  (PDF/JPEG names, rotation from flags then config, auto-rotate fallback),
  pages saved when cleanup fails, page buffer bound.
- **Fixtures** use neutral names: `tests/fixtures/images_info/{simplex_front.json,
  simplex_three_sheets.json, duplex_front_back.json, end_of_scan.json,
  multifeed.json}`, `tests/fixtures/state/{v1,v1_sparse,v1_nulls}.json`.
  Identifiers in fixtures are synthetic (no real serial, MAC or `local_id`).
- **Snapshots**: the task snapshots (`tests/snapshots/task__*.snap`, insta)
  pin the encoded task of the non-default settings; review a change to one as
  a change to the wire.
- `nix build` runs the whole suite (no network besides 127.0.0.1; `TZDIR` set).

