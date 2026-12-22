# ScanSnap iX2500 Wi-Fi protocol

This is the specification of the protocol a host uses to drive a Ricoh/PFU
ScanSnap iX2500 over Wi-Fi: discovery, the HTTPS API, pairing, profiles, the
device lock, scan jobs, pages, errors and notifications. It describes the
device as observed on firmware `0W00`; where the official client and the
device's behaviour differ, the device's behaviour is what is specified.

**Sources.** The protocol was learned for interoperability, from:

- a static analysis of the Android ScanSnap Home client (version 4.2.1): the
  requests it builds and the replies it parses. The app was not run. This
  document is written independently; it contains no vendor code, only the
  wire constants (paths, field names, values) a host needs to interoperate;
- public work on the earlier ScanSnap Wi-Fi protocol of the iX500 to iX1600:
  [ScanSnack](https://github.com/elte0/scansnack),
  [AirScap](https://github.com/mzyy94/airscap) and the iX1600 notes in
  [panelbeater](https://github.com/appositeit/panelbeater/issues/23);
- the iX2500 USB support for the SANE fujitsu backend
  ([sane-project/backends!1058](https://gitlab.com/sane-project/backends/-/merge_requests/1058)),
  for the meaning of the SCSI structures the API carries;
- read-only probes of an iX2500 (discovery, TLS, GET requests), and supervised
  runs of every flow in this document (approval, registration, locks, scans,
  profile upload) against it.

Where the official client and the device disagree, the device's behaviour is
specified. Facts that are still unknown are listed in section 15 and nowhere
else stated as facts.

Conventions: multi-byte integers on the wire are big-endian. Offsets are in
bytes from the start of a datagram or block. `<LID>` stands for a host's
`local_id` (section 6.1). Device identifiers in examples are placeholders.

## 1. Overview

- **Discovery:** UDP port 52217, the `ssNR` datagram family of the earlier
  ScanSnap Wi-Fi models (section 2). Unicast probes work across routed
  networks; broadcasts only reach the scanner's own network.
- **Control and data:** a JSON REST API under `https://<scanner>/api/v2/`,
  HTTP/1.1 over TLS on TCP port 443 only, one request per connection
  (sections 3, 4).
- **A JSON form of the USB SCSI protocol.** There is no raw SCSI tunnel, but
  the API re-encodes the USB conversation: the scan task carries literal
  SET WINDOW descriptors, MODE SELECT pages, SCANNER CONTROL codes and a SEND
  tone curve as integer arrays (section 10); hardware status is the 48-byte
  GET HW STATUS block (section 5.2); failures come back as SCSI sense strings
  (section 12.2).
- **Notifications:** 68-byte UDP datagrams from the scanner to the UDP port a
  host announces when it registers (section 13).
- **Host identity:** `local_id`, a 16-byte ID the host generates once and keeps
  (section 6.1). The same ID appears in hardware-status bytes 24..39 and in
  the discovery reply as the host selected on the touch panel.
- **RED mode:** the scanner requires a key that the user approves on its touch
  panel before it grants a session (section 6.2). The discovery reply says
  whether RED mode is on (section 2.2). The iX2500 runs in RED mode.
- The legacy TCP ports 53218/53219 are still advertised in the discovery reply
  but refuse connections.

## 2. Discovery

### 2.1 Probe (32 bytes)

| Off | Size | Value |
|---|---|---|
| 0 | 4 | key `ssNR` (0x73734E52); the older key `VENS` gets no reply |
| 4 | 4 | 0 = search, 1 = keep-alive; both get the full reply |
| 8 | 4 | host IPv4 |
| 12 | 6 | host ID: any stable 6-byte value (the Android client uses its `android_id`) |
| 18 | 2 | 0 |
| 20 | 4 | host reply port (the official client uses 55274) |
| 24 | 2 | interface version (the official client sends 0x0100; other values are answered too) |
| 26 | 6 | 0 |

### 2.2 Reply (164 bytes)

| Off | Size | Value on the iX2500 | Meaning |
|---|---|---|---|
| 0 | 4 | `ssNR` | key; notification datagrams carry the same key (section 13.1) |
| 4 | 2 | 0 | notify code: 0/1 search reply, 0x8001 keep-alive reply |
| 6 | 2 | 0 | always 0 |
| 8 | 2 | 0 | interface version; below 6, offset 36 is a 32-bit status word |
| 10 | 2 | 0 | host type |
| 12 | 4 | 0 | non-zero = password required (legacy models) |
| 16 | 4 | `0.0.0.0` | scanner IPv4: empty, use the datagram's source address |
| 20 | 4 | 53218 | legacy scan port (closed) |
| 24 | 4 | 53219 | legacy control port (closed) |
| 28 | 8 | MAC + 2 × 0 | scanner MAC (6 bytes used) |
| 36 | 4 | `0x38000000` | status word: `(w >> 24) & 0x08` = RED mode |
| 40 | 64 | `iX2500-<serial>` | device name, NUL/space padded |
| 104 | 16 | `ScanSnap iX2500 ` | product name (compare trimmed, case-insensitive) |
| 120 | 12 | 0 | unused |
| 132 | 12 | serial + 2 × NUL | serial number, 10 ASCII characters |
| 144 | 2 | 0 | occupancy: 1 = occupied by a host |
| 146 | 1 | 0 | profile setting state: 0x40 save mode; 0x08/0x10/0x18 display mode |
| 147 | 1 | `0x50` | RED flags: 0x10 RED fully supported, 0x40 firmware force-updated |
| 148 | 16 | ID | `local_id` of the host selected on the panel; all zero = none (equals hardware-status bytes 24..39) |

Earlier models send a 144-byte reply that ends before the occupancy field.

### 2.3 Sending rules

- Send from the reply port written into the probe, so the reply passes a
  stateful host firewall. The reply comes from scanner port 52217 to that
  port.
- Send each probe up to 3 times, 500 ms apart: a single probe occasionally
  goes unanswered.
- Use unicast when the scanner's address is known; it is the only way across
  networks. Broadcast finds scanners on the local network only.

## 3. Transport and TLS

- TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`, X25519, ecdsa_secp384r1_sha384);
  TLS 1.2 (`ECDHE-ECDSA-CHACHA20-POLY1305`) is accepted too. No client
  certificate is requested; SNI is ignored.
- ALPN: `http/1.1` only. Offering only `h2` ends the handshake with alert 120.
- One self-signed-looking leaf certificate is sent: subject `C=JP, O=PFU
  Limited, CN=ScanSnap`, issued by `C=JP, O=PFU Limited, CN=PFU Image L2 CA
  …`, P-384 key, valid 2024-12-10 to 2044-12-10, `CA:FALSE`, EKU serverAuth,
  **no subjectAltName**, no AIA. The issuing CA is not available.
- The device clock can be weeks off, and no NTP server is configured by
  default.
- The HTTP server answers with `Content-Length`, `Date`, `Connection: close`
  (when the client sent it) and, on success, `Accept-Ranges: bytes`. No
  chunked encoding, no compression, no cookies, no `WWW-Authenticate`. JSON
  replies are pretty-printed with sorted keys.
- The official client uses 50 s connect and read timeouts, one request per
  connection and no proxy.

### 3.1 Trust on first use

Public-CA validation can't work (unknown CA, no SAN, connections by IP
address). A host therefore pins the key on first use:

- At pairing (or on explicit request), record the SHA-256 of the leaf's
  SubjectPublicKeyInfo, per scanner serial. Keep the full-certificate SHA-256
  for display.
- On every later connection, reject any other key, and **verify the handshake
  signature** against the presented key, so the peer proves it holds the
  pinned key.
- Pin the key, not the certificate; ignore validity dates, names and the chain.
- A key change is never accepted silently; replacing the pin is an explicit
  user action.

## 4. HTTP API conventions

### 4.1 Requests

- Base path `/api/v2/`; paths are case-sensitive. Only GET and POST are
  routed: HEAD and OPTIONS get 405 `method_not_allowed`.
- **Reads** are `GET` with a query string and no body. Paths end without a
  slash.
- **Writes** are `POST` to a path that ends with `/` (e.g. `/api/v2/session/`),
  with `Content-Type: application/json; charset=UTF-8` and the body
  `{"mode": "<verb>", "parameters": {...}}`. `parameters` is left out when
  there are none (`session delete`). The profile upload is the one multipart
  body (section 7.3).
- Query values are sent as they are, **without URL encoding**, in the order
  given in this document.
- Key order and formatting of JSON bodies don't matter: compact JSON with
  sorted keys is accepted everywhere. Numbers and strings are not
  interchangeable: each field's JSON type is part of its definition below.
- Session-bound calls carry `Authorization: Bearer <session_id>` (section 6.3).
  Other headers make no difference; `Host` and `Connection: close` suffice.
- The host is identified by `connector_id` = `{"local_id": "<LID>"}` in bodies
  and `local_id=<LID>` in queries. `connector_id` has an optional `account_id`
  for ScanSnap Cloud accounts; a local host leaves it out.

### 4.2 Error replies

Errors are RFC 7807 `application/problem+json`:

```json
{"error_code": 0, "instance": "/api/v2/session/", "mode": "create",
 "status": 400, "title": "invalid_parameter", "type": "about:blank"}
```

- `title` is a snake_case reason: `not_found` (404), `method_not_allowed`
  (405), `invalid_parameter` (400), `no_session` (401), `internal_error`
  (500), `authentication_error` (401 on `session create`).
- `mode` echoes the request's `mode` on POST errors (`""` on 405).
- `error_code` qualifies the error; its meaning depends on the endpoint
  (section 12.1). On 400 replies, -1 means a malformed body and 0 a
  well-formed request that was refused.
- `GET profiles` adds an `extension` object (section 7.2).
- Status codes: 200 success, 400 bad request, 401 no or bad session, 415
  wrong media type, 500 device error with an `error_code`. Clients treat 408
  and 504 as timeouts.

### 4.3 Endpoints

"Session" says whether the call needs `Authorization: Bearer`.

| Method | Path | Session | Purpose |
|---|---|---|---|
| GET | `device-info?<keys>` | no | inquiry, firmware, EEPROM, system (section 5.1) |
| GET | `device-info/hardware-status?local_id=&operation_code=1` | no | the 48-byte hardware status (section 5.2) |
| GET | `network-config?system=all&network=all&server=all[&security=all]` | no | network settings (section 5.3) |
| POST | `session/` `create` | no | open a session (section 6.3) |
| POST | `session/` `delete` | yes | close it |
| POST | `session/auth-info/` `create` | no | start the panel approval (section 6.2) |
| GET | `session/auth-info?local_id=&target=1&response=` | no | poll the approval |
| POST | `session/auth-info/` `cancel` | no | withdraw the approval prompt |
| GET | `init-function/connector-info?local_id=&detail=0\|1` | yes | is this host registered (section 6.4) |
| POST | `init-function/connector-info/` `register` | yes | register this host |
| POST | `term-function/connector-info/` `delete` | yes | unregister this host (section 6.6) |
| POST | `init-function/device/` `lock` | yes | take the device lock (section 8) |
| POST | `init-function/device/` `keep_alive` | yes | refresh the device resource timer |
| POST | `term-function/device/` `unlock` | yes | release the lock |
| POST | `scan-control/task/` `register` | yes | upload the scan task (section 10) |
| POST | `scan-control/` `begin` / `cancel` / `notify` / `end` | yes | job control (section 9); `pause` exists too |
| GET | `scan-control/images/info?local_id=&mode=&image_block_num=` | yes | page metadata (section 11.1) |
| GET | `scan-control/images?local_id=&image_block_num=` | yes | page image (section 11.2) |
| POST | `scan-control/images/` `delete` | yes | free the pages on the device |
| GET | `profiles?local_id=` | yes | a host's profiles (section 7.2) |
| GET | `profiles/scan-profile?local_id=` | yes | the profile chosen on the panel |
| POST | `profiles/` `apply` | yes | replace this host's profiles (section 7.3) |

All paths are relative to `/api/v2/`. Both `images` GETs take an optional
`image_part_num`. Further endpoints exist that a scanning host doesn't need:
`profiles/` `change`/`sync`, `device-info/` `apply`/`clear` (EEPROM settings,
counters), `network-config/` `update`/`reset` and `wireless/ap-list`,
`maintenance/firmware-control` and `maintenance/log`. They change device
settings or firmware and are not part of this specification.

## 5. Read-only endpoints

All three work without a session; during a session they may also be sent with
its token.

### 5.1 device-info

Each query key takes `raw` or `parsed`: `eep`, `inquiry`, `firm_version`,
`sop`, `sop_default`, `imff`, `system`, `state`, `other_info`. `eep` also takes
`eep_index` and `eep_size` (8192 bytes in total). The reply nests the answers
under top-level `raw` and `parsed` objects (`parsed.inquiry`,
`parsed.firm_version.main_version`, `parsed.system.scanner_name`, …). A query
without keys, or with only `state` and `other_info`, is refused with 400. The
iX2500 leaves `sop`, `sop_default`, `imff`, `state` and `other_info` out of
its replies.

The official client's query before a scan is `eep=parsed&inquiry=parsed&
firm_version=parsed&sop=raw&sop_default=raw&imff=raw&system=parsed&state=raw&
other_info=raw`.

Values on the iX2500: inquiry vendor `RICOH`, product `ScanSnap iX2500`,
revision `0W00` (the firmware version, also `firm_version.main_version`);
`system.scanner_name` `iX2500-<serial>`; `system.notification_if_port` 53220;
the parsed EEPROM holds the page counters. INQUIRY VPD byte 130 is `0xE7` (bit
0x02: documents up to 500 mm, section 10.1).

### 5.2 hardware-status

`GET device-info/hardware-status?local_id=<LID>&operation_code=1` →
`{"hardware_status": {"data_type00": [48 numbers]}}`, the USB GET HW STATUS
block:

| Byte | Bits |
|---|---|
| 2 | 0x80 TOP |
| 3 | 0x80 hopper empty, 0x20 ADF cover open, 0x01 EXIT |
| 4 | 0x80 asleep, 0x20 scan button (long press), 0x01 scan button |
| 6 | 0x01 double feed |
| 7 | error code: 0x55 overlap multifeed, 0x31 maximum length, 0x5D page number, 0x5E paper length |
| 12, 13, 16 | unknown (section 15); `04`, `09`, `80` when idle |
| 14 | 0x08 cancel pressed, 0x10 manual feed, 0x20 continuous feed, 0x40 end-scan pressed |
| 17, 18 | battery (the iX2500 has none: 0) |
| 19 | 0x80 locked (occupied) |
| 21 | 0x40 profile save mode, 0x10/0x08 profile display mode, 0x02 multifeed detection off, 0x01 save multifeed image |
| 24..39 | `local_id` of the host **selected on the panel**; all zero = none |
| 40 | 0x01 double-page merge, 0x02 paper protection |

The lock and the selection are separate facts: while one host holds a lock,
bytes 24..39 still name the selected host, which may be another one. The
status does not say who holds the lock.

### 5.3 network-config

`GET network-config?system=all&network=all&server=all`, plus `&security=all`
for the security section. The reply has `network` (interface: IPv4 address,
netmask, gateway, MAC; Wi-Fi: SSID, signal), `server` (DNS, NTP with a `mode`,
proxy) and `system` objects. It holds no Wi-Fi key, but MAC addresses.

## 6. Pairing

Pairing makes the scanner know a host: an approved key (in RED mode), a
connector record, and a profile so the panel lists the host (section 7).

### 6.1 local_id

A host generates its `local_id` once, as the 16 bytes of a random UUID v4,
and keeps it forever: the connector record, the approval and the profiles are
all keyed to it. On the wire it is 32 **upper-case** hexadecimal digits
without dashes; a lower-case `local_id` is rejected (400, `error_code` -1).
The all-zero ID means "no host" (in the selection fields) or "every host" (in
notifications).

### 6.2 Panel approval (RED mode)

In RED mode the scanner grants a session only with a key the user approved on
the touch panel. A `session create` without one is refused with 400
`invalid_parameter`, `error_code` 0. The approval calls go **without a
session**:

1. `POST session/auth-info/`
   `{"mode": "create", "parameters": {"connector_id": {...}, "target": 1}}` →
   `{"challenge": "<hex>"}`. The panel shows the prompt.
2. `response` = lower-case hex of SHA-256(bytes(`local_id`) ‖ bytes(`challenge`)),
   both hex strings decoded to bytes.
3. Poll `GET session/auth-info?local_id=<LID>&target=1&response=<response>`
   every second. The reply is `{"auth_info": {"status": n, "data": "..."}}`:
   - 4097: waiting for the user;
   - 0: approved, `data` is the **auth key**;
   - 1: denied on the panel;
   - 2: the prompt expired on the panel.
   The user approves within seconds; the prompt's own time limit is unknown.
4. To withdraw a pending prompt: `POST session/auth-info/`
   `{"mode": "cancel", "parameters": {"connector_id": {...}, "target": 1,
   "response": "<response>"}}`. A denied or expired prompt needs no cancel.

The key is a secret. The host stores it per scanner serial and uses it as the
`password` of every later session.

### 6.3 Sessions

`POST session/` (no Authorization header):

```json
{"mode": "create", "parameters": {
  "connector_id": {"local_id": "<LID>"},
  "timeout_minute": 1, "access_mode": 0, "scan_method": 1,
  "password": "<auth key>"}}
```

→ `{"session_id": "<token>"}`. All values are JSON numbers except the strings.
`password` is present only with a key and `access_mode` 0; `scan_method` only
when 1 or 2; `scanner_code` only with `scan_method` 2. A refused key is 401
(`authentication_error`) or 400 `invalid_parameter` with `error_code` 0.

`POST session/` `{"mode": "delete"}` with the token closes the session.

### 6.4 Connector registration

`GET init-function/connector-info?local_id=<LID>&detail=0` →
`{"result_code": 1}` if the scanner has a record for this host, `0` if not.
`detail=1` returns the full record.

`POST init-function/connector-info/`:

```json
{"mode": "register", "parameters": {"selected": 0, "connector_info": {
  "version": 0, "connector_id": {"local_id": "<LID>"},
  "icon_info": {"local": {"color_code": "#0099CC", "icon_id": 13}},
  "interface": 2, "application_type": 2, "application_type_option": "ScanSnap",
  "function_type": 1, "function_detail": 0,
  "connector_name": "snapctl@<hostname>", "device_name": "<hostname>",
  "address_info": {"mac_address": "<host MAC>", "ipv4_address": "<host IPv4>",
                   "ipv6_address": "", "notification_port": "55265"}}}}
```

- `notification_port` is a **string**; it is where notifications go (section 13).
- Registering again replaces the record; the official client registers on
  every connect.
- `selected: 1` would make this host the panel's selected host, displacing the
  current one; it is refused with `error_code` 16 when not possible. Hosts
  register with `selected: 0` and the user selects them on the panel.
- A registered connector alone does not appear in the panel's host list; that
  takes a profile (section 7.1).

### 6.5 Keeping a session alive

The session's `timeout_minute` is 1. While connected, a host sends `GET
device-info/hardware-status` with the token every 10 seconds. `POST
init-function/device/` `{"mode": "keep_alive", "parameters": {"connector_id":
{...}, "target": "device_resource"}}` is answered 200 `null` but is not needed.

### 6.6 Unregistering

`POST term-function/connector-info/`
`{"mode": "delete", "parameters": {"connector_id": {...}}}`, in a session.

### 6.7 What persists

On the host: its `local_id`; per scanner serial the auth key, the pinned key
hash, the last address, the connector name and the notification port.

On the scanner: the approval of the key, the connector record, the host's
profiles, and the panel selection (hardware-status bytes 24..39, discovery
bytes 148..163).

## 7. Profiles and the panel's host list

### 7.1 How the list is made

The panel's per-host entries come from **profiles**, not from connector
records. Every profile carries `user_id` = its host's `local_id` and
`destination` = the name shown for the host. A registered host without a
profile is not listed and so can't be selected. Selecting a host on the panel
sets hardware-status bytes 24..39 and sends notification 35 to the hosts
(section 13.1); there is no endpoint to list or select hosts. The all-zero
selection means no host is selected.

### 7.2 Reading profiles

`GET profiles?local_id=<id>` (session; `local_id` is required, else 400
`error_code` -1) returns **only the profiles of that ID**:

- if it owns profiles: a ZIP (`application/octet-stream`) with `profile.json`
  `{"version": 10, "profiles": [...]}` and `info.json` `{"total_number": n,
  "specific_number": m, "lcd_edit_state": 0}`, where `total_number` counts the
  profiles of all hosts and `specific_number` those of the queried ID;
- if it owns none: 500 `internal_error`, `error_code` 1, with `"extension":
  {"specific_number": 0, "specific_version": 10, "total_number": n}`.

The scanner-wide count of a host that owns profiles is therefore read with
any ID that owns none, e.g. a random one. Other hosts' profiles can only be
read with their IDs. `GET profiles/scan-profile` answers 500 `error_code` 1
when no profile was chosen on the panel.

### 7.3 Writing profiles

`POST profiles/` with `Content-Type: multipart/form-data; boundary=boundary`
and this body, byte for byte (LF line ends, except the CRLF before the final
boundary):

```
"\n\n--boundary\nContent-Disposition: form-data; name=\"json_data\"\n"
"Content-Type: application/json; charset=UTF-8\n\n" + JSON + " \n"
"--boundary\nContent-Disposition: form-data; name=\"binary_data\";"
"filename=\"zipfile.zip\"\nContent-Type:application/octet-stream\n\n"
+ ZIP + "\r\n--boundary--\n"
```

JSON is `{"mode": "apply", "parameters": {"connector_id": {"local_id":
"<LID>"}}}`. The ZIP holds `profile.json` then `info.json` (`{"total_number":
<count uploaded>}`), deflated, written like `java.util.zip.ZipOutputStream`
(general-purpose flags 0x0808, data descriptors).

- `apply` **replaces the profiles of `connector_id.local_id` only**; the other
  hosts' profiles stay.
- An empty list is `profile.json` `{"version":10}` (no `profiles` key) with
  `info.json` `{"total_number":0}`.
- The scanner holds at most 100 profiles in total; a host checks
  `total_number − own_before + own_after ≤ 100` before uploading.
- `apply` doesn't change the panel selection.

### 7.4 The profile

One profile per host, compact JSON in this key order (the official client's
template with the host's values):

```json
{"version":10,"profiles":[{"user_id":"<LID>","prof_id":"<UUID v4, 32 lower-case hex>",
"prof_name":"<name>","prof_desc":"Scan to <name>","destination":"<name>",
"destination_icon_id":0,"prof_revision":1,"color_code":"#0099CC","icon_id":0,
"classification_type":0,"use_default":false,"prof_type":0,"scan_limit":0,
"temporary_scan_info":{"color_mode":"color","binary_density":0,
"color_mode_select":["auto","color","gray","monochrome"],"paper_handling":"both",
"paper_handling_select":["both","single"],"resolution":"superfine",
"resolution_select":["auto","normal","fine","superfine","excellent"],
"file_format":"pdf","file_format_select":["classified","pdf","jpeg"],
"long_page":false,"long_page_select":[true,false],"long_page_enable":true,
"feed":"normal","feed_select":["normal","continuous","manual"],"rotate":0,
"blank_page":true,"compress":3,"paper_size":0,"scan_mode":1,
"reduce_bleed_through":2,"carrier_sheet":0,"carrier_sheet_unite_size":0,
"carrier_sheet_crop_size":0,"reduce_vertical_line":1,
"file_name_rule":{"kind":1,"date_format":1},"paper_protection":false}}]}
```

`prof_name` and `destination` are the host's name on the panel, 1 to 30
characters. `superfine` is 300 dpi; `paper_size` 0 is automatic. The
scanner stores and returns the profile unchanged.

### 7.5 The setup sequence

`apply` is accepted only from a connector **registered in the same session**;
otherwise it is refused with 500 `error_code` 0x0999. The sequence:

1. session (with the key);
2. `GET hardware-status`;
3. `GET connector-info?detail=0`, then `register` (`selected: 0`);
4. `GET profiles?local_id=<LID>` (and the scanner-wide count, 7.2);
5. `lock` with `function_type` 2 (section 8);
6. `POST profiles/` `apply`;
7. `unlock` `function_type` 2, also when `apply` failed;
8. `GET profiles` again to check the counts;
9. session delete.

### 7.6 Network folder profiles

With a profile of `prof_type` 3 the scanner writes the PDF to an SMB share
itself; no host takes part in the scan. It is uploaded like any other profile
(7.3, 7.5). It differs from the template in 7.4 in these keys:

- `destination` is empty, `prof_type` 3, `classification_type` 1;
- `temporary_scan_info.resolution_select` has no `excellent`;
- after `temporary_scan_info` follows

```json
"network_path_info":{"server_host":"nas","ip_address":"192.0.2.7",
"folder_path":"/scans","user":"<encoded>","password":"<encoded>",
"domain":"","is_auth_user":0}
```

`server_host` is the name or address as entered, `ip_address` its IPv4
address, `folder_path` the share and folder with a leading slash.

`user`, `password` and `domain` are encoded as base64 of AES-256-CBC with
PKCS#7 padding over the UTF-8 text; an empty value stays empty. Key and IV are
constants of the official client, the same in every installation (`KEY` and
`IV` in `src/protocol/netfolder.rs`). They are not bound to the host or the
scanner: a login copied to another host's profile keeps working. **The encoding
is no protection**: any paired host that knows the owner's `local_id`, which
the hardware status shows for the selected host, can read the profile (7.2) and
decode the login.

While such a profile is chosen on the panel, hardware-status bytes 24..39 name
the host that owns it, as for a host's own profile. Whether the scan-button bit
is set too hasn't been checked.

`resolution`: `normal` 150, `fine` 200, `superfine` 300 dpi, for colour and
grey; black and white is scanned at twice that.

## 8. Device lock

### 8.1 lock and unlock

`POST init-function/device/`:

```json
{"mode": "lock", "parameters": {
  "system_time": "2026-12-14T12:00:00+01:00",
  "occupier_info": {"local_id": "<LID>", "function_type": 1, "application_type": 2}}}
```

- `system_time` is the host's local time, `YYYY-MM-DDTHH:MM:SS±HH:MM` (`Z`
  for UTC), no fractional seconds.
- `function_type`: 1 = scan, 2 = settings (connector, profiles, device
  settings, log collection), 4 = firmware update.
- `application_type` 2 (8 is ScanSnap Go).
- A granted lock sets hardware-status byte 19 bit 0x80 and answers `null`.

`POST term-function/device/`
`{"mode": "unlock", "parameters": {"occupier_info": {"local_id": "<LID>",
"function_type": 1}}}` (no `application_type`) releases it. A host that took a
lock, or whose lock request got no readable reply, sends the matching unlock.

### 8.2 The selection rule

**The scan lock (`function_type` 1) is refused while another host is selected
on the panel**: 500 `internal_error`, `error_code` 0x0999 (2457), `"mode":
"lock"`. It is granted while this host or no host is selected. The settings
lock (`function_type` 2) is granted to any registered host in the same state.
So the user selects the host on the touch panel to scan from it. The USB
protocol has the same rule for its job session.

0x0999 is the firmware's general "this connector may not do that now"; it
also refuses an `apply` without registration in the session (section 7.5).

## 9. Scan job

A job is one lock, one or more batches (one feeder load each), and the
cleanup. Everything runs in one session, kept alive as in section 6.5.

### 9.1 Start

1. `GET hardware-status`. Locked (byte 19) while bytes 24..39 name another
   host: the scanner is in use; stop. (Bytes 24..39 are the selection, not
   the lock holder, so this check is a heuristic; the lock request decides.)
2. `lock` with `function_type` 1 (section 8).
3. First batch only: `GET device-info` with the before-scan query (5.1).
4. `POST scan-control/task/`
   `{"mode": "register", "parameters": {"connector_id": {...}, "task": {...}}}`
   (section 10).
5. `POST scan-control/`:
   ```json
   {"mode": "begin", "parameters": {"connector_id": {...},
     "control_function": {"scan_mode": 3, "application_type": 1},
     "other_info": {"prof_id": "<id>", "manual_combine": false}}}
   ```
   `other_info` is optional; without it the job runs with the task's settings.
   The reply's `detected` is `success`, empty or absent on success, or a sense
   string (section 12.2), e.g. `038003` when the feeder is empty. A sense ends
   the job; the paper may have moved, so the job counts as started for the
   cleanup.

### 9.2 Page loop

Pages are addressed by **block numbers** that count images: in duplex, block N
is a sheet's front and N+1 its back. From N = 1, for the whole job (a later
batch continues the numbering):

1. `GET scan-control/images/info?local_id=<LID>&mode=simplex|duplex&image_block_num=N`.
   The reply's `metadata` array has one entry per side: one in simplex, front
   and back in duplex. 500 with `error_code` 1 means "try again" (the official
   client retries up to 3 times).
2. Every entry of the reply is handled, in order:
   - a sense in `other_info.detected` stops the batch with that error (the
     hopper-empty sense on the end-of-scan entry just ends the batch);
   - `address.source` `front` or `back` names the side; an entry with another
     or no source carries no image;
   - `edge_image_process.blank_page_detection` 1: a blank side (blank-page
     removal); it is not fetched;
   - otherwise fetch the image: `GET scan-control/images?local_id=<LID>&image_block_num=B`
     with B = N for the front, and for the back N+1 if the reply also has a
     front entry, else N.
3. The batch ends after the reply in which an entry has
   `other_info.end_of_scan` `"true"` (any case). **That entry still carries a
   page**: the last sheet (in duplex, the flag is on the last back).
4. Otherwise N advances by 1 (simplex) or 2 (duplex) and the loop goes on.

In simplex the scanner delivers only fronts, one block per sheet; in duplex
one reply per sheet with both sides. `data_size`, `imp_counter` and
`edge_image_process.image_info` are usually absent; a host relies on none of
them. A `data_size` of 0 on a non-final entry is treated as "not ready yet"
and asked for again.

### 9.3 Between batches

When a batch ends because the feeder ran empty and the user may continue on
the panel, the host polls `GET hardware-status` every second:

- byte 14 0x40 (end-scan pressed) → finish the job;
- byte 14 0x08 (cancel pressed) → the job was cancelled on the panel;
- byte 4 0x01 (scan button), or with manual feed paper inserted (byte 3 0x80
  clearing) → next batch, from step 4 of 9.1 with the continuation task
  (section 10.6);
- byte 14 0x20 / 0x10 → the next batch uses continuous / manual feed.

### 9.4 End and cleanup

After the last batch, and after any failure once the job started, in this
order, each step attempted even if an earlier one failed:

1. `POST scan-control/images/`
   `{"mode": "delete", "parameters": {"connector_id": {...},
   "image_block_num": 1, "last_image_block_num": 2000}}`;
2. `POST scan-control/` `{"mode": "end", "parameters": {"connector_id": {...}}}`;
3. `unlock` `function_type` 1.

A job that ended with an error first reports it: `POST scan-control/`
`{"mode": "notify", "parameters": {"connector_id": {...}, "notify_data":
{"error_code": 65535, "scan_counter": <pages received>}}}`. If the lock was
taken but the job never started, only the unlock is sent. Then the session is
deleted.

### 9.5 Host cancel

To stop a running job from the host: `POST scan-control/`
`{"mode": "cancel", "parameters": {"connector_id": {...}, "control_function":
{"notification_only": "false"}}}` (a string), then `notify` with `error_code`
61456 (0xF010) and `scan_counter` = pages received + 1, then the cleanup of
9.4.

## 10. Scan task encoding

The `task` object of `scan-control/task/` `register`:

```
task: {
  streams: {
    set_window:      {transfer_length, window_descriptor_block_length: 96,
                      data: [{window_descriptor_block: [96 numbers]}, ...]},
    mode_select:     [{parameter_list_length, mode_page: [numbers]}, ...],
    scanner_control: [{function_type, parameter1?}, ...],
    send:            [{transfer_data_type: 131, transfer_length: 266, data: [266 numbers]}]
  },
  edge_image_process: {...}
}
```

The capture is always 300 dpi colour JPEG; the colour mode and resolution the
user asked for are applied by the scanner afterwards (`edge_image_process`),
and `images` returns the processed page (section 11.2). There is no
`streams_fb`. This is the local variant of the task; ScanSnap Cloud scans use
other values in a few bytes.

### 10.1 SET WINDOW

One 0x60-byte descriptor per side, front then back in duplex.
`transfer_length` = 8 + the descriptors (the SCSI window header is implied).

| Off | Value |
|---|---|
| 0x00 | window id: 0x00 front, 0x80 back |
| 0x02, 0x04 | X and Y resolution, 300 (16 bit) |
| 0x06, 0x0A | upper-left X/Y, 0 (32 bit) |
| 0x0E | width 10368 (1/1200 in, 32 bit) |
| 0x12 | length (32 bit, below) |
| 0x19 | image composition 5 (colour) |
| 0x1A | 8 bits per pixel |
| 0x20 | compression 0x82 (JPEG) |
| 0x21 | compression argument 4 |
| 0x22, 0x23 | 0 |
| 0x40 | 0xC1 (vendor area) |
| 0x41 | 0x80 |
| 0x42 | 0x01 |
| 0x43 | 0x05 |
| 0x4D | 0xC0 |
| 0x4E | width again (32 bit) |
| 0x52 | length again (32 bit) |

All other bytes are 0. The length: long page or manual feed → 83840
(simplex) or 41415 (duplex); otherwise **24240** on scanners that support
documents up to 500 mm (INQUIRY VPD byte 130 bit 0x02, which the iX2500 has),
17828 on others.

### 10.2 MODE SELECT

Each entry is the page with a 4-byte header; `parameter_list_length` is the
entry's length. The page data below follows the page code and length bytes.
Pages in this order:

| Page | Data | Notes |
|---|---|---|
| 0x3C | `87 80 80 C0 00 00` with automatic size; `04 80 00 C0 00 00` with long page, manual feed or a fixed paper size | paper size |
| 0x38 | `D0 00 00 08 00 00`: first byte 0x00 instead when multifeed detection is off (always with manual feed); fourth byte 0x0C with paper protection | double-feed detection |
| 0x35 | `00 81 00 00 00 00` | |
| 0x3A | `C0 00 00 00 80 00` | |
| 0x2B | 16 bytes: `C0 C0 80`, then zeros, with blank-page removal and automatic size (no long page, no manual feed); else `80 C0 80`, then zeros | blank-page detection |
| 0x32 | `FA 40 00 00 00 00` under the same condition as 0x2B, else zeros | |
| 0x2F | `01 00 00 00 00 00` on the first batch of a job, first byte 0 on every later batch | sheet counter reset |

### 10.3 SCANNER CONTROL

The feed function first: 1 (normal), 17 (continuous) or 16 (manual, with
`parameter1` 0 = manual combine, 2 = no combine). Then, while multifeed
detection is on and the feed isn't manual, `{function_type: 14, parameter1:
1}`. `parameter1` is sent only for functions 14 and 16.

### 10.4 SEND (tone curve)

One SEND of data type 0x83 (131), 266 bytes: the header `00 00 10 00 01 00 01
00 00 00`, then 256 entries `round(255 · (i/255)^(1/1.8))`, a gamma-1.8 curve.

### 10.5 edge_image_process

```
{"document_type": 0,
 "common_parameter": {"feed", "long_page", "paper_size", "crop_mode",
   "carrier_sheet": 0, "carrier_sheet_unite_size": 0, "carrier_sheet_crop_size": 0,
   "reduce_vertical_line": 0, "tab_index": 0, "multi_feed": 1},
 "individual_parameters": {"document": P, "card": P, "receipt": P, "photo": P}}
P = {"color_mode", "color_adjustment": {"color": 1, "gray": 1, "monochrome": 1},
     "paper_handling", "resolution", "rotate": 0, "blank_page",
     "reduce_bleed_through", "binary_density": 0, "compress"}
```

- `feed`: 0 normal, 1 continuous, 2 manual; `long_page` 0/1.
- `paper_size`: 0 automatic; fixed sizes 1, 2, 4, 5, 7, 10, 12, 15, 16.
- `crop_mode`: 1 iff automatic size, no long page, no vertical-line reduction
  and feed not manual; else 0.
- `color_mode`: 7 auto, 2 colour, 4 grey, 8 black and white.
- `paper_handling`: 0 simplex, 1 duplex.
- `resolution`: 0 auto, 150, 200, 300, 400 (the profile names normal, fine,
  superfine, excellent).
- `blank_page` 0/1 (the user's choice, also when mode page 0x2B can't apply
  it); `reduce_bleed_through` 0/1.
- `compress`: compression level 1 to 5 → 7, 5, 4, 2, 1 (level 3 → 4 is the
  default).
- `rotate` is always 0: the scanner doesn't turn pages (section 11.3).

### 10.6 Per-batch state

A later batch of the same job sends a new task that differs only in what the
batch changes: mode page 0x2F byte 2 = 0; multifeed detection off if
hardware-status byte 21 bit 0x02 is set after a multifeed stop (page 0x38 and
SCANNER CONTROL 14); paper protection off when the user continues after a
paper-protection stop; and the feed the panel switched to (9.3).

## 11. Pages

### 11.1 images/info metadata

Each `metadata` entry:

- `address`: `source` (`front` / `back`), `uri`.
- `image`: `read80` … `read87`, the results of SCSI READ with data types
  0x80..0x87 as arrays of decimal strings. The fourth 32-bit word of `read80`
  is the image height in lines.
- `other_info`: `data_size`, `multifeed` (2 = multifeed detected),
  `end_of_scan` (`"true"` / `"false"`), `feeder`, `image_quality_mode`,
  `imp_counter`, `detected` (`success` or a sense string).
- `edge_image_process`: `image_info` {`path`, `type`, `color`, `width`,
  `height`, `dpi_x`, `dpi_y`, `is_front`}, `thumbnail_path`, `ocr_data_path`,
  `barcode_data_path`, `document_type`, `blank_page_detection` (1 = blank),
  `rotation`, `vertical_line`, `aiqc`, `carrier_sheet_detection` (non-zero = a
  carrier sheet).
- `rtos_image_proc`: `scan_mode`, `crop_state`, `crop_data_path`,
  `blank_page_detection`, `carrier_sheet_detection`, `color_detection`,
  `image_width`, `image_height`, `image_dpi`.

Numbers may arrive as strings. A one-side reply is about 500 bytes; the
iX2500 sends `address.source`, `other_info.end_of_scan` and
`other_info.detected`, and typically leaves out the rest.

### 11.2 Image format

`GET scan-control/images` returns the processed page as a baseline JPEG:
colour pages are 3-component (RGB), cropped to the paper at the requested
resolution (an A4 sheet at 300 dpi is about 2480 × 3510 px and 0.9 MB). The
device never produces PDF.

For long-page scans and manual-feed batches the JPEG's SOF height is a
placeholder: the real height is the fourth 32-bit word of `read80`, else
`rtos_image_proc.image_height`. For normal pages the SOF height is real.

### 11.3 Orientation

The scanner delivers pages as they were fed; which way up they are depends on
how the paper was loaded (the task's `rotate` is always 0). Orientation is
corrected on the host, by content-based detection or a fixed rotation. The
per-side `edge_image_process.rotation` has no known use (section 15).

## 12. Errors

### 12.1 error_code

The same number means different things per endpoint.

| Endpoint | `error_code` | Meaning |
|---|---|---|
| `images/info` and job control | 1 | not ready, retry (up to 3 times) |
| | 85 | multifeed |
| | 86 | paper jam or document too long |
| | 0xF001 (61441) | device error |
| | 0xF010 (61456) | cancel pressed on the scanner |
| | 0xF011 (61457), 0xFFFF (65535) | fatal |
| `lock` `function_type` 1 | 0x0999 (2457) | another host is selected on the panel (section 8.2) |
| `profiles/` `apply` | 0x0999 | the connector isn't registered in this session (section 7.5) |
| | 2, 3, 257 | not updated, too many profiles, host not enrolled |
| `GET profiles` | 1 | the ID owns no profiles (section 7.2) |
| | 2 | ID mismatch |
| `profiles/scan-profile` | 1 | no profile chosen on the panel |
| `auth-info` `create` | 1 | busy (another approval pending) |
| connector `register` | 16 | can't be selected (with `selected: 1`) |
| `session create` (400) | 0 / -1 | refused without a valid key / malformed body |

### 12.2 Sense strings

`detected` carries a SCSI sense as hex: sense key, ASC, ASCQ, optionally
followed by more bytes (matched by prefix). The codes are those of the
fujitsu USB protocol:

| Sense | Meaning |
|---|---|
| `038001` | paper jam (`0380010000003f`: stopped by paper protection) |
| `038002` | ADF cover open |
| `038003` | hopper empty |
| `038004` | special-purpose paper |
| `038007` | multifeed |
| `038008` | dirty document sensors |
| `038009`, `03800A` | carrier sheet |
| `038020` | stopped with the scanner's stop button |
| `048003`, `048006`, `044400` | hardware errors |

## 13. Notifications

### 13.1 The datagram

The scanner sends 68-byte UDP datagrams to the `ipv4_address` and
`notification_port` of a connector record (section 6.4), apparently from its
port 53220 (`system.notification_if_port`).

| Off | Size | Field |
|---|---|---|
| 0 | 4 | length = 68 |
| 4 | 4 | key, equal to the discovery key (`ssNR`) |
| 8 | 4 | command |
| 12 | 4 | sensor bytes |
| 16 | 1 | sequence number |
| 20 | 4 | scanner IPv4 |
| 24 | 8 | scanner MAC (6 bytes used) |
| 32 | 16 | unused |
| 48 | 1 | origin ("profile start": 0, 8, 16, 64) |
| 52 | 16 | target `local_id`; all zero = every host |

| Command | Meaning |
|---|---|
| 1 | scan: the scan button, or a scan started on the panel |
| 2 | end scan |
| 3 | cancel |
| 16 | release (normal) |
| 17 | release (enforced): the host is disconnected |
| 18 | release (order) |
| 32 | scan timeout: the host is disconnected |
| 33 | the scanner is on and available |
| 34 | battery save |
| 35 | a host was selected on the panel |
| 48 | profiles changed |

A datagram whose target is neither the host's ID nor all-zero is for another
host. Duplicates (same command within 2 s) are ignored. The official client
answers command 1 with `GET profiles/scan-profile` and then runs a job.

The datagrams only arrive if the scanner can reach the host's port: across
networks that takes routing for UDP and a host firewall rule for the port
from the scanner's address.

### 13.2 Polling instead

Without notifications, a host polls `GET device-info/hardware-status` (no
session needed) once a second: a rising byte 4 bit 0x01 (or 0x20) is a scan
button press, and byte 3 bit 0x80 clearing is paper inserted. The first
reading is only the baseline.

## 14. Device state machine

```
            discovery reply / hardware-status (no session)
            - selected host (discovery 148..163 = hardware-status 24..39)
            - occupancy (discovery 144, hardware-status 19 bit 0x80), RED mode (discovery 36)

  [no session] --(RED: auth-info create, panel approval -> key)
       ^        --session create (key)--> [session: 1 min, kept alive by GETs]
       |                                   | connector register (selected: 0)
       | session delete / timeout          v
       |                          [registered; listed on the panel once it owns a profile]
       |                                   | user selects the host on the panel
       |                                   v
       |                          [selected] --lock (function_type 1)--> [locked, byte 19 0x80]
       |                                   (another host selected: 500 error_code 0x0999)
       |                                   | task register, begin
       |                                   v
       |                          [scanning] --images/info, images--> pages
       |                                   | end_of_scan "true"
       |                                   v
       |                          [between batches: poll hardware-status 1 s]
       |                                   | end-scan / cancel
       +---- unlock <-- end <-- images delete
```

Host side (the official client): disconnected → connecting → connected (10 s
keep-alive) → scan job → batch → page loop → between batches → end of job →
connected → disconnected. Notifications 16, 17 and 32 force the host to
disconnected; 33 marks the scanner available again.

## 15. Open questions

- Whether the discovery reply goes to the port in the probe or to the probe's
  source port (they are the same in practice).
- The meaning of discovery status-word bits 0x20 and 0x10, and of
  hardware-status bytes 12, 13 and 16.
- Whether a factory reset changes the TLS key (the update from 0W00 to 0Y00
  didn't).
- How long the panel's approval prompt waits, and how an approved key is
  revoked on the device.
- Whether a session without a key works when RED mode is off.
- What `interface` 2 and the icon values of the connector record stand for.
- Whether the panel prints a profile's `destination` or the connector's name
  (the two are set to the same name).
- Whether `connector delete` also removes the host's profiles.
- Whether the scanner applies the settings of the profile named by `begin`'s
  `prof_id`.
- How `images/info` behaves when a page isn't ready: waiting, or 500 with
  `error_code` 1 (every reply so far came at once).
- How grey and black-and-white pages are encoded.
- Whether `lock`'s `system_time` sets the device clock.
- The meaning of `edge_image_process.rotation` in `images/info`.
- Which paper sizes the fixed `paper_size` codes stand for.
- The compression mapping 1..5 → 7, 5, 4, 2, 1 rests on one reading of the
  official client.
- Whether the scan-button bit stays set long enough for one-second polling,
  and whether it is set while another host is selected.
- The UDP notifications themselves have not been received yet; their format
  is the official client's.
