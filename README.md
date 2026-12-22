# snapctl

A command-line scanner driver for the Ricoh/PFU **ScanSnap iX2500** over Wi-Fi,
for Linux, without ScanSnap Home.

The iX2500 doesn't speak the older ScanSnap Wi-Fi protocol of the iX500 to
iX1600, and SANE has no network backend for it. snapctl implements its
protocol: UDP discovery and a JSON API over pinned HTTPS. It pairs with the
scanner the way the official app does (approval on the touch panel), scans in
simplex or duplex, and writes PDF or JPEG files. It can also set the scanner up
to save to a network folder (SMB/Samba) by itself, for example the consume
folder of Paperless-ngx. The protocol is specified in
[docs/protocol.md](docs/protocol.md).

## Install

With Nix (flake):

```sh
nix build            # in a checkout → ./result/bin/snapctl
nix run . -- --help
```

In a NixOS or Home Manager configuration, add the flake as an input and put
`inputs.snapctl.packages.${pkgs.system}.default` into your packages. The
package brings tesseract (orientation data only) for `--auto-rotate`.

With Cargo (a recent stable Rust; besides Rust only a C compiler is needed):

```sh
cargo install --path .
```

`--auto-rotate` then needs `tesseract` with the `osd` data on `PATH`.

## First-time setup

1. **Pair.** With the scanner switched on:

   ```sh
   snapctl --ip 192.168.1.50 pair
   ```

   snapctl pins the scanner's TLS key (it prints the fingerprint), then asks
   for approval: **confirm this PC on the scanner's touch panel**. It stores
   the approved key, registers this PC with the scanner and uploads a scan
   profile named after this PC, which is what makes the PC appear in the
   panel's host list.

2. **Select this PC on the touch panel.** The scanner only lets the host that
   is selected on its panel scan (another host's selection blocks scans from
   this PC). Pick the name `pair` printed.

3. **Save the address**, so you can leave out `--ip`:

   ```toml
   # ~/.config/snapctl/config.toml
   ip = "192.168.1.50"
   ```

Check with `snapctl status`: it shows the sensors, the lock and which host is
selected (`selected this PC`).

## Scanning

Load the feeder, then:

```sh
snapctl scan                              # PDF, scanner's automatic colour and resolution
snapctl scan -o letter.pdf --duplex       # both sides
snapctl scan --color gray --dpi 300       # auto | color | gray | bw; auto | 150 | 200 | 300 | 400
snapctl scan --color bw --dpi 400 --blank-page-removal
snapctl scan -o receipt.jpg               # JPEG pages: receipt-001.jpg, receipt-002-back.jpg, …
snapctl scan --rotate 180                 # turn every page, losslessly
snapctl scan --auto-rotate                # turn each page upright (tesseract)
```

The scanner delivers pages the way the paper was fed; `--rotate` turns every
page (PDF `/Rotate`, JPEG EXIF orientation), `--auto-rotate` detects each
page's orientation and falls back to `--rotate`. Without `-o` files are named
`scan-<date>-<time>` in config `output_dir` or the current directory. Existing
files are never overwritten: a scan whose output exists already is refused
before it starts (for JPEG, any `<stem>-NNN[-back].jpg`); `-f`/`--force`
overwrites instead.

Ctrl-C during a scan cancels it cleanly: snapctl tells the scanner, deletes
the job, releases the scanner and saves the pages it already received (exit
code 130). Pages received are also saved when the scanner reports an error.

### The scan button

```sh
snapctl listen                             # scan each time the button is pressed
snapctl listen --duplex --exec notify-send # scan flags apply; run a program on the result
```

`listen` reads the scanner's status once a second and starts a scan when the
scan button is pressed (this PC must be selected on the panel). `--exec`
runs the program with the first output file as its argument. With `--udp`
it waits for the scanner's notifications on UDP port 55265 instead; that
needs the scanner to reach that port on this PC, which usually means a
firewall rule and, across networks, routing for it.

## Scan to a network folder (SMB/Samba)

The iX2500 can save PDFs to an SMB share without any computer running, but the
profile for it, with the login for the share, normally has to be made in
ScanSnap Home on Windows or macOS. snapctl creates it from Linux:

```sh
snapctl profile install-folder //nas/scans --user scanner --name "Paperless"
```

It asks for the password and uploads the profile. Then select it on the touch
panel and press Scan. Tested with a Samba server; other SMB shares (a NAS,
Windows) should work the same way. With the consume folder of [Paperless-ngx](https://docs.paperless-ngx.com/) as
the share, scans are imported by themselves.

- Defaults: 300 dpi, automatic colour, both sides, blank pages skipped. Change
  them with `--dpi`, `--color`, `--simplex` and `--keep-blank-pages`.
- To change the password or a setting, run it again with the same `--name`: the
  profile is replaced, this PC's other profiles stay.
- `--password-stdin` reads the password from stdin, for scripts.
- **Use an account that can only write to this share, with a password you use
  nowhere else.** The profile holds the login encoded with a key that is the
  same in every ScanSnap Home, so whoever can read the profile can recover it.
  That includes the files in snapctl's `backup/` directory and those written by
  `profile show --save`.
- Don't use it while `snapctl listen` runs on the same PC: the scanner reports
  this PC as selected for its folder profiles too, so `listen` may take the
  press of the scan button for its own.

## Commands

| Command | What it does |
|---|---|
| `discover` | find scanners (unicast to the known address, else broadcast) |
| `cert [--pin \| --repin]` | show the TLS certificate; `--pin` stores its key, `--repin` replaces a stored one |
| `info` | model, firmware, name, serial number, page counter |
| `status [--watch] [--interval S]` | sensors, lock, selected host, approval mode |
| `net [--security]` | the scanner's network settings |
| `pair [--name N] [--timeout S] [--reapprove]` | pin, approve, register, install the profile (repeatable; repairs a missing profile) |
| `unpair` | remove this PC's registration (run `profile remove` first to leave the panel list) |
| `profile install [--name N]` / `show [--save FILE]` / `remove` | this PC's profile, the entry in the panel's host list; `remove` removes all of this PC's profiles |
| `profile install-folder //HOST/SHARE[/FOLDER] --user U [--name N] [flags]` | a profile with which the scanner saves to a network folder, see above |
| `scan [flags]` | one scan job, see above |
| `listen [--udp] [--exec PROGRAM] [scan flags]` | scan on every press of the scan button |

Global options: `--ip <IPv4>`, `--state-dir <DIR>`, `--json`, `-v`/`-vv`,
`--dry-run`. `snapctl help <command>` lists every flag.

- `--json` prints results as JSON on stdout (`status --watch` and `listen`
  print one JSON object per line). Prompts and warnings go to stderr.
- `-v` logs each request and the scanner's decisions to stderr, `-vv` every
  request and reply in full. Secrets (the approved key, session tokens) are
  never printed. `SNAPCTL_LOG` takes a `tracing` filter instead.
- `--dry-run` prints the HTTPS requests a command would send, answered by a
  built-in simulator: no network access and no files written. It works for
  every command that uses the API (all but `discover` and `cert`).
- Exit codes: 0 success, 1 error, 2 usage error, 130 interrupted.

## Files

| File | Contents |
|---|---|
| `$XDG_CONFIG_HOME/snapctl/config.toml` | preferences (optional) |
| `$XDG_STATE_HOME/snapctl/state.json` | this PC's ID and, per scanner serial, the approved key, the pinned key hash, the last address and the registration. Mode 0600; keep it private and don't edit it |
| `$XDG_STATE_HOME/snapctl/backup/` | the scanner's earlier profiles of this PC, saved before each profile change |

`--state-dir DIR` puts all three in `DIR`. config.toml, every key optional:

```toml
ip = "192.168.1.50"              # the scanner
connector_name = "snapctl@desk"  # default snapctl@<hostname>; the part after @ names this PC on the panel
notification_port = 55265        # UDP port for the scanner's notifications
discovery_port = 55274           # local port for discovery replies
output_dir = "/home/me/scans"
rotate = 0                       # 0 | 90 | 180 | 270
auto_rotate = false

[scan]                           # defaults for scan and listen; flags override them
duplex = false
color = "auto"                   # auto | color | gray | bw
resolution = "auto"              # auto | dpi150 | dpi200 | dpi300 | dpi400
feed = "normal"                  # normal | continuous | manual
long_page = false
paper_size = "Auto"
blank_page_removal = false
reduce_bleed_through = false
multifeed_detection = true
manual_combine = false
compression = 3                  # 1 to 5
paper_protection = false
```

The scanner's ID for this PC (`local_id` in state.json) must never change:
the approval, the registration and the profile belong to it. If state.json is
lost, this PC gets a new ID: pair again. The old registration and profile
stay on the scanner.

## Limitations

- Only the iX2500 is supported, tested with firmware 0W00. With 0Y00 only
  `info`, `status`, `cert` and the network folder profiles are tested.
- One scanner per address; IPv4 only.
- Scans use the settings given to snapctl, not the profile chosen on the
  panel.
- Simplex and duplex scans in colour are what has been exercised on the
  device most; grey, black and white, long-page and manual-feed scans use the
  official client's encoding.
- The scanner's UDP notifications aren't received across VLANs or through a
  host firewall without extra configuration; `listen` polls the scanner's
  status instead by default.
- The scanner's certificate is pinned on first use; if its key changes after
  a firmware update or reset, snapctl refuses to connect until you check and
  run `snapctl cert --repin`.

## Development

```sh
nix develop          # cargo, clippy, rustfmt, rust-analyzer, cargo-insta
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
nix build            # runs the tests too
```

The code is a library (`src/lib.rs`) and a thin binary (`src/main.rs`,
`src/cli/`); [docs/architecture.md](docs/architecture.md) explains the
structure. Wire formats are pure functions; every request snapctl can send
is checked byte for byte against the files in `tests/golden/`, and the
request sequences of the flows against `tests/golden/flows/`. A change that
alters what goes to the scanner must update a golden file deliberately.
`--dry-run -vv` shows any command's requests without a scanner.

Rules for contributors:

- The scanner is a real, shared device. Develop against the simulator
  (`--dry-run`, `transport::sim`); send state-changing requests to a scanner
  only deliberately, and never to one you don't own.
- No vendor code, decompiled sources or packet captures in the repository:
  write-ups and our own code only. How the protocol was learned is described
  at the top of [docs/protocol.md](docs/protocol.md).
- The toolchain comes from Nix (`nix develop`, `nix shell nixpkgs#<pkg>`).
- Secrets never reach logs, dumps or error messages; tests check this with
  sentinel values.

## License and trademarks

MIT, see [LICENSE](LICENSE).

snapctl is an independent project, not affiliated with, endorsed by or
supported by Ricoh or PFU. ScanSnap is a trademark of PFU Limited; the name
is used only to say which scanner snapctl works with. The protocol was learned
for interoperability, from the scanner's own behaviour and from an analysis of
the official client; no vendor code is included.
