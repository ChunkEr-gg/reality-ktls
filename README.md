# reality-ktls v2

A Linux VLESS server, with a native terminal client for macOS and Linux. One TCP port (normally :443) serves:

| ClientHello SNI           | Path                                                                 |
|---------------------------|----------------------------------------------------------------------|
| a `[ktls] domains` name   | rustls handshake with your certificate, then kernel TLS when available. VLESS is recognised from the first record. Anything else goes to the fallback, or to a built-in nginx-style 404. |
| a `[reality] server_names` name | REALITY: authenticated clients get the tunnel (VLESS + XTLS Vision). Everyone else is spliced to the cover site. |
| anything else / not TLS   | spliced to the REALITY cover when configured                          |

Both paths carry TCP, plain VLESS UDP and Mux.Cool/XUDP (full-cone, cached per user and GlobalID).

## Download

### Quick install (macOS Apple silicon & Linux x86-64)

One command downloads the latest release, checks its SHA-256 digest (and
verifies Sigstore provenance automatically if `gh` is signed in), and installs
the global `northstar-client` command onto your `PATH`. Re-run the same command
to update:

```sh
curl -fsSL https://raw.githubusercontent.com/ChunkEr-gg/reality-ktls/main/scripts/install.sh | sh
```

Because `curl` downloads from the terminal rather than a browser, macOS does not
quarantine the binary. After installing, launch the terminal UI from anywhere
with:

```sh
northstar-client
```

Pass `| sh -s -- --server` on Linux to install the server-only `reality-ktls`
binary, `--version TAG` to pin a release, or `--dir PATH` to pick an install
directory. If the repository is private, run with GitHub CLI signed in instead:

```sh
gh api repos/ChunkEr-gg/reality-ktls/contents/scripts/install.sh -H "Accept: application/vnd.github.raw" | sh
```

### Update

```sh
northstar-client update --check   # only look
northstar-client update           # install the newest release
sudo reality-ktls update && sudo systemctl restart reality-ktls   # on a server
```

`update` replaces the program it is called with. It downloads the archive for
the same platform and variant over HTTPS, compares its SHA-256 with the digest
GitHub gives for it, starts the new program once to see that it runs here, and
swaps the files in one step. The old program stays next to it as `….bak`:
rename it back to undo an update. Nothing updates on its own, and nothing that
is running is restarted. The [terminal UI](#terminal-ui) says when there is a newer
release and installs it with `u`. `--version TAG` installs a given release, also an
older one. Prereleases are only offered to those who run one. Unlike the
installer with `gh`, `update` does not verify the Sigstore provenance, and it
only reaches public releases.

### Manual download

The [`v2.0.0-alpha.6` prerelease](https://github.com/ChunkEr-gg/reality-ktls/releases/tag/v2.0.0-alpha.6)
has one archive for each platform. Each contains a single executable, `reality-ktls`:

| Archive                                   | Contents                                        |
|-------------------------------------------|-------------------------------------------------|
| `reality-ktls-linux-x86_64.tar.gz`        | the server, for Linux x86-64                    |
| `reality-ktls-client-linux-x86_64.tar.gz` | the native client (TUI + CLI), for Linux x86-64 |
| `reality-ktls-client-macos-arm64.tar.gz`  | the native client (TUI + CLI), for Macs with Apple silicon |

The Linux archives need glibc 2.39 or newer (Ubuntu 24.04, Debian 13). The macOS
archive is built for Apple silicon (macOS 11+) and tested on macOS 15. Kernel TLS exists
only on Linux; on macOS the client encrypts in userspace.

Download the archive and the detached Sigstore bundle `provenance.sigstore.json`
from the release. One bundle
covers all the archives. The release notes list their checksums. For a server
upgrade, see [Migrate from v1](#migrate-from-v1).

Verify the archive before extracting it. The bundle identifies the original
build on `main` at the commit tagged by the prerelease:

```sh
archive=reality-ktls-client-macos-arm64.tar.gz  # the one you downloaded
release_commit=$(gh api repos/ChunkEr-gg/reality-ktls/commits/v2.0.0-alpha.6 --jq .sha) &&
gh attestation verify "$archive" --bundle provenance.sigstore.json \
  --repo ChunkEr-gg/reality-ktls --source-ref refs/heads/main \
  --source-digest "${release_commit:?}" \
  --signer-workflow ChunkEr-gg/reality-ktls/.github/workflows/server.yml --deny-self-hosted-runners &&
  tar -xzf "$archive"
```

On macOS, Gatekeeper blocks the executable if a browser downloaded the archive,
because Apple has not notarized it. Remove the browser's mark after the check above:

```sh
xattr -d com.apple.quarantine ./reality-ktls
```

`No such xattr` means that there was no mark, as after `gh release download`.

To start the interactive terminal client, run `./reality-ktls` on macOS (or
`./reality-ktls client` in any terminal), press `a` to paste one or more links
from `reality-ktls share`, and press `Enter` to connect. On macOS, press `p` to
point the system proxy at the client. For headless scripts, use
`./reality-ktls client --link-file alice.link`. [Built-in VLESS client](#built-in-vless-client)
covers both modes.

For a build from a different `main` CI run, use the tarball and bundle from
that run and its full commit SHA for `--source-digest`.

## Migrate from v1

1. Back up the v1 binary, JSON config, and service unit together for rollback.
   The [v1 source and docs](https://github.com/ChunkEr-gg/reality-ktls/tree/eb8857de2f3fca3a6285f2c28ee7200467401368)
   remain in Git history.
2. Create a TOML config using [`deploy/config.example.toml`](deploy/config.example.toml).
   Set the listener address and the SNI names under `[reality]` and `[ktls]`
   for the paths you enable. Move the v1 `reality.cover` endpoint into the v2
   `[reality]` section's `covers` array. Both paths share one `[[users]]` list.
   To keep a REALITY credential, carry over its UUID, one short ID, and the
   server private key. V2 accepts one short ID per UUID. Reissue links for
   clients that used any other short ID.
3. Run `./reality-ktls check -c /etc/reality-ktls/config.toml`. For REALITY,
   run `./reality-ktls check-cover -c /etc/reality-ktls/config.toml` from the
   server host to probe the configured covers.
4. Use `share` to generate fresh REALITY and kTLS links for the new listener
   and SNI. The v1 example used port 8443 for kTLS, so those clients need new
   links when moving to a shared port 443. Set `public_address` or pass
   `--address` to set the connection host for both links. REALITY requires
   this host, and the kTLS SNI still comes from `[ktls] domains` or a matching
   `--sni`. Pass `--port` if clients dial a different port from the first
   configured listener.
5. Review the [v2 systemd unit](deploy/reality-ktls.service) and any local
   overrides that reference the v1 binary or JSON file before switching the
   service.

## Build

Run the build from the repository root with the pinned Rust toolchain
([`rust-toolchain.toml`](rust-toolchain.toml), MSRV 1.99).

```sh
cargo build --locked --release --no-default-features  # target/release/reality-ktls
```

Omit `--no-default-features` to include the native VLESS client and terminal UI
(`client` and `tui` features; use `--no-default-features --features client` for
a headless CLI-only client). On macOS, build it with `cargo build --locked --release`
and the Xcode command line tools.

Crypto is aws-lc-rs only. TLS key exchange offers X25519MLKEM768 first.

## Quick start

Run the server in the foreground with `./reality-ktls run -c config.toml`
as an ordinary user on a high port. A TLS-only configuration needs a
certificate, its private key, and a user. Omit `metrics_listen` to leave
monitoring disabled. Use `--no-kernel-tls` to run with userspace TLS.

For guided setup and optional systemd installation, run the setup wizard.

```sh
sudo ./reality-ktls setup
```

The setup wizard asks a few questions and does the rest:
- the mode (REALITY, kTLS or both), port and public address;
- a cover site, vetted with `check-cover`;
- users and a few options.

It then generates the keys and UUIDs and writes `/etc/reality-ktls/config.toml`. As root it
can also:
- create the `reality-ktls` account;
- install the binary and the systemd unit;
- load the `tls` module;
- for kTLS, request a Let's Encrypt certificate and install the renewal hook.

It ends by printing every user's share links.

Afterwards, `reality-ktls menu` (or `reality-ktls` with no arguments) opens a numbered
management menu:
- users: list, add, remove, share links;
- the service: status, start, stop, restart, reload, logs, start at boot;
- settings: check, check covers, port, public address, log level, BitTorrent, edit in `$EDITOR`;
- install, update or uninstall the service; install or renew the kTLS certificate alone.

The menu checks the configuration before saving and warns when the declared
addresses would overlap in standalone mode. An unrelated edit can still be
reloaded by a socket-activated service. To save a change to the sockets that
introduces or retains an overlap, confirm that compatible inherited listeners
are configured. A changed monitor address must also be available to bind while
the existing service is running. To transfer a port from the proxy to the monitor,
first move the proxy and restart, then configure the monitor. The editor opens
a private draft. It can save by renaming a regular file over the draft. The menu
rejects symlinks and pipes in its place. If validation fails, you can discard it or save it for repair
without reloading the running service. Standalone `check` and `run` reject the overlap.

Menu changes and scripted user edits back up the old configuration before
replacing it. They normally use `config.toml.bak`, then `config.toml.previous`.
They skip paths used by the old or proposed configuration for a log, key or
certificate. They also preserve snapshots that pass stricter startup checks
than the file being replaced. Setup promises a specific `.bak` file and
stops before saving if it would overwrite a referenced file.

If neither name is available, the menu and scripted edits use `.draft` for
an unparseable configuration, `.incomplete` if server setup fails, `.activated`
if compatible inherited sockets are required, or `.bak.1` for a standalone
configuration. They check numbered alternatives such as `.incomplete.1` in
order. Every save rechecks existing snapshots because installing a certificate
can make a previously incomplete configuration usable.

These edits lock the original file, check for intervening changes and
require a durable backup. They replace the
file atomically, following symlinks and preserving owner, group and mode.
Readers with an open file descriptor keep the previous contents. Other hard
links continue to refer to the old file. Setup also uses atomic writes and
creates a fresh file when replacing an existing configuration.
For edits and reloads, the config path must resolve to a regular file. The same
applies to certificate and private key files. This lets a reload reject a named
pipe immediately and keep the previous settings. One-shot commands such as
`check` can still read the config itself from a pipe. Configs, editor drafts and
recovery snapshots are limited to 64 MiB each. Each certificate chain or
private key file can contain up to 4 MiB. Larger inputs are rejected before
parsing, so a partial file cannot become the active configuration.

The generated service and renewal hook use the absolute config path you supplied,
so relative certificate paths keep the same base directory through a config symlink.
Service installation adjusts permissions only on regular, single-link certificate
and key files in the managed directories. For linked files, make sure the service
account already has read access.

Edits to `listen` or `metrics_listen` take effect on restart. Other changes can be
reloaded. A repair can recover the previous socket settings even when unrelated
fields were invalid. If broken TOML obscures the previous settings and the proposed
monitor address is occupied, the menu saves the repair and leaves the decision to
restart to the operator after checking the live listeners.
For scripts there is `reality-ktls user list | add NAME [UUID] | remove NAME`.
After an edit, the menu and root-run user command check the active service's
arguments in `/proc` before applying the change. If the running configuration
cannot be matched, the file stays saved and the service is left alone.

The renewal hook and scripts can use `reality-ktls reload -c CONFIG` to request
a reload of the matching active service. If there is no such service, the
command explains why it skipped the reload and leaves other services alone.
The server reports each reload through systemd's `StatusText`. A rejected reload
keeps the previous configuration. If only the log file failed to open, the
new configuration runs with the old log sink. When the result cannot be
confirmed, check the server log for `reloaded` or `reload_failed` before
assuming a change took effect.

## Use

```sh
reality-ktls setup  [-c CONFIG]
reality-ktls menu   [-c CONFIG]
reality-ktls user   [-c CONFIG] list | add NAME [UUID] | remove NAME
reality-ktls generate x25519 | uuid | short-id
reality-ktls check  -c /etc/reality-ktls/config.toml [--ignore-bind-overlap]
reality-ktls check-cover [-c CONFIG] [HOST:PORT ...] [--sni NAME]
reality-ktls share  -c /etc/reality-ktls/config.toml alice --address 203.0.113.7 [--sni NAME] [--port PORT] [--format uri|xray]
reality-ktls run    -c /etc/reality-ktls/config.toml [--no-kernel-tls]
reality-ktls reload -c /etc/reality-ktls/config.toml
reality-ktls version
```

Options that take a value accept either `--option value` or `--option=value`.
Supply each once. For a filename starting with a dash, use `--config=-name` or
`--link-file=-name`. A single `-` still selects stdin for the client link.

- **Config:** see [`deploy/config.example.toml`](deploy/config.example.toml). `public_address`
  is the address (a host or IP, no port: links use the listen port) that `share` puts in
  links when `--address` is not given.
- **systemd:** [`deploy/reality-ktls.service`](deploy/reality-ktls.service). The server speaks `sd_notify`, accepts socket activation (`LISTEN_FDS`) and reloads its config on `SIGHUP` without dropping connections. Listen addresses change only on restart.
- **Short ids:** each user gets one by default, derived from the server key and their
  UUID. On the REALITY path a UUID is accepted only behind its own short id; the kTLS
  path has no short id and authenticates on the UUID alone.
- **Users are global.** There is one `[[users]]` list, not one per path, so every
  configured user can be used on *either* path — subject to the short-id rule above on
  REALITY. Changing a user's short id therefore revokes their REALITY access while their
  kTLS access, which only needs the UUID, keeps working.
  Names must be unique (they identify the user in logs and in `user remove`).
- **The example placeholder UUID is refused** (`00000000-0000-4000-8000-…`), so a copy of
  `deploy/config.example.toml` fails `check` until you generate a real one.
- **kTLS certificates from Let's Encrypt:** there is no built-in ACME. Use certbot with
  [`deploy/certbot-deploy-hook.sh`](deploy/certbot-deploy-hook.sh), which copies each
  renewed certificate where the service user can read it and reloads. The hook uses
  `flock` from util-linux to serialize renewals in the destination directory. It stages
  both files privately and restores the previous pair if a rename or validation fails.
  Set `DOMAIN` in it
  (the lineage name; `setup` fills it in): certbot runs every hook for every renewal, and
  the hook refuses to run without it. It keeps the old pair if `check` rejects the new
  one (or removes the new one if there was none), touches nothing if the
  `reality-ktls` binary is missing (`setup` installs it), and `check` rejects a certificate that
  is not valid for every `[ktls] domains` name. A `*.` entry there covers one label, as
  a certificate's wildcard does. Prefer an ECDSA P-256 key: each handshake's signature
  costs a fraction of RSA-2048's. `setup` asks certbot for one (`--key-type ecdsa`, the
  default from certbot 2.0); an existing RSA lineage keeps its key type on renewal.
  `setup` asks for one domain; for more, or a `*.` name, add them to `[ktls] domains`
  and use menu item 22. It requests one certificate (named after the first exact domain)
  for every name, leaving out names a wildcard already covers, as Let's Encrypt requires.
  A `*.` name can only be validated over DNS, so it prints the certbot command instead.
  For an existing lineage, item 22 runs `certbot renew` (certbot decides whether it is
  due; one validated by hand is requested again in the foreground, with its own names
  and saved challenge and key settings) and copies
  the result through the hook unless it is already in place. Both then check that the
  `reality-ktls` account, with its supplementary groups, can read the pair (directories and
  ACLs included). Setup starts the service only when the pair is one it can load and read
  (an expired pair still loads, so a failed renewal does not keep REALITY down), and
  directory permissions are never changed for it.
  An expired certificate is not refused (that would take REALITY down on the next
  restart too), but `run`, `check` and every reload log `ktls_certificate_expired`, and
  `setup` treats it like a missing one.
- **kTLS certificates:** `share` does not emit `pinnedPeerCertSha256`, so a link for a
  self-signed certificate must have that pin added by hand, or the client will reject the
  certificate.

## Built-in VLESS client

### Terminal UI

Take a client archive for macOS or Linux from [Download](#download), or build one
with `cargo build --locked --release`. On macOS, running `./reality-ktls` in a
terminal opens the client directly; on any platform, `./reality-ktls client`
(or `./reality-ktls client tui`) opens it in an interactive terminal.

- **Add profiles:** press `a` (or paste directly on the main screen) and paste
  one or more `vless://` links from `reality-ktls share`. On macOS, pressing `v`
  in an empty link field reads links straight from the clipboard (`pbpaste`).
  For a self-signed TLS certificate, enter its 64-hex SHA-256 fingerprint in the
  optional pin field (or include `pinnedPeerCertSha256` in the link).
- **Connect and control:** use `↑`/`↓` (`j`/`k`) to select a profile, `/` to
  filter, `Enter` or `Space` to connect/disconnect, `e` to edit, `d` to delete,
  `t` to run a live SOCKS5 self-test, `s` to change listen ports and options
  (SOCKS5 defaults to `127.0.0.1:1080`, HTTP proxy to `127.0.0.1:8080`, XUDP
  on), `l` to toggle the log drawer, and `q` (or `Ctrl-C`) to disconnect and
  exit cleanly.
- **Routing:** press `r` to choose what goes around the server or nowhere. The local
  network is reached directly unless you switch that off. The panel counts what went
  direct and what was blocked. [Routing rules](#routing-rules) has the details.
- **Connections:** press `c` while connected to see what apps connect to: the
  destination, the app's own address, SOCKS5, HTTP, UDP or XUDP, the route and the
  rule that chose it, bytes up and down, and when it began, ended or failed. `↑`/`↓`,
  `PgUp`/`PgDn` select one, `/` filters by any of this, `p` holds the list still,
  `a` leaves out what is over, and `Esc` closes it. Only while the list is open does
  the client note destinations of UDP and connections that are over (the last 500).
  They stay in memory and are gone when it closes.
- **macOS system proxy:** press `p` while connected (or enable *System proxy* in
  `s` Settings to switch automatically on connect). The client snapshots the
  current macOS network service proxy settings via `networksetup` before
  enabling SOCKS5/HTTP/HTTPS proxies and restores them on disconnect, quit,
  signal, panic, or the next launch after a crash.
- **Whole system (TUN):** press `n` while connected to take the traffic of all apps,
  also of those that know nothing of proxies, and `n` again to stop. The client
  reconnects each time. `sudo` asks for your password on the terminal the first time,
  and the client then keeps the device ready until it quits. *TUN on connect* in `s`
  Settings does it on every connect. [The whole system](#the-whole-system-tun) has the
  details.
- **Updates:** when it opens, the client asks GitHub once, in the background,
  whether there is a newer release, and says so in the title. Being offline is not
  reported. `u` asks you to confirm, downloads the release, disconnects, restores the
  system proxy, replaces the program and closes; start it again to run the new
  version. When no newer release is known yet, `u` looks for one. While connected,
  `u` goes through the tunnel. Turn off *Look for updates* in `s` Settings to have
  the client ask GitHub only when you press `u`.
- **Saved state:** profiles and settings are stored atomically with `0600`
  permissions in `~/Library/Application Support/reality-ktls/client.toml` on
  macOS and `${XDG_CONFIG_HOME:-~/.config}/reality-ktls/client.toml` on Linux.

### Command line

For scripts, services, or non-TTY shells, pass `--link-file`:
the client accepts the `vless://` links printed by `share`. Save **one** link
to a file on the client machine. If the server offers both paths, select the link
with `security=reality` or `security=tls`. The link contains the user's credentials.
The native client reads up to 16 KiB per file, including the final newline.
If an individual `ktls.alpn` protocol contains a comma, the URI format cannot
preserve it. Use `share --format xray` to export that protocol list for Xray.

```sh
# On the server, export the REALITY link for alice using its public address.
( umask 077; reality-ktls share -c /etc/reality-ktls/config.toml alice \
    --address proxy.example.com | grep 'security=reality' > alice.link )

# On the client machine, after transferring alice.link.
reality-ktls client --link-file alice.link
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

The client listens on `127.0.0.1:1080` by default. Options:

- `--listen LOOPBACK:PORT`: local SOCKS5 listener (for example `[::1]:1080`).
- `--http-listen LOOPBACK:PORT`: optional local HTTP/1.1 proxy supporting `CONNECT` and plain `http://` request forwarding.
- `--link-file FILE`: read one `vless://` link from `FILE`, or `-` for stdin.
- `--tls-pin SHA256`: 64-hex leaf certificate SHA-256 fingerprint for TLS links.
- `--routes FILE`: rules for what to block or to connect to directly, see [Routing rules](#routing-rules). Without it everything goes through the server, but with `--tun` the local network is reached directly.
- `--tun`: take the traffic of the whole system, see [The whole system](#the-whole-system-tun). Asks for a password through `sudo` if it needs one.
- `--xudp` multiplexes SOCKS5 UDP over full-cone XUDP (up to 8192 B per datagram). Without it, each destination gets a separate plain VLESS UDP tunnel. One live tunnel shares the UDP association's connection slot. Each additional tunnel uses one slot from `--max-connections` until it closes.
- `--no-kernel-tls`: keep TLS in userspace even when kernel `SOL_TLS` is available.
- `--spare-tunnels N`: most tunnels to open ahead of use (0..=256, default 16). A new
  connection that finds a spare skips the TCP and TLS handshakes to the server. The
  client opens as many as its busiest second of the last half minute needed, closes
  them after 3 s unused, keeps one warm for that half minute, and holds none while
  idle. Unused spares are extra handshakes the server and the cover see; 0 turns this
  off.
- `--max-connections N`, `--connect-timeout SECS`, `--idle-timeout SECS`: bound local concurrency (1..=65536, default 1024), handshake deadline (1..=3600, default 15 s) and idle TCP tunnel lifetime (1..=86400, default 300 s).

Configure applications to resolve destination names through SOCKS5 (or HTTP `CONNECT`) so that the backend performs the DNS lookup. SOCKS5 supports TCP CONNECT and UDP ASSOCIATE. TCP can use Vision on REALITY, including Direct splice for compatible inner TLS sessions, and kernel TLS when available. The backend sends its TCP response header with the destination's first bytes, so a destination dial failure closes the stream after the SOCKS5 CONNECT reply.

The TLS path uses the system trust store and verifies the link's server name.
For a self-signed certificate, supply the leaf certificate's SHA-256
fingerprint as 64 hex digits with `--tls-pin` or `pinnedPeerCertSha256` in the link.
The pin becomes the server's identity for that profile. REALITY uses the
public key and short ID from the link.

#### Routing rules

Each TCP connection and each UDP datagram goes through the server, directly to its
destination, or nowhere. The terminal UI keeps the rules in `client.toml` under
`[settings.routing]`; `--routes FILE` reads the same keys from the top of a file:

```toml
proxy_by_default = true   # false: only what `proxy` names goes through the server
private_direct = true     # this machine and its local network, without the server
block = ["ads.example", "port:25", "file:blocklist.txt"]
direct = ["example.org", "full:www.example.net", "keyword:intranet", "203.0.113.0/24"]
proxy = ["vpn-only.example.org"]
```

A rule is a name together with all names below it, `full:NAME` for that name alone,
`keyword:PART` for any name with that in it, an IP address or CIDR range, or
`port:N` / `port:N-M`. `file:PATH` stands for a text file of up to 32 MiB with one
rule per line and comments after `#`; a path that is not absolute starts at the
directory of the file that names it. All of it is read when the client connects.

The first of these that is about a destination decides:

1. `block`.
2. The list for what happens anyway, which makes exceptions from the next one:
   `proxy` normally, `direct` with `proxy_by_default = false`.
3. The other list.
4. `private_direct`: addresses that are not global (private, link-local, multicast,
   loopback and the like), names without a dot, and names under `.local`, `.lan`,
   `.internal`, `.home.arpa` and `.localhost`.
5. `proxy_by_default`.

Things to know:

- **Names are not looked up to choose the way**, because that would tell the local
  network which sites you visit. An app that asks for a name is therefore judged by
  that name alone, never by a rule for the address behind it. If a name of your own
  leads to a private address (split DNS), add it to `direct`.
- The names of direct destinations are looked up by this machine, and those sites see
  its address.
- Blocked connections fail at once: SOCKS5 answers "not allowed", HTTP answers 403.
  Blocked datagrams disappear.
- The self-test (`t`) always goes through the server. Looking for updates follows the
  rules.
- macOS 15 and later ask before a program reaches the local network. If you declined,
  local addresses fail as unreachable; allow your terminal under *System Settings →
  Privacy & Security → Local Network*.

#### The whole system (TUN)

Many programs ignore proxy settings. With `n` in the terminal UI or `--tun` on the
command line, macOS and Linux send the TCP and UDP traffic of every program to the
client, which treats it by the same [routing rules](#routing-rules). The proxies keep
working next to it.

```sh
reality-ktls client --link-file alice.link --tun
curl https://example.com/       # through the server, without any proxy setting
```

Start the client as yourself, not with `sudo`. Only a small helper gets the rights of
an administrator, through `sudo`. It makes the network device, sets the routes and
DNS, and undoes that when the client ends, even if the client is killed. On Linux all
routes belong to the device and vanish with it. macOS keeps DNS servers in its network
settings, so the client also notes the old ones in a file; if both programs were killed
or the Mac lost power, the next start of the client restores them. Where that takes an
administrator, the next start with the TUN device does. Do not add a
`NOPASSWD` rule to `sudoers` for a program that your user can overwrite: that would
give the administrator's rights to anything you run.

How names work: apps ask for a name and get a placeholder from `198.18.0.0/15`. When
they connect to it, the client goes to the *name*, so the rules see it and the server
looks it up. Your network's own names (see rule 4 above, and its search domains) are
still answered by its own resolver. The resolver nearby hears only of names that go
there directly.

Things to know:

- **What stays outside:** computers on your own subnet, multicast, and anything that is
  neither TCP nor UDP. `ping` gets no answer.
- **Open connections** break when you switch it on or off. Apps connect again.
- **Rules for names** cannot apply to apps that look names up themselves, by encrypted
  DNS or by DNS over TCP from another resolver. The client sees only an address then.
  Firefox is told not to do that unless you chose it yourself.
- **Another VPN** that already takes all traffic is left alone, and the client says so.
- **Firewalls:** if one drops what comes from the device, the client says so and stops.
  With `ufw`, run `sudo ufw allow in on northstar0`. macOS may ask once whether the
  client may accept connections.
- **Changing networks** is noticed within a second or two, on macOS within 15 at most.
  Resolvers that you configure while the device is in use count only after you switch
  it off and on.
- **A caching resolver on your own machine** (Linux, other than systemd-resolved): names
  that go around the server are asked at 1.1.1.1, because that resolver would ask through
  the device.
- **macOS and the local network:** macOS 15 and later ask whether an app may use the local
  network, except for what runs in Terminal, over SSH or as root. In another terminal
  that may not, the client cannot ask a resolver on your network. Names that go around
  the server are asked at 1.1.1.1 then, and your network's own names are not found. You
  can allow it under System Settings > Privacy & Security > Local Network.
- **Linux** needs `/dev/net/tun`, `ip` and `sudo`. If reverse path filtering is strict
  (`rp_filter = 1`), the helper makes it loose meanwhile. Only that setting stays if
  somebody kills the helper itself with `SIGKILL`; a restart brings it back.

#### Looking like a browser

A TLS ClientHello tells whoever watches the network which program is connecting.
For REALITY links the built-in client sends the one of a browser, which the `fp`
field of the link chooses:

| `fp` | ClientHello |
|---|---|
| `chrome`, none, or anything not listed here | Chrome 160 |
| `firefox` | Firefox 162 |
| `safari`, `ios` | Safari 26.3 |
| `random`, `randomized` | one of these, chosen anew each time a profile connects |

A made-up mix would look like no browser at all, so `randomized` does not make one.
The terminal UI shows the browser under *Transport*; to change it, edit `fp=` in the
link. TLS links (`security=tls`) ignore `fp`: rustls writes that ClientHello, and it
does not look like a browser's.

## Operations

See [DESIGN.md](DESIGN.md) for the server architecture and protocol notes.

- **Choosing a cover:** `check-cover` probes each REALITY cover the way a client would
  and reports what makes a poor one: an untrusted or soon-expiring certificate, no TLS 1.3,
  no X25519MLKEM768, no h2, a slow connect, or an address that is this server itself.
  It resolves the cover and tries its addresses in order within the 5 s the server allows
  for both, so a slow lookup or an address that drops connections fails the check even
  when a later address answers.
  With no targets it checks every `covers` × `server_names` pair from the config. It
  exits non-zero when a check fails.
- **Session log:** every VLESS session ends with one info line, for example
  `session path=reality user=alice command=tcp vision=true secs=12.4 up=5321 down=901223 detail=ok …`,
  or `detail=failed … error=…` when it ended badly. No client addresses are logged.
- **Log file:** `log_file` writes to a file (0600) instead of stderr and rotates by size
  (`log_file_max_mb`, `log_file_keep`). It is reopened on reload, and its directory is
  created if missing. Keep the log and its numbered rotations separate from the
  configuration, certificate and key files. The server checks for conflicts before
  startup and reload. Only a directly named regular file is rotated. A pipe with
  no reader fails to open immediately. A full pipe sends the line to stderr.
- **Handshake limits:** `max_handshakes` slots are shared by REALITY and kTLS handshakes,
  taken once the ClientHello has arrived (reading it is bounded by
  `client_hello_timeout_ms`). A connection waits up to `handshake_timeout_ms` for a
  slot before it is reset. Once admitted, the handshake has its own
  `handshake_timeout_ms` deadline. Waiting connections count toward `max_connections`.
  Each user may start `reality.handshake_burst` REALITY handshakes at once (default 512),
  refilled at `reality.handshake_rate` per second (default 128); past that a client is
  relayed to the cover like any stranger.
  Relays to the cover (probes, unknown SNIs, failed authentication) may use at most half
  of `max_connections`; past that they are reset without dialling the cover.
- **Destinations:** names are resolved through a shared cache (`[dns]`, optionally with
  your own servers), and `[outbound] ip` selects or prefers an address family. `localhost`
  and `*.localhost` always resolve to loopback; through the system resolver, other names
  are looked up as absolute (no search domains, so `/etc/hosts` is not consulted).
  `connect_timeout_ms` bounds each dial.
- **Rules:** `[outbound] block` refuses domains (and their subdomains; `full:NAME` is one
  name alone, `keyword:PART` any name with that in it), IPs/CIDRs, ports, and BitTorrent. An IPv4-mapped destination or rule counts as IPv4; other IPv6 rules,
  `::/0` included, never match IPv4. One SOCKS5 upstream (`proxy`, optional username/password) can carry the
  TCP destinations listed in `via_proxy`. UDP to those destinations is refused rather than
  sent directly. The private-address and own-address blocks apply before either.

### Monitoring and admission

Set `metrics_listen = "127.0.0.1:9108"` at the top of the config and restart.
The optional HTTP listener accepts GET and HEAD on `/healthz` for liveness,
`/readyz` for connection slots, worker availability and queue headroom, and
`/metrics` for Prometheus. HEAD returns the same status and length as GET
with no body. The listener handles up to 16 concurrent requests, with a
4 KiB header limit and a two-second timeout.
Scrape that loopback endpoint from a local agent with job name `reality-ktls`.
Load `deploy/alerts.yml` in Prometheus and route its alerts through Alertmanager.
The outbound TCP policy reserves the active monitor address even when private
egress is enabled. A UDP service can use the same address and port.
On reload, listener changes wait for restart while user and routing changes take effect.

Each worker accepts up to 64 queued connections. Dispatch picks the least-loaded
worker (active connections plus queued jobs). If every queue is full, each
listener pauses acceptance for up to 50 ms while waiting for any worker to
make room. The waiting connection counts toward `max_connections`. If the
wait expires or all workers stop, the server closes the connection and
counts a queue rejection. `/metrics` exposes
`reality_ktls_ready`, `reality_ktls_admitted_connections`,
`reality_ktls_queue_depth`, `reality_ktls_queue_capacity`,
`reality_ktls_queue_rejections_total`, `reality_ktls_handshakes_active`,
`reality_ktls_cover_relays_active`, `reality_ktls_sessions_total{path,outcome}`,
and `reality_ktls_bytes_total{direction}`. Direct and SOCKS5 address races allow
four concurrent attempts per request.

## Data plane

- One task per connection, on thread-per-core workers.
- Each direction is in one of three modes: userspace records, kernel TLS (`SOL_TLS`, TLS 1.3 only), or raw TCP.
- Vision Direct can splice raw TCP in either direction. Kernel TLS transmit
  also permits downlink splice once the response header has been sent.
- Aborts are RSTs (`SO_LINGER 0`), never a FIN followed by an RST.
- Kernel TLS needs `modprobe tls`. Without it the server logs `kernel_tls_unavailable` and stays in userspace.
- On Linux 6.0+ the receive side sets `TLS_RX_EXPECT_NO_PAD`: clients do not pad TLS 1.3
  records, so the kernel decrypts straight into the reader's buffer.
- Relayed sockets (client, destination, cover, fallback) start with `TCP_NODELAY`
  and `TCP_NOTSENT_LOWAT` (128 KiB); authenticated client and outbound
  destination sockets also enable TCP keepalive (60 s idle, 15 s interval, 4
  probes) and `TCP_USER_TIMEOUT` (30 s). Before any `splice(2)` handoff
  (Vision Direct in either direction, kTLS downlink splice, or cover fallback
  splice), the spliced target socket returns to the kernel's low-water setting.
  The optional [sysctl profile](deploy/sysctl.conf) sets that host default to
  128 KiB, so with the profile applied the effective threshold stays the same.
  Listeners do not use `TCP_DEFER_ACCEPT`: it would delay
  silent connections on their way to the cover, a timing difference probes can see.

## Tuning the host

The shipped unit sets `MALLOC_ARENA_MAX=2`, which keeps glibc's memory use flat under
connection churn; on glibc builds both the server and native client also return freed
heap pages via `malloc_trim(0)` after grown stream buffers shrink or large drops in
live connections. [`deploy/sysctl.conf`](deploy/sysctl.conf) holds system-wide
settings for a proxy server: BBR with the fq qdisc, socket buffers up to 16 MiB,
`tcp_notsent_lowat`, no slow start after idle, MTU probing, longer accept queues and room
for more full-sized pipes.
Installing the service offers to put it in `/etc/sysctl.d/90-reality-ktls.conf` and apply
it; uninstalling removes the file (the values last until a reboot). In a container whose
network settings are read-only, the install reports the keys it could not set.
BBR applies to new connections at once. The fq qdisc applies to interfaces brought up
later, so a running uplink keeps its old qdisc until a reboot (or
`tc qdisc replace dev <iface> root fq`); BBR paces on its own until then.

## Tests

To time offline validation, pass one or more release binaries to
`python3 tests/bench_config.py target/release/reality-ktls`. The benchmark
uses temporary configurations with 10, 1,000 and 10,000 synthetic users,
alternates binary order, and reports median wall time including process startup.
Add `--menu` to measure the suggested name for a new user and the time to
print everyone's links. This mode also checks that all binaries produce the
same menu output and that the configuration stays unchanged.

```sh
cargo test --locked
cargo test --locked --no-default-features
cargo build --locked --release
NATIVE_ONLY=1 tests/e2e/run.sh
XRAY=/usr/local/bin/xray tests/e2e/run.sh
```

The native checks need nginx, curl, openssl, python3 and flock. The full Xray suite
also needs faketime and bc. To test a server-only binary, set `BIN` to that
binary and `CLIENT_BIN` to a client-capable build. Use a dedicated
`E2E_WORK` directory that you own and only you can write to. The suite checks
its TCP and UDP ports before replacing any fixtures and refuses linked log
or configuration files. Each run generates fresh test identities, verifies
the download size against `BIG_MB` and updates the checksum. A second run
cannot change those fixtures while the directory is in use.

CI runs the userspace suite against a checksum-pinned Xray-core release, plus
`python3 tests/standalone.py` (which unpacks the server-only release archive
into an empty directory with `PATH=""` and verifies closed-pipe exits, socket
activation, clean client shutdown, and an end-to-end round trip),
`python3 tests/client_smoke.py` (which sends TCP and UDP through each client
archive on its own platform, over TLS and REALITY, both from the CLI and through
the interactive terminal UI, including macOS system proxy restoration on CI),
`python3 tests/tun.py target/release/reality-ktls` (which checks the TUN device with
real routes: between network namespaces on Linux, which leaves your own network alone,
and on the machine itself on macOS, only on CI) and Python self-tests for the harnesses
(`tests/test_e2e_fixtures.py`, `tests/test_uml_runner.py`).

The e2e suite drives the built-in client and Xray-core against one port, with
nginx as the cover. It covers:
- REALITY with and without Vision, and kTLS;
- downloads, both plain and HTTPS-in-tunnel, plus a checksum-verified
  bidirectional TLS transfer that reaches Vision Direct splice;
- large first writes;
- the built-in client's HTTP/1.1 proxy (`CONNECT` and plain `http://` forward);
- cover and fallback probes;
- negatives: wrong short id, key or UUID, stale timestamp, Vision on kTLS, garbage;
- plain UDP and XUDP;
- reload, including turning on `log_file`;
- block rules, the SOCKS5 upstream (`tests/e2e/socks5.py`) and BitTorrent blocking;
- `check-cover` against the nginx cover.

### Kernel TLS without root or KVM

A manual run of the Server workflow also runs the suite inside a User-Mode
Linux guest with kernel TLS enabled. The guest uses the host filesystem
and binaries. To reproduce this locally, install the test dependencies
above plus gcc, make, bc, flex, bison and flock. The build checks the SHA-256 of the
default kernel source archive (6.8.12) before extraction. With a custom
`KVER`, set `KERNEL_SHA256` to verify that archive. A build takes an exclusive
lock on `UML_DIR`. Guest runs can share a finished kernel and fail quickly
if a build is using that cache.

```sh
tests/uml/build.sh            # once: builds the guest kernel, ~10 minutes
tests/uml/run.sh              # e2e with kernel TLS; KERNEL=0 for userspace
```

To check a server-only build, set `BIN` to the server, `CLIENT_BIN` to a build
with the client enabled and `NATIVE_ONLY=1`. Both modes check the download
checksum, measure the TX and RX counters in `/proc/net/tls_stat` during the
transfer and require the same session to report kernel TX, RX and splice
when kernel TLS is enabled. UML uses one CPU, so timings are for diagnostics only.
