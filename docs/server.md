# Server guide

- [Requirements](#requirements)
- [Setup](#setup)
- [The menu](#the-menu)
- [Configuration](#configuration)
- [Users and links](#users-and-links)
- [REALITY covers](#reality-covers)
- [kTLS certificates](#ktls-certificates)
- [Where traffic may go](#where-traffic-may-go)
- [Limits](#limits)
- [Reload and restart](#reload-and-restart)
- [Logs](#logs)
- [Monitoring](#monitoring)
- [Tuning the host](#tuning-the-host)
- [How saving works](#how-saving-works)

## Requirements

Linux on x86-64 with glibc 2.39 or newer. `setup` and the menu manage the service through
systemd; without it, start the server with `run` yourself.

Kernel TLS needs the `tls` module (`modprobe tls`). Without it the server logs
`kernel_tls_unavailable` and encrypts by itself, which works the same and costs more CPU.

## Setup

```sh
sudo reality-ktls setup
```

The wizard asks for:

- the mode (REALITY, kTLS or both), the port and the public address;
- a cover site, which it tests with `check-cover`;
- users and a few options.

It generates the keys and UUIDs and writes `/etc/reality-ktls/config.toml`. As root it can
also create the `reality-ktls` account, install the program and the systemd unit, load the
`tls` module, and for kTLS request a Let's Encrypt certificate and install the hook that
renews it. At the end it prints the share links of every user.

To try the server without installing anything, write a configuration with a high port and
run it as an ordinary user:

```sh
reality-ktls check -c config.toml
reality-ktls run -c config.toml        # --no-kernel-tls keeps TLS out of the kernel
```

## The menu

`sudo reality-ktls menu`, or `reality-ktls` without a command, opens a numbered menu:

- **Users:** list, add, remove, share links.
- **Service:** status, start, stop, restart, reload, logs, start at boot.
- **Settings:** check the configuration and the covers; change the port, public address, log
  level and BitTorrent rule; edit the file in `$EDITOR`.
- **Install:** the wizard, the service (install, update, uninstall), the kTLS certificate.

For scripts there is `reality-ktls user list | add NAME [UUID] | remove NAME`.

## Configuration

[`deploy/config.example.toml`](../deploy/config.example.toml) has every setting with its
default and a comment. A copy of it fails `check` until it has your own keys and UUIDs.

`reality-ktls check` reads a configuration the way the server does, with its keys and
certificates, and says what is wrong. The menu does this before it saves. `check`, the start
and each reload also warn about two things that work, but are hardly meant:

- a name in `reality.server_names` that `ktls.domains` has, too. kTLS comes first, so nobody
  gets to REALITY with that name;
- a configuration or a key that every user of the machine can read.

Options on the command line take their value as `--option value` or `--option=value`, each
at most once. For a file whose name begins with a dash, write `--config=-name`.

`public_address` is the host or IP, without a port, that `share` puts in links.

## Users and links

```sh
reality-ktls share alice                                    # links for all paths
reality-ktls share alice --address 203.0.113.7 --port 443
reality-ktls share alice --format xray                      # an outbound for Xray
```

- There is one list of `[[users]]`, and each user can use both paths. Names must be unique.
- **REALITY** accepts a UUID only together with its own short ID. By default that is derived
  from the server's key and the UUID. **kTLS** has no short ID: the UUID is enough.
- A new short ID therefore ends a user's REALITY access, but not their kTLS access. To
  lock somebody out, remove the user and reload. That also ends their open connections.
- `--address` is needed unless `public_address` is set. `--port` is for clients that dial
  another port than the first one the server listens on, and `--sni` chooses among several names.
- A link for a self-signed certificate does not include its pin (`pinnedPeerCertSha256`).
  Add it by hand, or clients will refuse the certificate.
- If a protocol in `ktls.alpn` contains a comma, a link cannot express it. Use
  `--format xray`.

## REALITY covers

A cover is the real site that everybody without a valid key sees. Test one before you
use it, from the server itself:

```sh
reality-ktls check-cover www.example.com:443
reality-ktls check-cover        # every cover and server name in the configuration
```

It connects like a client would, and reports what makes a poor cover: an untrusted
certificate or one that expires soon, no TLS 1.3, no X25519MLKEM768, no h2, a slow
connection, or an address that is this server. Lookup and connection together have 5 s, as
in the server. It exits with an error if a check fails.

With several `covers`, the server moves on when one stops answering.

## kTLS certificates

The certificate must be valid for every name in `[ktls] domains`. A `*.example.org` there
covers one label, as in a certificate. Prefer an ECDSA P-256 key: signing each handshake
costs a fraction of what RSA-2048 does.

**Let's Encrypt.** `setup` and item 22 of the menu request a certificate through certbot,
for all names in `[ktls] domains`. A `*.` name can only be validated over DNS, so for those
they print the certbot command to run. For a certificate that exists, item 22 renews it if
it is due.

The service cannot read certbot's own directory. The
[deploy hook](../deploy/certbot-deploy-hook.sh) copies each renewed pair to where it can,
and reloads the server. `setup` installs it. To install it yourself, set `DOMAIN` in it to
the name of the certbot lineage. The hook:

- replaces both files together, and puts the old pair back if `check` rejects the new one;
- does nothing for other certificates, or if the `reality-ktls` program is missing;
- needs `flock` from util-linux.

**Your own certificate.** Put the pair where the `reality-ktls` account can read it. The
installer adjusts permissions only on plain files in its own directories, not on links. There
only root and that account can read the configuration, certificates and keys.

An expired certificate does not stop the server, because that would take REALITY down too.
`run`, `check` and each reload log `ktls_certificate_expired`.

Connections that are not VLESS go to `[ktls.fallback]`, your own web server, over HTTP/1.1
or h2c and with the PROXY protocol if you like. Without it they get a 404 page.

## Where traffic may go

`[outbound]` decides about destinations:

- `block` refuses names, addresses, ports and `bittorrent`. A name includes the names below
  it; `full:NAME` is that name alone, `keyword:PART` any name with that in it. The others
  are an IP address or CIDR range, and `port:N` or `port:N-M`.
- `ip` selects or prefers IPv4 or IPv6.
- `proxy` is a SOCKS5 server for the TCP destinations in `via_proxy`, or for all of them if
  that is empty. UDP to such a destination is refused, not sent directly.

Private addresses are blocked unless you set `allow_private_destinations`. The server's own
network addresses, link-local, carrier-grade NAT and cloud metadata addresses always are.
IPv6 rules, `::/0` included, never match IPv4 destinations.

Names are looked up through a shared cache, by the system's resolver or by the servers in
`[dns]`. `localhost` is always the loopback address. Other names are taken as complete:
search domains and `/etc/hosts` do not apply.

## Limits

| Setting | Default | What it limits |
|---|---|---|
| `max_connections` | 16384 | connections, including those that wait |
| `max_handshakes` | 1024 | TLS handshakes at once, both paths together |
| `client_hello_timeout_ms` | 10000 | the time to send a ClientHello |
| `handshake_timeout_ms` | 10000 | the wait for a handshake slot, and then the handshake |
| `connect_timeout_ms` | 10000 | reaching a destination, all addresses together |
| `idle_timeout_secs` | 300 | silence in a session |
| `reality.handshake_burst` | 512 | REALITY handshakes that one user may start at once |
| `reality.handshake_rate` | 128 | how many more each second |

- A user above their handshake limit sees only the cover, like a stranger.
- Connections that have not logged in may take up half of `max_connections`: silent ones,
  relays to the cover, visitors of your website. Past that, or when there is no room at all,
  the one that has been there longest is reset for the next, after two seconds at the
  earliest. So strangers can delay your users, but not keep them out, and whoever has logged
  in stays.
- A handshake that stands still gives up its slot in the same way.
- How long a silent stranger stays connected is otherwise up to the cover, not
  `idle_timeout_secs`.
- With several users, one alone cannot take all Mux sub-sessions of the server, nor all
  lookups by the system's resolver: some stay free for the others.

## Reload and restart

```sh
sudo systemctl reload reality-ktls
sudo reality-ktls reload -c /etc/reality-ktls/config.toml   # the same, and reports the result
```

A reload keeps connections, except those of users who are gone or have a new UUID or, with
REALITY, a new short ID. An open connection goes on with the other settings it started with.
Everything takes effect except `listen` and `metrics_listen`, which need a restart. If the
new configuration is not valid, the old one stays.

`reload` finds the service that runs with that configuration file and leaves all others
alone. If the result cannot be confirmed, look for `reloaded` or `reload_failed` in the log.

Without systemd, send the process `SIGHUP`. The [systemd unit](../deploy/reality-ktls.service)
uses `sd_notify`.

## Logs

Logs go to stderr, so to the journal under systemd. Each session ends with one line:

```text
info session path=reality user=alice command=tcp vision=true secs=12.4 up=5321 down=901223 detail=ok …
```

One that ended badly has `detail=failed` and an `error`. Client addresses are never logged.

`journalctl -u reality-ktls -f` follows them. For a file, send stderr there and let
`logrotate` turn it over with `copytruncate`.

## Monitoring

Set `metrics_listen = "127.0.0.1:9108"` and restart. The address answers GET and HEAD:

| Path | Answers |
|---|---|
| `/healthz` | whether the process is alive |
| `/readyz` | whether it has room for another user and its workers run |
| `/metrics` | Prometheus metrics |

The metrics are:

- `reality_ktls_ready`
- `reality_ktls_admitted_connections`
- `reality_ktls_strangers_active`, those of them that have not logged in
- `reality_ktls_handshakes_active`
- `reality_ktls_sessions_total{path,outcome}`
- `reality_ktls_bytes_total{direction}`
- `reality_ktls_queue_depth`, `reality_ktls_queue_capacity` and
  `reality_ktls_queue_rejections_total`, about connections that wait for a worker

[`deploy/alerts.yml`](../deploy/alerts.yml) has two alerts for Prometheus. They expect the
job name `reality-ktls`. Clients of the proxy cannot reach the monitoring address.

## Tuning the host

[`deploy/sysctl.conf`](../deploy/sysctl.conf) has settings for the whole system: BBR with
the fq qdisc, socket buffers up to 16 MiB, `tcp_notsent_lowat`, no slow start after idle,
MTU probing, longer accept queues and room for more full-sized pipes. Installing the
service offers to put it in `/etc/sysctl.d/90-reality-ktls.conf`; uninstalling removes it,
and the values stay until a reboot.

BBR applies to new connections at once. The fq qdisc applies to network interfaces that
come up later. For one that is up, reboot or run `tc qdisc replace dev <iface> root fq`.
BBR works without it until then.

With about 1 GiB of memory, also give TCP more of it. By itself, Linux keeps all connections
together below some 6% of the memory: past that, it slows them all down and drops data. Many
downloads at once can get there. `nstat -az TcpExtTCPMemoryPressures` counts how often that
happened. These limits (96, 128 and 192 MiB, in pages of 4 KiB) are about what a machine with
2 GiB has by itself:

```sh
echo 'net.ipv4.tcp_mem = 24576 32768 49152' | sudo tee /etc/sysctl.d/99-tcp-mem.conf
sudo sysctl -p /etc/sysctl.d/99-tcp-mem.conf
```

In a container whose network settings are read-only, the installation lists the keys it
could not set.

## How saving works

The menu and `reality-ktls user` never leave a half-written configuration:

- They check the new version, back up the old one, and replace the file in one step. Owner,
  mode, comments and symlinks stay as they are.
- If somebody else changed the file meanwhile, they stop.
- The backup is `config.toml.bak`: the last version that passed the check. A broken version
  never takes its place. If the configuration itself uses a file of that name, nothing is
  saved.
- After saving, the menu reloads the service if it runs with this file; `reality-ktls user`
  does the same when run as root and otherwise prints a reminder. If they cannot tell, they
  save and leave the service alone.
- In the editor you work on a private copy. If the result is not valid, you can discard it, or
  save it to repair later without a reload.

A configuration must be a regular file of at most 64 MiB, and certificates and keys of at most
4 MiB. `check` can also read a configuration from a pipe.

`check` and `run` refuse addresses that overlap, as `[::]:443` and `0.0.0.0:443` do. To give
the proxy's port to the monitor, move the proxy first and restart.
