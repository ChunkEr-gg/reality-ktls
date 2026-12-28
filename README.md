# reality-ktls

A VLESS server for Linux that shares one TCP port, normally :443, between a proxy
and ordinary websites, and a client for macOS and Linux with a terminal UI. Both are
written in Rust and come as a single executable.

The server reads the TLS ClientHello of each connection and decides by its server name:

| Server name in the ClientHello | What happens |
|---|---|
| one of `[ktls] domains` | A TLS handshake with your own certificate, then kernel TLS where the system has it. VLESS is recognised from the first record; everything else gets your website, or an nginx-style 404. |
| one of `[reality] server_names` | REALITY. Clients that authenticate get the tunnel, with XTLS Vision. Everybody else talks to the real site behind that name, the *cover*. |
| anything else, or no TLS | Passed on to the cover, if REALITY is configured. |

Both ways carry TCP, UDP and Mux.Cool/XUDP (full cone), and work with Xray clients.

> **Status:** version 2 is a prerelease. It runs in production, but options can still change.

## Get the client

For Macs with Apple silicon and Linux on x86-64:

```sh
curl -fsSL https://raw.githubusercontent.com/ChunkEr-gg/reality-ktls/main/scripts/install.sh | sh
northstar-client
```

Press `a`, paste a `vless://` link from the server, and press `Enter` to connect. Apps
can then use the SOCKS5 proxy at `127.0.0.1:1080` or the HTTP proxy at `127.0.0.1:8080`.
On a Mac, `p` sets the system proxy. `n` takes the traffic of the whole system, on both.

The client also has:

- rules for what to block and what to reach without the server;
- a live list of connections: destination, route, the rule that chose it, and bytes;
- the ClientHello of Chrome, Firefox or Safari on REALITY links;
- updates from inside the UI (`u`), and a mode without UI for scripts and services.

[The client guide](docs/client.md) has the details.

## Set up a server

On a Linux server with systemd:

```sh
curl -fsSL https://raw.githubusercontent.com/ChunkEr-gg/reality-ktls/main/scripts/install.sh | sudo sh -s -- --server
sudo reality-ktls setup
```

`setup` asks for the mode, port, cover site and users. It writes
`/etc/reality-ktls/config.toml`, installs the service, and prints a share link for each
user. After that, `sudo reality-ktls menu` manages users, settings and the service.

[The server guide](docs/server.md) covers the configuration, certificates, choosing a
cover, limits, logs, monitoring and tuning.

## Update

```sh
northstar-client update                                           # the client
sudo reality-ktls update && sudo systemctl restart reality-ktls   # the server
```

The old program stays next to the new one, with `.bak` at the end of its name. Nothing
updates by itself. See [Install and update](docs/install.md) for other versions, manual
downloads and how to verify where a build comes from.

## Commands

```text
reality-ktls setup   [-c CONFIG]            guided first configuration and install
reality-ktls menu    [-c CONFIG]            manage users, the service and settings
reality-ktls user    [-c CONFIG] list | add NAME [UUID] | remove NAME
reality-ktls share   [-c CONFIG] USER [--address HOST] [--sni NAME] [--port PORT] [--format uri|xray]
reality-ktls run     [-c CONFIG] [--no-kernel-tls]
reality-ktls reload  [-c CONFIG]            reload the matching running service
reality-ktls check   [-c CONFIG] [--ignore-bind-overlap]
reality-ktls check-cover [-c CONFIG] [HOST:PORT ...] [--sni NAME]
reality-ktls client  [tui]                  the client in the terminal
reality-ktls client  --link-file FILE [OPTIONS]
reality-ktls generate x25519 | uuid | short-id
reality-ktls update  [--check] [--version TAG]
reality-ktls version
```

`CONFIG` is `/etc/reality-ktls/config.toml` unless you say otherwise. `northstar-client`
is short for `reality-ktls client`.

## Documentation

| | |
|---|---|
| [Install and update](docs/install.md) | the installer, manual downloads, verifying a build |
| [Server guide](docs/server.md) | setup, configuration, operation, monitoring, tuning |
| [Client guide](docs/client.md) | terminal UI, command line, routing rules, whole-system mode |
| [Example configuration](deploy/config.example.toml) | every server setting, with its default |
| [Development](docs/development.md) | building, tests, CI |
| [Design](DESIGN.md) | how it works inside, and why |

## Build from source

```sh
cargo build --locked --release                        # server and client
cargo build --locked --release --no-default-features  # the server alone
```

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml).
[Development](docs/development.md) has the rest.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. See [NOTICE](NOTICE).
