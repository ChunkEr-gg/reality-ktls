# Client guide

- [Terminal UI](#terminal-ui)
- [Command line](#command-line)
- [Routing rules](#routing-rules)
- [The whole system (TUN)](#the-whole-system-tun)
- [Looking like a browser](#looking-like-a-browser)

`northstar-client` opens the terminal UI. With `--link-file` it runs without one, for
scripts and services. It is the same program as `reality-ktls client`.

## Terminal UI

| Key | What it does |
|---|---|
| `a` | add profiles: paste one or more `vless://` links. Pasting on the main screen works too. On a Mac, `v` in the empty field reads the clipboard |
| `Enter`, `Space` | connect or disconnect |
| `↑` `↓`, `j` `k` | select a profile |
| `/` | filter the list |
| `e`, `d` | edit, delete |
| `r` | [routing rules](#routing-rules) |
| `s` | settings |
| `l` | open the log. The arrow keys, `PgUp`, `PgDn` and the mouse wheel scroll it, `End` goes back to the newest line, `Esc` closes it |
| `u` | look for an update, or install it |
| `q`, `Ctrl-C` | disconnect and quit |

While connected:

| Key | What it does |
|---|---|
| `t` | test the connection |
| `c` | [list the connections](#connections) of your apps |
| `p` | send the system's traffic through the proxy (macOS) |
| `n` | take [the traffic of the whole system](#the-whole-system-tun) |

**Proxies.** SOCKS5 listens on `127.0.0.1:1080` and HTTP on `127.0.0.1:8080`. Settings has
both addresses, and switches for what should happen on each connect.

**Self-signed certificates.** Enter the SHA-256 fingerprint of the server's certificate, 64
hex digits, in the pin field. A link can also carry it as `pinnedPeerCertSha256`.

**System proxy (macOS).** The client notes the old proxy settings before it changes them,
and restores them when you disconnect or quit. After a crash, the next start does that.

**Updates.** At each start the client asks GitHub in the background whether there is a newer
release, and says so in the title. Installing it disconnects, restores the system proxy,
replaces the program and closes; start it again after that. While connected, this goes by
your routing rules. If you turn off *Look for updates* in the settings, it asks only when you
press `u`.

**Files.** Profiles and settings are in one file that only you can read:

- macOS: `~/Library/Application Support/reality-ktls/client.toml`
- Linux: `${XDG_CONFIG_HOME:-~/.config}/reality-ktls/client.toml`

They stay yours if you start the client with `sudo`, which uses the same directory on a Mac.
Versions up to 2.0.0-alpha.12 left them to root, and then failed with `Permission denied`
without `sudo`. If that happened to you, the client now shows the command that repairs it.

### Connections

`c` lists what your apps connect to: the destination, the app's own address, the protocol,
the route and the rule that chose it, bytes up and down, and when it began, ended or failed.

`/` filters by any of that, `p` holds the list still, `a` hides what is over, and `Esc`
closes it. Only while the list is open does the client note UDP destinations and connections
that are over (the last 500). They stay in memory and are gone when you close it.

### Messages in the log

A failure that comes again within a minute is counted in its line, as in `(12 times)`.

- `no answer from SITE: the server hung up` is about that one site, not about the tunnel. The
  server got no connection to it: the port is closed, the site is down or does not allow the
  server's address, or it has only an IPv6 address and the server has none. The server's own
  log has the reason, as `error=dial: …`. If it says this about *every* site, the server does
  not accept the user in the link.
- `cannot connect to the server` is about the way to your server, whatever site the app
  wanted. With `Connection refused` nothing listens on its port. With `timed out` the server is
  off, or a firewall on the way drops the connection.
- `REALITY server did not authenticate` means that the server took you for a stranger and showed
  the website behind it. Either this computer's clock is wrong, by more than a minute and a half
  unless the server allows another difference, or the link is out of date: the user was removed,
  or the server has new keys. Set the clock first, then ask for a new link.
- `the server stopped answering` means that an open tunnel died: this computer lost its
  network for half a minute, or the server did.
- `no address for the server` means that the client [cannot find the server](#the-whole-system-tun)
  itself.

## Command line

Save **one** link in a file. It contains the user's credentials, so keep it private:

```sh
# On the server
( umask 077; reality-ktls share alice --address proxy.example.com |
    grep 'security=reality' > alice.link )

# On the client machine, after copying alice.link
northstar-client --link-file alice.link
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

| Option | Default | Meaning |
|---|---|---|
| `--link-file FILE` | | the link; `-` reads it from stdin |
| `--listen ADDRESS` | `127.0.0.1:1080` | SOCKS5, on loopback only |
| `--http-listen ADDRESS` | off | HTTP proxy, on loopback only: `CONNECT` and plain `http://` |
| `--routes FILE` | | [routing rules](#routing-rules) |
| `--tun` | off | [the whole system](#the-whole-system-tun) |
| `--tls-pin SHA256` | | fingerprint of the server's certificate, for TLS links |
| `--spare-tunnels N` | 16 | most tunnels to open ahead of use, 0 to 256 |
| `--max-connections N` | 1024 | connections from apps at a time, 1 to 65536 |
| `--connect-timeout SECS` | 15 | reaching the server, handshake included |
| `--idle-timeout SECS` | 300 | silence before a TCP tunnel closes |
| `--no-kernel-tls` | | keep TLS out of the kernel |

- **Let the proxy resolve names** (`--socks5-hostname` in curl). Otherwise your own network
  sees which names you look up.
- **UDP** of one app goes through one tunnel (XUDP). Every destination sees the same port
  (full cone), which games and calls need. A datagram can have 1 to 8192 bytes.
- **Spare tunnels** save new connections the handshakes with the server. The client opens as
  many as its busiest second of the last half minute needed, and none while idle. They are
  extra handshakes that the server and the cover see; 0 turns them off.
- **SOCKS5 answers before the destination does.** If the server cannot reach it, the
  connection closes after the success reply.
- **TLS links** are checked against the certificates your system trusts, unless there is a
  pin. The pin then stands for the server's identity.

## Routing rules

Each TCP connection and each UDP datagram goes through the server, directly to its
destination, or nowhere. In the terminal UI, press `r`. On the command line, `--routes FILE`
reads a file like this:

```toml
proxy_by_default = true   # false: only what `proxy` names goes through the server
private_direct = true     # this machine and its local network, without the server
network_domains = false   # true: the domains that your network announces are its own
block = ["ads.example", "port:25", "file:blocklist.txt"]
direct = ["example.org", "full:www.example.net", "keyword:intranet", "203.0.113.0/24"]
proxy = ["vpn-only.example.org"]
```

The terminal UI keeps the same keys in `client.toml`, under `[settings.routing]`.

| Rule | Matches |
|---|---|
| `example.org` | the name and all names below it |
| `full:www.example.org` | that name alone |
| `keyword:PART` | any name with that in it |
| `203.0.113.7`, `203.0.113.0/24` | an address or a range |
| `port:25`, `port:6881-6889` | destination ports |
| `file:PATH` | the rules in a text file: one per line, comments after `#`, up to 32 MiB. The path counts from the directory of the file that names it |

Rules are read when the client connects. The first of these that is about a destination
decides:

1. `block`.
2. The exceptions from the next list: `proxy` normally, `direct` with
   `proxy_by_default = false`.
3. The other list.
4. `private_direct`: addresses that are not public, names without a dot, and names under
   `.local`, `.lan`, `.internal`, `.home.arpa` and `.localhost`.
5. `proxy_by_default`.

Without `--routes`, the command line sends everything through the server. With `--tun`, the
local network is reached directly.

Things to know:

- **Names are not looked up to choose the way**, because that would tell the local network
  which sites you visit. An app that asks for a name is judged by that name alone, never by
  a rule for the address behind it. If a name of your own leads to a private address, add it
  to `direct`.
- Your machine looks up the names of direct destinations, and those sites see its address.
- Blocked connections fail at once: SOCKS5 answers "not allowed", HTTP answers 403. Blocked
  datagrams disappear.
- The self-test (`t`) always goes through the server.

## The whole system (TUN)

Many programs ignore proxy settings. With `n` in the terminal UI, or `--tun`, macOS and Linux
send the TCP and UDP traffic of every program to the client, which applies the same
[routing rules](#routing-rules). The proxies keep working next to it.

```sh
northstar-client --link-file alice.link --tun
curl https://example.com/       # through the server, without any proxy setting
```

**Start the client as yourself, not with `sudo`.** It asks for your password through `sudo`
for a small helper, which makes the network device, sets routes and DNS, and undoes that
when the client ends, even if the client is killed. Do not add a `NOPASSWD` rule to `sudoers`
for a program that your user can overwrite: that would give the administrator's rights to
anything you run.

**How names work.** Apps ask for a name and get a placeholder from `198.18.0.0/15`. When they
connect to it, the client goes to the *name*, so the rules see it and the server looks it up.
Names without a dot, and those under `.local`, `.lan`, `.internal` and `.home.arpa`, are
still answered by your network's resolver. Apart from them, it hears only of names that go
there directly.

**A company's network** often has names of its own under a public domain, such as
`wiki.corp.example.com`. The client does not find them until you say so. Add the domain to
`direct`, or set `network_domains = true` ("Announced domains" in the terminal UI) for all
domains that the network announces. Only do the second in networks you trust: any Wi-Fi can
announce any domain, and would then answer for the sites under it. Your `block`, `direct` and
`proxy` rules come first in either case.

**The server's own name** is looked up before the device is switched on, and again while it is
used. If your network's DNS stops answering, the client goes on with the last address it
found. `no address for the server` in the log means that it has never found one: check the
name in the link, and whether other programs find it without the client.

Things to know:

- **What stays outside:** computers on your own subnet, multicast, and anything that is
  neither TCP nor UDP. `ping` gets no answer.
- **Open connections** break when you switch it on or off. Apps connect again.
- **Rules for names** cannot apply to apps that look names up themselves, by encrypted DNS or
  over TCP at a resolver that is not the one of your system. The client sees only an address
  then. Firefox is told not to do that, unless you chose it yourself.
- **Another VPN** that already takes all traffic is left alone, and the client says so.
- **Changing networks** is noticed within a second or two, on macOS within 15 at most.
  Connections of the old network end then, so that apps connect again instead of waiting for
  answers. A short break of the same network ends nothing.

On Linux:

- It needs `/dev/net/tun`, `ip` and `sudo`.
- If your `sudo` has the option `log_input`, the client cannot talk to its helper. Make an
  exception for the client in `sudoers`: `Defaults!/path/to/northstar-client !log_input`.
- **Firewalls:** if one drops what comes from the device, the client says so and stops. With
  `ufw`, run `sudo ufw allow in on northstar0`.
- With a caching resolver on your own machine other than systemd-resolved, names that go
  around the server are asked at 1.1.1.1.
- If reverse path filtering is strict (`rp_filter = 1`), the helper makes it loose
  meanwhile. If somebody kills the helper itself with `SIGKILL`, that stays until a restart.

On macOS:

- If both programs were killed or the Mac lost power, the next start of the client restores
  your DNS servers. Where that takes an administrator, the next start with the device does.
- **The local network:** macOS 15 and later ask whether a program may use it. If you declined,
  local addresses cannot be reached, your network's own names are not found, and names that
  go around the server are asked at 1.1.1.1. Allow your terminal under *System Settings →
  Privacy & Security → Local Network*.
- macOS may ask once whether the client may accept connections.

## Looking like a browser

A TLS ClientHello tells whoever watches the network which program is connecting. On REALITY
links the client sends that of a browser, chosen by the `fp` field of the link:

| `fp` | ClientHello |
|---|---|
| `chrome`, none, or anything not listed here | Chrome 160 |
| `firefox` | Firefox 162 |
| `safari`, `ios` | Safari 26.3 |
| `random`, `randomized` | one of these, chosen anew each time a profile connects |

The terminal UI shows the browser under *Transport*. To change it, edit `fp=` in the link.
TLS links (`security=tls`) ignore `fp`, and their ClientHello does not look like a browser's.
