# autobyteus-tailscale

The programs behind the private-network extensions of [AutoByteus](https://github.com/AutoByteus). One Go module, two
programs, with the same hand-over, relay and channel to their server parts:

| Program | Extension | What it runs |
| --- | --- | --- |
| `autobyteus-tailscale` | `private-network-tailscale` | a machine of the owner's Tailscale network |
| `autobyteus-vpn` | `private-network-autobyteus` | the owner's own VPN, with WireGuard inside: its server, or a computer that joined it |

Releases, building and third-party software are at the end.

## AutoByteus Tailscale

The AutoByteus Tailscale program: the program behind the Tailscale extension (`private-network-tailscale`) of
[AutoByteus](https://github.com/AutoByteus). It keeps one AutoByteus node's membership of a private network
(Tailscale, through `tsnet`, in userspace), so nodes in different places reach each other without the person
setting up a VPN. The computer's own Tailscale app, if there is one, is never touched: this is a separate machine on
the network with its own state.

The program:

- **joins** the network by a sign-in link or an auth key, and keeps the membership in its state folder (a restart
  rejoins by itself);
- **hands over** every connection that arrives on this machine's private address, port 8000, to the AutoByteus node
  over the node's caller socket, first naming the caller the network proved;
- **relays** the node's and the desktop's connections to private addresses through a local HTTP proxy that takes
  only its own credential, new at every start;
- reports its state and the network's machines to its server part.

It is started and stopped by the Tailscale extension's server part. Nothing listens on the public internet.

Formerly `AutoByteus/autobyteus-network` (renamed in autobyteus-737, from version 0.2.0). GitHub redirects the old
repository's links, including the downloads of releases up to 0.1.0, so no new repository may ever take that name.

### Running

```text
autobyteus-tailscale --state-dir <dir> --hostname <name> --caller-socket <path>
                   [--listen-port 8000] [--control-url <url>] [--verbose] [--version]
```

| Flag | Meaning |
| --- | --- |
| `--state-dir` | the membership: Tailscale's state in `<dir>/tailscale`, and `<dir>/membership.json` |
| `--hostname` | this machine's name on the network |
| `--caller-socket` | the node's caller socket: a Unix socket, or on Windows a named pipe (`\\.\pipe\…`); the extension gets it as `ctx.privateNetwork.callerSocketPath` |
| `--listen-port` | the port on this machine's private address (8000: a node's private address is `http://<ip>:8000`) |
| `--control-url` | another coordination server (tests, self-hosted); Tailscale's by default |
| `--verbose` | the network library's verbose log on stderr |

Exit codes: 0 when stdin closed or the program was asked to stop (SIGTERM, SIGINT); 1 when it could not start; 2 for
missing flags. `TS_AUTHKEY` and `TS_AUTH_KEY` in the environment are ignored (cleared at start): an auth key is only
ever given through `useAuthKey`.

### The server part's channel: JSON lines on stdin and stdout

stdout carries only JSON lines; the log goes to stderr. Closing stdin stops the program.

```text
request (stdin)   {"id":"7","action":"status"}
                  {"id":"8","action":"useAuthKey","input":{"key":"tskey-auth-…"}}
reply   (stdout)  {"id":"7","ok":true,"result":{…}}
                  {"id":"8","ok":false,"error":{"code":"AUTH_KEY_REFUSED","message":"…"}}
event   (stdout)  {"event":"ready","result":{"version":"1.0.0"}}   once, first
                  {"event":"status"}                                 the state may have changed: ask `status`
                  {"event":"machines"}                               the machine list may have changed: ask `machines`
```

Requests are answered at the same time (a sign-in waiting for its link does not hold up a status).

| Action | Result |
| --- | --- |
| `status` | `{state, machine?: {name, ip, id, account}, message}`. `state` is one of `notJoined`, `waitingApproval`, `joined`, `expired`, `signedOut`, `unreachable`; `machine` only while joined |
| `machines` | `[{name, ip, id, account, sharedBy?, online}]`: every other machine of the network (empty unless joined). `id` is the network's stable machine ID, the same that the hand-over names; `account` is the account that added it (`null` for a tagged machine); `sharedBy` is set for a machine shared into this network from another one: its sharer, or else its owner's account (Tailscale flags no shared machine; one is known by its home tailnet's DNS name) |
| `relay` | `{port, credential}` of the relay |
| `signIn` | `{loginUrl}`: the network's sign-in link for this machine. `ALREADY_JOINED` while joined, also while it reconnects after a restart; `NO_SIGN_IN_LINK` when none came within 30 s. A link still open is given again; otherwise the login starts without any key an earlier `useAuthKey` gave |
| `useAuthKey` | `{key}` → the status after the network took the key (joined, or waiting for approval). `AUTH_KEY_INVALID`, `AUTH_KEY_REFUSED`, `ALREADY_JOINED` (while joined, also while it reconnects after a restart). The key is used for this join only, with the coordination server the program was started with (also after `leave`) |
| `leave` | signs this machine out of the network and forgets that it was joined → the status (`notJoined`) |
| `version` | `{version}` |

Other error codes: `BAD_REQUEST` (not a request), `UNKNOWN_ACTION`, `FAILED` (with the reason), `INTERNAL` (a fault in
one action; the program keeps running).

States: `waitingApproval` is a machine signed in that waits for the network administrator's approval. `expired`:
the machine's sign-in expired. `signedOut`: the machine was joined and is no longer (removed by an administrator, or
signed out elsewhere). `unreachable`: the program has not reached the network for 20 s; it keeps trying.

### The hand-over

For each connection on `<private ip>:8000` the program asks the network who it comes from, opens the caller socket,
writes one line, then passes the connection's bytes both ways:

```text
AUTOBYTEUS-CALLER {"machine":"<stable machine ID>","account":"<login>"|null,"ip":"<caller's private address: 100.x.y.z, or fd7a:… for an IPv6 caller>"}\n
```

A connection whose caller the network cannot name is closed and never reaches the node.

### The relay

An HTTP proxy on `127.0.0.1:<port>`, with `Proxy-Authorization: Basic base64("autobyteus:<credential>")`. A request
without that credential is answered `407` with `Proxy-Authenticate: Basic realm="AutoByteus Tailscale"`. It goes only
to private-network addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`; never a name, never another address: `403`):

- `CONNECT <ip>:<port>`: a raw tunnel (the node's peer connections; TLS and WebSocket from the desktop);
- an absolute-form request, `GET http://<ip>:8000/…`: forwarded, without the proxy credential (the desktop's
  windows on `http://` addresses).

### Privacy

The program is built with `ts_omit_logtail`: nothing is uploaded to Tailscale's log service (a decision for every
AutoByteus machine on the network; Tailscale's support has no logs from them). A build without the tag refuses to
start. Sign-in links and auth keys go only to the server part and never into a log.

It is also built with `ts_omit_peerapiserver`: the program opens no port on the computer's network interfaces. Its
only listener there is the relay on 127.0.0.1; the node's private address exists only inside the userspace network.
(Tailscale's peer API server would otherwise listen on every interface in userspace mode on macOS and Windows; nothing
here uses it: no Taildrop, no exit node.) A build with it refuses to start. WireGuard's UDP socket is the network's own
transport, as with any Tailscale client; it serves nothing of the node.

## AutoByteus VPN

`autobyteus-vpn` runs one AutoByteus node's part of the owner's own VPN: WireGuard (`wireguard-go`) with a network stack
in memory, so no system network interface and no administrator password are needed. A computer is either the **server**
of its VPN or a **member** that joined one with a join code. A phone, or a computer without AutoByteus, uses the
official WireGuard app with a configuration the server makes. All traffic between devices goes through the server.

```text
autobyteus-vpn --state-dir <dir> --caller-socket <path>
```

| What | Value |
| --- | --- |
| Network | `10.94.0.0/24`; the server is `10.94.0.1`; `10.94.0.224/27` is kept for unused join codes |
| Ports | UDP `51820` by default (the server only); inside the VPN `8000` (each node) and `8001` (joining and the members' connection) |
| State | `<dir>/network.json` (mode 0600, replaced as a whole); no file means not set up |

It listens on the server's UDP port (a member takes any) and on 127.0.0.1 for the relay; `10.94.0.x` exists only
inside the program. A join code gives no control of any node: its one-time address reaches port `8001` only, for 30
minutes, once. A phone's or file's private key is kept nowhere: it exists only in the code or file.

A phone's code is a WireGuard configuration drawn as a QR code; the program draws it, so no page or app holds the key
as text. The code ends after 30 minutes. A phone that never connected with it leaves then, as it does when a newer code
replaces it or the address it carries changes. A phone that connected stays, and is `old` while its latest code is one
nobody has used.

A member looks for its server at the address it was last told, at the server's address inside its own network and at
the public address that answered last (`server.lastAnswered` in `network.json`). So a server name it can't resolve does
not cut it off, and it hears the correction over the old address.

The hand-over is the one above, with the device's id as `machine`, `"account": null` and the VPN address. The relay
goes only to `10.94.0.0/24` and names its realm `AutoByteus VPN`.

### Channel

The same JSON lines. The one event besides `ready` is `changed`: what `page` answers is different now. An action that
cannot be done answers `ok` with `{"refused":"<CODE>"}` and changes nothing; the page holds the words. An unexpected
error is `FAILED` without details, so no code, key or password reaches a log.

| Action | For | Result |
| --- | --- | --- |
| `status`, `machines`, `relay` | the node | as for the other network programs; `status` also has `range`, `server {name, here, port, devices?}` and `problem` (`portInUse`, `noAnswer` or null) |
| `page` | the settings page | `{state}`: `new {canStart}`, `starting`, `member {server, port, ip, answers}` or `server {…}` |
| `start {port?, address?}` | | this computer becomes the server; refused (`CANNOT_START`) in the Windows app, whose node runs in WSL (`canStart` false) |
| `join {code}`, `leave` | | this computer becomes a member, or forgets the VPN |
| `addComputer {device?}` | server | `{id, code, expiresAt}` |
| `makeFile {name}` or `{device}` | server | `{fileName, content}`: a WireGuard configuration |
| `remove {device}` | server | cuts the device off |
| `setAddress {address, port, domainUpdate}`, `retry` | server | the address codes carry, the UDP port, the domain name the program keeps current (DynDNS2 over https) |
| `addPhone {device?}` | server | `{device, expiresAt, qr}`: a new phone's code, or a new one for this phone; `qr` is rows of `0` and `1`, without a margin |
| `phones` | the node | `[{device, name, state}]` of the phones that connected once: `old`, `connected` or `away`; `[]` on a computer that isn't the server |
| `namePhone {device, name}` | server | the phone's own name; two phones never have one name |
| `localHost` | the server part | what the node knows of the computer (name, container, Windows app, local network) |
| `version` | | `{version}` |

The server asks `https://checkip.amazonaws.com`, then `https://api.ipify.org`, for its public IPv4 address while the
address is one it found itself, while it keeps a domain name current, and while the computer is on another local network
than the one its port was opened on.

WireGuard is a registered trademark of Jason A. Donenfeld.

## Building and testing

```sh
go test ./...                    # both programs; the tests listen on 127.0.0.1 only and ask no outside service
go test -short ./...             # without the test that kills the VPN server 20 times
CGO_ENABLED=0 go build -trimpath -tags ts_omit_logtail,ts_omit_peerapiserver -o autobyteus-tailscale ./cmd/autobyteus-tailscale
CGO_ENABLED=0 go build -trimpath -o autobyteus-vpn ./cmd/autobyteus-vpn
go run ./tools/notices <binary> > THIRD_PARTY_NOTICES.txt
```

The Tailscale tests never reach Tailscale's service: they run a coordination server, DERP and STUN in the test process.

Releases (`.github/workflows/release.yml`, run by hand) build one program for `darwin-arm64`, `darwin-x64`,
`linux-x64`, `linux-arm64` and `win32-x64` from one commit, each archive with the program, `THIRD_PARTY_NOTICES.txt`
and this README, plus `SHA256SUMS`. The tag is `v<version>` for `autobyteus-tailscale` and `vpn-v<version>` for
`autobyteus-vpn`. Without `publish` the archives are only the run's artifacts.

Each program's extension (`AutoByteus/autobyteus-extensions`) pins one release by each archive's SHA-256. The release
order, each step on the founder's word: the program's release (published) → the extension's pinned `PROGRAM_SHA256`
filled from that release's `SHA256SUMS` → the extension package → its catalog entry and the catalog → the AutoByteus
app that uses it.

## Third-party software

`autobyteus-tailscale` is built on [Tailscale](https://github.com/tailscale/tailscale)'s `tsnet` (BSD-3-Clause),
`autobyteus-vpn` on [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT) and
[gVisor](https://github.com/google/gvisor) (Apache-2.0), and both on other open source modules; their license texts
are in `THIRD_PARTY_NOTICES.txt` in every release archive.
