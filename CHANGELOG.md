# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.3.0] — 2026-12-23

The three fixes and the idea of serving the HTTP transport come from
[nepogromik's fork](https://github.com/nepogromik/tg-proxy); every one was re-checked
against the live Telegram servers, and the HTTP transport is implemented differently.

### Added
- **Telegram's HTTP transport** (`POST /api` on port 80, used by Telegram Desktop next to TCP)
  now works in SOCKS5 mode instead of being refused. Requests go to the HTTP endpoint of
  Telegram's own web gateway over TLS (with SNI fronting if needed), so long polls and error
  codes behave as they do on a real datacenter. Datacenters without a direct route get plain TCP.
- `http=` in the statistics line: connections that used this transport.

### Fixed
- **Media connections could hang while creating a permanent auth key.** The `kwsN-1` gateway
  goes silent right before the last step of the key exchange; media now goes to `kwsN` first,
  which serves both kinds of connection.
- **Android clients in SOCKS5 mode could be sent to Telegram's test environment.** They leave
  random bytes in place of the DC index, and two thirds of the values look like a test DC.
- More datacenter addresses are recognised, media-only ones included; `149.154.166.121`
  belongs to DC2, not DC4.
- Ordinary HTTP requests to Telegram's websites through the SOCKS5 port are passed through
  instead of being dropped, and TLS connections to them no longer log a warning.

## [1.2.0] — 2026-10-03

### Added
- `--idle-timeout` (default 300 s, `0` = never): a client session that moves no data in either
  direction for that long is closed, on every route. Ordinary SOCKS5 passthrough (non-Telegram
  traffic) is exempt.

### Changed
- Donation details are shown directly in the READMEs instead of a separate page.

## [1.1.0] — 2026-10-03

A rewrite of the routing core and the full feature set of the original
[`tg-ws-proxy`](https://github.com/Flowseal/tg-ws-proxy), plus tooling to find out
what works on a given network.

### Added
- **MTProto-proxy mode** (`--mtproto-port`, default 1443) with a persistent secret
  and `tg://proxy` links; SOCKS5 stays available (`--port`).
- **Fake TLS** (`--fake-tls-domain`): HMAC-verified ClientHello, authenticated
  ServerHello, probe masking to the real site, replay protection, HTTP redirect for
  non-TLS traffic, PROXY protocol v1 (`--proxy-protocol`).
- **Routes beyond the direct WebSocket**: SNI fronting, Cloudflare Worker
  (`--cfproxy-worker-domain`), Cloudflare-proxied domains (`--cfproxy-domain`, with a
  community pool refreshed hourly), raw TCP — with remembered failures and cool-downs.
- `cloudflare/worker.js`, a Worker that only relays to Telegram's address ranges.
- **`--check`**: a real `req_pq` → `resPQ` handshake with Telegram over every route,
  reported per datacenter.
- **`--upstream-socks5`**: send all outbound connections through an existing tunnel
  (SOCKS5 with optional authentication, remote DNS).
- DC203, Telegram test datacenters (`--force-test-dc`), `--no-direct`, `--no-cfproxy`,
  `--no-secure`, `--buf-kb`, log file with rotation, domain masking in logs.
- Environment variables for the key options (`TG_PROXY_*`), Dockerfile, systemd example.
- Bilingual documentation (English / Русский), end-to-end test suite.

### Changed
- WebSocket frames are parsed from a buffer: reads are cancel-safe, pings are answered
  immediately (previously only before the next client read), interleaved control frames
  no longer drop a fragmented message.
- MTProto packet splitting understands abridged, intermediate and padded-intermediate
  transports and is applied to every WebSocket connection (it was limited to patched
  inits and to the abridged transport).
- The connection pool health-checks idle connections, uses each connection as soon as
  it is ready, and backs off exponentially instead of hammering a blocked address.
- Default direct-connect timeout 10 s → 5 s.
- Minimum supported Rust version is now 1.85 (that is what the dependencies require).
- Fronted connections verify the certificate against `web.telegram.org`
  (the original accepts any publicly valid certificate).

### Security
- The SOCKS5 passthrough refuses loopback, private and link-local destinations (it used to
  relay to anything, which made a shared SOCKS5 port a way into the proxy host's network).
- The Cloudflare-domain list downloader can no longer be crashed by a hostile chunked
  response (integer overflow on the chunk size).
- Fake-TLS masking honours `--upstream-socks5`, so probes see the same behaviour either way.

### Fixed
- A failing Worker or Cloudflare domain is skipped for 30 s instead of being retried on every
  client connection; the Worker pool refills after a miss (it only refilled after a hit) and backs
  off after a failed refill.
- A short probe timeout during a DC's cool-down no longer escalates into an hour-long block of
  the whole gateway IP.
- The Fake-TLS redirect for non-TLS traffic is no longer destroyed by a connection reset on
  BSD/macOS (the reply is finished and the request drained before closing), so probes get what a
  real web server would send.
- TCP keepalive on all sockets, so a vanished client (phone left the Wi-Fi) is reaped.
- Wrong DC gateway list: only `149.154.167.220` serves the WebSocket gateway, and only
  for DC2 and DC4; other datacenters are now reached through the other routes instead
  of silently falling back to a blocked TCP address.

### Removed
- Nothing from the command line. The original project's Windows/macOS tray GUI,
  autostart and update checker are not part of this command-line tool.

## [1.0.1], [1.0.0]

Earlier releases of the SOCKS5 WebSocket bridge; see the
[GitHub releases](https://github.com/AlexMelanFromRingo/tg-proxy/releases).
