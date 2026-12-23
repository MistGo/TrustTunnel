# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Hot reloading for `credentials.toml` and `rules.toml`: `SIGHUP` now rebuilds the authenticator, the per-client connection limits and the filtering rules in place, so adding, removing or reconfiguring a client no longer requires a restart and no longer drops established tunnels. Each file is validated before it is applied; on failure the previous state is kept. See `CONFIGURATION.md`.
- `--check-config`: validates `vpn.toml`, `hosts.toml` (including certificate and key files), `credentials.toml` and `rules.toml` without starting the endpoint and exits non-zero on any problem. Unlike the startup path, it reports a broken rules file as an error instead of quietly falling back to allow-all.
- Reverse proxy: `[reverse_proxy] forward_unauthenticated = true` forwards requests that fail authentication to the origin server instead of answering with a bare `407`/`404`. Connections denied by `rules.toml` are served the decoy site as well instead of closing TLS. The origin's response (for nginx, `400 Bad Request` for `CONNECT`) makes the endpoint indistinguishable from the site it fronts. See [#174](https://github.com/TrustTunnel/TrustTunnel/issues/174).
- TLS hosts: `catch_all_sni = "<hostname>"` presents that host's certificate and reverse proxy for client hellos whose SNI matches no configured host, instead of dropping the connection. It is a top-level `hosts.toml` key and must precede any `[[host]]` table. See [#100](https://github.com/TrustTunnel/TrustTunnel/issues/100).
- QUIC listener: new `[listen_protocols.quic]` settings `cc_algorithm` (`reno`, `cubic`, `bbr`, `bbr2`; default `cubic`) and `discover_pmtu` (default `false`). They expose quiche knobs that were previously unreachable. On a ~70 ms path CUBIC kept download at 15–90 Mbit/s while upload reached 300; switching to `bbr` restored download to 250–300 Mbit/s with no other changes. See [#149](https://github.com/TrustTunnel/TrustTunnel/issues/149), based on [#152](https://github.com/TrustTunnel/TrustTunnel/pull/152).

### Changed

- `rules.toml` is parsed strictly: an unknown `action`, an invalid `cidr` or an invalid hex `client_random_prefix`/`client_random_auth_key` is now reported instead of silently dropping the rule (a dropped deny rule used to turn into allow-all for the unmatched connections). A configured `rules_file` that cannot be read or parsed now fails startup as well as reload and `--check-config`; only omitting `rules_file` entirely defaults to allow-all.
- The systemd service template now has `ExecReload=/bin/kill -HUP $MAINPID`, so `systemctl reload trusttunnel` reloads hosts, subscription, credentials and rules.
- QUIC UDP socket buffers are now configurable (`socket_send_buffer_size`/`socket_recv_buffer_size`, default `0` = leave the OS default). Raising them avoids kernel `EAGAIN` drops on hosts with a tiny `net.core.wmem_default`; they are not required for the CUBIC throughput issue above. See [#165](https://github.com/TrustTunnel/TrustTunnel/issues/165).
- Authentication failures are now logged at `warn` level, so they are visible at the default `info` log level. SNI rejections and rejected proxy credentials were previously logged at `debug` and produced no output in a default deployment, leaving the operator unable to see failing clients. Credentials and client addresses are not logged. See [#151](https://github.com/TrustTunnel/TrustTunnel/issues/151). Repeated authentication failure warnings are throttled to one per five seconds and report how many similar failures were suppressed, so an active scanner cannot fill the journal.
- `SIGHUP` reloads are now independent: a broken `hosts.toml` no longer prevents `credentials.toml` and `rules.toml` from reloading, and a temporarily unreadable `vpn.toml` falls back to the last loaded settings for locating and reloading credentials and rules.

### Deprecated

### Removed

### Fixed

- [Fix] HTTP/3: response headers deferred by flow control now make progress instead of spinning `write_all` at 100% CPU, and streams finished by a FIN in HEADERS are removed from the codec map instead of leaking. `DroppingSink` no longer sends DATA before the deferred HEADERS. `QuicSocket::graceful_shutdown` uses the same lock order as the rest of the socket (fixing an ABBA deadlock) and sends GOAWAY instead of writing DATA+FIN to every writable stream.
- [Fix] HTTP/3: the tunnel idle timeout no longer terminates a connection that has active requests; the 10-minute limit now applies only while no request is in flight. The TCP accept loop reports `EMFILE`/`ENFILE` as a fatal error and backs off on other persistent accept errors instead of spinning.
- [Fix] Reverse proxy: chunked responses with the final CRLF arriving in a separate read no longer hang, chunk payloads are streamed instead of buffering an arbitrary chunk size, trailers are parsed with a size limit, and extra or missing `Content-Length` bytes are handled without overrunning or truncating silently. The active-stream counter is released on panic via an RAII guard.
- [Fix] IPv6 extension headers are parsed with correct lengths and bounds checks, and the RFC 1071 checksum folds carries in a loop. Settings validation rejects `http2.max_frame_size` outside the RFC 9113 range and zero QUIC/ICMP queue capacities; the ICMP settings builder uses the default interface name. SNI authentication failure logs and `ConnectionMeta` debug output no longer reveal SNI credentials.
- [Fix] UDP multiplexing: a send error for one flow no longer tears down all UDP flows in the tunnel; the stale flow entry is removed and the next packet recreates it. Failed/cancelled `on_new_udp_connection` no longer leaves a stale entry, `UdpClose` uses the forward-oriented key consistently for SOCKS5, a failed SOCKS5 association authentication no longer wipes healthy associations, and the number of active UDP connections per tunnel is capped. A zero/very small UDP timeout no longer causes a timer busy-loop.
- [Fix] ICMP: the raw socket is non-blocking and owned via `OwnedFd`, TTL + `sendto` are serialized against concurrent requests, echo waiters are registered before sending and keyed by echo + target peer so pings from different clients cannot overwrite each other, and the RNG is reused with a bounded echo data size instead of panicking per packet. `hex_dump` is now linear instead of quadratic.
- [Fix] Forwarded HTTP requests: conflicting `Content-Length`/`Transfer-Encoding`, duplicate lengths and unsupported transfer codings are rejected instead of being smuggled to the origin; hop-by-hop headers are stripped; HTTP/2/3 bodies without `Content-Length` are chunk-framed, and HTTP/1.1 chunked bodies are parsed and terminated at the final chunk so pipelined bytes cannot leak upstream. Conflicting response framing headers are rejected and normalized, partial writes in the chunked-response state machine no longer corrupt or panic, and truncated bodies return an error. HTTP/1.1 always closes the connection after a response and flushes early error responses.
- [Fix] Shutdown notifications are no longer lost when a handler subscribes after `submit()`, and the endpoint no longer holds the shutdown mutex across an await point. Traffic metrics now attribute client uploads/downloads to the correct `inbound`/`outbound` counters, and metrics request trace logs scrub authorization headers.
- [Fix] Credentials and rules parsing is strict: usernames/passwords and connection limits must have the right TOML types, usernames cannot contain `:`, unknown rule keys and non-string selectors are rejected, and a `client_random_prefix` mask must match the prefix length (max 32 bytes). Setup wizard writes `credentials.toml` and private keys with owner-only permissions (0600 on Unix) before writing secrets. `--generate-client-random-prefix` no longer overwrites `rules.toml` when reading it fails, and updates it atomically.
- [Fix] Hot reload now updates the client list used by the subscription endpoint and `/clients` metrics, so removed clients stop receiving subscription data and new clients work without a restart.
- [Fix] QUIC Retry tokens are now HMAC-authenticated over peer address, ODCID and timestamp with a 60-second lifetime instead of exposing a reusable static prefix; too-small Initial packets (<1200 bytes) are discarded. A configured but unreadable or invalid `rules.toml` now fails startup instead of falling back to allow-all. Endpoint no longer panics on invalid settings/rules files, unknown `-c` client names, or malformed `--address` values.
- [Fix] Reverse proxy now forwards request bodies concurrently with the response (fixing POST/PUT hangs and dropped bodies), rejects conflicting request framing, limits chunk-size/header/trailer buffers, handles chunked response trailers, and reuses live client state. `Tunnel` snapshots authenticator/connection-limiter state per connection and bounds graceful shutdown time; connection-limiter generations prevent stale guards from releasing re-added clients; `subscription` validates address/path/mask/auth-key against the live rules engine; speedtest has idle timeouts and path-segment routing; SOCKS5 hostname destinations are resolved and checked before forwarding; inbound/outbound request logging is scrubbed; QUIC retry tokens are authenticated; endpoint resolves relative config paths consistently and CLI parsing no longer panics.
- [Fix] Deeplink validation accepts masked `client_random_prefix`, validates hex fields consistently across builder/validate/decode, and bounds varint/ASN.1 lengths on 32-bit targets; setup wizard no longer panics on invalid credentials/hostnames/missing keys/certificates, detects mismatched key/cert pairs, and writes secrets with 0600 permissions; Docker entrypoint refuses to overwrite partial configs non-interactively; install script verifies the release signature when gpg is available and respects confirmation/unknown options; Python converters escape TOML strings and validate TLV booleans/protocols.
- [Fix] HTTP/3: a long download no longer holds back newer CONNECT streams of the same client. Responses are sent as incremental streams (urgency 3), and waiting writable streams are woken in turn instead of always starting with the same one. See [#190](https://github.com/TrustTunnel/TrustTunnel/issues/190).
- [Fix] Reverse proxy: `HEAD` responses (and `204`/`304`) are now sent to the client immediately with an empty body instead of waiting for a body that never arrives. Over HTTP/3 the buffered-body path used to hang until the origin closed the connection, so the client received no headers at all. See [#173](https://github.com/TrustTunnel/TrustTunnel/issues/173).
- [Fix] SOCKS5 forwarder: UDP replies are now delivered for every UDP association of a client session, not only the first one. Reads use a non-blocking `try_recv()` and treat `WouldBlock` as "nothing to read", so a stale readiness no longer parks the forwarder and starves the other associations. Fixes [#177](https://github.com/TrustTunnel/TrustTunnel/issues/177), based on [#178](https://github.com/TrustTunnel/TrustTunnel/pull/178).
- [Fix] HTTP/3: a TCP tunnel whose client half-closes its send side with a bare FIN no longer hangs without forwarding the end-of-stream. The codec now wakes the relay reader when the HTTP/3 request body finishes, so it observes `Eof` instead of waiting for a readability event that never arrives. See [#185](https://github.com/TrustTunnel/TrustTunnel/issues/185).
- [Fix] HTTP/3 responses that allow content, including `Content-Length: 0` error responses, no longer stall without EOF when packet loss occurs near the end of the response. The endpoint queues the final close as an empty DATA frame with FIN and retries until send capacity is available.
- [Fix] HTTP/3: the write side of a response stream now has an explicit lifecycle. A FIN is only sent after the HEADERS reached the stream; a response dropped while its headers are still blocked is deferred and sent as HEADERS plus FIN instead of ending with a bare QUIC FIN; a stream cancelled by the peer (`STOP_SENDING`, `FINAL_SIZE`, reset) is retired instead of being finished again. Previously the bare FIN made clients answer with `H3_FRAME_UNEXPECTED` and drop the whole connection, and a second FIN could raise `FINAL_SIZE_ERROR`. The graceful FIN is now written through the HTTP/3 layer. Addresses [#164](https://github.com/TrustTunnel/TrustTunnel/issues/164) and [#166](https://github.com/TrustTunnel/TrustTunnel/issues/166).
- [Fix] Forwarded responses with status `205 Reset Content` are now sent bodyless with `Content-Length: 0` on HTTP/1.1, HTTP/2 and HTTP/3.
- [Fix] HTTP/2: the endpoint process no longer aborts with `assertion failed: self.window_size.0 >= sz as i32` (`h2` `flow_control.rs`) when a tunnel stream is dropped while waiting for flow-control capacity. Caused by [hyperium/h2#607](https://github.com/hyperium/h2/issues/607), fixed only in `h2` 0.4; the endpoint now uses `h2` 0.4 and `http` 1.x. See [#140](https://github.com/TrustTunnel/TrustTunnel/issues/140).
- Deep-links are encoded as format version 1 again unless they omit static connection parameters in favor of `subscription_url`, so clients that only support version 1 can import them.
- [Fix] SOCKS5 forwarder (`forward_protocol.socks5`): UDP replies are no longer dropped when a client has more than one UDP association. Previously only the first association of a session received replies, which broke e.g. DNS over UDP shortly after connecting.
- [Fix] SOCKS5 forwarder (`forward_protocol.socks5`): a continuously busy UDP association no longer starves other associations of the same session.
- [Fix] SOCKS5 forwarder (`forward_protocol.socks5`): a malformed UDP datagram from the relay is now dropped individually instead of closing the whole UDP association.
- [Fix] UDP forwarder (`forward_protocol.direct`): a continuously busy UDP association no longer starves other associations.
- [Fix] Per-client metrics keep the authenticated username of established tunnels after a `SIGHUP` credential reload instead of losing the label when the authenticator is replaced.
- [Fix] The endpoint version now updates after a new commit or tag without cleaning the build directory: the build script re-runs when git refs change.

### Security

- [Security] `h2` updated to 0.4.20, which includes the fix for [RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258) (unbounded empty DATA frames, denial of service). `h2` 0.3 does not receive this fix.

## [1.3.2-rc.1] - 2026-11-26

### Added

- [Feature] Dedicated TLS hosts: `ping_hosts`, `speedtest_hosts`, `reverse_proxy_hosts`, and the new `subscription_hosts` are now exempt from `rules.toml` filtering.
    - Dedicated subscription hosts: the new optional `[[subscription_hosts]]` list in `hosts.toml` serves the subscription JSON on hosts with their own domain and certificate; the exported `subscription_url` points at the first configured host.
    - Added the optional `[subscription].client_random_auth_key` key and the matching `client_random_auth_key` field in the served subscription JSON.
    - Added the optional `[subscription].tls_profile` key, the matching `tls_profile` field in the served subscription JSON, and the `--tls-profile` export flag for client configs and deep-links. Without `--tls-profile`, the exported TOML carries an empty `tls_profile`, the deep-link omits the profile, and clients default to `chrome`.
    - Migration: `rules.toml` rules no longer apply to the dedicated hosts. If a deny rule was the only thing keeping a dedicated host private, move that host to `main_hosts`, remove it, or restrict it at the network/firewall layer instead.

## [1.3.1] - 2026-11-19

### Changed

- Added the setup wizard to the main endpoint binary as
  `trusttunnel_endpoint --setup-wizard` and removed the standalone setup wizard
  binary. Wizard options are unchanged.

## [1.3.1-rc.1] - 2026-11-18

### Added

- [Feature] Added the optional `tls_profile` field to the deep-link format (tag `0x10`) as a numeric `TlsProfile` identifier (`0x00`..`0x06`); parsers reject unknown values. This replaces the profile-name string form from the withdrawn `v1.3.0-rc.3`. `DeepLinkConfig::tls_profile` is now `Option<TlsProfile>`, the builder takes the same type, and decode reports `InvalidTlsProfile`; parsing an unknown profile name returns `UnknownTlsProfile`. Clients that do not implement the tag ignore it and use `chrome`.

### Fixed

- [Fix] `scripts/config_to_deeplink.py` and `scripts/deeplink_to_config.py` now encode and decode `client_random_auth_key` (tag `0x0F`) instead of dropping it on round-trip.
- [Fix] HTTP error responses (subscription, tunnel auth/proxy, metrics, speedtest) now include `Content-Length: 0` on HTTP/1.1, HTTP/2 and HTTP/3. Subscription refusals over HTTP/1.1 no longer depend on the client observing the connection close.

## [1.3.0-beta.2] - 2026-10-09

### Added

- [Feature] Added `client_random_auth_key` field to `Rule` in `rules.toml`. When set, the rules engine validates part of the TLS `client_random` (the second half, derived from the auth key, SNI, and other random bytes) using the HKDF-SHA256 + AES-128 algorithm, instead of prefix/mask matching. The auth key and prefix/mask are mutually exclusive; the auth key takes priority. Added the `--client-random-auth-key` CLI flag to `gen_client_config` for exporting the key in client config TOML and deep-links.

### Changed

- `gen_client_config` now fails with an error instead of warning and silently dropping the value when the explicit `--client-random-prefix` or `--client-random-auth-key` has no matching allow rule in `rules.toml`.
- `Rule::matches()` and `RulesEngine::evaluate()` now take an additional `sni: Option<&str>` parameter for auth key validation.

## [1.3.0-beta.1] - 2026-10-01

### Added

- Subscription URL: clients can provision and refresh their configuration from a stable HTTPS URL served by the endpoint.
    - Endpoint: serve a per-user subscription JSON over HTTPS via the new optional `[subscription]` section in `vpn.toml`; reload it on `SIGHUP`.
    - `--client_config` export: embed `subscription_url` into both TOML and deep-link outputs when `[subscription]` is enabled; add `--subscription-url` to override the base URL. For deep-links, add `--subscription-only` to emit a minimal link containing only the subscription URL.
    - Deep-link format v2: new `subscription_url` TLV tag (`0x0E`); when present, static connection parameters are optional, enabling subscription-only links.
- [Feature] macOS support in `scripts/install.sh`: on Darwin the script now downloads and installs the `macos-universal` release package instead of failing with "Unsupported operating system: 'Darwin'". The Linux-only systemd setup hints are not shown on macOS.

### Fixed

- [Fix] 32-bit targets (e.g. `linux/arm`): `net_utils::varint_len` compared the value against a literal that does not fit into a 32-bit `usize`, so `cargo build` failed with "literal out of range for `usize`".
- [Fix] `Dockerfile`: the build stage now uses Debian 12 (bookworm) instead of the end-of-life Debian 11 (bullseye), and pins Rust 1.95 to match `rust-toolchain.toml`.

## [1.1.0] - 2026-09-01

### Added

- [Feature] Optional per-user metrics behind the `per_client_metrics` metrics
  config flag (default `false`). When enabled, `/metrics` additionally exposes
  `client_sessions_per_user`, `inbound_traffic_bytes_per_user`, and
  `outbound_traffic_bytes_per_user` labelled with the authenticated `username`,
  and a new `/clients` JSON endpoint reports per-user aggregates (sessions,
  traffic, IP). Aggregate metrics are unchanged. Exposes usernames and client
  IPs, so only enable it on a protected metrics listener.

### Changed

- The released version is now derived from the git tag instead of a hardcoded value; `trusttunnel_endpoint --version` reports the version of the tag it was built from.

### Fixed

- `allow_private_network_connections = false` no longer blocks the `[reverse_proxy]` `server_address`: the origin server address comes from the endpoint configuration, so a loopback or private address stays reachable while tunneled client traffic to private networks remains forbidden.
- `is_global_ipv6` incorrectly classified global unicast IPv6 addresses (e.g. `2001:4860:4860::8888`) as non-global.
- UDP timeout cleanup no longer leaks outbound sockets: the expired-connection path now passes the reverse-oriented meta to `on_connection_closed`, matching the direct forwarder's orientation contract so the kernel UDP socket and its `outbound_udp_sockets` metric are actually released after `udp_connections_timeout_secs` of inactivity.

## [1.0.41] - 2026-04-30

### Added

- `non_connect_auth_failure_status_code` config key to control the HTTP status code returned on authentication failure for non-CONNECT requests. Extend allowed values for `auth_failure_status_code` and `non_connect_auth_failure_status_code` to 407, 405, 404, and 403.

## [1.0.28] - 2026-03-25

### Added

- `trusttunnel_endpoint -c` can now generate `client_random_prefix` values automatically, append matching allow rules to `rules.toml`, and embed the generated value into exported client configs.

## [1.0.17] - 2026-03-10

### Added

- `ping_enable`, `ping_path`, `speedtest_enable` and `speedtest_path` config keys to configure ping and speedtest handlers.
- `auth_failure_status_code` config key to control the HTTP status code returned on authentication failure (407 or 405). Defaults to 407.

### Fixed

- Reverse proxy routing for H2/H3.

## [1.0.16] - 2026-03-09

### Fixed

- HTTP/1.1 codec busy loop when receiving partial request headers.

## [1.0.13] - 2026-03-04

### Fixed

- Change deep-link format from `tt://` to `tt://?`. For backward compatibility, `tt://` is still supported.

## [1.0.11] - 2026-03-02

### Security

- Fixed traffic leaking to local network via UDP, ICMP, and SOCKS5 forwarders
  when `allow_private_network_connections` is set to `false`.
    - Added `is_global_ip` check to UDP forwarder
    - Added `is_global_ip` check to ICMP forwarder
    - Added `is_global_ip` check to SOCKS5 forwarder (TCP and UDP)
    - Handle IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) in `is_global_ip`
  (Based on [GitHub PR #79](https://github.com/TrustTunnel/TrustTunnel/pull/79) by @andrew-morris)

## [1.0.7] - 2026-02-26

### Added

- Per-client connection limits
    - Optional limits for simultaneous HTTP/2 and HTTP/3 connections per client credentials
    - Global default limits via `default_max_http2_conns_per_client` and `default_max_http3_conns_per_client` in main config
    - Per-client overrides via `max_http2_conns` and `max_http3_conns` in credentials file
    - Applies to both SNI-authenticated and proxy-basic authenticated connections
    - For proxy-basic: limit enforced on first authenticated request (not idle connections)

  API changes in the library:
    - Added `max_http2_conns` and `max_http3_conns` fields to `authentication::registry_based::Client`
    - Added `default_max_http2_conns_per_client` and `default_max_http3_conns_per_client` fields to `settings::Settings`
    - Added new `connection_limiter` module with `ConnectionLimiter` and `ConnectionGuard` types
    - Added `connection_limiter` field to `core::Context`

## [1.0.6] - 2026-02-26

### Added

- Support for X25519MLKEM768 post-quantum group.

## [1.0.5] - 2026-02-26

### Added

- The `-a` flag now accepts `domain` and `domain:port` in addition to `ip` and `ip:port`.
  The exported client configuration will contain the domain name, which the client resolves via DNS at connect time.
- Deep-link format (`tt://`) now supports domain names in the `addresses` field.
- When listening on `[::]`, the endpoint now explicitly sets `IPV6_V6ONLY=false` to accept
  both IPv4 and IPv6 connections on a single socket (dual-stack).

## [1.0.1] - 2026-02-25

### Added

- New `trusttunnel-deeplink` library crate for encoding/decoding `tt://` URIs
- `client_random_prefix` field to client configuration export
    - New CLI option `--client-random-prefix`
    - Validates hex format and checks against `rules.toml`
    - Added to deep-link format as tag 0x0B

## [0.9.127] - 2026-02-09

### Added

- GPG signing of the endpoint binaries.

## [0.9.122] - 2026-01-30

### Changed

- Endpoint now requires credentials when listening on a public address.
- Added support of shortened QUIC settings names in configuration files.

## [0.9.115] - 2026-01-23

### Security

- Fixed an issue where `client_random_prefix` rules didn't match when Anti-DPI or post-quantum cryptography was enabled.
  (<https://github.com/TrustTunnel/TrustTunnel/security/advisories/GHSA-fqh7-r5gf-3r87>)

## [0.9.114] - 2026-01-23

### Security

- Fixed an issue where `allow_private_network_connections` set to false could be bypassed
  when a numeric address was used.
  (<https://github.com/TrustTunnel/TrustTunnel/security/advisories/GHSA-hgr9-frvw-5r76>)

## [0.9.87] - 2025-12-22

### Added

- Automatic Let's Encrypt certificate generation to `setup_wizard`
- [CONFIGURATION.md](CONFIGURATION.md)
- Improved the CLI interface of `setup_wizard` and provided better post-setup
  guidance there.

## [0.9.77] - 2025-12-21

### Added

- Install script for the endpoint
- Linter scripts and reformatted the code accordingly

### Changed

- Structure of the `scripts` folder

### Fixed

- Project warnings

## [0.9.61] - 2024-12-10

### Changed

- Removed old docker image
- Added new [docker image](Dockerfile) with improved build and run logic

## [0.9.56] - 2023-07-20

### Added

- A [docker image](docker/Dockerfile) with a configured and running endpoint.
- A [Makefile](Makefile) to simplify building and running the endpoint.
- Setup Wizard now doesn't ask for parameters specified through command line arguments.
  E.g., with `setup_wizard --lib-settings vpn.toml` it won't ask a user for the library
  settings file path.

## [0.9.47] - 2023-06-26

### Removed

- RADIUS-based authenticator

## [0.9.45] - 2023-06-06

### Changed

- The executable now expects that the configuration files are TOML-formatted

## [0.9.38] - 2023-04-03

### Fixed

- Enormous timeout of TCP connections establishment procedure.
  API changes in the library:
    - added `connection_establishment_timeout` field into `settings::Settings`

  The executable related changes:
    - the settings file is changed accordingly to the changes described above

## [0.9.36] - 2023-04-03

### Changed

- The endpoint is now capable of handling service requests on the main tls domain.
  API changes in the library:
    - `tunnel_hosts` field of `settings::TlsHostsSettings` structure is renamed to `main_hosts`
    - `path_mask` field added into `settings::ReverseProxySettings`

  The executable related changes:
    - the settings file is changed accordingly to the changes described above

## [0.9.30] - 2023-03-06

### Added

- Support for dynamic reloading of TLS hosts settings.
  API changes in the library:
    - `tunnel_tls_hosts`, `ping_tls_hosts` and `speed_tls_hosts` from `settings::Settings`,
      and `tls_hosts` from `settings::ReverseProxySettings` were extracted into a dedicated
      structure `settings::TlsHostsSettings`
    - Added a new method for the reloading settings: `core::Core::reload_tls_hosts_settings()`

  The executable related changes:
    - The TLS hosts settings must be passed as a separate argument ([see here](./README.md#running) for details)
    - The new settings file structures are described ([see here](./README.md#library-configuration))
    - The executable is now handling the SIGHUP signal to trigger the reloading
      ([see here](./README.md#dynamic-reloading-of-tls-hosts-settings) for details)

## [0.9.29] - 2023-03-06

### Changed

- Removed blocking `core::Core::listen()` method. The library user must now set up a tokio runtime itself.
  The library API changes:
    - Removed `core::Core::listen()`
    - `core::Core::listen_async()` renamed to `core::Core::listen()`
    - Removed `threads_number` field from `settings::Settings`

  The executable related changes:
    - `threads_number` field in a settings file is now ignored
    - The number of worker threads may be specified via commandline argument (see the executable help for details)

## [0.9.28] - 2023-03-03

### Changed

- Added support for configuring the library with multiple TLS certificates.
  API changes:
    - `settings::Settings::tunnel_tls_host_info` is renamed to `settings::Settings::tunnel_tls_hosts` and is now a vector of hosts
    - `settings::Settings::ping_tls_host_info` is renamed to `settings::Settings::ping_tls_hosts` and is now a vector of hosts
    - `settings::Settings::speed_tls_host_info` is renamed to `settings::Settings::speed_tls_hosts` and is now a vector of hosts
    - `settings::ReverseProxySettings::tls_host_info` is renamed to `settings::ReverseProxySettings::tls_hosts` and is now a vector of hosts

## [0.9.24] - 2022-11-21

### Added

- Speedtest support

## [0.9.13]

### Changed

- Test changelog entry please ignore

[Unreleased]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.2-rc.1...HEAD
[1.3.2-rc.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.1...v1.3.2-rc.1
[1.3.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.1-rc.1...v1.3.1
[1.3.1-rc.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.0-beta.2...v1.3.1-rc.1
[1.3.0-beta.2]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.3.0-beta.1...v1.3.0-beta.2
[1.3.0-beta.1]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.1.0...v1.3.0-beta.1
[1.1.0]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.41...v1.1.0
[1.0.41]: https://github.com/TrustTunnel/TrustTunnel/compare/32bc4a47...v1.0.41
[1.0.28]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.17...32bc4a47
[1.0.17]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.16...v1.0.17
[1.0.16]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.13...v1.0.16
[1.0.13]: https://github.com/TrustTunnel/TrustTunnel/compare/fcb591a5...v1.0.13
[1.0.11]: https://github.com/TrustTunnel/TrustTunnel/compare/v1.0.7...fcb591a5
[1.0.7]: https://github.com/TrustTunnel/TrustTunnel/compare/4675d862...v1.0.7
[1.0.6]: https://github.com/TrustTunnel/TrustTunnel/compare/f116809c...4675d862
[1.0.5]: https://github.com/TrustTunnel/TrustTunnel/compare/c4534c94...f116809c
[1.0.1]: https://github.com/TrustTunnel/TrustTunnel/compare/1f2def68...c4534c94
[0.9.127]: https://github.com/TrustTunnel/TrustTunnel/compare/a3fb4efe...1f2def68
[0.9.122]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.115...a3fb4efe
[0.9.115]: https://github.com/TrustTunnel/TrustTunnel/compare/881d1fd8...v0.9.115
[0.9.114]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.87...881d1fd8
[0.9.87]: https://github.com/TrustTunnel/TrustTunnel/compare/e1b72906...v0.9.87
[0.9.77]: https://github.com/TrustTunnel/TrustTunnel/compare/8e018cd5...e1b72906
[0.9.61]: https://github.com/TrustTunnel/TrustTunnel/compare/a95f1ac9...8e018cd5
[0.9.56]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.47...a95f1ac9
[0.9.47]: https://github.com/TrustTunnel/TrustTunnel/compare/07bf6696...v0.9.47
[0.9.45]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.38...07bf6696
[0.9.38]: https://github.com/TrustTunnel/TrustTunnel/compare/ca3ca686...v0.9.38
[0.9.36]: https://github.com/TrustTunnel/TrustTunnel/compare/cfd1d175...ca3ca686
[0.9.30]: https://github.com/TrustTunnel/TrustTunnel/compare/02bff06b...cfd1d175
[0.9.29]: https://github.com/TrustTunnel/TrustTunnel/compare/fab0fa25...02bff06b
[0.9.28]: https://github.com/TrustTunnel/TrustTunnel/compare/v0.9.24...fab0fa25
[0.9.24]: https://github.com/TrustTunnel/TrustTunnel/compare/c0005a6...v0.9.24
[0.9.13]: https://github.com/TrustTunnel/TrustTunnel/commit/c0005a6
