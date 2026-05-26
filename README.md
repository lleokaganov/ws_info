# ws_info

A one-shot, non-interactive chat-delivery probe over [`ws_server`]. Connects
to the relay as a fixed `info.lleo` identity, introduces itself to a target
peer, sends a single TEXT message, waits for a READ receipt, and exits with
a status code. Designed for use in a loop or cron to test connection drops
and delivery — quiet, script-friendly, no UI.

[`ws_server`]: https://github.com/lleokaganov/ws_server

## Usage

```sh
ws_info --peer <PEER_QR_OR_HEX> --text "<message>"
        [--url <wss-url>] [--timeout-secs <N, default 20>]
        [--nick <name, default "info.lleo">]
```

`--peer` accepts either a peer invite QR (the `K0…` string format also used
by `WSCHAT_PEER_QR`) or a raw hex blob containing `x_pub‖ed_pub[‖nick]`
(at least 128 hex chars). QR support is the primary path.
`WSCHAT_PEER_QR` is honoured if `--peer` is omitted.

## Exit codes

- `0` — message sent and acknowledged (delivered + read).
- non-zero — timeout, handshake failure, peer offline, or other transport error.

## Identity

The sender identity is **deterministically derived from `--nick`** (default
`info.lleo`) so the recipient always sees the same contact across runs:

```
X_SEED  = SHA-256("ws_info-x|<nick>")
ED_SEED = SHA-256("ws_info-ed|<nick>")
```

This is intentionally a *public* identity, not a secret one — `ws_info` is
a probe, not a chat client. If you want a unique caller identity, pass a
different `--nick`.

## Build

```sh
cargo build --release
```

The release profile is size-optimised (`opt-level = "z"`, LTO, strip) — the
binary is small enough to drop on a Pi.

## Companion to `ws_server`

This tool is a diagnostic counterpart to the [`ws_server`][ws_server] relay.
It speaks the same handshake (XChaCha20-Poly1305 + Ed25519 + X25519) and
follows the same routing/forwarding protocol.

[ws_server]: https://github.com/lleokaganov/ws_server
