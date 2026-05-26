//! ws_info — one-shot, non-interactive chat-delivery probe over ws_server.
//!
//! Connects to the relay as a fixed "info.lleo" identity, INTRODUCEs itself to
//! a target peer, sends a single TEXT message, waits for a READ receipt, then
//! exits with a status code. Meant to be run repeatedly in a loop to test
//! connection drops / delivery — quiet and script-friendly.
//!
//! CLI:
//!   ws_info --peer <PEER> --text "<message>"
//!           [--url <wss url>] [--timeout-secs <N, default 20>]
//!           [--nick <name, default "info.lleo">]
//!
//!   --peer accepts a peer invite QR (the "K0..." string, same format wschat's
//!   WSCHAT_PEER_QR accepts) or a raw hex blob (x_pub‖ed_pub[‖nick], >=128 hex).
//!   QR support is the priority. Env WSCHAT_PEER_QR is honored if --peer absent.
//!
//! Sender identity (fixed "info.lleo"): seeds derived deterministically so the
//! recipient always sees the same contact:
//!   X_SEED  = sha256("ws_info-x|<nick>")
//!   ED_SEED = sha256("ws_info-ed|<nick>")
//! Override via WSCHAT_X_SEED / WSCHAT_ED_SEED env if present.
//!
//! Exit codes (status word printed to stderr):
//!   0  READ                READ_ACK received  → recipient online AND read it.
//!   2  DELIVERED_NOT_READ  DELIVERY_ACK but no READ_ACK before timeout.
//!   3  OFFLINE             neither ack before timeout (offline / not delivered).
//!   4  CONNECT_FAIL        could not establish the WS session within timeout.
//!   1  (usage)             argument / usage error.
//!
//! Env honored: WSCHAT_PEER_QR, WS_URL, WSCHAT_X_SEED, WSCHAT_ED_SEED,
//! WSCHAT_SERVER_X_PUB, WSCHAT_SERVER_ED_PUB. CLI flags take precedence.

use std::env;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use base64::Engine;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio_tungstenite::tungstenite::Message;
use x25519_dalek::x25519;

const PROTOCOL_VERSION: u8 = 2;
const QR_PREFIX: &str = "K0";

const CMD_HANDSHAKE_REQUEST: u8 = 0x01;
const CMD_HANDSHAKE_OK: u8 = 0x02;
const CMD_TEXT: u8 = 0x20;
const CMD_DELIVERY_ACK: u8 = 0x27;
const CMD_READ_ACK: u8 = 0x2A;
const CMD_SUBSCRIBE: u8 = 0x40;
const CMD_INTRODUCE: u8 = 0x46;

const DEFAULT_SERVER_X_PUB: &str =
    "4e8250d28b9b28836aadf6497535ef01056f19982d08ba4059b5c93537c80f06";
const DEFAULT_SERVER_ED_PUB: &str =
    "b835840fd3aba7cc4519513f3bbcb1c35170f6aa97d97c16eabdb2e36710d003";
const DEFAULT_WS_URL: &str = "wss://telefon.lleo.me/ws";
const DEFAULT_NICK: &str = "info.lleo";
const DEFAULT_TIMEOUT_SECS: u64 = 20;

// ============================ identity / crypto ============================
// Everything in this block is copied VERBATIM from wschat/src/main.rs so the
// handshake stays byte-for-byte identical. Do not "improve" it.

#[derive(Clone)]
struct Identity {
    x_priv: [u8; 32],
    x_pub: [u8; 32],
    ed: SigningKey,
    ed_pub: VerifyingKey,
    id: [u8; 8],
}

impl Identity {
    fn from_seeds(x_seed: [u8; 32], ed_seed: [u8; 32]) -> Self {
        let mut x_priv = x_seed;
        x_priv[0] &= 248;
        x_priv[31] &= 127;
        x_priv[31] |= 64;
        let x_pub = x25519(x_priv, x25519_dalek::X25519_BASEPOINT_BYTES);
        let ed = SigningKey::from_bytes(&ed_seed);
        let ed_pub = ed.verifying_key();
        let mut id = [0u8; 8];
        id.copy_from_slice(&x_pub[..8]);
        Self { x_priv, x_pub, ed, ed_pub, id }
    }
}

fn fresh_nonce_24() -> [u8; 24] {
    let mut n = [0u8; 24];
    OsRng.fill_bytes(&mut n);
    n
}

fn aead_encrypt(shared: &[u8; 32], nonce: &[u8; 24], plain: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(Key::from_slice(shared))
        .encrypt(XNonce::from_slice(nonce), plain)
        .expect("aead encrypt")
}

fn aead_decrypt(shared: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new(Key::from_slice(shared))
        .decrypt(XNonce::from_slice(nonce), ct)
        .ok()
}

fn xor_header(key: &[u8; 32], nonce_24: &[u8; 24], h: &mut [u8; 8]) {
    let nonce12: [u8; 12] = nonce_24[..12].try_into().unwrap();
    let mut cipher = ChaCha20::new(key.into(), &nonce12.into());
    cipher.apply_keystream(h);
}

fn derive_session(shared: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let k_c2s = blake3::derive_key("ws.lleo.me v2 route c2s", shared);
    let k_s2c = blake3::derive_key("ws.lleo.me v2 route s2c", shared);
    (k_c2s, k_s2c)
}

fn pack_inner(message_id: u16, cmd: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(3 + body.len());
    v.extend_from_slice(&message_id.to_le_bytes());
    v.push(cmd);
    v.extend_from_slice(body);
    v
}

fn encrypt_and_sign(plain: &[u8], my_x_priv: &[u8; 32], my_ed: &SigningKey, their_x_pub: &[u8; 32]) -> Vec<u8> {
    let nonce = fresh_nonce_24();
    let shared = x25519(*my_x_priv, *their_x_pub);
    let ct = aead_encrypt(&shared, &nonce, plain);
    let mut packet = Vec::with_capacity(24 + ct.len() + 64);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&ct);
    let sig = my_ed.sign(&packet).to_bytes();
    packet.extend_from_slice(&sig);
    packet
}

fn verify_and_decrypt(packet: &[u8], my_x_priv: &[u8; 32], their_x_pub: &[u8; 32], their_ed_pub: &VerifyingKey) -> Option<Vec<u8>> {
    if packet.len() < 24 + 16 + 64 {
        return None;
    }
    let (nc, sig) = packet.split_at(packet.len() - 64);
    let sig: &[u8; 64] = sig.try_into().ok()?;
    if their_ed_pub.verify(nc, &Signature::from_bytes(sig)).is_err() {
        return None;
    }
    let nonce: &[u8; 24] = nc[..24].try_into().ok()?;
    let ct = &nc[24..];
    let shared = x25519(*my_x_priv, *their_x_pub);
    aead_decrypt(&shared, nonce, ct)
}

fn build_handshake_request(me: &Identity, server_x_pub: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::with_capacity(33);
    body.extend_from_slice(me.ed_pub.as_bytes());
    body.push(PROTOCOL_VERSION);
    let inner = pack_inner(0, CMD_HANDSHAKE_REQUEST, &body);
    let packet = encrypt_and_sign(&inner, &me.x_priv, &me.ed, server_x_pub);
    let mut frame = Vec::with_capacity(32 + packet.len());
    frame.extend_from_slice(&me.x_pub);
    frame.extend_from_slice(&packet);
    frame
}

/// Build a peer-routed frame: [header = peer_id XOR k_c2s][encrypted packet].
fn build_peer_frame(me: &Identity, peer_x_pub: &[u8; 32], peer_id: &[u8; 8], k_c2s: &[u8; 32], inner: &[u8]) -> Vec<u8> {
    let packet = encrypt_and_sign(inner, &me.x_priv, &me.ed, peer_x_pub);
    let nonce_24: [u8; 24] = packet[..24].try_into().unwrap();
    let mut header = *peer_id;
    xor_header(k_c2s, &nonce_24, &mut header);
    let mut frame = Vec::with_capacity(8 + packet.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&packet);
    frame
}

/// Build a server-routed frame (header XORs to zero on the server side).
fn build_server_bound(me: &Identity, server_x_pub: &[u8; 32], k_c2s: &[u8; 32], inner: &[u8]) -> Vec<u8> {
    let packet = encrypt_and_sign(inner, &me.x_priv, &me.ed, server_x_pub);
    let nonce_24: [u8; 24] = packet[..24].try_into().unwrap();
    let mut header = [0u8; 8];
    xor_header(k_c2s, &nonce_24, &mut header);
    let mut frame = Vec::with_capacity(8 + packet.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&packet);
    frame
}

fn decode_server_frame(
    frame: &[u8],
    k_s2c: &[u8; 32],
    my_x_priv: &[u8; 32],
    server_x_pub: &[u8; 32],
    server_ed: &VerifyingKey,
) -> Option<Vec<u8>> {
    if frame.len() < 8 + 24 + 16 + 64 {
        return None;
    }
    let nonce_24: [u8; 24] = frame[8..32].try_into().ok()?;
    let mut header: [u8; 8] = frame[..8].try_into().ok()?;
    xor_header(k_s2c, &nonce_24, &mut header);
    if header != [0u8; 8] {
        return None;
    }
    verify_and_decrypt(&frame[8..], my_x_priv, server_x_pub, server_ed)
}

// ============================== qr / config ==============================
// Copied verbatim from wschat.

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).expect("hex32 decode").try_into().expect("hex32 length")
}

fn env_or(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

struct Peer {
    x_pub: [u8; 32],
    ed_pub: VerifyingKey,
    id: [u8; 8],
    nick: String,
}

fn decode_qr(qr: &str) -> anyhow::Result<Peer> {
    let body = qr.strip_prefix(QR_PREFIX).ok_or_else(|| anyhow::anyhow!("bad QR prefix"))?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body)?;
    if raw.len() < 64 {
        anyhow::bail!("QR too short");
    }
    let x_pub: [u8; 32] = raw[..32].try_into().unwrap();
    let ed_pub = VerifyingKey::from_bytes(&raw[32..64].try_into().unwrap())?;
    let mut id = [0u8; 8];
    id.copy_from_slice(&x_pub[..8]);
    let nick = String::from_utf8_lossy(&raw[64..]).to_string();
    Ok(Peer { x_pub, ed_pub, id, nick })
}

/// Accept a raw-hex peer blob: x_pub(32)‖ed_pub(32)[‖nick] = >=128 hex chars.
/// QR is the priority; this is a convenience for scripting.
fn decode_hex_peer(s: &str) -> anyhow::Result<Peer> {
    let raw = hex::decode(s.trim()).map_err(|_| anyhow::anyhow!("bad hex peer"))?;
    if raw.len() < 64 {
        anyhow::bail!("hex peer too short (need >= 64 bytes: x_pub‖ed_pub)");
    }
    let x_pub: [u8; 32] = raw[..32].try_into().unwrap();
    let ed_pub = VerifyingKey::from_bytes(&raw[32..64].try_into().unwrap())?;
    let mut id = [0u8; 8];
    id.copy_from_slice(&x_pub[..8]);
    let nick = String::from_utf8_lossy(&raw[64..]).to_string();
    Ok(Peer { x_pub, ed_pub, id, nick })
}

/// Parse --peer: try QR first, fall back to raw hex.
fn parse_peer(s: &str) -> anyhow::Result<Peer> {
    if s.starts_with(QR_PREFIX) {
        decode_qr(s)
    } else {
        decode_hex_peer(s)
    }
}

fn make_qr(me: &Identity, nick: &str) -> String {
    let mut combined = Vec::with_capacity(64 + nick.len());
    combined.extend_from_slice(&me.x_pub);
    combined.extend_from_slice(me.ed_pub.as_bytes());
    combined.extend_from_slice(nick.as_bytes());
    format!("{QR_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&combined))
}

/// Deterministic 32-byte identity seed = sha256(label), per spec. Uses the
/// self-contained `sha256` below (no extra crate dependency).
fn seed_from_label(label: &str) -> [u8; 32] {
    sha256(label.as_bytes())
}

// =============================== sha256 ===============================
// Minimal, dependency-free SHA-256 (FIPS 180-4). Only used to derive the
// stable "info.lleo" identity seeds deterministically per spec.

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ];

    // Padding.
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ============================== frame builders ==============================
// Adapted from wschat (send_text / build_text_frame / build_introduce).

/// Build a peer TEXT frame with an explicit message id.
fn build_text_frame(me: &Identity, peer: &Peer, k_c2s: &[u8; 32], uuid: &[u8; 16], text: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + text.len());
    body.extend_from_slice(uuid);
    body.extend_from_slice(text.as_bytes());
    build_peer_frame(me, &peer.x_pub, &peer.id, k_c2s, &pack_inner(0, CMD_TEXT, &body))
}

/// Build an INTRODUCE carrying our nickname so the peer records us with a name.
fn build_introduce(me: &Identity, peer: &Peer, nick: &str, k_c2s: &[u8; 32], server_x_pub: &[u8; 32], seq: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + nick.len());
    body.extend_from_slice(&peer.id);
    body.extend_from_slice(nick.as_bytes());
    build_server_bound(me, server_x_pub, k_c2s, &pack_inner(seq, CMD_INTRODUCE, &body))
}

// ================================== cli ==================================

struct Args {
    peer: String,
    text: String,
    url: String,
    timeout_secs: u64,
    nick: String,
}

const USAGE: &str = "\
ws_info — one-shot chat-delivery probe over ws_server.

USAGE:
    ws_info --peer <PEER> --text \"<message>\" [OPTIONS]

REQUIRED:
    --peer <PEER>        recipient invite QR (\"K0...\") or raw hex
                         (x_pub‖ed_pub[‖nick]). Env: WSCHAT_PEER_QR.
    --text \"<msg>\"       message to send.

OPTIONS:
    --url <wss url>      relay URL (default: wss://telefon.lleo.me/ws).
                         Env: WS_URL.
    --timeout-secs <N>   overall budget incl. reconnect (default: 20).
    --nick <name>        sender display name (default: \"info.lleo\").
    -h, --help           print this help.

SENDER IDENTITY (\"info.lleo\"): seeds derived deterministically as
    X_SEED  = sha256(\"ws_info-x|<nick>\")
    ED_SEED = sha256(\"ws_info-ed|<nick>\")
so the recipient always sees the same contact. Override via
WSCHAT_X_SEED / WSCHAT_ED_SEED env if needed.

EXIT CODES (status word also printed to stderr):
    0  READ                READ_ACK received  → recipient online AND read it.
    2  DELIVERED_NOT_READ  DELIVERY_ACK but no READ_ACK before timeout.
    3  OFFLINE             neither ack before timeout (offline / not delivered).
    4  CONNECT_FAIL        could not establish the WS session within timeout.
    1  usage / argument error.
";

fn parse_args() -> Result<Args, String> {
    let raw: Vec<String> = env::args().collect();
    let mut peer = env::var("WSCHAT_PEER_QR").ok();
    let mut text: Option<String> = None;
    let mut url = env::var("WS_URL").ok();
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut nick = DEFAULT_NICK.to_string();

    let mut i = 1;
    while i < raw.len() {
        let a = raw[i].as_str();
        match a {
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--peer" => {
                i += 1;
                peer = Some(raw.get(i).ok_or("--peer needs a value")?.clone());
            }
            "--text" => {
                i += 1;
                text = Some(raw.get(i).ok_or("--text needs a value")?.clone());
            }
            "--url" => {
                i += 1;
                url = Some(raw.get(i).ok_or("--url needs a value")?.clone());
            }
            "--timeout-secs" => {
                i += 1;
                let v = raw.get(i).ok_or("--timeout-secs needs a value")?;
                timeout_secs = v.parse().map_err(|_| format!("bad --timeout-secs: {v}"))?;
                if timeout_secs == 0 {
                    return Err("--timeout-secs must be > 0".into());
                }
            }
            "--nick" => {
                i += 1;
                nick = raw.get(i).ok_or("--nick needs a value")?.clone();
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let peer = peer.ok_or("missing --peer (or WSCHAT_PEER_QR)")?;
    let text = text.ok_or("missing --text")?;
    let url = url.unwrap_or_else(|| DEFAULT_WS_URL.to_string());
    Ok(Args { peer, text, url, timeout_secs, nick })
}

// ================================== main ==================================

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Result of the probe → exit code + status word.
enum Outcome {
    Read,              // 0
    DeliveredNotRead,  // 2
    Offline,           // 3
    ConnectFail,       // 4
}

impl Outcome {
    fn word(&self) -> &'static str {
        match self {
            Outcome::Read => "READ",
            Outcome::DeliveredNotRead => "DELIVERED_NOT_READ",
            Outcome::Offline => "OFFLINE",
            Outcome::ConnectFail => "CONNECT_FAIL",
        }
    }
    fn code(&self) -> u8 {
        match self {
            Outcome::Read => 0,
            Outcome::DeliveredNotRead => 2,
            Outcome::Offline => 3,
            Outcome::ConnectFail => 4,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ws_info: {e}");
            eprintln!("try: ws_info --help");
            return ExitCode::from(1);
        }
    };

    let peer = match parse_peer(&args.peer) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ws_info: bad --peer: {e}");
            return ExitCode::from(1);
        }
    };

    // Stable "info.lleo" identity. Seeds from env override the deterministic
    // derivation (mirror wschat WSCHAT_X_SEED/WSCHAT_ED_SEED).
    let x_seed = match env::var("WSCHAT_X_SEED").ok() {
        Some(h) => hex32(&h),
        None => seed_from_label(&format!("ws_info-x|{}", args.nick)),
    };
    let ed_seed = match env::var("WSCHAT_ED_SEED").ok() {
        Some(h) => hex32(&h),
        None => seed_from_label(&format!("ws_info-ed|{}", args.nick)),
    };
    let me = Identity::from_seeds(x_seed, ed_seed);

    // The introduced/advertised nickname carries our contact "type" as a
    // "name␟type" tag (U+241F separator) so the telefon app marks us as an
    // info feed. IMPORTANT: the identity seed above derives from the *bare*
    // args.nick, so tagging here does NOT change our stable id (e.g. info.lleo
    // → 939738385a0ec63a stays the same).
    let intro_nick = format!("{}\u{241f}info", args.nick);

    let server_x_pub = hex32(&env_or("WSCHAT_SERVER_X_PUB", DEFAULT_SERVER_X_PUB));
    let server_ed_pub = hex32(&env_or("WSCHAT_SERVER_ED_PUB", DEFAULT_SERVER_ED_PUB));
    let server_ed_vk = match VerifyingKey::from_bytes(&server_ed_pub) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ws_info: bad server ed pub: {e}");
            return ExitCode::from(1);
        }
    };

    let shared_with_server = x25519(me.x_priv, server_x_pub);
    let (k_c2s, k_s2c) = derive_session(&shared_with_server);

    eprintln!(
        "ws_info: me={} ({}) → peer={} ({}) url={}",
        hex::encode(me.id),
        args.nick,
        hex::encode(peer.id),
        peer.nick,
        args.url
    );
    eprintln!("ws_info: my invite: {}", make_qr(&me, &intro_nick));

    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);

    let outcome = probe(
        &me,
        &peer,
        &intro_nick,
        &args.url,
        &server_x_pub,
        &server_ed_vk,
        &k_c2s,
        &k_s2c,
        &args.text,
        deadline,
    )
    .await;

    eprintln!("{}", outcome.word());
    ExitCode::from(outcome.code())
}

/// Establish a session (retrying until deadline), send INTRODUCE + TEXT, then
/// wait for acks until the deadline. Returns the final outcome.
#[allow(clippy::too_many_arguments)]
async fn probe(
    me: &Identity,
    peer: &Peer,
    nick: &str,
    url: &str,
    server_x_pub: &[u8; 32],
    server_ed_vk: &VerifyingKey,
    k_c2s: &[u8; 32],
    k_s2c: &[u8; 32],
    text: &str,
    deadline: Instant,
) -> Outcome {
    // 1. Connect + handshake, retrying every 1s until the budget runs out.
    //    "There is a backup copy on the line" — a retry will reach it.
    let mut ws: Option<Ws> = None;
    while Instant::now() < deadline {
        match connect_and_handshake(me, url, server_x_pub, server_ed_vk, k_s2c).await {
            Ok(sock) => {
                ws = Some(sock);
                break;
            }
            Err(e) => {
                eprintln!("ws_info: connect/handshake failed: {e}; retry in 1s");
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining <= Duration::from_secs(1) {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    let mut ws = match ws {
        Some(w) => w,
        None => return Outcome::ConnectFail,
    };

    eprintln!("ws_info: session established. introducing + sending…");

    let mut seq: u16 = 1;

    // 2. INTRODUCE (so the recipient has our keys + nick).
    let _ = ws
        .send(Message::Binary(build_introduce(me, peer, nick, k_c2s, server_x_pub, seq)))
        .await;
    seq = seq.wrapping_add(1);

    // Subscribe to presence so the relay tells us if the peer is online (also
    // makes delivery semantics closer to wschat's). Not strictly required.
    let _ = ws
        .send(Message::Binary(build_server_bound(
            me,
            server_x_pub,
            k_c2s,
            &pack_inner(seq, CMD_SUBSCRIBE, &peer.x_pub),
        )))
        .await;
    // (seq no longer needed: TEXT keys off the 16-byte uuid, not msg_id.)

    // 3. TEXT with a fresh 16-byte msg-id (exactly as wschat builds it).
    let mut uuid = [0u8; 16];
    OsRng.fill_bytes(&mut uuid);
    let _ = ws
        .send(Message::Binary(build_text_frame(me, peer, k_c2s, &uuid, text)))
        .await;
    eprintln!("ws_info: sent msg-id {}", hex::encode(uuid));

    // 4. Wait for acks matching our uuid until the deadline.
    let mut delivered = false;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);

        let msg = tokio::select! {
            m = ws.next() => m,
            _ = tokio::time::sleep(remaining) => break,
        };

        match msg {
            Some(Ok(Message::Binary(b))) => {
                match classify_ack(&b, me, peer, k_s2c, server_x_pub, server_ed_vk, &uuid) {
                    AckKind::Read => return Outcome::Read,
                    AckKind::Delivery => {
                        delivered = true;
                        eprintln!("ws_info: delivery-ack received");
                    }
                    AckKind::None => {}
                }
            }
            Some(Ok(Message::Ping(p))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Some(Ok(Message::Close(_))) | None => {
                eprintln!("ws_info: connection closed by relay");
                break;
            }
            Some(Err(e)) => {
                eprintln!("ws_info: ws error: {e}");
                break;
            }
            _ => {}
        }
    }

    if delivered {
        Outcome::DeliveredNotRead
    } else {
        Outcome::Offline
    }
}

/// Open the WS, send the handshake request, await CMD_HANDSHAKE_OK.
async fn connect_and_handshake(
    me: &Identity,
    url: &str,
    server_x_pub: &[u8; 32],
    server_ed_vk: &VerifyingKey,
    k_s2c: &[u8; 32],
) -> anyhow::Result<Ws> {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
    ws.send(Message::Binary(build_handshake_request(me, server_x_pub))).await?;
    // Bounded wait for the OK frame so a silent relay doesn't hang us.
    let resp = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .map_err(|_| anyhow::anyhow!("handshake timeout"))?;
    let ok = matches!(resp,
        Some(Ok(Message::Binary(b)))
            if decode_server_frame(&b, k_s2c, &me.x_priv, server_x_pub, server_ed_vk)
                .map(|inner| inner.len() >= 3 && inner[2] == CMD_HANDSHAKE_OK)
                .unwrap_or(false));
    if !ok {
        anyhow::bail!("handshake not OK");
    }
    Ok(ws)
}

enum AckKind {
    Read,
    Delivery,
    None,
}

/// Decrypt an incoming frame and decide whether it's a DELIVERY/READ ack for
/// our uuid. Only peer frames from our one known peer are relevant.
fn classify_ack(
    frame: &[u8],
    me: &Identity,
    peer: &Peer,
    k_s2c: &[u8; 32],
    _server_x_pub: &[u8; 32],
    _server_ed_vk: &VerifyingKey,
    uuid: &[u8; 16],
) -> AckKind {
    if frame.len() < 8 + 24 + 16 + 64 {
        return AckKind::None;
    }
    let nonce_24: [u8; 24] = match frame[8..32].try_into() {
        Ok(n) => n,
        Err(_) => return AckKind::None,
    };
    let mut header: [u8; 8] = match frame[..8].try_into() {
        Ok(h) => h,
        Err(_) => return AckKind::None,
    };
    xor_header(k_s2c, &nonce_24, &mut header);
    if header == [0u8; 8] {
        // Server frame (presence, error, etc.) — not an ack. Ignore.
        return AckKind::None;
    }

    let Some(inner) = verify_and_decrypt(&frame[8..], &me.x_priv, &peer.x_pub, &peer.ed_pub) else {
        return AckKind::None;
    };
    if inner.len() < 3 {
        return AckKind::None;
    }
    let cmd = inner[2];
    let body = &inner[3..];
    if body.len() < 16 || &body[..16] != uuid {
        return AckKind::None;
    }
    match cmd {
        CMD_READ_ACK => AckKind::Read,
        CMD_DELIVERY_ACK => AckKind::Delivery,
        _ => AckKind::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        // FIPS 180-4 test vectors.
        assert_eq!(
            hex::encode(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn identity_is_stable() {
        let x1 = seed_from_label("ws_info-x|info.lleo");
        let x2 = seed_from_label("ws_info-x|info.lleo");
        assert_eq!(x1, x2);
        let id1 = Identity::from_seeds(x1, seed_from_label("ws_info-ed|info.lleo")).id;
        let id2 = Identity::from_seeds(x2, seed_from_label("ws_info-ed|info.lleo")).id;
        assert_eq!(id1, id2);
        // The published, well-known id for nick "info.lleo" must never drift —
        // tagging the introduced nick with "␟info" must not touch the seed.
        assert_eq!(hex::encode(id1), "939738385a0ec63a");
    }

    #[test]
    fn intro_nick_carries_type_tag_without_touching_id() {
        let bare = "info.lleo";
        // Seeds derive from the BARE nick (as in main()).
        let x = seed_from_label(&format!("ws_info-x|{bare}"));
        let ed = seed_from_label(&format!("ws_info-ed|{bare}"));
        let id = Identity::from_seeds(x, ed).id;
        assert_eq!(hex::encode(id), "939738385a0ec63a");
        // The advertised nick is the tagged form parsed by the telefon app's
        // splitNickType() into name="info.lleo", type="info".
        let intro_nick = format!("{bare}\u{241f}info");
        assert_eq!(intro_nick, "info.lleo\u{241f}info");
    }

    #[test]
    fn qr_roundtrip() {
        let me = Identity::from_seeds(
            seed_from_label("ws_info-x|info.lleo"),
            seed_from_label("ws_info-ed|info.lleo"),
        );
        let qr = make_qr(&me, "info.lleo");
        let peer = parse_peer(&qr).expect("decode own qr");
        assert_eq!(peer.x_pub, me.x_pub);
        assert_eq!(peer.id, me.id);
        assert_eq!(peer.nick, "info.lleo");
    }
}
