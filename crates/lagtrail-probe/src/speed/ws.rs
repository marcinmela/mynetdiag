//! The client side of WebSocket (RFC 6455), as much as ndt7 needs: the opening handshake with a
//! subprotocol, masked frames out, and a push parser for frames in that counts binary payload as
//! it arrives instead of buffering messages of up to 16 MiB.
//!
//! Written here rather than taken from `tungstenite`: ndt7 needs a small part of the protocol,
//! and this keeps one TLS stack and adds no crate (SHA-1 and randomness come from `ring`,
//! already the TLS provider; ADR 027).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::conn::{BoxIo, fail};
use super::{HttpError, HttpErrorKind, HttpPhase, USER_AGENT, random_bytes};
use crate::http_timing::Target;

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Longest response head accepted for the handshake.
const MAX_HEAD: usize = 16 * 1024;
/// Longest text or control message kept (ndt7 measurements are a few hundred bytes).
const MAX_TEXT: usize = 64 * 1024;

pub(crate) const OP_CONT: u8 = 0x0;
pub(crate) const OP_TEXT: u8 = 0x1;
pub(crate) const OP_BINARY: u8 = 0x2;
pub(crate) const OP_CLOSE: u8 = 0x8;
pub(crate) const OP_PING: u8 = 0x9;
pub(crate) const OP_PONG: u8 = 0xA;

/// `Sec-WebSocket-Accept` for `key`.
pub(crate) fn accept_key(key: &str) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{GUID}").as_bytes(),
    );
    BASE64.encode(digest.as_ref())
}

/// Sends the upgrade request and checks the answer. Returns bytes read past the head (the
/// start of the first frame).
pub(crate) async fn handshake(
    io: &mut BoxIo,
    target: &Target,
    protocol: &str,
) -> Result<Vec<u8>, HttpError> {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce);
    let key = BASE64.encode(nonce);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: {protocol}\r\nUser-Agent: {USER_AGENT}\r\n\r\n",
        path = target.path,
        host = target.authority,
    );
    let io_err = |phase, e: std::io::Error| {
        fail(phase, crate::http_timing::io_kind(&e), Some(e.to_string()))
    };
    io.write_all(request.as_bytes())
        .await
        .map_err(|e| io_err(HttpPhase::Request, e))?;
    io.flush()
        .await
        .map_err(|e| io_err(HttpPhase::Request, e))?;
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let end = loop {
        let n = io
            .read(&mut chunk)
            .await
            .map_err(|e| io_err(HttpPhase::Response, e))?;
        if n == 0 {
            return Err(fail(
                HttpPhase::Response,
                HttpErrorKind::ConnectionReset,
                None,
            ));
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > MAX_HEAD {
            return Err(fail(
                HttpPhase::Response,
                HttpErrorKind::Protocol,
                Some("head too long".into()),
            ));
        }
    };
    let rest = head.split_off(end);
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let code: Option<u16> = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok());
    if code != Some(101) {
        // Not upgraded: a refused token, no capacity, or not a WebSocket endpoint.
        return Err(fail(
            HttpPhase::Response,
            HttpErrorKind::Protocol,
            Some(format!(
                "status {}",
                code.map_or("?".into(), |c| c.to_string())
            )),
        ));
    }
    let header = |name: &str| {
        text.split("\r\n").skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    };
    if header("sec-websocket-accept").as_deref() != Some(accept_key(&key).as_str()) {
        return Err(fail(
            HttpPhase::Response,
            HttpErrorKind::Protocol,
            Some("bad accept key".into()),
        ));
    }
    if header("sec-websocket-protocol").as_deref() != Some(protocol) {
        return Err(fail(
            HttpPhase::Response,
            HttpErrorKind::Protocol,
            Some("subprotocol not echoed".into()),
        ));
    }
    Ok(rest)
}

/// Appends one masked client frame (FIN set) to `out`.
pub(crate) fn frame(opcode: u8, payload: &[u8], out: &mut Vec<u8>) {
    let len = payload.len();
    out.push(0x80 | opcode);
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len <= usize::from(u16::MAX) {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    random_bytes(&mut mask);
    out.extend_from_slice(&mask);
    let start = out.len();
    out.extend_from_slice(payload);
    apply_mask(&mut out[start..], mask, 0);
}

/// XORs `data` with `mask`, starting at payload offset `offset`.
pub(crate) fn apply_mask(data: &mut [u8], mask: [u8; 4], offset: usize) {
    let mut word = [0u8; 8];
    for (i, b) in word.iter_mut().enumerate() {
        *b = mask[(offset + i) % 4];
    }
    let word = u64::from_ne_bytes(word);
    let done = data.len() / 8 * 8;
    let (chunks, rest) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ word).to_ne_bytes();
    }
    for (i, b) in rest.iter_mut().enumerate() {
        *b ^= mask[(offset + done + i) % 4];
    }
}

/// What a frame (or the part of it read so far) carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    /// Payload bytes of a binary message.
    Binary(usize),
    /// A complete text message.
    Text(String),
    Ping(Vec<u8>),
    Close,
}

#[derive(Debug, Clone, Copy)]
struct Payload {
    opcode: u8,
    fin: bool,
    remaining: u64,
    mask: Option<[u8; 4]>,
    offset: usize,
}

/// A push parser for frames from the server.
#[derive(Debug, Default)]
pub(crate) struct Reader {
    head: Vec<u8>,
    payload: Option<Payload>,
    /// The opcode of a fragmented message in progress.
    message: Option<u8>,
    text: Vec<u8>,
    control: Vec<u8>,
}

impl Reader {
    /// Parses `data`, appending events to `out`. Fails on a protocol error.
    pub(crate) fn feed(&mut self, mut data: &[u8], out: &mut Vec<Event>) -> Result<(), String> {
        while !data.is_empty() {
            if let Some(mut p) = self.payload {
                let take = usize::try_from(p.remaining)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let (part, rest) = data.split_at(take);
                data = rest;
                p.remaining -= take as u64;
                self.payload_part(&p, part, out)?;
                p.offset += take;
                if p.remaining == 0 {
                    self.payload = None;
                    self.frame_done(&p, out)?;
                } else {
                    self.payload = Some(p);
                }
                continue;
            }
            // Header: 2 bytes, then extended length and mask key.
            let need = |head: &[u8]| -> usize {
                if head.len() < 2 {
                    return 2;
                }
                let ext = match head[1] & 0x7f {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                };
                2 + ext + if head[1] & 0x80 != 0 { 4 } else { 0 }
            };
            while self.head.len() < need(&self.head) && !data.is_empty() {
                self.head.push(data[0]);
                data = &data[1..];
            }
            if self.head.len() < need(&self.head) {
                break;
            }
            let h = std::mem::take(&mut self.head);
            let fin = h[0] & 0x80 != 0;
            let opcode = h[0] & 0x0f;
            if h[0] & 0x70 != 0 {
                return Err("reserved bits set".into());
            }
            let (len, at) = match h[1] & 0x7f {
                126 => (u64::from(u16::from_be_bytes([h[2], h[3]])), 4),
                127 => (
                    u64::from_be_bytes(h[2..10].try_into().expect("8 bytes")),
                    10,
                ),
                n => (u64::from(n), 2),
            };
            let mask = (h[1] & 0x80 != 0).then(|| [h[at], h[at + 1], h[at + 2], h[at + 3]]);
            let p = Payload {
                opcode,
                fin,
                remaining: len,
                mask,
                offset: 0,
            };
            if opcode >= 0x8 && (!fin || len > 125) {
                return Err("bad control frame".into());
            }
            if opcode == OP_CONT && self.message.is_none() {
                return Err("continuation without a message".into());
            }
            if matches!(opcode, OP_TEXT | OP_BINARY) && self.message.is_some() {
                return Err("new message inside a fragmented one".into());
            }
            if !matches!(
                opcode,
                OP_CONT | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
            ) {
                return Err(format!("unknown opcode {opcode}"));
            }
            if matches!(opcode, OP_TEXT | OP_BINARY) {
                self.message = Some(opcode);
            }
            if len == 0 {
                self.frame_done(&p, out)?;
            } else {
                self.payload = Some(p);
            }
        }
        Ok(())
    }

    fn payload_part(
        &mut self,
        p: &Payload,
        part: &[u8],
        out: &mut Vec<Event>,
    ) -> Result<(), String> {
        let kind = if p.opcode == OP_CONT {
            self.message.unwrap_or(OP_BINARY)
        } else {
            p.opcode
        };
        match kind {
            OP_BINARY => out.push(Event::Binary(part.len())),
            OP_TEXT => {
                if self.text.len() + part.len() > MAX_TEXT {
                    return Err("text message too long".into());
                }
                let start = self.text.len();
                self.text.extend_from_slice(part);
                if let Some(mask) = p.mask {
                    apply_mask(&mut self.text[start..], mask, p.offset);
                }
            }
            _ => {
                let start = self.control.len();
                self.control.extend_from_slice(part);
                if let Some(mask) = p.mask {
                    apply_mask(&mut self.control[start..], mask, p.offset);
                }
            }
        }
        Ok(())
    }

    fn frame_done(&mut self, p: &Payload, out: &mut Vec<Event>) -> Result<(), String> {
        match p.opcode {
            OP_PING => out.push(Event::Ping(std::mem::take(&mut self.control))),
            OP_PONG => self.control.clear(),
            OP_CLOSE => {
                self.control.clear();
                out.push(Event::Close);
            }
            _ => {
                if p.fin && self.message.take() == Some(OP_TEXT) {
                    let text = String::from_utf8(std::mem::take(&mut self.text))
                        .map_err(|_| "text is not UTF-8".to_owned())?;
                    out.push(Event::Text(text));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_key_matches_rfc_6455() {
        // RFC 6455 §1.3's example.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn masked_frames_unmask_to_the_payload() {
        let payload: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let mut out = Vec::new();
        frame(OP_BINARY, &payload, &mut out);
        assert_eq!(out[0], 0x82);
        assert_eq!(out[1], 0x80 | 126);
        assert_eq!(u16::from_be_bytes([out[2], out[3]]), 300);
        let mask = [out[4], out[5], out[6], out[7]];
        let mut body = out[8..].to_vec();
        apply_mask(&mut body, mask, 0);
        assert_eq!(body, payload);
        // The parser reads masked frames too, split anywhere.
        let mut reader = Reader::default();
        let mut events = Vec::new();
        for piece in out.chunks(7) {
            reader.feed(piece, &mut events).unwrap();
        }
        let total: usize = events
            .iter()
            .map(|e| match e {
                Event::Binary(n) => *n,
                _ => 0,
            })
            .sum();
        assert_eq!(total, 300);
    }

    fn server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn fragmented_text_pings_and_close_are_reported() {
        let mut stream = Vec::new();
        stream.extend(server_frame(false, OP_TEXT, b"{\"a\":"));
        stream.extend(server_frame(true, OP_PING, b"hi"));
        stream.extend(server_frame(true, OP_CONT, b"1}"));
        stream.extend(server_frame(true, OP_BINARY, &[0u8; 70_000]));
        stream.extend(server_frame(true, OP_CLOSE, &[3, 232]));
        let mut reader = Reader::default();
        let mut events = Vec::new();
        reader.feed(&stream, &mut events).unwrap();
        assert_eq!(events[0], Event::Ping(b"hi".to_vec()));
        assert_eq!(events[1], Event::Text("{\"a\":1}".into()));
        assert_eq!(events[2], Event::Binary(70_000));
        assert_eq!(events[3], Event::Close);
    }

    #[test]
    fn protocol_errors_are_refused() {
        let mut reader = Reader::default();
        let mut events = Vec::new();
        assert!(reader.feed(&[0x80, 0x00], &mut events).is_err()); // continuation, no message
        let mut reader = Reader::default();
        assert!(reader.feed(&[0x89, 126, 0, 200], &mut events).is_err()); // long control frame
        let mut reader = Reader::default();
        assert!(reader.feed(&[0x83, 0], &mut events).is_err()); // unknown opcode
    }
}
