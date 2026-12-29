// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Client HTTP/2 connection preface (RFC 9113 §3.4).
pub let h2c_preface : Bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

///|
/// HAProxy PROXY protocol v2 binary signature (12 octets).
let proxy_v2_sig : Bytes = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"

///|
/// Protocol detected by `PortMux` on a single listening port.
#derive(Eq, Debug)
pub(all) enum MuxProto {
  /// TLS connection with the negotiated ALPN string (e.g. `"h2"`, `"http/1.1"`, `""`).
  Tls(String)
  /// TLS connection that negotiated DNS-over-TLS (`"dot"`).
  Dot
  /// Plaintext HTTP/2 prior-knowledge connection (`PRI * HTTP/2.0...`).
  H2c
  /// Plaintext HTTP/1.1 connection carrying a WebSocket Upgrade header.
  Ws
  /// Plaintext HTTP/1.1 connection.
  Http1
  /// Unrecognized opening bytes.
  Unknown
}

///|
pub extend MuxProto with Eq::{equal, not_equal}

///|
pub extend MuxProto with Debug::{to_repr}

///|
/// Real client/destination endpoints decoded from a HAProxy PROXY protocol header.
#derive(Eq, Debug)
pub(all) struct ProxyInfo {
  src : String
  dst : String
  src_port : Int32
  dst_port : Int32
}

///|
pub extend ProxyInfo with Eq::{equal, not_equal}

///|
pub extend ProxyInfo with Debug::{to_repr}

///|
fn parse_port(s : StringView) -> Int32? {
  let mut v = 0
  if s.length() == 0 {
    return None
  }
  for ch in s {
    if ch < '0' || ch > '9' {
      return None
    }
    v = v * 10 + (ch.to_int() - '0'.to_int())
    if v > 65535 {
      return None
    }
  }
  Some(v)
}

///|
/// Parse a HAProxy PROXY protocol v1 text header line (with or without trailing CRLF).
pub fn parse_proxy_v1(line : StringView) -> ProxyInfo? {
  let clean = line.trim_end(chars="\r\n").to_owned()
  let parts : Array[String] = []
  for seg in clean.split(" ") {
    parts.push(seg.to_owned())
  }
  if parts.length() != 6 || parts[0] != "PROXY" {
    return None
  }
  if parts[1] != "TCP4" && parts[1] != "TCP6" {
    return None
  }
  guard parse_port(parts[4][:]) is Some(src_port) else { return None }
  guard parse_port(parts[5][:]) is Some(dst_port) else { return None }
  Some({ src: parts[2], dst: parts[3], src_port, dst_port, })
}

///|
/// Parse a HAProxy PROXY protocol v2 binary header at the start of `buf`, returning the
/// decoded `ProxyInfo` and total header byte length consumed.
pub fn parse_proxy_v2(buf : BytesView) -> (ProxyInfo, Int32)? {
  if buf.length() < 16 {
    return None
  }
  if buf[:12] != proxy_v2_sig[:] {
    return None
  }
  let ver_cmd = buf[12].to_int()
  if (ver_cmd & 0xF0) != 0x20 {
    return None
  }
  let fam_proto = buf[13].to_int()
  let len = (buf[14].to_int() << 8) | buf[15].to_int()
  let total = 16 + len
  if buf.length() < total {
    return None
  }
  let fam = fam_proto & 0xF0
  if fam == 0x10 && len >= 12 {
    let src = "\{buf[16].to_int()}.\{buf[17].to_int()}.\{buf[18].to_int()}.\{buf[19].to_int()}"
    let dst = "\{buf[20].to_int()}.\{buf[21].to_int()}.\{buf[22].to_int()}.\{buf[23].to_int()}"
    let src_port = (buf[24].to_int() << 8) | buf[25].to_int()
    let dst_port = (buf[26].to_int() << 8) | buf[27].to_int()
    return Some(({ src, dst, src_port, dst_port, }, total))
  }
  if fam == 0x20 && len >= 36 {
    let src = @moonip.Addr::decode_at(buf, offset=16, v4=false).to_string() catch {
      _ => return None
    }
    let dst = @moonip.Addr::decode_at(buf, offset=32, v4=false).to_string() catch {
      _ => return None
    }
    let src_port = (buf[48].to_int() << 8) | buf[49].to_int()
    let dst_port = (buf[50].to_int() << 8) | buf[51].to_int()
    return Some(({ src, dst, src_port, dst_port, }, total))
  }
  None
}

///|
/// Single-port zero-consumption protocol multiplexer supporting optional HAProxy PROXY v1/v2
/// parsing, TLS ClientHello (`0x16`) + ALPN (`h2`/`http/1.1`/`dot`), and plaintext
/// `h2c`/`http/1.1`/`ws` dispatch.
pub struct PortMux {
  tls : @tls.Server?
  trust_proxy : Bool
  handshake_ms : Int32?
}

///|
/// Create a `PortMux`. When `tls` is provided, ClientHello connections are upgraded while
/// plaintext connections remain in the clear on the same port.
pub fn PortMux::new(
  tls? : @tls.Server,
  trust_proxy~ : Bool = false,
  handshake_ms~ : Int32? = Some(handshake),
) -> PortMux {
  { tls, trust_proxy, handshake_ms, }
}

///|
async fn Conn::peek_bytes(self : Conn, max : Int32) -> Bytes {
  if self.ahead.length() - self.at == 0 {
    ignore(self.fill())
  } else {
    while self.ahead.length() - self.at < max {
      match @async.with_timeout_opt(20, () => self.fill()) {
        Some(true) => ()
        _ => break
      }
    }
  }
  let have = self.ahead.length() - self.at
  let n = @cmp.minimum(have, max)
  self.ahead[self.at:self.at + n].to_owned()
}

///|
async fn Conn::read_proxy(self : Conn) -> ProxyInfo? {
  if self.starts_with(proxy_v2_sig[:]) {
    let head = self.peek_bytes(68)
    match parse_proxy_v2(head[:]) {
      Some((info, used)) => {
        self.at += used
        return Some(info)
      }
      None => return None
    }
  }
  if self.starts_with(b"PROXY "[:]) {
    let head = self.peek_bytes(128)
    let text = @utf8.decode_lossy(head[:])
    match text.find("\r\n") {
      Some(idx) => {
        let line = text[:idx]
        match parse_proxy_v1(line) {
          Some(info) => {
            self.at += idx + 2
            return Some(info)
          }
          None => return None
        }
      }
      None => return None
    }
  }
  None
}

///|
/// Inspect the opening bytes of `conn` without consuming application data and return the
/// (possibly TLS-upgraded) connection, detected `MuxProto`, and optional `ProxyInfo`.
pub async fn PortMux::classify(
  self : PortMux,
  conn : Conn,
) -> (Conn, MuxProto, ProxyInfo?) {
  let proxy_info = if self.trust_proxy { conn.read_proxy() } else { None }
  if conn.opens_tls() {
    match self.tls {
      Some(cfg) => {
        let secure_conn = match self.handshake_ms {
          Some(ms) => @async.with_timeout(ms, () => conn.secure(cfg))
          None => conn.secure(cfg)
        }
        let alpn = secure_conn.alpn().unwrap_or("")
        let proto = if alpn == "dot" {
          MuxProto::Dot
        } else {
          MuxProto::Tls(alpn)
        }
        return (secure_conn, proto, proxy_info)
      }
      None => return (conn, MuxProto::Tls(""), proxy_info)
    }
  }
  if conn.starts_with(h2c_preface[:]) {
    return (conn, MuxProto::H2c, proxy_info)
  }
  let look = conn.peek_bytes(256)
  let text = @utf8.decode_lossy(look[:]).to_lower()
  if text.contains("upgrade: websocket") {
    return (conn, MuxProto::Ws, proxy_info)
  }
  if text.has_prefix("get ") ||
    text.has_prefix("post ") ||
    text.has_prefix("put ") ||
    text.has_prefix("delete ") ||
    text.has_prefix("head ") ||
    text.has_prefix("options ") ||
    text.has_prefix("patch ") {
    return (conn, MuxProto::Http1, proxy_info)
  }
  (conn, MuxProto::Unknown, proxy_info)
}

///|
/// Accept connections on `listener`, classify each with zero lost bytes, and invoke `handler`.
pub async fn PortMux::serve(
  self : PortMux,
  listener : Listener,
  handler : async (Conn, MuxProto, ProxyInfo?, @socket.Addr) -> Unit,
  limit? : Int32,
) -> Unit {
  listener.server.run_forever(
    (sock, peer) => {
      let raw = Conn::plain(sock)
      let (conn, proto, proxy_info) = self.classify(raw)
      handler(conn, proto, proxy_info, peer)
      conn.shutdown() catch {
        _ => ()
      }
    },
    max_connections?=limit,
  )
}
