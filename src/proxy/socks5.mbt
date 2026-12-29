// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Optional username/password credentials for RFC 1929 SOCKS5 auth.
pub(all) struct SocksAuth {
  user : String
  pass : String
}

///|
/// Create RFC 1929 credentials.
pub fn SocksAuth::new(user : String, pass : String) -> SocksAuth {
  { user, pass, }
}

///|
/// RFC 1928 / RFC 1929 SOCKS5 proxy dialer. Always transmits target hostnames using
/// `ATYP=0x03` (domain name) so DNS resolution happens remotely without local leakage.
pub struct Socks5Dialer {
  proxy_host : String
  proxy_port : Int32
  auth : SocksAuth?
  upstream : &Dialer
}

///|
/// Create a `Socks5Dialer` connecting through `proxy_host:proxy_port`.
pub fn Socks5Dialer::new(
  proxy_host : String,
  proxy_port : Int32,
  auth? : SocksAuth,
  upstream~ : &Dialer = DirectDialer::new(),
) -> Socks5Dialer {
  { proxy_host, proxy_port, auth, upstream, }
}

///|
async fn read_exact(conn : @tcp.Conn, n : Int32) -> Bytes raise Refused {
  let out : Array[Byte] = Array(capacity=n)
  while out.length() < n {
    let part = conn.read_some(max_len=n - out.length()) catch {
      e => raise Refused::Transport("\{e}")
    }
    match part {
      Some(bytes) => {
        if bytes.length() == 0 {
          raise Refused::Protocol("unexpected EOF from SOCKS5 proxy")
        }
        for b in bytes {
          out.push(b)
        }
      }
      None => raise Refused::Protocol("unexpected EOF from SOCKS5 proxy")
    }
  }
  Bytes::from_array(out[:])
}

///|
/// Build an RFC 1928 `CONNECT` (or `UDP ASSOCIATE` with `cmd=0x03`) request packet.
pub fn socks5_request(
  cmd : Byte,
  host : String,
  port : Int32,
) -> Bytes raise Refused {
  let host_bytes = @utf8.encode(host[:])
  if host_bytes.length() > 255 {
    raise Refused::Protocol("SOCKS5 hostname exceeds 255 bytes")
  }
  let buf : Array[Byte] = [
    b'\x05',
    cmd,
    b'\x00',
    b'\x03',
    host_bytes.length().to_byte(),
  ]
  for b in host_bytes {
    buf.push(b)
  }
  buf.push(((port >> 8) & 0xFF).to_byte())
  buf.push((port & 0xFF).to_byte())
  Bytes::from_array(buf[:])
}

///|
pub impl Dialer for Socks5Dialer with fn dial(self, host, port~) {
  let conn = self.upstream.dial(self.proxy_host, port=self.proxy_port)
  errdefer conn.close()
  let greeting = match self.auth {
    Some(_) => b"\x05\x02\x00\x02"
    None => b"\x05\x01\x00"
  }
  conn.write(greeting) catch {
    e => raise Refused::Transport("\{e}")
  }
  let chosen = read_exact(conn, 2)
  if chosen[0] != b'\x05' {
    raise Refused::Protocol("invalid SOCKS5 version byte")
  }
  if chosen[1] == b'\x02' {
    guard self.auth is Some(cred) else {
      raise Refused::AuthFailed("proxy requested username/password auth")
    }
    let u = @utf8.encode(cred.user[:])
    let p = @utf8.encode(cred.pass[:])
    if u.length() > 255 || p.length() > 255 {
      raise Refused::AuthFailed("credentials exceed 255 bytes")
    }
    let auth_pkt : Array[Byte] = [b'\x01', u.length().to_byte()]
    for b in u {
      auth_pkt.push(b)
    }
    auth_pkt.push(p.length().to_byte())
    for b in p {
      auth_pkt.push(b)
    }
    conn.write(Bytes::from_array(auth_pkt[:])) catch {
      e => raise Refused::Transport("\{e}")
    }
    let auth_reply = read_exact(conn, 2)
    if auth_reply[1] != b'\x00' {
      raise Refused::AuthFailed("SOCKS5 authentication rejected")
    }
  } else if chosen[1] != b'\x00' {
    raise Refused::AuthFailed("unsupported SOCKS5 auth method")
  }
  let req = socks5_request(b'\x01', host, port)
  conn.write(req) catch {
    e => raise Refused::Transport("\{e}")
  }
  let head = read_exact(conn, 4)
  if head[0] != b'\x05' {
    raise Refused::Protocol("invalid SOCKS5 reply version")
  }
  if head[1] != b'\x00' {
    raise Refused::Rejected(
      code=head[1].to_int(),
      reason="SOCKS5 CONNECT rejected",
    )
  }
  let skip = match head[3] {
    b'\x01' => 4 + 2
    b'\x04' => 16 + 2
    b'\x03' => {
      let len_b = read_exact(conn, 1)
      len_b[0].to_int() + 2
    }
    _ => raise Refused::Protocol("unknown SOCKS5 ATYP")
  }
  let _ = read_exact(conn, skip)
  conn
}
