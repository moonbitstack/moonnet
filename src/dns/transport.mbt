// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn encode_tcp_frame(query : BytesView) -> Bytes {
  let len = query.length()
  let buf : Array[Byte] = Array(capacity=len + 2)
  buf.push(((len >> 8) & 0xFF).to_byte())
  buf.push((len & 0xFF).to_byte())
  for b in query {
    buf.push(b)
  }
  Bytes::from_array(buf[:])
}

///|
async fn read_dns_tcp(conn : @tcp.Conn) -> Bytes raise Refused {
  let head = @io.Reader::read_exactly(conn, 2) catch {
    e => raise Refused::Transport("dns tcp header: \{e}")
  }
  let size = (head[0].to_int() << 8) | head[1].to_int()
  if size <= 0 || size > 65535 {
    raise Refused::Transport("invalid dns tcp length: \{size}")
  }
  @io.Reader::read_exactly(conn, size) catch {
    e => raise Refused::Transport("dns tcp body: \{e}")
  }
}

///|
/// RFC 1035 §4.2.2 DNS-over-TCP transport (2-byte big-endian length prefix).
pub struct TcpTransport {
  server : String
  port : Int32
  timeout_ms : Int32
}

///|
/// Create a `TcpTransport` targeting `server:port` (default port 53).
pub fn TcpTransport::new(
  server : String,
  port~ : Int32 = 53,
  timeout_ms~ : Int32 = 5000,
) -> TcpTransport {
  { server, port, timeout_ms, }
}

///|
pub impl Transport for TcpTransport with fn exchange(self, query) {
  let reply = @async.with_timeout_opt(self.timeout_ms, () => {
    let conn = @tcp.dial(self.server, port=self.port) catch {
      e => raise Refused::Transport("\{e}")
    }
    defer conn.close()
    conn.write(encode_tcp_frame(query)) catch {
      e => raise Refused::Transport("\{e}")
    }
    read_dns_tcp(conn)
  }) catch {
    e => raise Refused::Transport("\{e}")
  }
  match reply {
    Some(bytes) => bytes
    None => raise Refused::Transport("dns tcp timeout")
  }
}

///|
/// DNS-over-UDP transport that automatically retries over `TcpTransport` when the response
/// sets the truncation flag (`TC=1`).
pub struct UdpTransport {
  server : String
  port : Int32
  timeout_ms : Int32
  tcp : TcpTransport
}

///|
/// Create a `UdpTransport` targeting `server:port` (default port 53).
pub fn UdpTransport::new(
  server : String,
  port~ : Int32 = 53,
  timeout_ms~ : Int32 = 3000,
) -> UdpTransport {
  {
    server,
    port,
    timeout_ms,
    tcp: TcpTransport::new(server, port~, timeout_ms~),
  }
}

///|
fn is_truncated(wire : BytesView) -> Bool {
  if wire.length() < 4 {
    return false
  }
  (wire[2].to_int() & 0x02) != 0
}

///|
pub impl Transport for UdpTransport with fn exchange(self, query) {
  let to = @socket.Addr::resolve(self.server, port=self.port) catch {
    e => raise Refused::Transport("resolve dns server: \{e}")
  }
  let sock = @udp.bind(host=if to.is_ipv6() { "::" } else { "0.0.0.0" }, port=0) catch {
    e => raise Refused::Transport("bind dns udp: \{e}")
  }
  defer sock.close()
  sock.send(to, query.to_owned()) catch {
    e => raise Refused::Transport("send dns udp: \{e}")
  }
  let arrived = sock.recv(max=4096, timeout=self.timeout_ms) catch {
    e => raise Refused::Transport("recv dns udp: \{e}")
  }
  guard arrived is Some((bytes, _)) else {
    raise Refused::Transport("dns udp timeout")
  }
  if is_truncated(bytes[:]) {
    return Transport::exchange(self.tcp, query)
  }
  bytes
}

///|
/// RFC 7858 DNS-over-TLS (DoT) transport on port 853.
pub struct DotTransport {
  server : String
  port : Int32
  tls : @tls.Client
  timeout_ms : Int32
}

///|
/// Create a `DotTransport` targeting `server:port` (default port 853).
pub fn DotTransport::new(
  server : String,
  tls : @tls.Client,
  port~ : Int32 = 853,
  timeout_ms~ : Int32 = 5000,
) -> DotTransport {
  { server, port, tls, timeout_ms, }
}

///|
pub impl Transport for DotTransport with fn exchange(self, query) {
  let reply = @async.with_timeout_opt(self.timeout_ms, () => {
    let conn = @tcp.dial(self.server, port=self.port, tls=self.tls) catch {
      e => raise Refused::Transport("\{e}")
    }
    defer conn.close()
    conn.write(encode_tcp_frame(query)) catch {
      e => raise Refused::Transport("\{e}")
    }
    read_dns_tcp(conn)
  }) catch {
    e => raise Refused::Transport("\{e}")
  }
  match reply {
    Some(bytes) => bytes
    None => raise Refused::Transport("dns dot timeout")
  }
}

///|
/// RFC 8484 DNS-over-HTTPS (DoH) transport using HTTP POST `application/dns-message`.
pub struct DohTransport {
  host : String
  path : String
  port : Int32
  tls : @tls.Client
  timeout_ms : Int32
}

///|
/// Create a `DohTransport` targeting `https://host:port/path` (default port 443, path `/dns-query`).
pub fn DohTransport::new(
  host : String,
  tls : @tls.Client,
  path~ : String = "/dns-query",
  port~ : Int32 = 443,
  timeout_ms~ : Int32 = 5000,
) -> DohTransport {
  { host, path, port, tls, timeout_ms, }
}

///|
pub impl Transport for DohTransport with fn exchange(self, query) {
  let reply = @async.with_timeout_opt(self.timeout_ms, () => {
    let conn = @tcp.dial(self.host, port=self.port, tls=self.tls) catch {
      e => raise Refused::Transport("\{e}")
    }
    defer conn.close()
    let head = "POST \{self.path} HTTP/1.1\r\nHost: \{self.host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: \{query.length()}\r\nConnection: close\r\n\r\n"
    conn.write(@utf8.encode(head[:]) + query.to_owned()) catch {
      e => raise Refused::Transport("\{e}")
    }
    guard (@io.Reader::read_until(conn, "\r\n\r\n") catch {
        e => raise Refused::Transport("\{e}")
      })
      is Some(resp_head) else {
      raise Refused::Transport("doh missing response head")
    }
    if !resp_head.contains(" 200") {
      raise Refused::Transport("doh non-200 status")
    }
    let body = @io.Reader::read_all(conn) catch {
      e => raise Refused::Transport("\{e}")
    }
    body.binary()
  }) catch {
    e => raise Refused::Transport("\{e}")
  }
  match reply {
    Some(bytes) => bytes
    None => raise Refused::Transport("dns doh timeout")
  }
}
