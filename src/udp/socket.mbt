// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A datagram socket. One task may receive while others send; two tasks receiving at once
/// would each take half the datagrams, so a connection that needs one reader keeps one.
pub struct Socket {
  sock : @socket.UdpServer
  mut read_cancelled : Bool
  mut reading : Bool
  mut closed : Bool
  read_exit : @cond_var.Cond
}

///|
/// Bind `host:port`. Port 0 asks the system for a free one, which `addr` reports.
pub async fn bind(
  host~ : String = "127.0.0.1",
  port~ : Int32 = 12000,
) -> Socket {
  {
    sock: @socket.UdpServer::UdpServer(@socket.Addr::parse(join(host, port))),
    read_cancelled: false,
    reading: false,
    closed: false,
    read_exit: @cond_var.Cond(),
  }
}

///|
/// The address bound; with port 0 asked for, the port the system chose.
pub fn Socket::addr(self : Socket) -> @socket.Addr {
  self.sock.addr
}

///|
/// Send one datagram.
pub async fn Socket::send(
  self : Socket,
  to : @socket.Addr,
  bytes : Bytes,
) -> Unit {
  self.sock.sendto(bytes, to)
}

///|
/// The next datagram, or `None` when `timeout` milliseconds pass first. Without a timeout
/// it waits for one, which is what a server does and a client polling a handshake does not.
pub async fn Socket::recv(
  self : Socket,
  max~ : Int32 = 65535,
  timeout? : Int32,
) -> (Bytes, @socket.Addr)? {
  if self.closed || self.read_cancelled {
    return None
  }
  self.reading = true
  defer {
    self.reading = false
    self.read_exit.broadcast()
  }
  let buffer = FixedArray::make(max, b'\x00')
  let take = async fn() {
    let (n, from) = self.sock.recvfrom(buffer)
    (Bytes::makei(n, i => buffer[i]), from)
  }
  match timeout {
    Some(ms) => @async.with_timeout_opt(ms, take)
    None => Some(take())
  }
}

///|
/// Stop using the socket (cancelling pending reads first).
pub fn Socket::close(self : Socket) -> Unit {
  self.read_cancelled = true
  if !self.closed {
    self.closed = true
    self.sock.close()
  }
}

///|
/// Close the UDP socket asynchronously, waiting briefly for active reads to exit first
/// (Windows IOCP safe ordering).
pub async fn Socket::close_async(self : Socket) -> Unit {
  self.read_cancelled = true
  if self.reading {
    ignore(
      @async.with_timeout_opt(200, () => {
        while self.reading {
          self.read_exit.wait()
        }
      }),
    )
  }
  self.close()
}

///|
/// Whether the socket has been closed locally.
pub fn Socket::is_closed(self : Socket) -> Bool {
  self.closed
}

///|
pub impl @sync.Closable for Socket with fn close_sync(self) {
  self.close()
}

///|
pub impl @sync.AsyncClosable for Socket with fn close_async(self) {
  self.close_async()
}

///|
pub impl @stream.DatagramSocket for Socket with fn send_to(
  self,
  data,
  host,
  port,
) {
  if self.closed {
    raise @stream.Refused::Closed
  }
  let raw = data.to_owned()
  let addr = @socket.Addr::parse(join(host, port)) catch {
    e => raise @stream.Refused::Io("\{e}")
  }
  self.sock.sendto(raw, addr) catch {
    e => raise @stream.Refused::Io("\{e}")
  }
  raw.length()
}

///|
pub impl @stream.DatagramSocket for Socket with fn recv_from(self, max) {
  if self.closed || self.read_cancelled {
    raise @stream.Refused::Closed
  }
  let buf = FixedArray::make(if max <= 0 { 65535 } else { max }, b'\x00')
  let (n, from) = self.sock.recvfrom(buf) catch {
    e => raise @stream.Refused::Io("\{e}")
  }
  let text = from.to_string()
  let (host, port) = match text.rev_find(":") {
    Some(idx) => {
      let h = text[:idx].trim_start(chars="[").trim_end(chars="]").to_owned()
      let p = from.port()
      (h, p)
    }
    None => (text, from.port())
  }
  (Bytes::makei(n, i => buf[i]), host, port)
}

///|
pub impl @stream.DatagramSocket for Socket with fn close(self) {
  self.close_async()
}

///|
/// `host:port`, with an IPv6 literal in brackets (RFC 3986 §3.2.2).
fn join(host : String, port : Int32) -> String {
  if host.contains(":") && !host.has_prefix("[") {
    "[\{host}]:\{port}"
  } else {
    "\{host}:\{port}"
  }
}
