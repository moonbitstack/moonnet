// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A QUIC connection driven by one task: the client half of what `moonquic` states and this
/// package puts on a datagram socket. Reading is a poll, because a connection that also
/// carries control and QPACK streams cannot hand every arrival to one caller.
pub struct Quic {
  socket : Socket
  to : @socket.Addr
  client : @conn.Client
  mut bi : UInt64
  mut uni : UInt64
  mut dead : Bool
  // Streams the peer has sent something on.
  seen : Map[UInt64, Bool]
  // Octets handed to `write` on each stream.
  sent : Map[UInt64, UInt64]
  // How the peer ended each stream abruptly.
  errors : Map[UInt64, QuicRefused]
  // Streams this side has abandoned as a sender, with the code it sent.
  abandoned : Map[UInt64, UInt64]
}

///|
/// The clock a QUIC connection counts in: microseconds since the epoch (RFC 9002 §6).
pub fn now() -> Int64 {
  (@env.now() * 1000).reinterpret_as_int64()
}

///|
/// The clock a certificate is judged at: seconds since the epoch.
fn wall() -> Int64 {
  (@env.now() / 1000).reinterpret_as_int64()
}

///|
fn entropy(n : Int32) -> Bytes {
  guard @env.rand(n) is Some(bytes) else { abort("no system entropy") }
  bytes
}

///|
/// What a QUIC connection will not do.
#derive(Eq, Debug)
pub(all) suberror QuicRefused {
  /// The handshake did not complete in the time this waited.
  Timeout
  /// The socket or the connection under it failed.
  Broken(String)
  /// The connection is over.
  Closed
  /// The stream was abandoned with this application code (RFC 9000 §19.4).
  Reset(UInt64)
  /// The peer sent STOP_SENDING with this code (RFC 9000 §19.5).
  Stopped(UInt64)
}

///|
pub extend QuicRefused with Eq::{equal, not_equal}

///|
pub extend QuicRefused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for QuicRefused with fn error_class(self) {
  match self {
    Timeout | Broken(_) | Closed => @moonward.ErrorClass::Broken
    Reset(_) | Stopped(_) => @moonward.ErrorClass::Refused
  }
}

///|
/// Send what the connection has queued and take one datagram in. False when nothing arrived
/// within `timeout`.
pub async fn Quic::step(
  self : Quic,
  timeout~ : Int32 = 20,
) -> Bool raise QuicRefused {
  if self.dead {
    return false
  }
  for datagram in self.client.poll_out(now()) {
    self.socket.send(self.to, datagram) catch {
      e => raise QuicRefused::Broken("\{e}")
    }
  }
  let arrived = self.socket.recv(timeout~) catch {
    e => raise QuicRefused::Broken("\{e}")
  }
  guard arrived is Some((bytes, _)) else { return false }
  self.client.recv(bytes, now()) catch {
    e => {
      self.dead = true
      raise QuicRefused::Broken("\{e}")
    }
  }
  for event in self.client.take_events() {
    match event {
      @conn.Event::Readable(id) => self.seen[id] = true
      @conn.Event::Reset(id, code) => self.errors[id] = QuicRefused::Reset(code)
      @conn.Event::Stopped(id, code) => {
        self.errors[id] = QuicRefused::Stopped(code)
        ignore(self.abandon(id, code))
      }
      @conn.Event::Closed(_) => self.dead = true
      _ => ()
    }
  }
  true
}

///|
/// Put `bytes` on `stream`, and end it when `fin`.
pub fn Quic::write(
  self : Quic,
  stream : UInt64,
  bytes : Bytes,
  fin~ : Bool = false,
) -> Unit raise QuicRefused {
  if self.dead {
    raise QuicRefused::Closed
  }
  if self.errors.get(stream) is Some(QuicRefused::Stopped(code)) {
    raise QuicRefused::Stopped(code)
  }
  if self.abandoned.get(stream) is Some(code) {
    raise QuicRefused::Reset(code)
  }
  self.client.write(stream, bytes, fin~)
  if bytes.length() > 0 {
    let at = self.sent.get(stream).unwrap_or(0UL)
    self.sent[stream] = at + bytes.length().to_uint64()
  }
}

///|
/// The octets that arrived on `stream` since the last call; empty when none have.
pub fn Quic::take(self : Quic, stream : UInt64) -> Bytes raise QuicRefused {
  let data = self.client.read(stream)
  if data.length() > 0 {
    self.seen[stream] = true
    return data
  }
  if self.errors.get(stream) is Some(QuicRefused::Reset(code)) {
    raise QuicRefused::Reset(code)
  }
  data
}

///|
/// How the peer ended `stream` abruptly, if it did.
pub fn Quic::refused(self : Quic, stream : UInt64) -> QuicRefused? {
  self.errors.get(stream)
}

///|
/// Whether the peer has ended `stream`, with every octet of it read.
pub fn Quic::ended(self : Quic, stream : UInt64) -> Bool {
  if self.errors.get(stream) is Some(QuicRefused::Reset(_)) {
    return true
  }
  self.seen.get(stream).unwrap_or(false) && self.client.finished(stream)
}

///|
/// Abandon `stream` as a sender by sending RESET_STREAM carrying `code` (RFC 9000 §19.4).
pub fn Quic::reset(
  self : Quic,
  stream : UInt64,
  code~ : UInt64 = 0UL,
) -> Unit raise QuicRefused {
  if self.dead {
    raise QuicRefused::Closed
  }
  if self.abandoned.contains(stream) {
    return
  }
  if !self.abandon(stream, code) {
    raise QuicRefused::Closed
  }
  self.abandoned[stream] = code
}

///|
/// Ask the peer to stop sending on `stream` with STOP_SENDING carrying `code` (RFC 9000 §19.5).
pub fn Quic::stop(
  self : Quic,
  stream : UInt64,
  code~ : UInt64 = 0UL,
) -> Unit raise QuicRefused {
  if self.dead {
    raise QuicRefused::Closed
  }
  let frame : @frame.Frame = @frame.Frame::StopSending(
    id=stream,
    error_code=code,
  )
  if !self.client.send_on(0UL, [frame], now()) {
    raise QuicRefused::Closed
  }
}

///|
fn Quic::abandon(self : Quic, stream : UInt64, code : UInt64) -> Bool {
  if self.client.buffered(stream) > 0UL {
    self.client.sender.abandon(stream, code)
    return true
  }
  let end = self.sent.get(stream).unwrap_or(0UL)
  let frame : @frame.Frame = @frame.Frame::ResetStream(
    id=stream,
    error_code=code,
    final_size=end,
  )
  self.client.send_on(0UL, [frame], now())
}

///|
/// The next bidirectional stream this side opens: 0, 4, 8, ...
pub fn Quic::open_bi(self : Quic) -> UInt64 {
  let id = self.bi
  self.bi += 4UL
  id
}

///|
/// The next unidirectional stream, from 2 upwards.
pub fn Quic::open_uni(self : Quic) -> UInt64 {
  let id = self.uni
  self.uni += 4UL
  id
}

///|
/// The ALPN the handshake settled on.
pub fn Quic::alpn(self : Quic) -> String? {
  self.client.alpn()
}

///|
/// Close the socket the connection runs on.
pub fn Quic::close(self : Quic) -> Unit {
  self.dead = true
  self.socket.close()
}

///|
pub impl @sync.Closable for Quic with fn close_sync(self) {
  self.close()
}

///|
pub impl @sync.AsyncClosable for Quic with fn close_async(self) {
  self.dead = true
  self.socket.close_async()
}

///|
/// Server-side QUIC listener driving `@moonquic/conn.Endpoint` over a bound UDP `Socket`.
pub struct QuicListener {
  socket : Socket
  endpoint : @conn.Endpoint[@socket.Addr]
  mut closed : Bool
}

///|
/// Bind a UDP socket on `host:port` and create a server-side `QuicListener`.
pub async fn QuicListener::listen(
  tls : @tls.Server,
  host~ : String = "127.0.0.1",
  port~ : Int32 = 12000,
  cfg~ : @conn.Config = @conn.Config::default(),
  rand? : (Int32) -> Bytes,
) -> QuicListener {
  let socket = bind(host~, port~)
  let endpoint = @conn.Endpoint::server(cfg, tls, rand=rand.unwrap_or(entropy))
  { socket, endpoint, closed: false, }
}

///|
/// The local UDP address listened on (port 0 resolves to the OS-assigned port).
pub fn QuicListener::addr(self : QuicListener) -> @socket.Addr {
  self.socket.addr()
}

///|
/// Number of active QUIC sessions tracked by the underlying endpoint.
pub fn QuicListener::session_count(self : QuicListener) -> Int32 {
  self.endpoint.count()
}

///|
/// Perform one receive/tick/flush turn of the server endpoint. Returns `true` if a datagram
/// was received within `timeout` milliseconds.
pub async fn QuicListener::step(
  self : QuicListener,
  timeout~ : Int32 = 20,
) -> Bool raise QuicRefused {
  if self.closed {
    return false
  }
  let mut progress = false
  let arrived = self.socket.recv(timeout~) catch {
    e => raise QuicRefused::Broken("\{e}")
  }
  if arrived is Some((bytes, from)) {
    progress = true
    self.endpoint.recv(bytes, from, now(), wall=wall()) catch {
      e => raise QuicRefused::Broken("\{e}")
    }
  }
  self.endpoint.tick(now())
  while true {
    let out = self.endpoint.poll_out(now()) catch {
      e => raise QuicRefused::Broken("\{e}")
    }
    match out {
      Some((datagram, to)) => {
        self.socket.send(to, datagram) catch {
          e => raise QuicRefused::Broken("\{e}")
        }
        progress = true
      }
      None => break
    }
  }
  progress
}

///|
/// Sessions that currently have events or readable stream data ready to service.
pub fn QuicListener::take_busy(
  self : QuicListener,
) -> Array[@conn.Session[@socket.Addr]] {
  self.endpoint.take_busy()
}

///|
/// Close the listener socket.
pub fn QuicListener::close(self : QuicListener) -> Unit {
  self.closed = true
  self.socket.close()
}

///|
pub impl @sync.Closable for QuicListener with fn close_sync(self) {
  self.close()
}

///|
pub impl @sync.AsyncClosable for QuicListener with fn close_async(self) {
  self.closed = true
  self.socket.close_async()
}
