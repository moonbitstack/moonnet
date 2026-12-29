// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// One TCP connection, in the clear or under TLS 1.3. It reads and writes through `@io.Reader` and
/// `@io.Writer` either way, so a protocol driver serves both with the same code.
///
/// One task may read while another writes. Writes are serialised, so two tasks writing at once
/// put whole messages on the wire, one after the other, and TLS records stay in sequence.
struct Conn {
  sock : @socket.Tcp
  tls : @tls.Conn?
  buf : @io.ReaderBuffer
  lock : @async.Mutex
  mut ahead : Bytes
  mut at : Int32
  mut read_cancelled : Bool
  mut reading : Bool
  mut closed : Bool
  read_exit : @cond_var.Cond
}

///|
/// How much is read from the socket at once: a whole TLS record, 2^14 octets and the 256 of
/// expansion RFC 8446 §5.2 allows. The async default reads a kibibyte at a time.
let chunk : Int32 = 16384 + 256

///|
fn Conn::new(sock : @socket.Tcp, tls : @tls.Conn?) -> Conn {
  {
    sock,
    tls,
    buf: @io.ReaderBuffer::new(),
    lock: @async.Mutex(),
    ahead: b"",
    at: 0,
    read_cancelled: false,
    reading: false,
    closed: false,
    read_exit: @cond_var.Cond(),
  }
}

///|
/// A connection in the clear.
pub fn Conn::plain(sock : @socket.Tcp) -> Conn {
  Conn::new(sock, None)
}

///|
/// Whether the connection is still worth using, asked without waiting: a peer that has
/// closed is reported as gone, and a peer that said something while the connection sat idle
/// is reported as there, with what it said kept for the next read.
///
/// `wait` bounds the look, in milliseconds. A pool asks this before handing a connection on;
/// a connection that has never been read from yet is not one this can judge, so nothing here
/// is reported before the peer has spoken or gone.
pub async fn Conn::is_alive(self : Conn, wait~ : Int32 = 1) -> Bool {
  let looked = @async.with_timeout_opt(wait, () => self.fill())
  match looked {
    // Octets or the end of the stream: either way the socket answered.
    Some(filled) => filled
    None => true
  }
}

///|
/// Whether the peer's stream opens with a TLS handshake record (RFC 8446 §5.1, content type 22),
/// without consuming it. No HTTP/1.1 method or HTTP/2 preface starts with that octet.
pub async fn Conn::opens_tls(self : Conn) -> Bool {
  self.starts_with(b"\x16"[:])
}

///|
/// The next run of the peer's plaintext; None at the end of its stream.
async fn Conn::next(self : Conn) -> Bytes? {
  if self.closed || self.read_cancelled {
    return None
  }
  self.reading = true
  defer {
    self.reading = false
    self.read_exit.broadcast()
  }
  guard self.tls is Some(tls) else { return self.sock.read_some(max_len=chunk) }
  let mut plain = tls.read()
  while plain.length() == 0 && !tls.is_closed() && !self.read_cancelled {
    guard self.sock.read_some(max_len=chunk) is Some(data) else { break }
    self.receive(tls, data)
    plain = tls.read()
  }
  if plain.length() > 0 {
    Some(plain)
  } else {
    None
  }
}

///|
/// Read more of the peer's stream onto what is already ahead. False at the end of it.
async fn Conn::fill(self : Conn) -> Bool {
  guard self.next() is Some(bytes) else { return false }
  self.ahead = if self.at == self.ahead.length() {
    bytes
  } else {
    self.ahead[self.at:].to_owned() + bytes
  }
  self.at = 0
  true
}

///|
/// Whether the peer's stream opens with `prefix`, without consuming it. Reads only as far as the
/// first byte that differs, so a message shorter than `prefix` that is not it is not waited on —
/// which is what telling an HTTP/2 preface from an HTTP/1.1 request needs.
///
/// Ask before reading anything else: what a read has already taken is not looked at again.
pub async fn Conn::starts_with(self : Conn, prefix : BytesView) -> Bool {
  while self.agrees(prefix) && self.ahead.length() - self.at < prefix.length() {
    guard self.fill() else { return false }
  }
  self.agrees(prefix)
}

///|
/// Whether what is ahead and `prefix` agree as far as both go.
fn Conn::agrees(self : Conn, prefix : BytesView) -> Bool {
  let have = self.ahead[self.at:]
  let n = @cmp.minimum(have.length(), prefix.length())
  have[:n] == prefix[:n]
}

///|
pub impl @io.Reader for Conn with fn _get_internal_buffer(self) {
  self.buf
}

///|
pub impl @io.Reader for Conn with fn _direct_read(self, dst, offset~, max_len~) {
  if self.at == self.ahead.length() && !self.fill() {
    return 0
  }
  let n = @cmp.minimum(max_len, self.ahead.length() - self.at)
  dst.blit_from_bytes(offset, self.ahead, self.at, n)
  self.at += n
  n
}

///|
#deprecated
pub extend Conn with @io.Reader::{_direct_read, _get_internal_buffer}

///|
pub extend Conn with @io.Reader::{
  read,
  read_some,
  drop,
  read_all,
  read_until,
  read_exactly,
}

///|
pub impl @io.Writer for Conn with fn write_once(self, src, offset~, len~) {
  match self.tls {
    None => {
      self.lock.acquire()
      defer self.lock.release()
      self.sock.write(src[offset:offset + len])
    }
    Some(tls) => {
      tls.write(src[offset:offset + len])
      self.flush()
    }
  }
  len
}

///|
pub extend Conn with @io.Writer::{write_once, write, write_reader}

///|
/// End the stream: under TLS a close_notify (RFC 8446 §6.1), so the peer can tell the end from a
/// truncation. The peer may still send; read on until the end of its stream. In the clear there
/// is nothing to send.
pub async fn Conn::shutdown(self : Conn) -> Unit {
  guard self.tls is Some(tls) else { return }
  tls.close()
  self.flush()
}

///|
/// Close the socket. Call `shutdown` first for a clean end under TLS.
pub fn Conn::close(self : Conn) -> Unit {
  self.read_cancelled = true
  if !self.closed {
    self.closed = true
    self.sock.close()
  }
}

///|
/// Cancel pending reads and wait briefly for any active reader to exit before closing the
/// underlying socket handle (Windows IOCP safe ordering).
pub async fn Conn::close_async(self : Conn) -> Unit {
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
/// Whether the connection has been closed locally.
pub fn Conn::is_closed(self : Conn) -> Bool {
  self.closed
}

///|
/// Enable TCP keepalive probes on the underlying socket.
pub fn Conn::set_keepalive(
  self : Conn,
  idle? : Int32,
  count? : Int32,
  interval? : Int32,
) -> Unit raise {
  self.sock.enable_keepalive(
    idle_before_keep_alive?=idle,
    keep_alive_count?=count,
    keep_alive_interval?=interval,
  )
}

///|
pub impl @sync.Closable for Conn with fn close_sync(self) {
  self.close()
}

///|
pub impl @sync.AsyncClosable for Conn with fn close_async(self) {
  self.close_async()
}

///|
pub impl @stream.ByteStream for Conn with fn read(self, n) {
  if self.closed || self.read_cancelled {
    raise @stream.Refused::Closed
  }
  let ask = if n <= 0 { chunk } else { n }
  match
    (@io.Reader::read_some(self, max_len=ask) catch {
      e => raise @stream.Refused::Io("\{e}")
    }) {
    Some(bytes) => bytes
    None => b""
  }
}

///|
pub impl @stream.ByteStream for Conn with fn write(self, data) {
  if self.closed {
    raise @stream.Refused::Closed
  }
  let bytes = data.to_owned()
  @io.Writer::write(self, bytes) catch {
    e => raise @stream.Refused::Io("\{e}")
  }
  bytes.length()
}

///|
pub impl @stream.ByteStream for Conn with fn flush(self) {
  self.flush() catch {
    e => raise @stream.Refused::Io("\{e}")
  }
}

///|
pub impl @stream.ByteStream for Conn with fn close(self) {
  self.close_async()
}
