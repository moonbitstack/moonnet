// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct PipeQueue {
  mut buf : Bytes
  mut closed : Bool
}

///|
fn PipeQueue::new() -> PipeQueue {
  { buf: b"", closed: false, }
}

///|
fn PipeQueue::push(self : PipeQueue, data : BytesView) -> Int32 {
  if data.length() == 0 {
    return 0
  }
  let raw = data.to_owned()
  self.buf = if self.buf.length() == 0 { raw } else { self.buf + raw }
  raw.length()
}

///|
fn PipeQueue::pop(self : PipeQueue, max : Int32) -> Bytes {
  if self.buf.length() == 0 {
    return b""
  }
  let take = if max <= 0 || max >= self.buf.length() {
    self.buf.length()
  } else {
    max
  }
  let out = self.buf[:take].to_owned()
  self.buf = self.buf[take:].to_owned()
  out
}

///|
/// Deterministic in-memory hub backing `UnixListener` / `UnixConn` on non-native targets.
let listeners : Map[String, Array[UnixConn]] = Map([])

///|
/// In-memory Unix domain stream connection on wasm/wasm-gc/js targets.
pub struct UnixConn {
  path : String
  rx : PipeQueue
  tx : PipeQueue
  mut read_cancelled : Bool
  mut closed : Bool
}

///|
fn make_pair(path : String) -> (UnixConn, UnixConn) {
  let a_to_b = PipeQueue::new()
  let b_to_a = PipeQueue::new()
  let client : UnixConn = {
    path,
    rx: b_to_a,
    tx: a_to_b,
    read_cancelled: false,
    closed: false,
  }
  let server : UnixConn = {
    path,
    rx: a_to_b,
    tx: b_to_a,
    read_cancelled: false,
    closed: false,
  }
  (client, server)
}

///|
/// Connect to an in-memory `UnixListener` bound at `path`.
pub async fn UnixConn::connect(path : String) -> UnixConn raise @stream.Refused {
  match listeners.get(path) {
    Some(queue) => {
      let (client, server) = make_pair(path)
      queue.push(server)
      client
    }
    None => raise @stream.Refused::Io("unix listener not found: " + path)
  }
}

///|
/// Socket path this connection belongs to.
pub fn UnixConn::path(self : UnixConn) -> String {
  self.path
}

///|
/// Whether the connection is closed.
pub fn UnixConn::is_closed(self : UnixConn) -> Bool {
  self.closed
}

///|
/// Non-blocking single read attempt; returns `None` if no data is buffered.
pub fn UnixConn::try_read(
  self : UnixConn,
  max : Int32,
) -> Bytes? raise @stream.Refused {
  if self.closed || self.read_cancelled {
    raise @stream.Refused::Closed
  }
  if self.rx.buf.length() == 0 {
    if self.rx.closed {
      return Some(b"")
    }
    return None
  }
  Some(self.rx.pop(max))
}

///|
/// Non-blocking single write attempt.
pub fn UnixConn::try_write(
  self : UnixConn,
  data : BytesView,
) -> Int32 raise @stream.Refused {
  if self.closed {
    raise @stream.Refused::Closed
  }
  self.tx.push(data)
}

///|
/// Cancel pending reads before closing.
pub fn UnixConn::cancel_reads(self : UnixConn) -> Unit {
  self.read_cancelled = true
}

///|
/// Close the connection synchronously.
pub fn UnixConn::close_now(self : UnixConn) -> Unit {
  if !self.closed {
    self.read_cancelled = true
    self.closed = true
    self.tx.closed = true
  }
}

///|
pub impl @stream.ByteStream for UnixConn with fn read(self, max) {
  if self.closed || self.read_cancelled {
    raise @stream.Refused::Closed
  }
  self.rx.pop(max)
}

///|
pub impl @stream.ByteStream for UnixConn with fn write(self, data) {
  if self.closed {
    raise @stream.Refused::Closed
  }
  self.tx.push(data)
}

///|
pub impl @stream.ByteStream for UnixConn with fn flush(_self) {
  ()
}

///|
pub impl @stream.ByteStream for UnixConn with fn close(self) {
  self.close_now()
}

///|
pub impl @sync.AsyncClosable for UnixConn with fn close_async(self) {
  self.close_now()
}

///|
/// In-memory Unix domain stream listener on wasm/wasm-gc/js targets.
pub struct UnixListener {
  path : String
  pending : Array[UnixConn]
  mut closed : Bool
}

///|
/// Bind an in-memory listener at `path`.
pub async fn UnixListener::bind(
  path : String,
) -> UnixListener raise @stream.Refused {
  let pending : Array[UnixConn] = []
  listeners[path] = pending
  { path, pending, closed: false, }
}

///|
/// Bound socket path.
pub fn UnixListener::path(self : UnixListener) -> String {
  self.path
}

///|
/// Non-blocking accept; returns `None` when no peer is queued.
pub fn UnixListener::try_accept(
  self : UnixListener,
) -> UnixConn? raise @stream.Refused {
  if self.closed {
    raise @stream.Refused::Closed
  }
  if self.pending.length() == 0 {
    return None
  }
  Some(self.pending.remove(0))
}

///|
/// Accept one pending peer connection.
pub async fn UnixListener::accept(
  self : UnixListener,
) -> UnixConn raise @stream.Refused {
  match self.try_accept() {
    Some(conn) => conn
    None => raise @stream.Refused::Io("no pending unix peer")
  }
}

///|
/// Close the listener and remove it from the in-memory hub.
pub fn UnixListener::close_now(self : UnixListener) -> Unit {
  if !self.closed {
    self.closed = true
    listeners.remove(self.path)
  }
}

///|
pub impl @sync.AsyncClosable for UnixListener with fn close_async(self) {
  self.close_now()
}
