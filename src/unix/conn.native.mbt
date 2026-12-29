// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
#borrow(path)
extern "c" fn c_unix_listen(path : Bytes) -> Int32 = "moonnet_unix_listen"

///|
extern "c" fn c_unix_accept(listener_fd : Int32) -> Int32 = "moonnet_unix_accept"

///|
#borrow(path)
extern "c" fn c_unix_connect(path : Bytes) -> Int32 = "moonnet_unix_connect"

///|
#borrow(dst)
extern "c" fn c_unix_read(
  fd : Int32,
  dst : FixedArray[Byte],
  len : Int32,
) -> Int32 = "moonnet_unix_read"

///|
#borrow(src)
extern "c" fn c_unix_write(fd : Int32, src : Bytes, len : Int32) -> Int32 = "moonnet_unix_write"

///|
extern "c" fn c_unix_close(fd : Int32) -> Unit = "moonnet_unix_close"

///|
#borrow(path)
extern "c" fn c_unix_unlink(path : Bytes) -> Unit = "moonnet_unix_unlink"

///|
fn c_path(path : String) -> Bytes {
  let encoded = @utf8.encode(path[:])
  let arr : Array[Byte] = Array(capacity=encoded.length() + 1)
  for b in encoded {
    arr.push(b)
  }
  arr.push(b'\x00')
  Bytes::from_array(arr[:])
}

///|
/// Native `AF_UNIX` stream connection implementing `@stream.ByteStream` and
/// `@sync.AsyncClosable` with cancel-read-before-close ordering.
pub struct UnixConn {
  fd : Int32
  path : String
  mut read_cancelled : Bool
  mut closed : Bool
}

///|
/// Connect to an existing Unix domain socket at `path`.
pub async fn UnixConn::connect(path : String) -> UnixConn raise @stream.Refused {
  let fd = c_unix_connect(c_path(path))
  if fd < 0 {
    raise @stream.Refused::Io("unix connect failed: " + path)
  }
  { fd, path, read_cancelled: false, closed: false, }
}

///|
/// Socket path this connection is bound to.
pub fn UnixConn::path(self : UnixConn) -> String {
  self.path
}

///|
/// Whether the connection has been closed.
pub fn UnixConn::is_closed(self : UnixConn) -> Bool {
  self.closed
}

///|
/// Non-blocking single read attempt; returns `None` if no data is ready yet.
pub fn UnixConn::try_read(
  self : UnixConn,
  max : Int32,
) -> Bytes? raise @stream.Refused {
  if self.closed || self.read_cancelled {
    raise @stream.Refused::Closed
  }
  let n = if max <= 0 { 4096 } else { max }
  let buf = FixedArray::make(n, b'\x00')
  let got = c_unix_read(self.fd, buf, n)
  if got == -2 {
    return None
  }
  if got < 0 {
    raise @stream.Refused::Io("unix read failed")
  }
  if got == 0 {
    return Some(b"")
  }
  Some(Bytes::from_array(buf[:got]))
}

///|
/// Non-blocking single write attempt; returns `0` if the kernel send buffer is full.
pub fn UnixConn::try_write(
  self : UnixConn,
  data : BytesView,
) -> Int32 raise @stream.Refused {
  if self.closed {
    raise @stream.Refused::Closed
  }
  if data.length() == 0 {
    return 0
  }
  let raw = data.to_owned()
  let sent = c_unix_write(self.fd, raw, raw.length())
  if sent == -2 {
    return 0
  }
  if sent < 0 {
    raise @stream.Refused::Io("unix write failed")
  }
  sent
}

///|
/// Cancel pending reads before closing the underlying socket descriptor.
pub fn UnixConn::cancel_reads(self : UnixConn) -> Unit {
  self.read_cancelled = true
}

///|
/// Close the socket synchronously (cancelling reads first).
pub fn UnixConn::close_now(self : UnixConn) -> Unit {
  if !self.closed {
    self.read_cancelled = true
    self.closed = true
    c_unix_close(self.fd)
  }
}

///|
pub impl @stream.ByteStream for UnixConn with fn read(self, max) {
  let limit = if max <= 0 { 4096 } else { max }
  let buf = FixedArray::make(limit, b'\x00')
  let mut spins = 0
  while true {
    if self.closed || self.read_cancelled {
      raise @stream.Refused::Closed
    }
    let got = c_unix_read(self.fd, buf, limit)
    if got >= 0 {
      if got == 0 {
        return b""
      }
      return Bytes::from_array(buf[:got])
    }
    if got == -2 {
      spins += 1
      if spins > 2_000_000 {
        raise @stream.Refused::Io("unix read timed out")
      }
      continue
    }
    raise @stream.Refused::Io("unix read failed")
  }
  b""
}

///|
pub impl @stream.ByteStream for UnixConn with fn write(self, data) {
  if self.closed {
    raise @stream.Refused::Closed
  }
  let raw = data.to_owned()
  let sent = c_unix_write(self.fd, raw, raw.length())
  if sent == -2 {
    return 0
  }
  if sent < 0 {
    raise @stream.Refused::Io("unix write failed")
  }
  sent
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
/// Native `AF_UNIX` stream listener. Removes its socket file on close.
pub struct UnixListener {
  fd : Int32
  path : String
  mut closed : Bool
}

///|
/// Bind and listen on the Unix domain socket `path`.
pub async fn UnixListener::bind(
  path : String,
) -> UnixListener raise @stream.Refused {
  let fd = c_unix_listen(c_path(path))
  if fd < 0 {
    raise @stream.Refused::Io("unix listen failed: " + path)
  }
  { fd, path, closed: false, }
}

///|
/// Bound socket file path.
pub fn UnixListener::path(self : UnixListener) -> String {
  self.path
}

///|
/// Non-blocking accept; returns `None` when no peer is pending.
pub fn UnixListener::try_accept(
  self : UnixListener,
) -> UnixConn? raise @stream.Refused {
  if self.closed {
    raise @stream.Refused::Closed
  }
  let client_fd = c_unix_accept(self.fd)
  if client_fd == -2 {
    return None
  }
  if client_fd < 0 {
    raise @stream.Refused::Io("unix accept failed")
  }
  Some({ fd: client_fd, path: self.path, read_cancelled: false, closed: false, })
}

///|
/// Accept one incoming peer connection.
pub async fn UnixListener::accept(
  self : UnixListener,
) -> UnixConn raise @stream.Refused {
  let mut spins = 0
  while true {
    match self.try_accept() {
      Some(conn) => return conn
      None => {
        spins += 1
        if spins > 2_000_000 {
          raise @stream.Refused::Io("unix accept timed out")
        }
      }
    }
  }
  raise @stream.Refused::Closed
}

///|
/// Close the listener and remove the socket file from disk.
pub fn UnixListener::close_now(self : UnixListener) -> Unit {
  if !self.closed {
    self.closed = true
    c_unix_close(self.fd)
    c_unix_unlink(c_path(self.path))
  }
}

///|
pub impl @sync.AsyncClosable for UnixListener with fn close_async(self) {
  self.close_now()
}
