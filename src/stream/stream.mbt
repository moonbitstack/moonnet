// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Stream read/write error.
#derive(Eq, @debug.Debug)
pub(all) suberror Refused {
  Closed
  Eof
  Limit(limit~ : Int32)
  Io(String)
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Limit(..) => @moonward.ErrorClass::Exceeded
    Closed | Eof | Io(_) => @moonward.ErrorClass::Broken
  }
}

///|
/// Synchronous byte reader contract.
pub(open) trait Reader {
  fn read(Self, Int32) -> Bytes raise Refused
}

///|
/// Synchronous byte writer contract.
pub(open) trait Writer {
  fn write(Self, BytesView) -> Int32 raise Refused
  fn flush(Self) -> Unit raise Refused
}

///|
/// Asynchronous byte reader contract.
pub(open) trait AsyncReader {
  async fn read(Self, Int32) -> Bytes raise Refused
}

///|
/// Asynchronous byte writer contract.
pub(open) trait AsyncWriter {
  async fn write(Self, BytesView) -> Int32 raise Refused
  async fn flush(Self) -> Unit raise Refused
}

///|
/// In-memory `Reader` over an immutable byte slice.
struct BufferReader {
  data : Bytes
  mut pos : Int32
}

///|
/// Creates a `BufferReader` from `data`.
pub fn BufferReader::new(data : BytesView) -> BufferReader {
  { data: data.to_owned(), pos: 0, }
}

///|
/// Reads up to `n` bytes; returns empty `Bytes` at EOF.
pub fn BufferReader::read(self : BufferReader, n : Int32) -> Bytes {
  if n <= 0 || self.pos >= self.data.length() {
    return b""
  }
  let avail = self.data.length() - self.pos
  let take = if n < avail { n } else { avail }
  let out = self.data[self.pos:self.pos + take].to_owned()
  self.pos += take
  out
}

///|
pub impl Reader for BufferReader with fn read(self, n) {
  self.read(n)
}

///|
/// In-memory `Writer` backed by a growable buffer.
struct BufferWriter {
  buf : @buffer.Buffer
}

///|
/// Creates an empty `BufferWriter`.
pub fn BufferWriter::new(size_hint~ : Int32 = 256) -> BufferWriter {
  { buf: Buffer(capacity=size_hint), }
}

///|
/// Appends `data` to the buffer and returns the byte count written.
pub fn BufferWriter::write(self : BufferWriter, data : BytesView) -> Int32 {
  self.buf.write_bytesview(data)
  data.length()
}

///|
/// No-op flush for in-memory buffer.
pub fn BufferWriter::flush(_self : BufferWriter) -> Unit {
  ()
}

///|
/// Returns the accumulated bytes.
pub fn BufferWriter::to_bytes(self : BufferWriter) -> Bytes {
  self.buf.to_bytes()
}

///|
pub impl Writer for BufferWriter with fn write(self, data) {
  self.write(data)
}

///|
pub impl Writer for BufferWriter with fn flush(self) {
  self.flush()
}

///|
/// Copies from `src` to `dst` in `chunk` increments, enforcing `limit` before each write.
pub fn copy(
  src : &Reader,
  dst : &Writer,
  chunk~ : Int32 = 16384,
  limit? : Int32,
) -> Int32 raise Refused {
  let step = if chunk <= 0 { 16384 } else { chunk }
  let mut total = 0
  while true {
    let ask = match limit {
      Some(max) => {
        let rem = max - total
        if rem <= 0 {
          let probe = src.read(1)
          if probe.length() > 0 {
            raise Refused::Limit(limit=max)
          }
          break
        }
        if step < rem {
          step
        } else {
          rem
        }
      }
      None => step
    }
    let part = src.read(ask)
    if part.length() == 0 {
      break
    }
    match limit {
      Some(max) =>
        if total + part.length() > max {
          raise Refused::Limit(limit=max)
        }
      None => ()
    }
    let written = dst.write(part[:])
    total += written
  }
  dst.flush()
  total
}

///|
/// Full-duplex asynchronous byte stream contract.
pub(open) trait ByteStream {
  async fn read(Self, Int32) -> Bytes raise Refused
  async fn write(Self, BytesView) -> Int32 raise Refused
  async fn flush(Self) -> Unit raise Refused
  async fn close(Self) -> Unit
}

///|
/// Asynchronous datagram socket contract.
pub(open) trait DatagramSocket {
  async fn send_to(Self, BytesView, String, Int32) -> Int32 raise Refused
  async fn recv_from(Self, Int32) -> (Bytes, String, Int32) raise Refused
  async fn close(Self) -> Unit
}

///|
/// In-memory `ByteStream` backed by an input buffer and growable output buffer.
struct BufferStream {
  input : BufferReader
  output : BufferWriter
  mut closed : Bool
}

///|
/// Creates a `BufferStream` seeded with `input` bytes for reading.
pub fn BufferStream::new(input~ : BytesView = b"") -> BufferStream {
  {
    input: BufferReader::new(input),
    output: BufferWriter::new(),
    closed: false,
  }
}

///|
/// Returns all bytes written to this `BufferStream`.
pub fn BufferStream::written(self : BufferStream) -> Bytes {
  self.output.to_bytes()
}

///|
pub impl ByteStream for BufferStream with fn read(self, n) {
  if self.closed {
    raise Refused::Closed
  }
  self.input.read(n)
}

///|
pub impl ByteStream for BufferStream with fn write(self, data) {
  if self.closed {
    raise Refused::Closed
  }
  self.output.write(data)
}

///|
pub impl ByteStream for BufferStream with fn flush(_self) {
  ()
}

///|
pub impl ByteStream for BufferStream with fn close(self) {
  self.closed = true
}

///|
/// Read up to `dst.length()` bytes from `src` directly into `dst`.
pub fn read_into(
  src : &Reader,
  dst : @slice.MutByteSlice,
) -> Int32 raise Refused {
  let n = dst.length()
  if n <= 0 {
    return 0
  }
  let got = src.read(n)
  dst.copy_from(got[:], at=0) catch {
    e => raise Refused::Io("MutByteSlice copy failed: \{e}")
  }
  got.length()
}

///|
/// Write the contents of `src` to `dst`.
pub fn write_slice(
  dst : &Writer,
  src : @slice.MutByteSlice,
) -> Int32 raise Refused {
  let bytes = src.to_bytes()
  dst.write(bytes[:])
}
