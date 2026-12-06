// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct UpperWriter {
  buf : @buffer.Buffer
}

///|
impl @stream.Writer for UpperWriter with fn write(self, data) {
  for b in data {
    let ch = if b >= b'a' && b <= b'z' {
      (b.to_int() - 32).to_byte()
    } else {
      b
    }
    self.buf.write_byte(ch)
  }
  data.length()
}

///|
impl @stream.Writer for UpperWriter with fn flush(_self) {
  ()
}

///|
test "copy streams through BufferReader and BufferWriter with limit" {
  let src = @stream.BufferReader::new(b"hello moonnet stream"[:])
  let dst = @stream.BufferWriter::new()
  let n = @stream.copy(src, dst, chunk=5)
  assert_eq(n, 20)
  assert_eq(dst.to_bytes(), b"hello moonnet stream")

  let src2 = @stream.BufferReader::new(b"0123456789"[:])
  let dst2 = @stream.BufferWriter::new()
  let limited = try {
    ignore(@stream.copy(src2, dst2, chunk=4, limit=6))
    false
  } catch {
    @stream.Refused::Limit(limit=6) => true
    _ => false
  }
  assert_true(limited)
}

///|
test "custom DIY Writer works through trait object" {
  let src = @stream.BufferReader::new(b"abc"[:])
  let diy : UpperWriter = { buf: Buffer(), }
  let n = @stream.copy(src, diy)
  assert_eq(n, 3)
  assert_eq(diy.buf.to_bytes(), b"ABC")
}
