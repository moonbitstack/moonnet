// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "PipeStream copy with limit budget & differential parity vs BufferStream" {
  let pipe = @stream.PipeStream::new(capacity=256)
  let _ = @stream.Writer::write(pipe, b"hello-"[:])
  let _ = @stream.Writer::write(pipe, b"moonsync"[:])
  let dst = @stream.BufferWriter::new()
  let n = @stream.copy(pipe, dst, chunk=4, limit=20)
  assert_eq(n, 14)
  assert_eq(dst.to_bytes(), b"hello-moonsync")

  // Budget exceeded raises Refused::Limit
  let pipe2 = @stream.PipeStream::new(capacity=64)
  let _ = @stream.Writer::write(pipe2, b"1234567890"[:])
  let dst2 = @stream.BufferWriter::new()
  let lim_res : Result[Int32, @stream.Refused] = Ok(
    @stream.copy(pipe2, dst2, chunk=4, limit=5),
  ) catch {
    e => Err(e)
  }
  assert_true(lim_res is Err(@stream.Refused::Limit(_)))

  // Differential parity vs BufferStream across 50 chunked writes/reads
  let p = @stream.PipeStream::new(capacity=4096)
  let b_out = @buffer.Buffer()
  for i in 0..<50 {
    let chunk = Bytes::make(i % 7 + 1, (65 + i % 26).to_byte())
    let _ = @stream.Writer::write(p, chunk[:])
    b_out.write_bytesview(chunk[:])
  }
  let buf_r = @stream.BufferReader::new(b_out.to_bytes()[:])
  let p_got = @buffer.Buffer()
  let b_got = @buffer.Buffer()
  for i in 0..<100 {
    let ask = i % 5 + 1
    let c1 = @stream.Reader::read(p, ask)
    let c2 = @stream.Reader::read(buf_r, ask)
    assert_eq(c1, c2)
    p_got.write_bytesview(c1[:])
    b_got.write_bytesview(c2[:])
    if c1.length() == 0 {
      break
    }
  }
  assert_eq(p_got.to_bytes(), b_out.to_bytes())
}

///|
test "IpcStream round-trip and Scope::manage Closable cleanup" {
  let ipc = @stream.IpcStream::auto(capacity=8, slot_bytes=128)
  assert_true(ipc.transport_name().length() > 0)
  let _ = @stream.Writer::write(ipc, b"ipc-payload-1"[:])
  let _ = @stream.Writer::write(ipc, b"-2"[:])
  let part1 = @stream.Reader::read(ipc, 4)
  assert_eq(part1, b"ipc-")
  let part2 = @stream.Reader::read(ipc, 64)
  assert_eq(part2, b"payload-1")
  let part3 = @stream.Reader::read(ipc, 64)
  assert_eq(part3, b"-2")

  let _ = @sync.run_sync(fn(scope) {
    scope.manage(ipc)
    ()
  })
  let after_close : Result[Int32, @stream.Refused] = Ok(
    @stream.Writer::write(ipc, b"x"[:]),
  ) catch {
    e => Err(e)
  }
  assert_eq(after_close, Err(@stream.Refused::Closed))
}
