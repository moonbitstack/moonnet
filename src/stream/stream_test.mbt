// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "stream read_into and write_slice work with MutByteSlice" {
  let r = @stream.BufferReader::new(b"moonnet-stream"[:])
  let buf = @slice.MutByteSlice::alloc(7) catch { _ => abort("alloc") }
  let got = @stream.read_into(r, buf)
  assert_eq(got, 7)
  assert_eq(buf.to_bytes(), b"moonnet")

  let w = @stream.BufferWriter::new()
  let written = @stream.write_slice(w, buf)
  assert_eq(written, 7)
  assert_eq(w.to_bytes(), b"moonnet")
}
