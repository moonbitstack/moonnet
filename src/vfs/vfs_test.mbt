// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn roundtrip(fs : &@vfs.Fs) -> Bytes raise @vfs.Refused {
  fs.mkdir("/etc")
  fs.write("/etc/app.conf", b"port=8080"[:])
  fs.read("/etc/app.conf")
}

///|
test "MemFs supports read, write, stat, list, remove, and Fs trait object" {
  let fs = @vfs.MemFs::new()
  assert_eq(roundtrip(fs), b"port=8080")
  assert_true(fs.exists("/etc/app.conf"))
  let st = fs.stat("/etc/app.conf")
  assert_eq(st.kind, @vfs.Kind::File)
  assert_eq(st.size, 9L)
  assert_eq(fs.list("/etc"), ["app.conf"])
  fs.remove("/etc/app.conf")
  assert_false(fs.exists("/etc/app.conf"))

  let escaped = try {
    ignore(fs.read("/../../secret"))
    false
  } catch {
    @vfs.Refused::Permission(..) => true
    _ => false
  }
  assert_true(escaped)
}

///|
test "vfs glob and MemFs::open_source ByteSource random read" {
  let fs = @vfs.MemFs::new()
  fs.write("/data/a.json", b"0123456789abcdef"[:])
  fs.write("/data/b.txt", b"hello"[:])
  assert_eq(@vfs.glob(fs, "/data", "*.json"), ["a.json"])

  let src = fs.open_source("/data/a.json")
  assert_eq(@slice.ByteSource::length(src), 16L)
  let buf = @slice.MutByteSlice::alloc(4) catch { _ => abort("alloc") }
  let n = @slice.ByteSource::read_at(src, 10L, buf) catch { _ => -1 }
  assert_eq(n, 4)
  assert_eq(buf.to_bytes(), b"abcd")
}
