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
