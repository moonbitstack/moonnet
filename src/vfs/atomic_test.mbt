// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "vfs: write_atomic commits data and leaves no temp file" {
  let mem = @vfs.MemFs::new()
  let fs : &@vfs.Fs = mem
  @vfs.write_atomic(fs, "/cfg/app.toml", b"port = 12000"[:])
  assert_eq(fs.read("/cfg/app.toml"), b"port = 12000")
  assert_eq(fs.exists("/cfg/app.toml.tmp"), false)
}

///|
test "vfs: ReadOnlyFs blocks mutations" {
  let mem = @vfs.MemFs::new()
  mem.write("/a.txt", b"hello"[:])
  let ro : &@vfs.Fs = @vfs.ReadOnlyFs::new(mem)
  assert_eq(ro.read("/a.txt"), b"hello")
  let wrote = try {
    ro.write("/b.txt", b"x"[:])
    true
  } catch {
    @vfs.Refused::Permission(..) => false
    _ => true
  }
  assert_eq(wrote, false)
  assert_eq(mem.exists("/b.txt"), false)
}

///|
test "vfs: OverlayFs isolates writes and deletes from lower" {
  let lower = @vfs.MemFs::new()
  lower.write("/keep.txt", b"orig-keep"[:])
  lower.write("/drop.txt", b"orig-drop"[:])
  let ov = @vfs.OverlayFs::new(lower)
  let fs : &@vfs.Fs = ov
  fs.write("/keep.txt", b"new-keep"[:])
  fs.write("/added.txt", b"fresh"[:])
  fs.remove("/drop.txt")
  fs.mkdir("/sub")
  assert_eq(fs.read("/keep.txt"), b"new-keep")
  assert_eq(fs.read("/added.txt"), b"fresh")
  assert_eq(fs.exists("/drop.txt"), false)
  assert_eq(ov.is_deleted("/drop.txt"), true)
  assert_eq(fs.list("/"), ["added.txt", "keep.txt", "sub"])
  assert_eq(ov.diff().length(), 4)
  // Lower remains completely untouched.
  assert_eq(lower.read("/keep.txt"), b"orig-keep")
  assert_eq(lower.read("/drop.txt"), b"orig-drop")
  assert_eq(lower.exists("/added.txt"), false)
  assert_eq(lower.exists("/sub"), false)
  // Reset restores exact lower view.
  ov.reset()
  assert_eq(fs.read("/keep.txt"), b"orig-keep")
  assert_eq(fs.exists("/drop.txt"), true)
  assert_eq(fs.exists("/added.txt"), false)
  assert_eq(ov.diff().length(), 0)
}
