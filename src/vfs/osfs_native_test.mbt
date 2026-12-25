// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn system_temp_dir() -> String {
  let raw = match @env.get_env_var("TMPDIR") {
    Some(v) if v.length() > 0 => v
    _ =>
      match @env.get_env_var("TEMP") {
        Some(v) if v.length() > 0 => v
        _ =>
          match @env.get_env_var("TMP") {
            Some(v) if v.length() > 0 => v
            _ => "/tmp"
          }
      }
  }
  raw.replace_all(old="\\", new="/").trim_end(chars="/").to_owned()
}

///|
test "OsFs stat and open_source read exact byte range without full-file load" {
  let root = system_temp_dir()
  let fs = @vfs.OsFs::new(root~)
  let name = "/moonnet_vfs_random_read_test.bin"
  let payload = b"0123456789abcdefABCDEF0123456789"
  fs.write(name, payload[:])
  let meta = fs.stat(name)
  assert_eq(meta.kind, @vfs.Kind::File)
  assert_eq(meta.size, 32L)

  let src = fs.open_source(name)
  assert_eq(@slice.ByteSource::length(src), 32L)
  let buf = @slice.MutByteSlice::alloc(8) catch { _ => abort("alloc") }
  let n = @slice.ByteSource::read_at(src, 16L, buf) catch { _ => -1 }
  assert_eq(n, 8)
  assert_eq(buf.to_bytes(), b"ABCDEF01")

  let tail = @slice.MutByteSlice::alloc(10) catch { _ => abort("alloc") }
  let n_tail = @slice.ByteSource::read_at(src, 28L, tail) catch { _ => -1 }
  assert_eq(n_tail, 4)
  assert_eq(tail.to_bytes()[:4].to_owned(), b"6789")

  fs.remove(name)
  assert_false(fs.exists(name))
}
