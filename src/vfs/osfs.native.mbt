// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
#borrow(path)
extern "c" fn c_vfs_file_size(path : Bytes) -> Int64 = "moonnet_vfs_file_size"

///|
#borrow(path, dst)
extern "c" fn c_vfs_read_at(
  path : Bytes,
  offset : Int64,
  dst : FixedArray[Byte],
  len : Int32,
) -> Int32 = "moonnet_vfs_read_at"

///|
fn c_path_bytes(path : String) -> Bytes {
  let encoded = @utf8.encode(path[:])
  let arr : Array[Byte] = Array(capacity=encoded.length() + 1)
  for b in encoded {
    arr.push(b)
  }
  arr.push(b'\x00')
  Bytes::from_array(arr[:])
}

///|
/// Native OS filesystem rooted at `root`.
pub struct OsFs {
  root : String
}

///|
/// Creates an `OsFs` rooted at `root` (empty string means current directory).
pub fn OsFs::new(root~ : String = "") -> OsFs {
  { root, }
}

///|
fn OsFs::resolve(self : OsFs, path : String) -> String raise Refused {
  let norm = norm_path(path)
  if self.root == "" {
    if norm == "/" {
      "."
    } else {
      norm[1:].to_owned()
    }
  } else if norm == "/" {
    self.root
  } else {
    self.root.trim_end(chars="/").to_owned() + norm
  }
}

///|
pub fn OsFs::exists(self : OsFs, path : String) -> Bool {
  let full = self.resolve(path) catch { _ => return false }
  @xfs.path_exists(full)
}

///|
pub fn OsFs::read(self : OsFs, path : String) -> Bytes raise Refused {
  let full = self.resolve(path)
  @xfs.read_file_to_bytes(full) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }
}

///|
pub fn OsFs::write(
  self : OsFs,
  path : String,
  data : BytesView,
) -> Unit raise Refused {
  let full = self.resolve(path)
  @xfs.write_bytes_to_file(full, data.to_owned()) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }
}

///|
pub fn OsFs::stat(self : OsFs, path : String) -> Meta raise Refused {
  let full = self.resolve(path)
  if !@xfs.path_exists(full) {
    raise Refused::NotFound(path~)
  }
  let is_dir = @xfs.is_dir(full) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }
  if is_dir {
    { kind: Kind::Dir, size: 0L, }
  } else {
    let size = c_vfs_file_size(c_path_bytes(full))
    if size < 0L {
      raise Refused::Io("stat failed: " + path)
    }
    { kind: Kind::File, size, }
  }
}

///|
pub fn OsFs::list(self : OsFs, path : String) -> Array[String] raise Refused {
  let full = self.resolve(path)
  (@xfs.read_dir(full) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }).to_owned()
}

///|
pub fn OsFs::mkdir(self : OsFs, path : String) -> Unit raise Refused {
  let full = self.resolve(path)
  @xfs.create_dir(full) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }
}

///|
pub fn OsFs::remove(self : OsFs, path : String) -> Unit raise Refused {
  let full = self.resolve(path)
  if !@xfs.path_exists(full) {
    raise Refused::NotFound(path~)
  }
  let is_dir = @xfs.is_dir(full) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }
  if is_dir {
    @xfs.remove_dir(full) catch {
      e => {
        let @xfs.IOError(msg) = e
        raise Refused::Io(msg)
      }
    }
  } else {
    @xfs.remove_file(full) catch {
      e => {
        let @xfs.IOError(msg) = e
        raise Refused::Io(msg)
      }
    }
  }
}

///|
pub impl Fs for OsFs with fn read(self, path) {
  self.read(path)
}

///|
pub impl Fs for OsFs with fn write(self, path, data) {
  self.write(path, data)
}

///|
pub impl Fs for OsFs with fn exists(self, path) {
  self.exists(path)
}

///|
pub impl Fs for OsFs with fn stat(self, path) {
  self.stat(path)
}

///|
pub impl Fs for OsFs with fn list(self, path) {
  self.list(path)
}

///|
pub impl Fs for OsFs with fn mkdir(self, path) {
  self.mkdir(path)
}

///|
pub impl Fs for OsFs with fn remove(self, path) {
  self.remove(path)
}

///|
/// Native 64-bit random-access `@slice.ByteSource` backed by `fseeko`/`_fseeki64` + `fread`,
/// reading only the requested byte range without loading multi-GiB files into RAM.
struct OsFileSource {
  path_bytes : Bytes
  size : Int64
}

///|
pub impl @slice.ByteSource for OsFileSource with fn length(self) {
  self.size
}

///|
pub impl @slice.ByteSource for OsFileSource with fn read_at(self, offset, dst) {
  let want = dst.length()
  if offset < 0L {
    raise @slice.Refused::Truncated(offset~, need=want, avail=0)
  }
  if want == 0 || offset >= self.size {
    return 0
  }
  let buf = FixedArray::make(want, b'\x00')
  let got = c_vfs_read_at(self.path_bytes, offset, buf, want)
  if got < 0 {
    raise @slice.Refused::Truncated(offset~, need=want, avail=0)
  }
  if got > 0 {
    let raw = Bytes::from_array(buf[:got])
    dst.copy_from(raw[:], at=0)
  }
  got
}

///|
/// Open a native file as a 64-bit random-access `@slice.ByteSource` without reading it whole.
pub fn OsFs::open_source(
  self : OsFs,
  path : String,
) -> OsFileSource raise Refused {
  let full = self.resolve(path)
  if !@xfs.path_exists(full) {
    raise Refused::NotFound(path~)
  }
  let is_dir = @xfs.is_dir(full) catch {
    e => {
      let @xfs.IOError(msg) = e
      raise Refused::Io(msg)
    }
  }
  if is_dir {
    raise Refused::IsADir(path~)
  }
  let path_bytes = c_path_bytes(full)
  let size = c_vfs_file_size(path_bytes)
  if size < 0L {
    raise Refused::Io("stat failed: " + path)
  }
  { path_bytes, size, }
}
