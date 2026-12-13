// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
    let bytes = self.read(path)
    { kind: Kind::File, size: bytes.length().to_int64(), }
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
/// Open a native file as a 64-bit `@slice.ByteSource`.
pub fn OsFs::open_source(
  self : OsFs,
  path : String,
) -> MemFileSource raise Refused {
  let data = self.read(path)
  MemFileSource::new(data[:])
}
