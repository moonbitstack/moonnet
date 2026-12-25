// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Native OS filesystem placeholder on non-native targets.
pub struct OsFs {
  root : String
}

///|
/// Creates an `OsFs` rooted at `root`.
pub fn OsFs::new(root~ : String = "") -> OsFs {
  { root, }
}

///|
pub fn OsFs::exists(_self : OsFs, _path : String) -> Bool {
  false
}

///|
pub fn OsFs::read(_self : OsFs, _path : String) -> Bytes raise Refused {
  raise Refused::Io("OsFs is native-only")
}

///|
pub fn OsFs::write(
  _self : OsFs,
  _path : String,
  _data : BytesView,
) -> Unit raise Refused {
  raise Refused::Io("OsFs is native-only")
}

///|
pub fn OsFs::stat(_self : OsFs, _path : String) -> Meta raise Refused {
  raise Refused::Io("OsFs is native-only")
}

///|
pub fn OsFs::list(_self : OsFs, _path : String) -> Array[String] raise Refused {
  raise Refused::Io("OsFs is native-only")
}

///|
pub fn OsFs::mkdir(_self : OsFs, _path : String) -> Unit raise Refused {
  raise Refused::Io("OsFs is native-only")
}

///|
pub fn OsFs::remove(_self : OsFs, _path : String) -> Unit raise Refused {
  raise Refused::Io("OsFs is native-only")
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
/// Native-only 64-bit random-access file `@slice.ByteSource` placeholder on non-native targets.
struct OsFileSource {
  size : Int64
}

///|
pub impl @slice.ByteSource for OsFileSource with fn length(self) {
  self.size
}

///|
pub impl @slice.ByteSource for OsFileSource with fn read_at(_self, offset, dst) {
  raise @slice.Refused::Truncated(offset~, need=dst.length(), avail=0)
}

///|
/// Open a file as a 64-bit `@slice.ByteSource` (native-only).
pub fn OsFs::open_source(
  _self : OsFs,
  _path : String,
) -> OsFileSource raise Refused {
  let _ : OsFileSource = { size: 0L, }
  raise Refused::Io("OsFs is native-only")
}
