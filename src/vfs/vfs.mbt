// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Entry kind in a virtual filesystem.
#derive(Eq, @debug.Debug)
pub(all) enum Kind {
  File
  Dir
}

///|
/// Metadata of a virtual filesystem entry.
#derive(Eq, @debug.Debug)
pub(all) struct Meta {
  kind : Kind
  size : Int64
}

///|
/// Virtual filesystem error.
#derive(Eq, @debug.Debug)
pub(all) suberror Refused {
  NotFound(path~ : String)
  AlreadyExists(path~ : String)
  NotADir(path~ : String)
  IsADir(path~ : String)
  Permission(path~ : String)
  Io(String)
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    NotFound(..)
    | AlreadyExists(..)
    | NotADir(..)
    | IsADir(..)
    | Permission(..) => @moonward.ErrorClass::Refused
    Io(_) => @moonward.ErrorClass::Broken
  }
}

///|
/// Open virtual filesystem contract implemented by `MemFs`, `OsFs`, and custom backends.
pub(open) trait Fs {
  fn read(Self, String) -> Bytes raise Refused
  fn write(Self, String, BytesView) -> Unit raise Refused
  fn exists(Self, String) -> Bool
  fn stat(Self, String) -> Meta raise Refused
  fn list(Self, String) -> Array[String] raise Refused
  fn mkdir(Self, String) -> Unit raise Refused
  fn remove(Self, String) -> Unit raise Refused
}

///|
fn norm_path(raw : String) -> String raise Refused {
  let rel = raw.trim_start(chars="/")
  @moonglob.jail_resolve("/", rel) catch {
    _ => raise Refused::Permission(path=raw)
  }
}

///|
fn parent_dir(norm : String) -> String {
  if norm == "/" {
    return "/"
  }
  match norm.rev_find("/") {
    Some(0) | None => "/"
    Some(idx) => norm[:idx].to_owned()
  }
}

///|
/// In-memory four-target implementation of `Fs`.
struct MemFs {
  files : Map[String, Bytes]
  dirs : Map[String, Bool]
}

///|
/// Creates an empty `MemFs` with root `/`.
pub fn MemFs::new() -> MemFs {
  { files: Map([]), dirs: Map([("/", true)]), }
}

///|
pub fn MemFs::exists(self : MemFs, path : String) -> Bool {
  let p = norm_path(path) catch { _ => return false }
  self.files.contains(p) || self.dirs.contains(p)
}

///|
pub fn MemFs::mkdir(self : MemFs, path : String) -> Unit raise Refused {
  let p = norm_path(path)
  if self.files.contains(p) {
    raise Refused::AlreadyExists(path=p)
  }
  let mut cur = ""
  for seg in p.split("/") {
    let s = seg.to_owned()
    if s == "" {
      continue
    }
    cur = cur + "/" + s
    if self.files.contains(cur) {
      raise Refused::NotADir(path=cur)
    }
    self.dirs[cur] = true
  }
}

///|
pub fn MemFs::write(
  self : MemFs,
  path : String,
  data : BytesView,
) -> Unit raise Refused {
  let p = norm_path(path)
  if self.dirs.contains(p) {
    raise Refused::IsADir(path=p)
  }
  let parent = parent_dir(p)
  if !self.dirs.contains(parent) {
    self.mkdir(parent)
  }
  self.files[p] = data.to_owned()
}

///|
pub fn MemFs::read(self : MemFs, path : String) -> Bytes raise Refused {
  let p = norm_path(path)
  if self.dirs.contains(p) {
    raise Refused::IsADir(path=p)
  }
  match self.files.get(p) {
    Some(b) => b
    None => raise Refused::NotFound(path=p)
  }
}

///|
pub fn MemFs::stat(self : MemFs, path : String) -> Meta raise Refused {
  let p = norm_path(path)
  match self.files.get(p) {
    Some(b) => { kind: Kind::File, size: b.length().to_int64(), }
    None =>
      if self.dirs.contains(p) {
        { kind: Kind::Dir, size: 0L, }
      } else {
        raise Refused::NotFound(path=p)
      }
  }
}

///|
pub fn MemFs::list(self : MemFs, path : String) -> Array[String] raise Refused {
  let p = norm_path(path)
  if self.files.contains(p) {
    raise Refused::NotADir(path=p)
  }
  if !self.dirs.contains(p) {
    raise Refused::NotFound(path=p)
  }
  let prefix = if p == "/" { "/" } else { p + "/" }
  let seen : Map[String, Bool] = Map([])
  let out : Array[String] = []
  for k, _ in self.files {
    if k.has_prefix(prefix) {
      let rest = k[prefix.length():]
      match rest.find("/") {
        None => {
          let name = rest.to_owned()
          if !seen.contains(name) {
            seen[name] = true
            out.push(name)
          }
        }
        Some(_) => ()
      }
    }
  }
  for k, _ in self.dirs {
    if k != p && k.has_prefix(prefix) {
      let rest = k[prefix.length():]
      match rest.find("/") {
        None => {
          let name = rest.to_owned()
          if !seen.contains(name) {
            seen[name] = true
            out.push(name)
          }
        }
        Some(_) => ()
      }
    }
  }
  out.sort()
  out
}

///|
pub fn MemFs::remove(self : MemFs, path : String) -> Unit raise Refused {
  let p = norm_path(path)
  if p == "/" {
    raise Refused::Permission(path=p)
  }
  if self.files.contains(p) {
    self.files.remove(p)
    return
  }
  if self.dirs.contains(p) {
    self.dirs.remove(p)
    return
  }
  raise Refused::NotFound(path=p)
}

///|
pub impl Fs for MemFs with fn read(self, path) {
  self.read(path)
}

///|
pub impl Fs for MemFs with fn write(self, path, data) {
  self.write(path, data)
}

///|
pub impl Fs for MemFs with fn exists(self, path) {
  self.exists(path)
}

///|
pub impl Fs for MemFs with fn stat(self, path) {
  self.stat(path)
}

///|
pub impl Fs for MemFs with fn list(self, path) {
  self.list(path)
}

///|
pub impl Fs for MemFs with fn mkdir(self, path) {
  self.mkdir(path)
}

///|
pub impl Fs for MemFs with fn remove(self, path) {
  self.remove(path)
}

///|
/// Filter entries in `dir` matching `pattern` using `moonglob`.
pub fn glob(
  fs : &Fs,
  dir : String,
  pattern : StringView,
) -> Array[String] raise Refused {
  let entries = fs.list(dir)
  let out : Array[String] = []
  for name in entries {
    let matched = @moonglob.glob_match(pattern, name[:]) catch {
      e => raise Refused::Io("invalid glob: \{e}")
    }
    if matched {
      out.push(name)
    }
  }
  out
}

///|
/// 64-bit random-access `@slice.ByteSource` backed by an immutable in-memory file.
struct MemFileSource {
  inner : @slice.BytesSource
}

///|
/// Create a `MemFileSource` from `data`.
pub fn MemFileSource::new(data : BytesView) -> MemFileSource {
  { inner: @slice.BytesSource::of(data), }
}

///|
pub impl @slice.ByteSource for MemFileSource with fn length(self) {
  @slice.ByteSource::length(self.inner)
}

///|
pub impl @slice.ByteSource for MemFileSource with fn read_at(self, offset, dst) {
  @slice.ByteSource::read_at(self.inner, offset, dst)
}

///|
/// Open an existing `MemFs` file as a 64-bit `@slice.ByteSource`.
pub fn MemFs::open_source(
  self : MemFs,
  path : String,
) -> MemFileSource raise Refused {
  let data = self.read(path)
  MemFileSource::new(data[:])
}
