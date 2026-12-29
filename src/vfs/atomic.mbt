// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Write `data` to `path` via a same-directory temporary file so readers never observe a
/// truncated file on partial write failure.
pub fn write_atomic(
  fs : &Fs,
  path : String,
  data : BytesView,
  suffix~ : String = ".tmp",
) -> Unit raise Refused {
  let target = norm_path(path)
  if target == "/" {
    raise Refused::IsADir(path=target)
  }
  let temp = target + suffix
  fs.write(temp, data)
  errdefer (fs.remove(temp) catch { _ => () })
  let verified = fs.read(temp)
  if verified.length() != data.length() {
    raise Refused::Io("atomic staging length mismatch: " + target)
  }
  fs.write(target, verified[:])
  fs.remove(temp) catch {
    _ => ()
  }
}

///|
/// Read-only capability decorator that rejects every mutating operation with `Permission`.
pub struct ReadOnlyFs {
  inner : &Fs
}

///|
/// Wrap `inner` in a read-only `Fs`.
pub fn ReadOnlyFs::new(inner : &Fs) -> ReadOnlyFs {
  { inner, }
}

///|
pub impl Fs for ReadOnlyFs with fn read(self, path) {
  self.inner.read(path)
}

///|
pub impl Fs for ReadOnlyFs with fn write(_self, path, _data) {
  raise Refused::Permission(path~)
}

///|
pub impl Fs for ReadOnlyFs with fn exists(self, path) {
  self.inner.exists(path)
}

///|
pub impl Fs for ReadOnlyFs with fn stat(self, path) {
  self.inner.stat(path)
}

///|
pub impl Fs for ReadOnlyFs with fn list(self, path) {
  self.inner.list(path)
}

///|
pub impl Fs for ReadOnlyFs with fn mkdir(_self, path) {
  raise Refused::Permission(path~)
}

///|
pub impl Fs for ReadOnlyFs with fn remove(_self, path) {
  raise Refused::Permission(path~)
}

///|
/// Copy-on-write diff entry recorded by `OverlayFs`.
#derive(Eq, @debug.Debug)
pub(all) enum Change {
  Write(path~ : String, size~ : Int64)
  Delete(path~ : String)
  Mkdir(path~ : String)
}

///|
/// Copy-on-write sandbox overlay: `lower` stays strictly read-only while all writes,
/// directory creations, and deletions land in the in-memory `upper` layer and whiteout set.
pub struct OverlayFs {
  lower : &Fs
  upper : MemFs
  whiteouts : Map[String, Bool]
  created_dirs : Map[String, Bool]
}

///|
/// Create an `OverlayFs` stacked over a read-only `lower` backend.
pub fn OverlayFs::new(lower : &Fs) -> OverlayFs {
  { lower, upper: MemFs::new(), whiteouts: Map([]), created_dirs: Map([]), }
}

///|
/// Whether `path` has been masked (deleted) in the overlay layer.
pub fn OverlayFs::is_deleted(self : OverlayFs, path : String) -> Bool {
  let p = norm_path(path) catch { _ => return false }
  self.is_whiteout(p)
}

///|
fn OverlayFs::is_whiteout(self : OverlayFs, norm : String) -> Bool {
  if self.whiteouts.contains(norm) {
    return true
  }
  let mut cur = norm
  while cur != "/" {
    cur = parent_dir(cur)
    if self.whiteouts.contains(cur) {
      return true
    }
  }
  false
}

///|
/// Discard all upper-layer writes and deletions, restoring the clean `lower` view.
pub fn OverlayFs::reset(self : OverlayFs) -> Unit {
  self.upper.files.clear()
  self.upper.dirs.clear()
  self.upper.dirs["/"] = true
  self.whiteouts.clear()
  self.created_dirs.clear()
}

///|
/// Return a sorted snapshot of pending mutations relative to `lower`.
pub fn OverlayFs::diff(self : OverlayFs) -> Array[Change] {
  let out : Array[Change] = []
  for path, data in self.upper.files {
    out.push(Change::Write(path~, size=data.length().to_int64()))
  }
  for path, _ in self.whiteouts {
    out.push(Change::Delete(path~))
  }
  for path, _ in self.created_dirs {
    if !self.whiteouts.contains(path) {
      out.push(Change::Mkdir(path~))
    }
  }
  out.sort_by((a, b) => {
    let pa = match a {
      Write(path~, ..) | Delete(path~) | Mkdir(path~) => path
    }
    let pb = match b {
      Write(path~, ..) | Delete(path~) | Mkdir(path~) => path
    }
    pa.compare(pb)
  })
  out
}

///|
pub impl Fs for OverlayFs with fn read(self, path) {
  let p = norm_path(path)
  if self.upper.files.contains(p) {
    return self.upper.read(p)
  }
  if self.upper.dirs.contains(p) && p != "/" {
    raise Refused::IsADir(path=p)
  }
  if self.is_whiteout(p) {
    raise Refused::NotFound(path=p)
  }
  self.lower.read(p)
}

///|
pub impl Fs for OverlayFs with fn write(self, path, data) {
  let p = norm_path(path)
  if p == "/" {
    raise Refused::IsADir(path=p)
  }
  self.whiteouts.remove(p)
  self.upper.write(p, data)
}

///|
pub impl Fs for OverlayFs with fn exists(self, path) {
  let p = norm_path(path) catch { _ => return false }
  if self.upper.files.contains(p) || (p != "/" && self.upper.dirs.contains(p)) {
    return true
  }
  if self.is_whiteout(p) {
    return false
  }
  self.lower.exists(p)
}

///|
pub impl Fs for OverlayFs with fn stat(self, path) {
  let p = norm_path(path)
  if self.upper.files.contains(p) {
    return self.upper.stat(p)
  }
  if p != "/" && self.upper.dirs.contains(p) {
    return { kind: Kind::Dir, size: 0L, }
  }
  if self.is_whiteout(p) {
    raise Refused::NotFound(path=p)
  }
  self.lower.stat(p)
}

///|
pub impl Fs for OverlayFs with fn list(self, path) {
  let p = norm_path(path)
  if self.upper.files.contains(p) {
    raise Refused::NotADir(path=p)
  }
  let seen : Map[String, Bool] = Map([])
  let out : Array[String] = []
  let prefix = if p == "/" { "/" } else { p + "/" }
  let lower_ok = !self.is_whiteout(p) && self.lower.exists(p)
  if lower_ok {
    let entries = self.lower.list(p)
    for name in entries {
      let child = prefix + name
      if !self.is_whiteout(child) && !seen.contains(name) {
        seen[name] = true
        out.push(name)
      }
    }
  } else if !self.upper.dirs.contains(p) {
    raise Refused::NotFound(path=p)
  }
  if self.upper.dirs.contains(p) {
    for name in self.upper.list(p) {
      if !seen.contains(name) {
        seen[name] = true
        out.push(name)
      }
    }
  }
  out.sort_by((a, b) => a.lexical_compare(b))
  out
}

///|
pub impl Fs for OverlayFs with fn mkdir(self, path) {
  let p = norm_path(path)
  if p == "/" {
    return
  }
  self.whiteouts.remove(p)
  self.upper.mkdir(p)
  self.created_dirs[p] = true
}

///|
pub impl Fs for OverlayFs with fn remove(self, path) {
  let p = norm_path(path)
  if p == "/" {
    raise Refused::Permission(path=p)
  }
  let in_upper = self.upper.exists(p)
  let in_lower = !self.is_whiteout(p) && self.lower.exists(p)
  if !in_upper && !in_lower {
    raise Refused::NotFound(path=p)
  }
  if in_upper {
    self.upper.remove(p)
    self.created_dirs.remove(p)
  }
  if in_lower {
    self.whiteouts[p] = true
  }
}
