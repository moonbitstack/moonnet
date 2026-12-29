// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct Idle {
  raw : @tcp.Conn
  conn : &@spec.Conn
  until : Int64
}

///|
struct Shared {
  raw : @tcp.Conn
  conn : &@spec.Conn
  mut in_flight : Int32
  mut broken : Bool
  mut until : Int64
}

///|
fn Key::text(self : Key) -> String {
  "\{self.host}:\{self.port}/\{self.alpn}"
}

///|
fn now() -> Int64 {
  @env.now().reinterpret_as_int64()
}

///|
fn Pool::find_shared(self : Pool, text : String) -> Shared? {
  guard self.shared.get(text) is Some(list) else { return None }
  let ts = now()
  let mut i = list.length() - 1
  while i >= 0 {
    let s = list[i]
    if s.broken || (s.in_flight == 0 && s.until < ts) {
      let _ = list.remove(i)
      if s.in_flight == 0 {
        s.raw.close()
        self.total -= 1
      }
    } else if s.in_flight < self.config.max_streams {
      return Some(s)
    }
    i -= 1
  }
  None
}

///|
enum Standing {
  InUse
  Broken
  Returned
}

///|
/// A loaned connection from a `Pool`; closing returns it (or decrements its shared stream count).
pub struct Handout {
  pool : Pool
  key : Key
  raw : @tcp.Conn
  conn : &@spec.Conn
  shared : Shared?
  mut standing : Standing
}

///|
fn Handout::new(
  pool : Pool,
  key : Key,
  raw : @tcp.Conn,
  conn : &@spec.Conn,
) -> Handout {
  { pool, key, raw, conn, shared: None, standing: InUse, }
}

///|
fn Handout::shared(pool : Pool, key : Key, s : Shared) -> Handout {
  { pool, key, raw: s.raw, conn: s.conn, shared: Some(s), standing: InUse, }
}

///|
fn Handout::live(self : Handout) -> &@spec.Conn raise @spec.Refused {
  guard self.standing is InUse else { raise @spec.Refused::Closed }
  self.conn
}

///|
pub impl @spec.Conn for Handout with fn open(self, request) {
  let conn = self.live()
  errdefer {
    self.standing = Broken
  }
  conn.open(request)
}

///|
pub impl @spec.Conn for Handout with fn send(self, stream, bytes, end~) {
  let conn = self.live()
  errdefer {
    self.standing = Broken
  }
  conn.send(stream, bytes, end~)
}

///|
pub impl @spec.Conn for Handout with fn response(self, stream) {
  let conn = self.live()
  errdefer {
    self.standing = Broken
  }
  conn.response(stream)
}

///|
pub impl @spec.Conn for Handout with fn read(self, stream) {
  let conn = self.live()
  errdefer {
    self.standing = Broken
  }
  conn.read(stream)
}

///|
pub impl @spec.Conn for Handout with fn trailers(self, stream) {
  let conn = self.live() catch { _ => return [] }
  conn.trailers(stream)
}

///|
pub impl @spec.Conn for Handout with fn is_ready(self) {
  guard self.standing is InUse else { return false }
  self.conn.is_ready()
}

///|
pub impl @spec.Conn for Handout with fn kind(self) {
  self.conn.kind()
}

///|
pub impl @spec.Conn for Handout with fn close(self) {
  match self.standing {
    Returned => ()
    Broken | InUse => {
      let ok = self.standing is InUse
      self.standing = Returned
      match self.shared {
        Some(s) => {
          if !ok {
            s.broken = true
          }
          self.pool.release_shared(self.key, s)
        }
        None => {
          let reusable = ok && self.conn.is_ready()
          if reusable {
            self.pool.recycle(self.key, self.raw, self.conn)
          } else {
            self.conn.close() catch {
              _ => ()
            }
            self.pool.discard()
          }
        }
      }
    }
  }
}

///|
pub extend Handout with @spec.Conn::{
  open,
  send,
  response,
  read,
  trailers,
  is_ready,
  kind,
  close,
}

///|
fn Pool::release_shared(self : Pool, key : Key, s : Shared) -> Unit {
  if s.in_flight > 0 {
    s.in_flight -= 1
  }
  s.until = now() + self.config.idle.to_int64()
  if s.in_flight == 0 && (self.closed || s.broken) {
    let text = key.text()
    if self.shared.get(text) is Some(list) {
      let mut i = 0
      while i < list.length() {
        if list[i].raw.is_closed() || list[i].broken || self.closed {
          if list[i].in_flight == 0 {
            let dead = list.remove(i)
            dead.raw.close()
            self.total -= 1
            continue
          }
        }
        i += 1
      }
    }
  }
  self.changed.broadcast()
}

///|
fn Pool::recycle(
  self : Pool,
  key : Key,
  raw : @tcp.Conn,
  conn : &@spec.Conn,
) -> Unit {
  if self.closed {
    raw.close()
    self.total -= 1
    self.changed.broadcast()
    return
  }
  let text = key.text()
  let kept = match self.idle.get(text) {
    Some(kept) => kept
    None => {
      let fresh : Array[Idle] = []
      self.idle[text] = fresh
      fresh
    }
  }
  kept.push({ raw, conn, until: now() + self.config.idle.to_int64(), })
  while kept.length() > self.config.max_idle {
    let oldest = kept.remove(0)
    oldest.raw.close()
    self.total -= 1
  }
  self.changed.broadcast()
}

///|
fn Pool::discard(self : Pool) -> Unit {
  self.total -= 1
  self.changed.broadcast()
}

///|
fn Pool::take_idle(self : Pool, text : String) -> Idle? {
  match self.idle.get(text) {
    Some(kept) =>
      if kept.length() == 0 {
        None
      } else {
        Some(kept.remove(kept.length() - 1))
      }
    None => None
  }
}
