// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// What makes two connections interchangeable: the host, the port, and the protocol ALPN
/// settled on. A connection kept under one key is never handed out for another.
#derive(Eq, Debug)
pub(all) struct Key {
  host : String
  port : Int32
  alpn : String
}

///|
pub fn Key::new(host : String, port : Int32, alpn~ : String) -> Key {
  { host, port, alpn, }
}

///|
pub extend Key with Eq::{equal, not_equal}

///|
pub extend Key with Debug::{to_repr}

///|
/// Whether `key` carries multiplexed protocols (`h2` / `h3`) that share a single connection
/// across concurrent streams.
fn Key::is_multiplex(self : Key) -> Bool {
  self.alpn == "h2" || self.alpn == "h3"
}

///|
/// What a reused connection is asked before it is handed out again.
#derive(Eq, Debug)
pub(all) enum Liveness {
  /// Nothing: a connection that served an exchange is taken on trust until the next one fails.
  None_
  /// A read that does not wait. A peer that has closed is dropped; unread bytes stay buffered.
  Peek
}

///|
pub extend Liveness with Eq::{equal, not_equal}

///|
pub extend Liveness with Debug::{to_repr}

///|
/// How a pool behaves.
#derive(Eq, Debug)
pub(all) struct Config {
  /// How long an idle connection lives in milliseconds.
  idle : Int32
  /// How many idle connections one key may keep.
  max_idle : Int32
  /// How many connections the pool may hold open at once.
  max_total : Int32
  /// Whether a reused connection is checked first.
  liveness : Liveness
  /// How long a caller waits for a slot when the pool is full, in milliseconds.
  wait : Int32
  /// Maximum concurrent streams sharing one `h2`/`h3` connection.
  max_streams : Int32
}

///|
pub extend Config with Eq::{equal, not_equal}

///|
pub extend Config with Debug::{to_repr}

///|
/// Default pool presets.
pub let defaults : Config = {
  idle: 30000,
  max_idle: 8,
  max_total: 64,
  liveness: Liveness::Peek,
  wait: 5000,
  max_streams: 128,
}

///|
/// Three-layer `@moonknob` config merge: `defaults` <- `config` <- flat keyword overrides.
#callsite(autofill(loc))
pub fn Config::resolve(
  config? : Config,
  idle? : Int32,
  max_idle? : Int32,
  max_total? : Int32,
  liveness? : Liveness,
  wait? : Int32,
  max_streams? : Int32,
  wins~ : @moonknob.Wins = @moonknob.Wins::Extra,
  clash~ : @moonknob.OnClash[Config] = @moonknob.OnClash::Ignore,
  loc~ : SourceLoc,
) -> Config {
  let base = config.unwrap_or(defaults)
  let m = @moonknob.Merge::new(wins)
  let merged : Config = {
    idle: m.pick("idle", base.idle, idle),
    max_idle: m.pick("max_idle", base.max_idle, max_idle),
    max_total: m.pick("max_total", base.max_total, max_total),
    liveness: m.pick("liveness", base.liveness, liveness),
    wait: m.pick("wait", base.wait, wait),
    max_streams: m.pick("max_streams", base.max_streams, max_streams),
  }
  m.settle(clash, base, merged, "pool.Config", loc~)
}

///|
/// Convert this pool `Config` into `@moonpool.Limits`.
pub fn Config::limits(self : Config) -> @moonpool.Limits {
  @moonpool.Limits::new(
    size=self.max_total,
    idle=self.max_idle,
    keep=@moonpool.forever,
  )
}

///|
/// What a pool will not do.
#derive(Eq, Debug)
pub(all) suberror Refused {
  /// The pool is full and no slot came free in time.
  Busy
  /// The pool was closed.
  Closed
  /// Opening a connection failed.
  Failed(String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Busy => @moonward.ErrorClass::Exceeded
    Closed | Failed(_) => @moonward.ErrorClass::Broken
  }
}

///|
/// A socket and the connection that presents it as the contract.
pub struct Opened {
  raw : @tcp.Conn
  conn : &@spec.Conn
}

///|
pub fn Opened::new(raw : @tcp.Conn, conn : &@spec.Conn) -> Opened {
  { raw, conn, }
}

///|
/// Connection pool keyed by `(host, port, alpn)` supporting both HTTP/1.1 keep-alive pooling
/// and HTTP/2 & HTTP/3 single-connection multi-stream sharing.
pub struct Pool {
  open : async (Key) -> Opened
  config : Config
  mut idle : Map[String, Array[Idle]]
  mut shared : Map[String, Array[Shared]]
  mut total : Int32
  changed : @cond_var.Cond
  mut closed : Bool
}

///|
pub fn Pool::new(
  open : async (Key) -> Opened,
  config~ : Config = defaults,
) -> Pool {
  {
    open,
    config,
    idle: Map([]),
    shared: Map([]),
    total: 0,
    changed: @cond_var.Cond(),
    closed: false,
  }
}

///|
/// Acquire a connection for `key`. For `h2`/`h3`, active connections below `max_streams` are
/// shared across concurrent callers without opening a new socket.
pub async fn Pool::get(self : Pool, key : Key) -> Handout raise Refused {
  let text = key.text()
  while true {
    if self.closed {
      raise Closed
    }
    if key.is_multiplex() {
      if self.find_shared(text) is Some(s) {
        s.in_flight += 1
        return Handout::shared(self, key, s)
      }
    } else if self.take_idle(text) is Some(entry) {
      if entry.until < now() {
        entry.raw.close()
        self.total -= 1
        continue
      }
      if self.config.liveness is Liveness::Peek {
        let alive = entry.raw.is_alive(wait=1) catch { _ => false }
        if !alive {
          entry.raw.close()
          self.total -= 1
          continue
        }
      }
      return Handout::new(self, key, entry.raw, entry.conn)
    }
    if self.total < self.config.max_total {
      self.total += 1
      let opened = (self.open)(key) catch {
        e => {
          self.total -= 1
          self.changed.broadcast()
          raise Failed("\{e}")
        }
      }
      if key.is_multiplex() {
        let s : Shared = {
          raw: opened.raw,
          conn: opened.conn,
          in_flight: 1,
          broken: false,
          until: now() + self.config.idle.to_int64(),
        }
        let list = match self.shared.get(text) {
          Some(xs) => xs
          None => {
            let xs : Array[Shared] = []
            self.shared[text] = xs
            xs
          }
        }
        list.push(s)
        return Handout::shared(self, key, s)
      }
      return Handout::new(self, key, opened.raw, opened.conn)
    }
    let woke = @async.with_timeout_opt(self.config.wait, () => {
      self.changed.wait()
    }) catch {
      _ => None
    }
    if woke is None {
      raise Busy
    }
  }
  raise Busy
}

///|
/// How many connections are idle under `key` (including unshared-idle `h2`/`h3` connections).
pub fn Pool::idle(self : Pool, key : Key) -> Int32 {
  let text = key.text()
  let mut count = match self.idle.get(text) {
    Some(kept) => kept.length()
    None => 0
  }
  if self.shared.get(text) is Some(list) {
    for s in list {
      if s.in_flight == 0 && !s.broken {
        count += 1
      }
    }
  }
  count
}

///|
/// How many connections the pool holds open, in use or idle.
pub fn Pool::total(self : Pool) -> Int32 {
  self.total
}

///|
/// Close every idle connection and refuse further use.
pub fn Pool::close(self : Pool) -> Unit {
  self.closed = true
  for _, kept in self.idle {
    for entry in kept {
      entry.raw.close()
      self.total -= 1
    }
  }
  self.idle = Map([])
  for _, list in self.shared {
    for s in list {
      if s.in_flight == 0 {
        s.raw.close()
        self.total -= 1
      } else {
        s.broken = true
      }
    }
  }
  self.shared = Map([])
  self.changed.broadcast()
}

///|
pub impl @sync.Closable for Pool with fn close_sync(self) {
  self.close()
}
