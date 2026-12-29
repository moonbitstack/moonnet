// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// DNS resolver error.
#derive(Eq, @debug.Debug)
pub(all) suberror Refused {
  Wire(@moondns.Refused)
  InvalidName(String)
  MismatchedId(want~ : Int32, got~ : Int32)
  ServerFailure(rcode~ : Int32)
  Transport(String)
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Wire(_) | InvalidName(_) | MismatchedId(..) => @moonward.ErrorClass::Refused
    ServerFailure(..) | Transport(_) => @moonward.ErrorClass::Broken
  }
}

///|
/// Open asynchronous DNS packet exchange transport (UDP, TCP, DoT, DoH, or mock).
pub(open) trait Transport {
  async fn exchange(Self, BytesView) -> Bytes raise Refused
}

///|
/// In-memory mock `Transport` for deterministic tests.
struct MockTransport {
  handler : async (BytesView) -> Bytes raise Refused
}

///|
/// Create a `MockTransport` from an async packet handler.
pub fn MockTransport::new(
  handler : async (BytesView) -> Bytes raise Refused,
) -> MockTransport {
  { handler, }
}

///|
pub impl Transport for MockTransport with fn exchange(self, query) {
  (self.handler)(query)
}

///|
/// Asynchronous DNS resolver validating response IDs and RCodes via `@moondns`.
struct Resolver {
  transport : &Transport
  mut next_id : Int32
}

///|
/// Create a `Resolver` over any `Transport`.
pub fn Resolver::new(transport : &Transport, seed_id~ : Int32 = 1) -> Resolver {
  { transport, next_id: seed_id & 0xFFFF, }
}

///|
fn Resolver::alloc_id(self : Resolver) -> Int32 {
  let id = self.next_id & 0xFFFF
  self.next_id = (self.next_id + 1) & 0xFFFF
  id
}

///|
/// Send a DNS query for `(host, qtype)` and return the validated `@moondns.Message`.
pub async fn Resolver::query(
  self : Resolver,
  host : StringView,
  qtype : @moondns.RecordType,
  rd~ : Bool = true,
) -> @moondns.Message raise Refused {
  let name = @moondns.Name::parse(host) catch { e => raise Refused::Wire(e) }
  let id = self.alloc_id()
  let req = @moondns.Message::query(id~, name, qtype, rd~)
  let wire = req.encode() catch { e => raise Refused::Wire(e) }
  let reply_wire = self.transport.exchange(wire[:])
  let resp = @moondns.Message::decode(reply_wire[:]) catch {
    e => raise Refused::Wire(e)
  }
  if resp.header.id != id {
    raise Refused::MismatchedId(want=id, got=resp.header.id)
  }
  let rc = resp.header.rcode.to_int()
  if rc != 0 && rc != 3 {
    raise Refused::ServerFailure(rcode=rc)
  }
  resp
}

///|
/// Resolve IPv4 `A` records for `host`.
pub async fn Resolver::resolve_a(
  self : Resolver,
  host : StringView,
) -> Array[@moonip.Addr] raise Refused {
  let resp = self.query(host, @moondns.RecordType::A)
  let out : Array[@moonip.Addr] = []
  for rr in resp.answers {
    match rr.rdata {
      A(addr) => out.push(addr)
      _ => ()
    }
  }
  out
}

///|
/// Resolve IPv6 `AAAA` records for `host`.
pub async fn Resolver::resolve_aaaa(
  self : Resolver,
  host : StringView,
) -> Array[@moonip.Addr] raise Refused {
  let resp = self.query(host, @moondns.RecordType::AAAA)
  let out : Array[@moonip.Addr] = []
  for rr in resp.answers {
    match rr.rdata {
      AAAA(addr) => out.push(addr)
      _ => ()
    }
  }
  out
}

///|
/// Resolve `TXT` records for `host` as decoded byte chunks.
pub async fn Resolver::resolve_txt(
  self : Resolver,
  host : StringView,
) -> Array[Bytes] raise Refused {
  let resp = self.query(host, @moondns.RecordType::TXT)
  let out : Array[Bytes] = []
  for rr in resp.answers {
    match rr.rdata {
      TXT(chunks) =>
        for chunk in chunks {
          out.push(chunk)
        }
      _ => ()
    }
  }
  out
}

///|
/// Resolve `MX` `(preference, exchange)` records for `host`.
pub async fn Resolver::resolve_mx(
  self : Resolver,
  host : StringView,
) -> Array[(Int32, String)] raise Refused {
  let resp = self.query(host, @moondns.RecordType::MX)
  let out : Array[(Int32, String)] = []
  for rr in resp.answers {
    match rr.rdata {
      MX(preference~, exchange~) => out.push((preference, exchange.to_ascii()))
      _ => ()
    }
  }
  out
}

///|
/// Resolve `SRV` `(priority, weight, port, target)` records for `host`.
pub async fn Resolver::resolve_srv(
  self : Resolver,
  host : StringView,
) -> Array[(Int32, Int32, Int32, String)] raise Refused {
  let resp = self.query(host, @moondns.RecordType::SRV)
  let out : Array[(Int32, Int32, Int32, String)] = []
  for rr in resp.answers {
    match rr.rdata {
      SRV(priority~, weight~, port~, target~) =>
        out.push((priority, weight, port, target.to_ascii()))
      _ => ()
    }
  }
  out
}

///|
/// Resolve RFC 8659 `CAA` `(flags, tag, value)` records for `host`.
pub async fn Resolver::resolve_caa(
  self : Resolver,
  host : StringView,
) -> Array[(Int32, String, Bytes)] raise Refused {
  let resp = self.query(host, @moondns.RecordType::CAA)
  let out : Array[(Int32, String, Bytes)] = []
  for rr in resp.answers {
    match rr.rdata {
      CAA(flags~, tag~, value~) => out.push((flags, tag, value))
      _ => ()
    }
  }
  out
}

///|
/// Resolve RFC 9460 `HTTPS` `(priority, target, params)` records for `host`.
pub async fn Resolver::resolve_https(
  self : Resolver,
  host : StringView,
) -> Array[(Int32, String, Array[@moondns.SvcParam])] raise Refused {
  let resp = self.query(host, @moondns.RecordType::HTTPS)
  let out : Array[(Int32, String, Array[@moondns.SvcParam])] = []
  for rr in resp.answers {
    match rr.rdata {
      HTTPS(priority~, target~, params~) =>
        out.push((priority, target.to_ascii(), params))
      _ => ()
    }
  }
  out
}

///|
/// Load and parse a hosts file from any `&@vfs.Fs`.
pub fn load_hosts(
  fs : &@vfs.Fs,
  path~ : String = "/etc/hosts",
) -> @moondns.HostsTable {
  let bytes = fs.read(path) catch {
    _ => return @moondns.HostsTable::parse(""[:])
  }
  @moondns.HostsTable::parse(@utf8.decode_lossy(bytes[:])[:])
}

///|
/// Load and parse a `resolv.conf` file from any `&@vfs.Fs`.
pub fn load_resolv(
  fs : &@vfs.Fs,
  path~ : String = "/etc/resolv.conf",
) -> @moondns.ResolvConf {
  let bytes = fs.read(path) catch { _ => return @moondns.ResolvConf::default() }
  @moondns.ResolvConf::parse(@utf8.decode_lossy(bytes[:])[:])
}
