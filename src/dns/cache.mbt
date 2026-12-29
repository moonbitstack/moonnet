// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct Flight {
  done : @cond_var.Cond
  mut finished : Bool
  mut result : Result[@moondns.Message, Refused]?
}

///|
fn Flight::new() -> Flight {
  { done: @cond_var.Cond(), finished: false, result: None, }
}

///|
/// `@moonkart`-backed DNS cache supporting positive RR minimum TTL, RFC 2308 negative TTL,
/// and async Singleflight coalescing for concurrent identical lookups.
pub struct DnsCache {
  entries : @moonkart.Cache[String, @moondns.Message]
  inflight : Map[String, Flight]
  clock : () -> Int64
  max_ttl_ns : Int64
  neg_ttl_ns : Int64
}

///|
/// Create a `DnsCache` with `cap` entries, clock in nanoseconds, and TTL bounds in seconds.
pub fn DnsCache::new(
  cap~ : Int64 = 1024L,
  clock~ : () -> Int64 = () => @env.now().reinterpret_as_int64() * 1_000_000L,
  max_ttl_sec~ : Int64 = 3600L,
  neg_ttl_sec~ : Int64 = 60L,
) -> DnsCache {
  {
    entries: @moonkart.lru_cache(cap~, clock~),
    inflight: Map([]),
    clock,
    max_ttl_ns: max_ttl_sec * 1_000_000_000L,
    neg_ttl_ns: neg_ttl_sec * 1_000_000_000L,
  }
}

///|
fn cache_key(host : StringView, qtype : @moondns.RecordType) -> String {
  host.trim().to_lower().to_owned() + ":" + qtype.to_u16().to_string()
}

///|
fn min_answer_ttl_ns(
  resp : @moondns.Message,
  max_ttl_ns : Int64,
  neg_ttl_ns : Int64,
) -> Int64 {
  if resp.answers.is_empty() {
    let neg = @dnsresolve.negative_cache_ttl(resp.authorities[:]).to_int64() *
      1_000_000_000L
    let chosen = if neg > 0L { neg } else { neg_ttl_ns }
    return if chosen < max_ttl_ns { chosen } else { max_ttl_ns }
  }
  let mut min_sec = resp.answers[0].ttl.to_int64()
  for i in 1..<resp.answers.length() {
    let t = resp.answers[i].ttl.to_int64()
    if t < min_sec {
      min_sec = t
    }
  }
  let ns = min_sec * 1_000_000_000L
  if ns <= 0L {
    0L
  } else if ns < max_ttl_ns {
    ns
  } else {
    max_ttl_ns
  }
}

///|
/// Lookup a cached response at the cache's current clock time.
pub fn DnsCache::get(
  self : DnsCache,
  host : StringView,
  qtype : @moondns.RecordType,
) -> @moondns.Message? {
  self.entries.get_at(cache_key(host, qtype), (self.clock)())
}

///|
/// Store `resp` with positive or negative TTL computed from its records.
pub fn DnsCache::put(
  self : DnsCache,
  host : StringView,
  qtype : @moondns.RecordType,
  resp : @moondns.Message,
) -> Unit {
  let ttl = min_answer_ttl_ns(resp, self.max_ttl_ns, self.neg_ttl_ns)
  if ttl > 0L {
    let _ = self.entries.set_at_ns(
      cache_key(host, qtype),
      resp,
      (self.clock)(),
      expire_after=ttl,
    )
  }
}

///|
/// Number of currently cached entries.
pub fn DnsCache::size(self : DnsCache) -> Int64 {
  self.entries.size()
}

///|
/// Execute `loader` with Singleflight deduplication: concurrent callers for the same
/// `(host, qtype)` share a single in-flight call.
pub async fn DnsCache::get_or_load(
  self : DnsCache,
  host : StringView,
  qtype : @moondns.RecordType,
  loader : async () -> @moondns.Message raise Refused,
) -> @moondns.Message raise Refused {
  let key = cache_key(host, qtype)
  if self.entries.get_at(key, (self.clock)()) is Some(hit) {
    return hit
  }
  if self.inflight.get(key) is Some(flight) {
    while !flight.finished {
      flight.done.wait()
    }
    return match flight.result {
      Some(Ok(msg)) => msg
      Some(Err(e)) => raise e
      None => raise Refused::Transport("singleflight cancelled")
    }
  }
  let flight = Flight::new()
  self.inflight[key] = flight
  let outcome = try {
    let msg = loader()
    self.put(host, qtype, msg)
    Ok(msg)
  } catch {
    e => Err(e)
  }
  flight.result = Some(outcome)
  flight.finished = true
  self.inflight.remove(key)
  flight.done.broadcast()
  match outcome {
    Ok(msg) => msg
    Err(e) => raise e
  }
}

///|
/// High-level resolver chaining `HostsTable` -> `DnsCache` (Singleflight + TTL) -> `Resolver`.
pub struct CachedResolver {
  resolver : Resolver
  cache : DnsCache
  hosts : @moondns.HostsTable
}

///|
/// Create a `CachedResolver` combining `hosts`, `cache`, and `resolver`.
pub fn CachedResolver::new(
  resolver : Resolver,
  cache~ : DnsCache = DnsCache::new(),
  hosts~ : @moondns.HostsTable = @moondns.HostsTable::parse(""[:]),
) -> CachedResolver {
  { resolver, cache, hosts, }
}

///|
/// Query `(host, qtype)` through `DnsCache` with Singleflight coalescing.
pub async fn CachedResolver::query(
  self : CachedResolver,
  host : StringView,
  qtype : @moondns.RecordType,
) -> @moondns.Message raise Refused {
  self.cache.get_or_load(host, qtype, () => self.resolver.query(host, qtype))
}

///|
/// Resolve IPv4 `A` records, checking `hosts` before hitting cache and transport.
pub async fn CachedResolver::resolve_a(
  self : CachedResolver,
  host : StringView,
) -> Array[@moonip.Addr] raise Refused {
  let local_hits : Array[@moonip.Addr] = []
  for addr in self.hosts.lookup(host) {
    if addr.is_v4() {
      local_hits.push(addr)
    }
  }
  if !local_hits.is_empty() {
    return local_hits
  }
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
