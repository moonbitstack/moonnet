// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "dns: load_hosts and load_resolv from MemFs" {
  let mem = @vfs.MemFs::new()
  mem.write("/etc/hosts", b"127.0.0.1 app.local\n"[:])
  mem.write(
    "/etc/resolv.conf",
    b"nameserver 1.1.1.1\nsearch corp.internal\n"[:],
  )
  let hosts = @dns.load_hosts(mem)
  let addrs = hosts.lookup("app.local"[:])
  assert_eq(addrs.length(), 1)
  assert_eq(addrs[0].to_string(), "127.0.0.1")
  let conf = @dns.load_resolv(mem)
  assert_eq(conf.nameservers.length(), 1)
  assert_eq(conf.search, ["corp.internal"])
}

///|
async test "dns: DnsCache coalesces concurrent queries via Singleflight and honors TTL" {
  let mut calls = 0
  let now_ns = [1_000_000_000L]
  let transport = @dns.MockTransport::new(raw => {
    calls += 1
    @async.sleep(10)
    let req = @moondns.Message::decode(raw) catch {
      e => raise @dns.Refused::Wire(e)
    }
    let name = @moondns.Name::parse("example.test"[:]) catch {
      e => raise @dns.Refused::Wire(e)
    }
    let ip = @moonip.Addr::parse("192.0.2.10"[:]) catch {
      _ => raise @dns.Refused::InvalidName("bad ip")
    }
    let ans : @moondns.ResourceRecord = {
      name,
      rtype: @moondns.RecordType::A,
      rclass: @moondns.RecordClass::IN,
      cache_flush: false,
      ttl: 30U,
      rdata: @moondns.RData::A(ip),
    }
    let resp : @moondns.Message = {
      header: { ..req.header, qr: true, aa: true, ra: true, ancount: 1, },
      questions: req.questions,
      answers: [ans],
      authorities: [],
      additionals: [],
    }
    resp.encode() catch {
      e => raise @dns.Refused::Wire(e)
    }
  })
  let cache = @dns.DnsCache::new(clock=() => now_ns[0])
  let resolver = @dns.CachedResolver::new(@dns.Resolver::new(transport), cache~)
  @async.with_task_group(g => {
    for _ in 0..<20 {
      g.spawn_bg(() => {
        let addrs = resolver.resolve_a("example.test"[:])
        assert_eq(addrs.length(), 1)
        assert_eq(addrs[0].to_string(), "192.0.2.10")
      })
    }
  })
  assert_eq(calls, 1)
  // Still valid inside 30s TTL.
  now_ns[0] += 10_000_000_000L
  let cached = resolver.resolve_a("example.test"[:])
  assert_eq(cached.length(), 1)
  assert_eq(calls, 1)
  // Expired after 30s TTL -> triggers second lookup.
  now_ns[0] += 25_000_000_000L
  let fresh = resolver.resolve_a("example.test"[:])
  assert_eq(fresh.length(), 1)
  assert_eq(calls, 2)
}
