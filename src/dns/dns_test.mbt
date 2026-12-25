// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
async test "Resolver decodes A records and rejects mismatched txn IDs" {
  let addr = @moonip.Addr::parse("93.184.216.34")
  let name = @moondns.Name::parse("example.com")
  let ok_transport = @dns.MockTransport::new(req_wire => {
    let req = @moondns.Message::decode(req_wire) catch {
      e => raise @dns.Refused::Wire(e)
    }
    let resp : @moondns.Message = {
      header: { ..req.header, qr: true, ancount: 1, },
      questions: req.questions,
      answers: [
        {
          name,
          rtype: @moondns.RecordType::A,
          rclass: @moondns.RecordClass::IN,
          cache_flush: false,
          ttl: 60U,
          rdata: @moondns.RData::A(addr),
        },
      ],
      authorities: [],
      additionals: [],
    }
    resp.encode() catch {
      e => raise @dns.Refused::Wire(e)
    }
  })
  let resolver = @dns.Resolver::new(ok_transport, seed_id=77)
  let addrs = resolver.resolve_a("example.com")
  assert_eq(addrs, [addr])

  let bad_id_transport = @dns.MockTransport::new(req_wire => {
    let req = @moondns.Message::decode(req_wire) catch {
      e => raise @dns.Refused::Wire(e)
    }
    let resp : @moondns.Message = {
      header: { ..req.header, id: req.header.id + 1, qr: true, },
      questions: req.questions,
      answers: [],
      authorities: [],
      additionals: [],
    }
    resp.encode() catch {
      e => raise @dns.Refused::Wire(e)
    }
  })
  let bad_resolver = @dns.Resolver::new(bad_id_transport, seed_id=10)
  let mismatch = try {
    ignore(bad_resolver.resolve_a("example.com"))
    false
  } catch {
    @dns.Refused::MismatchedId(want=10, got=11) => true
    _ => false
  }
  assert_true(mismatch)
}

///|
async test "Resolver decodes RFC 8659 CAA and RFC 9460 HTTPS records" {
  let name = @moondns.Name::parse("example.com")
  let caa_transport = @dns.MockTransport::new(req_wire => {
    let req = @moondns.Message::decode(req_wire) catch {
      e => raise @dns.Refused::Wire(e)
    }
    let resp : @moondns.Message = {
      header: { ..req.header, qr: true, ancount: 1, },
      questions: req.questions,
      answers: [
        {
          name,
          rtype: @moondns.RecordType::CAA,
          rclass: @moondns.RecordClass::IN,
          cache_flush: false,
          ttl: 300U,
          rdata: @moondns.RData::CAA(
            flags=0,
            tag="issue",
            value=b"letsencrypt.org",
          ),
        },
      ],
      authorities: [],
      additionals: [],
    }
    resp.encode() catch {
      e => raise @dns.Refused::Wire(e)
    }
  })
  let caa_res = @dns.Resolver::new(caa_transport, seed_id=88)
  let caa = caa_res.resolve_caa("example.com")
  assert_eq(caa, [(0, "issue", b"letsencrypt.org")])

  let https_transport = @dns.MockTransport::new(req_wire => {
    let req = @moondns.Message::decode(req_wire) catch {
      e => raise @dns.Refused::Wire(e)
    }
    let resp : @moondns.Message = {
      header: { ..req.header, qr: true, ancount: 1, },
      questions: req.questions,
      answers: [
        {
          name,
          rtype: @moondns.RecordType::HTTPS,
          rclass: @moondns.RecordClass::IN,
          cache_flush: false,
          ttl: 300U,
          rdata: @moondns.RData::HTTPS(
            priority=1,
            target=@moondns.Name::root(),
            params=[{ key: 1, value: b"\x02h3\x02h2", }],
          ),
        },
      ],
      authorities: [],
      additionals: [],
    }
    resp.encode() catch {
      e => raise @dns.Refused::Wire(e)
    }
  })
  let https_res = @dns.Resolver::new(https_transport, seed_id=99)
  let https = https_res.resolve_https("example.com")
  assert_eq(https.length(), 1)
  assert_eq(https[0].0, 1)
  assert_eq(https[0].2, [{ key: 1, value: b"\x02h3\x02h2", }])
}
