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
