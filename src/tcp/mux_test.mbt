// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "tcp mux: parses HAProxy PROXY v1 and v2 headers" {
  let v1 = @tcp.parse_proxy_v1(
    "PROXY TCP4 203.0.113.7 127.0.0.1 54321 12000\r\n"[:],
  )
  assert_eq(
    v1,
    Some({
      src: "203.0.113.7",
      dst: "127.0.0.1",
      src_port: 54321,
      dst_port: 12000,
    }),
  )
  assert_eq(@tcp.parse_proxy_v1("INVALID"[:]), None)
  let v2_bytes = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x11\x00\x0C\x7F\x00\x00\x01\x7F\x00\x00\x01\x04\xD2\x2E\xE0"
  let v2 = @tcp.parse_proxy_v2(v2_bytes[:])
  assert_eq(
    v2,
    Some(
      (
        { src: "127.0.0.1", dst: "127.0.0.1", src_port: 1234, dst_port: 12000, },
        28,
      ),
    ),
  )
}

///|
async test "tcp mux: distinguishes h2c, http1, and ws without losing bytes" {
  let mux = @tcp.PortMux::new(trust_proxy=true)
  @async.with_task_group(g => {
    let listener = @tcp.listen(host="127.0.0.1", port=0)
    let port = listener.addr().port()
    let seen : Array[@tcp.MuxProto] = []
    let proxies : Array[@tcp.ProxyInfo?] = []
    let server = g.spawn(() => {
      for _ in 0..<3 {
        let (raw, _) = listener.accept()
        let (conn, proto, pinfo) = mux.classify(raw)
        seen.push(proto)
        proxies.push(pinfo)
        conn.close()
      }
    })
    let c1 = @tcp.dial("127.0.0.1", port~)
    let _ = @stream.ByteStream::write(c1, @tcp.h2c_preface[:])
    c1.close()
    let c2 = @tcp.dial("127.0.0.1", port~)
    let _ = @stream.ByteStream::write(
      c2,
      b"PROXY TCP4 198.51.100.2 127.0.0.1 40000 12000\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"[:],
    )
    c2.close()
    let c3 = @tcp.dial("127.0.0.1", port~)
    let _ = @stream.ByteStream::write(
      c3,
      b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n"[:],
    )
    c3.close()
    server.wait()
    listener.close()
    assert_eq(seen.length(), 3)
    assert_eq(seen[0], @tcp.MuxProto::H2c)
    assert_eq(seen[1], @tcp.MuxProto::Http1)
    assert_eq(seen[2], @tcp.MuxProto::Ws)
    assert_eq(proxies[1].map(p => p.src), Some("198.51.100.2"))
  })
}
