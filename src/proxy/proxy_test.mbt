// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "proxy: NO_PROXY matches wildcards, CIDR prefixes, and domain suffixes" {
  let rule = @proxy.ProxyRule::parse(
    "localhost, 127.0.0.0/8, .internal.local, corp.dev",
  )
  assert_eq(rule.bypasses("localhost"[:]), true)
  assert_eq(rule.bypasses("127.0.42.1"[:]), true)
  assert_eq(rule.bypasses("api.internal.local"[:]), true)
  assert_eq(rule.bypasses("corp.dev"[:]), true)
  assert_eq(rule.bypasses("svc.corp.dev"[:]), true)
  assert_eq(rule.bypasses("example.com"[:]), false)
  let all = @proxy.ProxyRule::parse("*"[:])
  assert_eq(all.bypasses("example.com"[:]), true)
}

///|
async test "proxy: Socks5Dialer completes CONNECT handshake with domain ATYP" {
  @async.with_task_group(g => {
    let listener = @tcp.listen(host="127.0.0.1", port=0)
    let port = listener.addr().port()
    g.spawn_bg(() => {
      let (srv, _) = listener.accept()
      defer srv.close()
      let _ = @io.Reader::read_exactly(srv, 3)
      @io.Writer::write(srv, b"\x05\x00")
      let req = @io.Reader::read_exactly(srv, 4)
      assert_eq(req[1], b'\x01')
      assert_eq(req[3], b'\x03')
      let n = @io.Reader::read_exactly(srv, 1)[0].to_int()
      let _ = @io.Reader::read_exactly(srv, n + 2)
      @io.Writer::write(srv, b"\x05\x00\x00\x01\x7F\x00\x00\x01\x00\x50")
      @io.Writer::write(srv, b"tunnel-ok")
    })
    let dialer = @proxy.Socks5Dialer::new("127.0.0.1", port)
    let conn = @proxy.Dialer::dial(dialer, "example.com", port=443)
    defer conn.close()
    let got = @io.Reader::read_some(conn, max_len=32)
    assert_eq(got, Some(b"tunnel-ok"))
    listener.close()
  })
}

///|
async test "proxy: HttpConnectDialer completes RFC 9110 CONNECT tunnel" {
  @async.with_task_group(g => {
    let listener = @tcp.listen(host="127.0.0.1", port=0)
    let port = listener.addr().port()
    g.spawn_bg(() => {
      let (srv, _) = listener.accept()
      defer srv.close()
      let head = @io.Reader::read_until(srv, "\r\n\r\n")
      assert_eq(
        head.unwrap_or("").has_prefix("CONNECT example.com:443 HTTP/1.1"),
        true,
      )
      @io.Writer::write(srv, b"HTTP/1.1 200 Connection Established\r\n\r\nping")
    })
    let dialer = @proxy.HttpConnectDialer::new(
      "127.0.0.1",
      port,
      auth_header=@proxy.basic_auth("alice", "secret"),
    )
    let conn = @proxy.Dialer::dial(dialer, "example.com", port=443)
    defer conn.close()
    let got = @io.Reader::read_some(conn, max_len=16)
    assert_eq(got, Some(b"ping"))
    listener.close()
  })
}
