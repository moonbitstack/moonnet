// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
async test "tcp eyeballs: races candidate addresses and connects to live peer" {
  @async.with_task_group(g => {
    let listener = @tcp.listen(host="127.0.0.1", port=0)
    let port = listener.addr().port()
    g.spawn_bg(() => {
      let (conn, _) = listener.accept()
      defer conn.close()
      let _ = @stream.ByteStream::write(conn, b"ok"[:])
      let _ = @stream.ByteStream::read(conn, 16)
    })
    let good_ip = @moonip.Addr::parse("127.0.0.1"[:])
    let conn = @tcp.dial_eyeballs_addrs(
      [good_ip][:],
      port~,
      attempt_delay_ms=50L,
    )
    defer conn.close()
    let got = @stream.ByteStream::read(conn, 16)
    assert_eq(got, b"ok")
    listener.close()
  })
}
