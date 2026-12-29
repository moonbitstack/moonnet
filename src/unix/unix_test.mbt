// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
async test "unix: listener and client roundtrip and close cleanup" {
  let id = @env.now()
  let path = if @env.get_env_var("TEMP") is Some(tmp) {
    tmp + "/mn-\{id}.sock"
  } else if @env.get_env_var("TMPDIR") is Some(tmp) {
    tmp + "/mn-\{id}.sock"
  } else {
    "/tmp/mn-\{id}.sock"
  }
  let listener = @unix.UnixListener::bind(path)
  let client = @unix.UnixConn::connect(path)
  let server = listener.accept()
  let cs : &@stream.ByteStream = client
  let ss : &@stream.ByteStream = server
  let payload = b"hello-unix-domain-socket"
  let written = cs.write(payload[:])
  assert_eq(written, payload.length())
  let got = ss.read(64)
  assert_eq(got, payload)
  // Close via AsyncClosable.
  let c_close : &@sync.AsyncClosable = client
  let s_close : &@sync.AsyncClosable = server
  let l_close : &@sync.AsyncClosable = listener
  c_close.close_async()
  s_close.close_async()
  l_close.close_async()
  assert_eq(client.is_closed(), true)
  assert_eq(server.is_closed(), true)
}
