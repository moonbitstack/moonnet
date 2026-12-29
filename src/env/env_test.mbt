// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "env: FakeClock advances deterministically and builds Instant" {
  let clock = @env.FakeClock::new(start_ms=1_700_000_000_000L)
  let c : &@env.Clock = clock
  assert_eq(c.now_ms(), 1_700_000_000_000L)
  assert_eq(c.now_ns(), 1_700_000_000_000_000_000L)
  let t0 = @env.instant(c)
  assert_eq(t0.epoch(), 1_700_000_000L)
  clock.advance_ms(2500L)
  assert_eq(c.now_ms(), 1_700_000_002_500L)
  let t1 = @env.instant(c)
  assert_eq(t1.subsec_nanos(), 500_000_000)
}

///|
test "env: MapEnv isolates vars and cwd" {
  let env = @env.MapEnv::new(
    entries=Map([("NO_PROXY", "localhost,127.0.0.1")]),
    cwd="/srv",
  )
  let e : &@env.Env = env
  assert_eq(e.get_var("NO_PROXY"), Some("localhost,127.0.0.1"))
  assert_eq(e.get_var("HTTP_PROXY"), None)
  assert_eq(e.cwd(), "/srv")
  env.set_var("HTTP_PROXY", "http://127.0.0.1:8080")
  assert_eq(e.vars().length(), 2)
  env.unset_var("NO_PROXY")
  assert_eq(e.get_var("NO_PROXY"), None)
  env.set_cwd("/tmp")
  assert_eq(e.cwd(), "/tmp")
}
