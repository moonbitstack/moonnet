///|
test "laws: pool size and backoff bounds" {
  assert_eq(@laws.clamp_pool_size(0), 1)
  assert_eq(@laws.clamp_pool_size(64), 64)
  assert_eq(@laws.clamp_pool_size(99999), 4096)
  assert_eq(@laws.remaining_backoff_ms(120, 500), 380)
  assert_eq(@laws.valid_port_range(12000), true)
}

///|
test "laws: close ordering, vfs depth floor, and peek cursor bounds" {
  assert_eq(@laws.close_step(false, false), false)
  assert_eq(@laws.close_step(false, true), false)
  assert_eq(@laws.close_step(true, false), false)
  assert_eq(@laws.close_step(true, true), true)
  assert_eq(@laws.vfs_step_depth(0, true), 0)
  assert_eq(@laws.vfs_step_depth(2, true), 1)
  assert_eq(@laws.vfs_step_depth(2, false), 3)
  assert_eq(@laws.peek_advance(3, 10, 4), 7)
  assert_eq(@laws.peek_advance(3, 10, 50), 10)
}
