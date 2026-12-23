///|
test "moonnet formal laws" {
  assert_eq(@laws.clamp_pool_size(0), 1)
  assert_eq(@laws.clamp_pool_size(9000), 4096)
  assert_eq(@laws.clamp_pool_size(64), 64)
  assert_eq(@laws.remaining_backoff_ms(250, 1000), 750)
  assert_true(@laws.valid_port_range(443))
}
