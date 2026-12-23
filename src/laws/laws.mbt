///|
/// Clamp a connection pool capacity to `[1, 4096]`.
pub fn clamp_pool_size(
  n : Int32,
) -> Int32 where {
  proof_ensure: r => valid_pool_size(r),
} {
  if n < 1 {
    1
  } else if n > 4096 {
    4096
  } else {
    n
  }
}

///|
/// Compute the remaining reconnect backoff duration in milliseconds.
pub fn remaining_backoff_ms(
  elapsed : Int32,
  budget : Int32,
) -> Int32 where {
  proof_require: elapsed >= 0 && budget >= 0 && elapsed <= budget,
  proof_ensure: r => r >= 0 && elapsed + r == budget,
} {
  budget - elapsed
}

///|
/// Verify that a TCP/UDP socket port lies in `[0, 65535]`.
pub fn valid_port_range(
  port : Int32,
) -> Bool where {
  proof_require: port >= 0 && port <= 65535,
  proof_ensure: r => r,
} {
  port >= 0 && port <= 65535
}
