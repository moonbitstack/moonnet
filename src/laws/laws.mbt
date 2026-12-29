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

///|
/// Decide whether the underlying socket handle may be closed under IOCP-safe ordering:
/// closing is only permitted after pending reads have been cancelled.
pub fn close_step(
  read_cancelled : Bool,
  request_close : Bool,
) -> Bool where {
  proof_ensure: r => close_ordered(read_cancelled, r) && (!r || request_close),
} {
  request_close && read_cancelled
}

///|
/// Compute the normalized VFS path depth after processing one segment step (`..` pops to floor 0).
pub fn vfs_step_depth(
  depth : Int32,
  is_parent : Bool,
) -> Int32 where {
  proof_require: depth >= 0,
  proof_ensure: r => r >= 0,
} {
  if is_parent {
    if depth > 0 {
      depth - 1
    } else {
      0
    }
  } else {
    depth + 1
  }
}

///|
/// Advance the `starts_with` peek buffer cursor without escaping `[0, ahead_len]`.
pub fn peek_advance(
  pos : Int32,
  ahead_len : Int32,
  take : Int32,
) -> Int32 where {
  proof_require: valid_peek_cursor(pos, ahead_len) && take >= 0,
  proof_ensure: r => valid_peek_cursor(r, ahead_len),
} {
  let rem = ahead_len - pos
  if take >= rem {
    ahead_len
  } else {
    pos + take
  }
}
