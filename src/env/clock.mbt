// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Open explicit clock capability contract, isolating wall time and waits from ambient globals.
pub(open) trait Clock {
  /// Current Unix timestamp in milliseconds.
  fn now_ms(Self) -> Int64

  /// Current Unix timestamp in nanoseconds.
  fn now_ns(Self) -> Int64

  /// Suspend execution for `ms` milliseconds.
  async fn sleep_ms(Self, Int32) -> Unit
}

///|
/// Convert a `Clock`'s current timestamp to `@moondate.Instant`.
pub fn instant(clock : &Clock) -> @moondate.Instant {
  @moondate.Instant::from_unix_nanos(clock.now_ns())
}

///|
/// Real host clock backed by `moonbitlang/core/env`.
pub struct SystemClock {
  priv_tag : Int32
}

///|
/// Create a `SystemClock`.
pub fn SystemClock::new() -> SystemClock {
  { priv_tag: 0, }
}

///|
pub impl Clock for SystemClock with fn now_ms(_self) {
  @coreenv.now().reinterpret_as_int64()
}

///|
pub impl Clock for SystemClock with fn now_ns(_self) {
  @coreenv.now().reinterpret_as_int64() * 1_000_000L
}

///|
pub impl Clock for SystemClock with fn sleep_ms(_self, ms) {
  let _ = ms
}

///|
/// Deterministic manually-controlled clock for four-target tests and simulations.
pub struct FakeClock {
  mut current_ns : Int64
  slept : Array[Int32]
}

///|
/// Create a `FakeClock` starting at `start_ms` Unix milliseconds.
pub fn FakeClock::new(start_ms~ : Int64 = 0L) -> FakeClock {
  { current_ns: start_ms * 1_000_000L, slept: [], }
}

///|
/// Create a `FakeClock` starting at `start_ns` Unix nanoseconds.
pub fn FakeClock::from_ns(start_ns : Int64) -> FakeClock {
  { current_ns: start_ns, slept: [], }
}

///|
/// Advance the clock by `ms` milliseconds.
pub fn FakeClock::advance_ms(self : FakeClock, ms : Int64) -> Unit {
  if ms > 0L {
    self.current_ns += ms * 1_000_000L
  }
}

///|
/// Advance the clock by `ns` nanoseconds.
pub fn FakeClock::advance_ns(self : FakeClock, ns : Int64) -> Unit {
  if ns > 0L {
    self.current_ns += ns
  }
}

///|
/// Set the clock directly to `ms` Unix milliseconds.
pub fn FakeClock::set_ms(self : FakeClock, ms : Int64) -> Unit {
  self.current_ns = ms * 1_000_000L
}

///|
/// Set the clock directly to `ns` Unix nanoseconds.
pub fn FakeClock::set_ns(self : FakeClock, ns : Int64) -> Unit {
  self.current_ns = ns
}

///|
/// Recorded sleep durations in milliseconds requested via `sleep_ms`.
pub fn FakeClock::slept(self : FakeClock) -> Array[Int32] {
  self.slept.copy()
}

///|
pub impl Clock for FakeClock with fn now_ms(self) {
  self.current_ns / 1_000_000L
}

///|
pub impl Clock for FakeClock with fn now_ns(self) {
  self.current_ns
}

///|
pub impl Clock for FakeClock with fn sleep_ms(self, ms) {
  if ms > 0 {
    self.slept.push(ms)
    self.current_ns += ms.to_int64() * 1_000_000L
  }
}
