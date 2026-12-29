// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Three-layer `@moonknob` configuration for outbound TCP/TLS/QUIC dials.
#derive(Eq, Debug)
pub(all) struct DialConfig {
  timeout_ms : Int32
  attempt_delay_ms : Int32
  keepalive : Bool
  nodelay : Bool
}

///|
pub extend DialConfig with Eq::{equal, not_equal}

///|
pub extend DialConfig with Debug::{to_repr}

///|
/// Default outbound dial presets.
pub let dial_defaults : DialConfig = {
  timeout_ms: 30000,
  attempt_delay_ms: 250,
  keepalive: true,
  nodelay: true,
}

///|
/// Merge `dial_defaults` <- `config` <- flat keyword overrides via `@moonknob`.
#callsite(autofill(loc))
pub fn DialConfig::resolve(
  config? : DialConfig,
  timeout_ms? : Int32,
  attempt_delay_ms? : Int32,
  keepalive? : Bool,
  nodelay? : Bool,
  wins~ : @moonknob.Wins = @moonknob.Wins::Extra,
  clash~ : @moonknob.OnClash[DialConfig] = @moonknob.OnClash::Ignore,
  loc~ : SourceLoc,
) -> DialConfig {
  let base = config.unwrap_or(dial_defaults)
  let m = @moonknob.Merge::new(wins)
  let merged : DialConfig = {
    timeout_ms: m.pick("timeout_ms", base.timeout_ms, timeout_ms),
    attempt_delay_ms: m.pick(
      "attempt_delay_ms",
      base.attempt_delay_ms,
      attempt_delay_ms,
    ),
    keepalive: m.pick("keepalive", base.keepalive, keepalive),
    nodelay: m.pick("nodelay", base.nodelay, nodelay),
  }
  m.settle(clash, base, merged, "moonnet.DialConfig", loc~)
}

///|
/// Three-layer `@moonknob` configuration for inbound listeners and servers.
#derive(Eq, Debug)
pub(all) struct ServeConfig {
  host : String
  port : Int32
  reuse_addr : Bool
  handshake_ms : Int32
  cleartext : Bool
  trust_proxy : Bool
}

///|
pub extend ServeConfig with Eq::{equal, not_equal}

///|
pub extend ServeConfig with Debug::{to_repr}

///|
/// Default server listener presets (loopback `127.0.0.1:12000`).
pub let serve_defaults : ServeConfig = {
  host: @tcp.host,
  port: @tcp.port,
  reuse_addr: true,
  handshake_ms: @tcp.handshake,
  cleartext: false,
  trust_proxy: false,
}

///|
/// Merge `serve_defaults` <- `config` <- flat keyword overrides via `@moonknob`.
#callsite(autofill(loc))
pub fn ServeConfig::resolve(
  config? : ServeConfig,
  host? : String,
  port? : Int32,
  reuse_addr? : Bool,
  handshake_ms? : Int32,
  cleartext? : Bool,
  trust_proxy? : Bool,
  wins~ : @moonknob.Wins = @moonknob.Wins::Extra,
  clash~ : @moonknob.OnClash[ServeConfig] = @moonknob.OnClash::Ignore,
  loc~ : SourceLoc,
) -> ServeConfig {
  let base = config.unwrap_or(serve_defaults)
  let m = @moonknob.Merge::new(wins)
  let merged : ServeConfig = {
    host: m.pick("host", base.host, host),
    port: m.pick("port", base.port, port),
    reuse_addr: m.pick("reuse_addr", base.reuse_addr, reuse_addr),
    handshake_ms: m.pick("handshake_ms", base.handshake_ms, handshake_ms),
    cleartext: m.pick("cleartext", base.cleartext, cleartext),
    trust_proxy: m.pick("trust_proxy", base.trust_proxy, trust_proxy),
  }
  m.settle(clash, base, merged, "moonnet.ServeConfig", loc~)
}

///|
/// Classify any `moonnet` error implementing `@moonward.ErrorClassified` into its retry/breaker
/// bucket (`Refused`, `Exceeded`, or `Broken`).
pub fn[E : @moonward.ErrorClassified] error_class(
  err : E,
) -> @moonward.ErrorClass {
  err.error_class()
}
