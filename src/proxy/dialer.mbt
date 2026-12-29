// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Proxy dialing error.
#derive(Eq, @debug.Debug)
pub(all) suberror Refused {
  AuthFailed(String)
  Protocol(String)
  Rejected(code~ : Int32, reason~ : String)
  Transport(String)
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    AuthFailed(_) | Protocol(_) | Rejected(..) => @moonward.ErrorClass::Refused
    Transport(_) => @moonward.ErrorClass::Broken
  }
}

///|
/// Open dialer contract enabling arbitrary proxy composition (direct, SOCKS5, HTTP CONNECT, SSH).
pub(open) trait Dialer {
  async fn dial(Self, host : String, port~ : Int32) -> @tcp.Conn raise Refused
}

///|
/// Direct TCP dialer with no proxy hop.
pub struct DirectDialer {
  keepalive : Bool
}

///|
/// Create a `DirectDialer`.
pub fn DirectDialer::new(keepalive~ : Bool = false) -> DirectDialer {
  { keepalive, }
}

///|
pub impl Dialer for DirectDialer with fn dial(self, host, port~) {
  @tcp.dial(host, port~, keepalive=self.keepalive) catch {
    e => raise Refused::Transport("\{e}")
  }
}

///|
/// `NO_PROXY` matcher supporting wildcard `*`, CIDR prefixes via `@moonip`, exact hostnames,
/// and domain suffixes (e.g. `.example.com` or `example.com`).
pub struct ProxyRule {
  wildcard : Bool
  cidrs : Array[@moonip.Prefix]
  domains : Array[String]
}

///|
/// Parse a comma-separated `NO_PROXY` specification.
pub fn ProxyRule::parse(spec : StringView) -> ProxyRule {
  let mut wildcard = false
  let cidrs : Array[@moonip.Prefix] = []
  let domains : Array[String] = []
  for part in spec.to_owned().split(",") {
    let entry = part.trim().to_lower().to_owned()
    if entry == "" {
      continue
    }
    if entry == "*" {
      wildcard = true
      continue
    }
    if entry.contains("/") {
      let parsed = Some(@moonip.Prefix::parse(entry[:], strict=false)) catch {
        _ => None
      }
      if parsed is Some(p) {
        cidrs.push(p)
        continue
      }
    }
    domains.push(entry)
  }
  { wildcard, cidrs, domains, }
}

///|
/// Whether `host` should bypass the proxy according to this rule.
pub fn ProxyRule::bypasses(self : ProxyRule, host : StringView) -> Bool {
  if self.wildcard {
    return true
  }
  let clean = host
    .trim()
    .trim_start(chars="[")
    .trim_end(chars="]")
    .to_lower()
    .to_owned()
  if clean == "" {
    return false
  }
  let ip_opt = Some(@moonip.Addr::parse(clean[:])) catch { _ => None }
  if ip_opt is Some(ip) {
    for cidr in self.cidrs {
      if cidr.contains(ip) {
        return true
      }
    }
  }
  for dom in self.domains {
    if dom == clean {
      return true
    }
    if dom.has_prefix(".") {
      if clean.has_suffix(dom) {
        return true
      }
    } else if clean.has_suffix("." + dom) {
      return true
    }
  }
  false
}

///|
/// Router that delegates bypassed hosts to `direct` and all other hosts to `proxy`.
pub struct RoutingDialer {
  proxy : &Dialer
  direct : &Dialer
  rule : ProxyRule
}

///|
/// Create a `RoutingDialer` governed by a `ProxyRule`.
pub fn RoutingDialer::new(
  proxy : &Dialer,
  rule : ProxyRule,
  direct~ : &Dialer = DirectDialer::new(),
) -> RoutingDialer {
  { proxy, direct, rule, }
}

///|
pub impl Dialer for RoutingDialer with fn dial(self, host, port~) {
  if self.rule.bypasses(host[:]) {
    self.direct.dial(host, port~)
  } else {
    self.proxy.dial(host, port~)
  }
}
