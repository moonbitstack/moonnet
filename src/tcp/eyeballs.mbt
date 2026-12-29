// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 8305 §8 recommended Connection Attempt Delay in milliseconds.
pub let eyeballs_delay_ms : Int64 = 250L

///|
/// RFC 8305 §5 recommended Resolution Delay in milliseconds.
pub let resolution_delay_ms : Int64 = 50L

///|
fn tcp_clock_ms() -> Int64 {
  @env.now().reinterpret_as_int64()
}

///|
/// Race TCP connections across `addrs` using `@moondns/resolve.HappyEyeballs` (RFC 8305).
/// The first connection to succeed wins; all in-flight losers are cancelled and closed.
pub async fn dial_eyeballs_addrs(
  addrs : ArrayView[@moonip.Addr],
  port~ : Int32,
  host~ : String = "",
  tls? : @tls.Client,
  now? : Int64,
  resolution_delay_ms~ : Int64 = resolution_delay_ms,
  attempt_delay_ms~ : Int64 = eyeballs_delay_ms,
  keepalive~ : Bool = false,
) -> Conn {
  guard !addrs.is_empty() else {
    abort("dial_eyeballs_addrs: empty address list")
  }
  let start = tcp_clock_ms()
  let he = @dnsresolve.HappyEyeballs::new(
    resolution_delay_ms~,
    attempt_delay_ms~,
  )
  he.feed_addresses(addrs, start)
  let actions = he.poll(start)
  let ordered : Array[@moonip.Addr] = []
  for act in actions {
    match act {
      Attempt(a) => ordered.push(a)
      _ => ()
    }
  }
  for a in addrs {
    if !ordered.contains(a) {
      ordered.push(a)
    }
  }
  if ordered.length() == 1 {
    let target = @socket.Addr::parse(join(ordered[0].to_string(), port))
    let sock = @socket.Tcp::connect(target)
    errdefer sock.close()
    if keepalive {
      sock.enable_keepalive() catch {
        _ => ()
      }
    }
    let sni = if host == "" { ordered[0].to_string() } else { host }
    return match tls {
      Some(cfg) => Conn::client(sock, cfg, sni, now?)
      None => Conn::plain(sock)
    }
  }
  let failures : Array[Error] = []
  let changed = @cond_var.Cond()
  let delay_ms = attempt_delay_ms.to_int()
  @async.with_task_group(g => {
    for i, addr in ordered {
      g.spawn_bg(allow_failure=true, () => {
        let conn = try {
          let target = @socket.Addr::parse(join(addr.to_string(), port))
          let sock = @socket.Tcp::connect(target)
          errdefer sock.close()
          if keepalive {
            sock.enable_keepalive() catch {
              _ => ()
            }
          }
          let sni = if host == "" { addr.to_string() } else { host }
          match tls {
            Some(cfg) => Conn::client(sock, cfg, sni, now?)
            None => Conn::plain(sock)
          }
        } catch {
          e => {
            failures.push(e)
            changed.broadcast()
            return
          }
        }
        g.return_immediately(conn)
      })
      if i + 1 < ordered.length() {
        let before = failures.length()
        ignore(
          @async.with_timeout_opt(delay_ms, () => {
            while failures.length() == before {
              changed.wait()
            }
          }),
        )
      }
    }
    while failures.length() < ordered.length() {
      changed.wait()
    }
    raise failures[failures.length() - 1]
  })
}

///|
/// Resolve IPv6 and IPv4 candidates for `host` and dial them with RFC 8305 Happy Eyeballs v2.
pub async fn dial_eyeballs(
  host : String,
  port~ : Int32,
  tls? : @tls.Client,
  now? : Int64,
  attempt_delay_ms~ : Int64 = eyeballs_delay_ms,
  keepalive~ : Bool = false,
) -> Conn {
  let candidates : Array[@moonip.Addr] = []
  for family in [@socket.OnlyV6, @socket.OnlyV4] {
    let resolved = @socket.Addr::resolve(host, port~, protocol=family) catch {
      _ => continue
    }
    let text = resolved.to_string()
    let ip_part = match text.rev_find(":") {
      Some(idx) =>
        text[:idx].trim_start(chars="[").trim_end(chars="]").to_owned()
      None => text
    }
    let ip = @moonip.Addr::parse(ip_part[:]) catch { _ => continue }
    if !candidates.contains(ip) {
      candidates.push(ip)
    }
  }
  if candidates.is_empty() {
    return dial(host, port~, tls?, now?, keepalive~)
  }
  dial_eyeballs_addrs(
    candidates[:],
    port~,
    host~,
    tls?,
    now?,
    attempt_delay_ms~,
    keepalive~,
  )
}
