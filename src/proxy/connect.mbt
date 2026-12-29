// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 9110 §9.3.6 HTTP `CONNECT` tunnel dialer supporting optional `Proxy-Authorization`
/// and TLS-wrapped proxy connections.
pub struct HttpConnectDialer {
  proxy_host : String
  proxy_port : Int32
  proxy_tls : @tls.Client?
  auth_header : String?
  upstream : &Dialer
}

///|
/// Create an `HttpConnectDialer` targeting `proxy_host:proxy_port`.
pub fn HttpConnectDialer::new(
  proxy_host : String,
  proxy_port : Int32,
  proxy_tls? : @tls.Client,
  auth_header? : String,
  upstream~ : &Dialer = DirectDialer::new(),
) -> HttpConnectDialer {
  { proxy_host, proxy_port, proxy_tls, auth_header, upstream, }
}

///|
/// Format an HTTP Basic `Proxy-Authorization` header value.
pub fn basic_auth(user : String, pass : String) -> String {
  let raw = @utf8.encode("\{user}:\{pass}"[:])
  "Basic " + @base64.encode(raw)
}

///|
fn connect_authority(host : String, port : Int32) -> String {
  if host.contains(":") && !host.has_prefix("[") {
    "[\{host}]:\{port}"
  } else {
    "\{host}:\{port}"
  }
}

///|
fn parse_http_status(line : StringView) -> Int32? {
  match line.find(" ") {
    Some(idx) => {
      let rest = line[idx + 1:].trim_start()
      if rest.length() < 3 {
        return None
      }
      let mut code = 0
      for i in 0..<3 {
        let ch = rest[i].to_int().unsafe_to_char()
        if ch < '0' || ch > '9' {
          return None
        }
        code = code * 10 + (ch.to_int() - '0'.to_int())
      }
      Some(code)
    }
    None => None
  }
}

///|
pub impl Dialer for HttpConnectDialer with fn dial(self, host, port~) {
  let base = self.upstream.dial(self.proxy_host, port=self.proxy_port)
  let conn = match self.proxy_tls {
    Some(cfg) =>
      base.upgrade(cfg, self.proxy_host) catch {
        e => {
          base.close()
          raise Refused::Transport("\{e}")
        }
      }
    None => base
  }
  errdefer conn.close()
  let target = connect_authority(host, port)
  let auth_line = match self.auth_header {
    Some(val) => "Proxy-Authorization: \{val}\r\n"
    None => ""
  }
  let req = "CONNECT \{target} HTTP/1.1\r\nHost: \{target}\r\n\{auth_line}\r\n"
  conn.write(@utf8.encode(req[:])) catch {
    e => raise Refused::Transport("\{e}")
  }
  let head_opt = conn.read_until("\r\n\r\n") catch {
    e => raise Refused::Transport("\{e}")
  }
  guard head_opt is Some(head) else {
    raise Refused::Protocol("EOF while reading HTTP CONNECT response")
  }
  let status_line = match head.find("\r\n") {
    Some(idx) => head[:idx]
    None => head[:]
  }
  guard parse_http_status(status_line) is Some(code) else {
    raise Refused::Protocol("malformed HTTP CONNECT status line")
  }
  if code < 200 || code >= 300 {
    raise Refused::Rejected(code~, reason=status_line.to_owned())
  }
  conn
}
