// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The magic the accept key is derived with (RFC 6455 §1.3).
let magic : String = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

///|
/// Connect to `url` (`ws://` or `wss://`) and return a session over it.
/// The upgrade itself happens on `open`.
pub async fn connect(
  url : StringView,
  tls? : @tls.Client,
  now? : Int64,
) -> Conn {
  let parsed = @url.Url::decode(url) catch {
    _ => raise @spec.Refused::Unsupported("a URL this cannot read")
  }
  let secure = match parsed.scheme {
    Some("wss") => true
    Some("ws") => false
    Some(other) =>
      raise @spec.Refused::Unsupported("a scheme this cannot open: \{other}")
    None => raise @spec.Refused::Unsupported("a URL with no scheme")
  }
  guard parsed.host is Some(host) else {
    raise @spec.Refused::Unsupported("a URL with no host")
  }
  let port = parsed.port.unwrap_or(if secure { 443 } else { 80 })
  let sock = @tcp.dial(host, port~, tls?, now?)
  Conn::new(
    sock,
    if secure {
      "wss"
    } else {
      "ws"
    },
    if port == 80 || port == 443 {
      host
    } else {
      authority(host, port)
    },
  )
}

///|
fn authority(host : String, port : Int32) -> String {
  if host.contains(":") && !host.has_prefix("[") {
    "[\{host}]:\{port}"
  } else {
    "\{host}:\{port}"
  }
}

///|
/// A session over a connection that is already open to the server.
pub fn client(
  sock : @tcp.Conn,
  host~ : String,
  scheme~ : String = "ws",
) -> Conn {
  Conn::new(sock, scheme, host)
}

///|
fn Conn::new(sock : @tcp.Conn, scheme : String, host : String) -> Conn {
  {
    sock,
    scheme,
    host,
    target: "/",
    key: key_of(
      @env.rand(16).unwrap_or(
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
      ),
    ),
    stream: 1,
    held: b"",
    reader: @frame.Reader::new(),
    opened: false,
    closed: false,
    code: 0,
    why: "",
    head: None,
    on_ping: None,
    on_pong: None,
  }
}

///|
fn key_of(random : Bytes) -> String {
  @base64.encode(random)
}

///|
fn accept_of(key : String) -> String {
  @base64.encode(@sha1.hash(@utf8.encode(key + magic)[:]))
}

///|
/// Read the HTTP/1.1 upgrade reply head up to the blank line.
async fn Conn::head(self : Conn) -> @spec.Response {
  guard self.sock.read_until("\r\n\r\n") is Some(text) else {
    raise @spec.Refused::Closed
  }
  let response = try {
    let (head, _) = @http1.response(@utf8.encode(text + "\r\n\r\n")[:])
    head
  } catch {
    @http1.Partial =>
      raise @spec.Refused::Malformed("a head that stopped at the blank line")
    @http1.Malformed(why) => raise @spec.Refused::Malformed(why)
    @http1.Smuggled(why) => raise @spec.Refused::Malformed("smuggled: \{why}")
    @http1.Order(why) => raise @spec.Refused::Malformed("out of order: \{why}")
    @http1.Version(why) => raise @spec.Refused::Unsupported("version: \{why}")
    @http1.Coding(why) => raise @spec.Refused::Unsupported("coding: \{why}")
    @http1.Exceeded(limit~, got~) =>
      raise @spec.Refused::Malformed("a head over \{limit} octets: \{got}")
  }
  {
    status: response.status,
    fields: response.fields.map(h => {
      let (name, value) = h.ascii()
      @spec.Field::new(name, value)
    }),
  }
}

///|
/// Build the RFC 6455 §4.1 HTTP Upgrade request.
fn Conn::handshake(self : Conn, request : @spec.Request) -> Bytes {
  let fields : Array[@header.Header] = [
    @header.Header::of("Host", self.host),
    @header.Header::of("Upgrade", "websocket"),
    @header.Header::of("Connection", "Upgrade"),
    @header.Header::of("Sec-WebSocket-Key", self.key),
    @header.Header::of("Sec-WebSocket-Version", "13"),
  ]
  for field in request.fields {
    let key = field.key()
    if key != "host" &&
      key != "upgrade" &&
      key != "connection" &&
      key != "sec-websocket-key" &&
      key != "sec-websocket-version" {
      fields.push(@header.Header::of(field.name, field.value))
    }
  }
  @http1.Request::of(
    "GET",
    self.target,
    fields~,
    version="HTTP/1.1",
    keep_alive=true,
  ).encode()
}

///|
pub impl @spec.Conn for Conn with fn open(self, request) {
  if self.opened {
    raise @spec.Refused::Unsupported("the session is open already")
  }
  self.target = if request.target == "" { "/" } else { request.target }
  self.put(self.handshake(request))
  let head = self.head()
  if head.status != 101 {
    raise @spec.Refused::Unsupported(
      "the server answered \{head.status}, not 101",
    )
  }
  let accept = @spec.find(head.fields, "sec-websocket-accept").unwrap_or("")
  if accept != accept_of(self.key) {
    raise @spec.Refused::Malformed(
      "a Sec-WebSocket-Accept that does not match the key",
    )
  }
  self.opened = true
  self.head = Some(head)
  match request.body {
    @spec.Body::Bytes(bytes) =>
      if bytes.length() > 0 {
        self.frame(@frame.Opcode::Binary, bytes)
      }
    _ => ()
  }
  { id: self.stream, }
}

///|
pub impl @spec.Conn for Conn with fn send(self, stream, bytes, end~) {
  if !self.opened || self.closed || stream.id != self.stream {
    raise @spec.Refused::Closed
  }
  if bytes.length() > 0 {
    self.frame(@frame.Opcode::Binary, bytes)
  }
  if end {
    self.frame(@frame.Opcode::Close, @frame.close(1000))
    self.closed = true
  }
}

///|
pub impl @spec.Conn for Conn with fn response(self, at) {
  let _ = at
  match self.head {
    Some(head) => head
    None => raise @spec.Refused::Closed
  }
}

///|
pub impl @spec.Conn for Conn with fn read(self, at) {
  let _ = at
  guard self.opened else { return None }
  if self.closed {
    return None
  }
  match self.next() {
    Some(@frame.Message::Text(text)) => Some(@utf8.encode(text))
    Some(@frame.Message::Binary(bytes)) => Some(bytes)
    Some(@frame.Message::Close(..)) => None
    None => None
  }
}

///|
pub impl @spec.Conn for Conn with fn trailers(self, at) {
  let _ = (self, at)
  []
}

///|
pub impl @spec.Conn for Conn with fn is_ready(self) {
  !self.opened && !self.closed
}

///|
pub impl @spec.Conn for Conn with fn kind(self) {
  let _ = self
  "ws"
}

///|
pub impl @spec.Conn for Conn with fn close(self) {
  self.close_timeout()
}

///|
pub extend Conn with @spec.Conn::{
  open,
  send,
  response,
  read,
  trailers,
  is_ready,
  kind,
  close,
}
