// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A WebSocket session over a connection. The exchange is the upgrade: `open` sends the
/// handshake, `response` is the 101, and from then on `read` yields whole messages and
/// `send` writes them.
pub struct Conn {
  sock : @tcp.Conn
  scheme : String
  host : String
  mut target : String
  key : String
  stream : Int32
  mut held : Bytes
  reader : @frame.Reader
  mut opened : Bool
  mut closed : Bool
  mut code : Int32
  mut why : String
  mut head : @spec.Response?
  mut on_ping : ((Bytes) -> Unit)?
  mut on_pong : ((Bytes) -> Unit)?
}

///|
/// Register a callback invoked whenever a Ping control frame arrives (after the automatic Pong
/// reply is sent).
pub fn Conn::on_ping(self : Conn, cb : (Bytes) -> Unit) -> Unit {
  self.on_ping = Some(cb)
}

///|
/// Register a callback invoked whenever a Pong control frame arrives.
pub fn Conn::on_pong(self : Conn, cb : (Bytes) -> Unit) -> Unit {
  self.on_pong = Some(cb)
}

///|
/// Send a Ping control frame carrying `payload` (RFC 6455 §5.5.2).
pub async fn Conn::send_ping(
  self : Conn,
  payload~ : Bytes = b"",
) -> Unit raise @spec.Refused {
  self.frame(@frame.Opcode::Ping, payload)
}

///|
/// Send a Pong control frame carrying `payload` (RFC 6455 §5.5.3).
pub async fn Conn::send_pong(
  self : Conn,
  payload~ : Bytes = b"",
) -> Unit raise @spec.Refused {
  self.frame(@frame.Opcode::Pong, payload)
}

///|
/// The close code and reason the peer gave, once the session has closed; 0 before.
pub fn Conn::close_code(self : Conn) -> Int32 {
  self.code
}

///|
/// The reason the peer gave with its close, empty when it gave none.
pub fn Conn::close_reason(self : Conn) -> String {
  self.why
}

///|
/// Whether the session has closed, from either side.
pub fn Conn::is_closed(self : Conn) -> Bool {
  self.closed
}

///|
/// Put one masked client frame on the wire (RFC 6455 §5.3).
async fn Conn::frame(
  self : Conn,
  opcode : @frame.Opcode,
  payload : Bytes,
) -> Unit raise @spec.Refused {
  let mask = @env.rand(4).unwrap_or(b"\x00\x00\x00\x00")
  let encoded = @frame.Frame::{ fin: true, opcode, payload, }.encode(mask~)
  self.put(encoded)
}

///|
/// Send a UTF-8 text message.
pub async fn Conn::send_text(
  self : Conn,
  text : String,
) -> Unit raise @spec.Refused {
  self.frame(@frame.Opcode::Text, @utf8.encode(text))
}

///|
/// Send a binary message.
pub async fn Conn::send_binary(
  self : Conn,
  bytes : Bytes,
) -> Unit raise @spec.Refused {
  self.frame(@frame.Opcode::Binary, bytes)
}

///|
/// The next message as the protocol states it; `None` once the session has closed.
/// Pings are answered automatically before returning (RFC 6455 §5.5.2).
pub async fn Conn::next(self : Conn) -> @frame.Message? raise @spec.Refused {
  while true {
    if self.decoded() is Some(message) {
      return Some(message)
    }
    guard self.pump() else {
      self.closed = true
      return None
    }
  }
  None
}

///|
/// Answer a ping, notify heartbeat callbacks, echo a close, and return a complete message.
async fn Conn::decoded(self : Conn) -> @frame.Message? raise @spec.Refused {
  while self.held.length() > 0 {
    guard self.parse() is Some((frame, used)) else { return None }
    self.drop(used)
    match frame.opcode {
      @frame.Opcode::Ping => if self.on_ping is Some(cb) { cb(frame.payload) }
      @frame.Opcode::Pong => if self.on_pong is Some(cb) { cb(frame.payload) }
      _ => ()
    }
    let fed = Ok(self.reader.feed(frame)) catch { e => Err(e) }
    let step = match fed {
      Ok(step) => step
      Err(e) => {
        let (code, why) = refused(e)
        self.fail(code, why)
        raise @spec.Refused::Malformed(why)
      }
    }
    match step.reply {
      Some(reply) => self.out(reply)
      None => ()
    }
    match step.message {
      Some(@frame.Message::Close(status~, reason~)) => {
        self.code = status
        self.why = @utf8.decode_lossy(reason[:])
        self.closed = true
        return Some(@frame.Message::Close(status~, reason~))
      }
      Some(message) => return Some(message)
      None => ()
    }
  }
  None
}

///|
/// Put a control reply frame on the wire.
async fn Conn::out(
  self : Conn,
  frame : @frame.Frame,
) -> Unit raise @spec.Refused {
  let mask = @env.rand(4).unwrap_or(b"\x00\x00\x00\x00")
  self.put(frame.encode(mask~))
}

///|
/// Map codec refusal to RFC 6455 §7.4.1 close codes.
fn refused(e : Error) -> (Int32, String) {
  match e {
    @frame.Refused::Protocol(why) => (1002, why)
    @frame.Refused::Payload(why) => (1007, why)
    @frame.Refused::Exceeded(limit~, got~) =>
      (1009, "a message over \{limit} octets: \{got}")
    _ => (1002, "refused")
  }
}

///|
/// End the session with a status code the peer can act on.
async fn Conn::fail(
  self : Conn,
  code : Int32,
  why : String,
) -> Unit raise @spec.Refused {
  if self.closed {
    return
  }
  self.closed = true
  self.code = code
  self.why = why
  self.frame(@frame.Opcode::Close, @frame.close(code, reason=why))
}

///|
/// Decode the next frame at the front of `held`, or `None` while incomplete.
async fn Conn::parse(self : Conn) -> (@frame.Frame, Int32)? raise @spec.Refused {
  let decoded = Ok(@frame.decode(self.held[:], client=false)) catch {
    e => Err(e)
  }
  match decoded {
    Ok(frame) => frame
    Err(e) => {
      let (code, why) = refused(e)
      self.fail(code, why)
      raise @spec.Refused::Malformed(why)
    }
  }
}

///|
fn Conn::drop(self : Conn, used : Int32) -> Unit {
  self.held = self.held[used:].to_owned()
}

///|
async fn Conn::put(self : Conn, bytes : Bytes) -> Unit raise @spec.Refused {
  self.sock.write(bytes) catch {
    e => raise @spec.Refused::Broken("the socket failed: \{e}")
  }
}

///|
async fn Conn::pump(self : Conn) -> Bool raise @spec.Refused {
  let got = Ok(self.sock.read_some()) catch { e => Err(e) }
  match got {
    Ok(Some(bytes)) => {
      self.held = if self.held.length() == 0 {
        bytes
      } else {
        self.held + bytes
      }
      true
    }
    Ok(None) => false
    Err(e) => raise @spec.Refused::Broken("the socket failed: \{e}")
  }
}

///|
/// Perform a two-way Close handshake bounded by `timeout_ms` before closing the TCP socket.
pub async fn Conn::close_timeout(
  self : Conn,
  code~ : Int32 = 1000,
  reason~ : String = "",
  timeout_ms~ : Int32 = 500,
) -> Unit {
  if self.opened && !self.closed {
    self.frame(@frame.Opcode::Close, @frame.close(code, reason~)) catch {
      _ => ()
    }
    ignore(
      @async.with_timeout_opt(timeout_ms, () => {
        while !self.closed {
          let got = self.next() catch { _ => return }
          if got is None {
            return
          }
        }
      }),
    )
  }
  self.closed = true
  self.sock.shutdown() catch {
    _ => ()
  }
  self.sock.close_async()
}

///|
pub impl @sync.AsyncClosable for Conn with fn close_async(self) {
  self.close_timeout()
}
