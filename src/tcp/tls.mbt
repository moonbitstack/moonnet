// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The server side of a TLS connection, returned once the handshake is done. A handshake the
/// client fails raises the alert, after it has been sent. `now`, in seconds since the epoch, is
/// what tickets are issued and judged at and a client's certificate is judged at; the system clock
/// when not given.
pub async fn Conn::server(
  sock : @socket.Tcp,
  config : @tls.Server,
  rand? : (Int32) -> Bytes,
  now? : Int64,
) -> Conn {
  let tls = @tls.Conn::server(
    config,
    rand=rand.unwrap_or(entropy),
    now=now.unwrap_or(clock()),
  )
  Conn::new(sock, Some(tls))..handshake()
}

///|
/// The client side of a TLS connection to `host`, returned once the handshake is done and the
/// server's chain has been judged under `config`. `now`, in seconds since the epoch, is the time
/// the chain is judged at; the system clock when not given.
pub async fn Conn::client(
  sock : @socket.Tcp,
  config : @tls.Client,
  host : String,
  rand? : (Int32) -> Bytes,
  now? : Int64,
) -> Conn {
  let tls = @tls.Conn::client(
    config,
    host,
    rand=rand.unwrap_or(entropy),
    now=now.unwrap_or_else(clock),
  )
  Conn::new(sock, Some(tls))..handshake()
}

///|
/// What a connection will not do.
#derive(Eq, Debug)
pub(all) suberror Refused {
  /// `secure` or `upgrade` on a connection that is TLS already.
  Secured
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Secured => @moonward.ErrorClass::Refused
  }
}

///|
/// Run the server side of a TLS handshake on a connection that is still in the clear, starting
/// from what a sniff has already read ahead, and return the TLS connection once it is done. This
/// is how one port serves TLS and the clear: look with `opens_tls`, then secure the ones that do.
///
/// A connection that is already TLS raises `Refused::Secured`.
pub async fn Conn::secure(
  self : Conn,
  config : @tls.Server,
  rand? : (Int32) -> Bytes,
  now? : Int64,
) -> Conn {
  guard self.tls is None else { raise Secured }
  let tls = @tls.Conn::server(
    config,
    rand=rand.unwrap_or(entropy),
    now=now.unwrap_or(clock()),
  )
  let ahead = self.ahead[self.at:]
  if ahead.length() > 0 {
    tls.receive(ahead)
  }
  Conn::new(self.sock, Some(tls))..handshake()
}

///|
/// Run the client side of a TLS handshake on a connection that is still in the clear, and
/// return the TLS connection once it is done: the STARTTLS of SMTP, IMAP and POP3, after the
/// server agreed. Octets already read ahead in the clear are dropped, since nothing protected
/// them (RFC 3207 §4.2, from the client's side). `now` is as for `client`.
///
/// A connection that is already TLS raises `Refused::Secured`.
pub async fn Conn::upgrade(
  self : Conn,
  config : @tls.Client,
  host : String,
  rand? : (Int32) -> Bytes,
  now? : Int64,
) -> Conn {
  guard self.tls is None else { raise Secured }
  let tls = @tls.Conn::client(
    config,
    host,
    rand=rand.unwrap_or(entropy),
    now=now.unwrap_or_else(clock),
  )
  Conn::new(self.sock, Some(tls))..handshake()
}

///|
fn entropy(n : Int32) -> Bytes {
  guard @env.rand(n) is Some(bytes) else { abort("no system entropy") }
  bytes
}

///|
fn clock() -> Int64 {
  (@env.now() / 1000).reinterpret_as_int64()
}

///|
async fn Conn::handshake(self : Conn) -> Unit {
  guard self.tls is Some(tls) else { return }
  self.flush()
  while !tls.is_connected() {
    guard self.sock.read_some(max_len=chunk) is Some(data) else {
      raise @io.ReaderClosed
    }
    self.receive(tls, data)
  }
}

///|
/// Feed ciphertext in and send whatever it calls for: handshake messages, a key update in reply,
/// the alert that ends the connection.
async fn Conn::receive(self : Conn, tls : @tls.Conn, data : Bytes) -> Unit {
  // Protected, because this runs on the way out of a failure: a cancellation that arrives
  // then would take the alert the peer is owed with it.
  errdefer (@async.protect_from_cancel(() => self.flush()) catch { _ => () })
  tls.receive(data[:])
  self.flush()
}

///|
async fn Conn::flush(self : Conn) -> Unit {
  guard self.tls is Some(tls) else { return }
  self.lock.acquire()
  defer self.lock.release()
  let out = tls.take()
  if out.length() > 0 {
    self.sock.write(out)
  }
}

///|
/// Whether the connection runs under TLS.
pub fn Conn::is_tls(self : Conn) -> Bool {
  self.tls is Some(_)
}

///|
/// The TLS connection underneath, for what the accessors here do not say: the suite, the key
/// update, the refusal reason. None in the clear.
pub fn Conn::tls(self : Conn) -> @tls.Conn? {
  self.tls
}

///|
/// The application protocol ALPN settled on (RFC 7301). None in the clear.
pub fn Conn::alpn(self : Conn) -> String? {
  self.tls.bind(t => t.alpn())
}

///|
/// The host name the client asked for (RFC 6066 §3). None in the clear.
pub fn Conn::server_name(self : Conn) -> String? {
  self.tls.bind(t => t.server_name())
}

///|
/// The certificate chain the peer presented, DER, leaf first. Empty in the clear.
pub fn Conn::peer(self : Conn) -> Array[Bytes] {
  match self.tls {
    Some(t) => t.peer()
    None => []
  }
}
