// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn map_sync_err(err : @sync.SyncError) -> Refused {
  match err {
    Closed | Disconnected => Refused::Closed
    _ => Refused::Io(Show::to_string(err))
  }
}

///|
/// High/low-watermark byte stream backed by `@moonsync/chan.BytePipe`,
/// implementing `Reader`, `Writer`, and `ByteStream`.
pub struct PipeStream {
  priv writer : @syncchan.PipeWriter
  priv reader : @syncchan.PipeReader
  priv mut closed : Bool
}

///|
pub fn PipeStream::new(capacity~ : Int32 = 4096) -> PipeStream raise Refused {
  let (writer, reader) = @syncchan.byte_pipe(capacity~) catch {
    e => raise map_sync_err(e)
  }
  { writer, reader, closed: false, }
}

///|
pub fn PipeStream::from_pair(
  writer : @syncchan.PipeWriter,
  reader : @syncchan.PipeReader,
) -> PipeStream {
  { writer, reader, closed: false, }
}

///|
pub fn PipeStream::buffered_len(self : PipeStream) -> Int32 {
  self.reader.buffered_len()
}

///|
pub fn PipeStream::read_chunk(
  self : PipeStream,
  n : Int32,
) -> Bytes raise Refused {
  if self.closed && self.reader.buffered_len() == 0 {
    return b""
  }
  if n <= 0 {
    return b""
  }
  let all = self.reader.read_bytes() catch {
    @sync.SyncError::Empty => return b""
    @sync.SyncError::Closed => return b""
    e => raise map_sync_err(e)
  }
  if all.length() <= n {
    self.reader.advance_to(consumed=all.length(), examined=all.length())
    all
  } else {
    self.reader.advance_to(consumed=n, examined=all.length())
    all[0:n].to_owned()
  }
}

///|
pub fn PipeStream::write_chunk(
  self : PipeStream,
  data : BytesView,
) -> Int32 raise Refused {
  if self.closed {
    raise Refused::Closed
  }
  self.writer.write_bytes(data) catch {
    e => raise map_sync_err(e)
  }
}

///|
pub fn PipeStream::close_pipe(self : PipeStream) -> Unit {
  if !self.closed {
    self.closed = true
    self.writer.close()
  }
}

///|
pub impl Reader for PipeStream with fn read(self, n) {
  self.read_chunk(n)
}

///|
pub impl Writer for PipeStream with fn write(self, data) {
  self.write_chunk(data)
}

///|
pub impl Writer for PipeStream with fn flush(_self) {
  ()
}

///|
pub impl ByteStream for PipeStream with fn read(self, n) {
  self.read_chunk(n)
}

///|
pub impl ByteStream for PipeStream with fn write(self, data) {
  self.write_chunk(data)
}

///|
pub impl ByteStream for PipeStream with fn flush(_self) {
  ()
}

///|
pub impl ByteStream for PipeStream with fn close(self) {
  self.close_pipe()
}

///|
pub impl @sync.Closable for PipeStream with fn close_sync(self) {
  self.close_pipe()
}

///|
/// Local IPC byte stream wrapping any `&@moonsync/shm.IpcTransport`
/// (`AutoIpc` / `ShmRing`).
pub struct IpcStream {
  priv transport : &@syncshm.IpcTransport
  priv mut pending : Bytes
  priv mut pending_pos : Int32
  priv mut closed : Bool
}

///|
pub fn IpcStream::new(transport : &@syncshm.IpcTransport) -> IpcStream {
  { transport, pending: b"", pending_pos: 0, closed: false, }
}

///|
pub fn IpcStream::auto(
  capacity~ : Int32 = 16,
  slot_bytes~ : Int32 = 1024,
) -> IpcStream raise Refused {
  let ipc = @syncshm.AutoIpc::new(capacity~, slot_bytes~) catch {
    e => raise map_sync_err(e)
  }
  IpcStream::new(ipc)
}

///|
pub fn IpcStream::transport_name(self : IpcStream) -> String {
  self.transport.name()
}

///|
pub fn IpcStream::close_ipc(self : IpcStream) -> Unit {
  if !self.closed {
    self.closed = true
    self.transport.close_transport()
  }
}

///|
pub impl Reader for IpcStream with fn read(self, n) {
  if n <= 0 {
    return b""
  }
  if self.pending_pos >= self.pending.length() {
    match self.transport.recv_bytes() {
      Some(msg) => {
        self.pending = msg
        self.pending_pos = 0
      }
      None => return b""
    }
  }
  let avail = self.pending.length() - self.pending_pos
  let take = if n < avail { n } else { avail }
  let out = self.pending[self.pending_pos:self.pending_pos + take].to_owned()
  self.pending_pos += take
  out
}

///|
pub impl Writer for IpcStream with fn write(self, data) {
  if self.closed {
    raise Refused::Closed
  }
  if !self.transport.send_bytes(data) {
    raise Refused::Io("ipc transport send failed")
  }
  data.length()
}

///|
pub impl Writer for IpcStream with fn flush(_self) {
  ()
}

///|
pub impl @sync.Closable for IpcStream with fn close_sync(self) {
  self.close_ipc()
}
