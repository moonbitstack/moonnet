name = "moonbitstack/moonnet"

version = "0.6.0"

readme = "README.md"

repository = "https://github.com/moonbitstack/moonnet"

license = "Apache-2.0"

keywords = [
  "networking",
  "network",
  "socket",
  "udp",
  "tcp",
  "tls",
  "https",
  "http",
  "http1",
  "http2",
  "http3",
  "h2",
  "h3",
  "quic",
  "stream",
  "stream-reset",
  "reset-stream",
  "stop-sending",
  "websocket",
  "ws",
  "alpn",
  "connection",
  "connection-pool",
  "pool",
  "connection-reuse",
  "reuse",
  "keep-alive",
  "listener",
  "dialer",
  "client",
  "server",
  "proxy",
  "async",
  "rfc9110",
  "rfc9112",
  "rfc9113",
  "rfc9114",
  "rfc6455",
  "rfc7301",
  "rfc9000",
  "tokio",
  "mio",
  "smol",
]

description = "Networking for MoonBit: connections, listeners and dialers over TCP, TLS and QUIC."

import {
  "moonbitstack/moontls@0.12.0",
  "moonbitstack/mooncred@0.11.0",
  "moonbitstack/mooncrypt@0.8.0",
  "moonbitstack/moonhttp@0.19.0",
  "moonbitstack/moonquic@0.6.0",
  "moonbitstack/moonbase@0.8.0",
  "moonbitstack/moonurl@0.4.2",
  "moonbitstack/moonip@0.3.0",
  "moonbitstack/moonpool@0.6.2",
  "moonbitstack/moonvar@0.5.0",
  "moonbitstack/moonsync@0.3.2",
  "moonbitstack/moonglob@0.3.0",
  "moonbitstack/moondns@0.3.0",
  "moonbitlang/async@0.22.11",
  "moonbitlang/x@0.5.7",
}

source = "src"
