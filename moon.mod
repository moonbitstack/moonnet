name = "moonbitstack/moonnet"

version = "0.7.0"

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
  "moonbitstack/moontls@0.13.0",
  "moonbitstack/mooncred@0.12.0",
  "moonbitstack/mooncrypt@0.9.0",
  "moonbitstack/moonhttp@0.20.0",
  "moonbitstack/moonquic@0.7.0",
  "moonbitstack/moonbase@0.9.0",
  "moonbitstack/moonurl@0.5.0",
  "moonbitstack/moonip@0.4.0",
  "moonbitstack/moonpool@0.7.0",
  "moonbitstack/moonvar@0.6.0",
  "moonbitstack/moonsync@0.4.0",
  "moonbitstack/moonglob@0.4.0",
  "moonbitstack/moondns@0.4.0",
  "moonbitstack/moondate@0.6.0",
  "moonbitstack/moonknob@0.5.0",
  "moonbitstack/moonkart@0.5.0",
  "moonbitstack/moonward@0.5.0",
  "moonbitlang/async@0.22.11",
  "moonbitlang/x@0.5.10",
}

source = "src"
