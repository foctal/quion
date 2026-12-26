# Changelog

## 0.4.1

- Keep shared Windows UDP sockets running when a peer goes away and
  Winsock receives an ICMP port or network unreachable notification.
- Keep Windows endpoint receive loops running after an oversized UDP
  datagram. Preserve complete packets in the same batch and retain
  readiness for queued packets. External dispatcher errors remain terminal.
- Avoid computing a fallback pacing deadline when a transmit already
  has a scheduled send time.
- Update tests for Rust 1.101 and isolate fuzzing dependencies behind
  the `fuzzing` feature.

## 0.4.0

- Add `PacketIo`, `Endpoint::client_from_io`, and `Endpoint::server_from_io`
  for applications that dispatch QUIC datagrams through an existing transport.
- Bound receive fragments and sparse delivery history across streams. Allow
  sans-I/O drivers to share a reassembly budget across connections with
  `Connection::attach_reassembly_budget`.
- Retire missing ACK-only packets without counting them as losses. Avoid
  repeated congestion window reductions for loss and ECN feedback in the
  same recovery period.
- Reduce allocations during handshakes and packet processing. Limit transmit
  work per driver turn and release waiter locks before waking tasks.
- Preserve Linux GRO segment boundaries and support batched Windows UDP
  segmentation with fallback to individual sends when a batch is rejected.
- Correct reallocation accounting in the Quinn comparison benchmark and add
  [isolated comparison runs](docs/performance.md#isolated-comparisons).

**Upgrading from 0.3.x** — Update direct Quion dependencies to `0.4`.
Review `set_max_stream_metadata_entries` and `set_max_endpoint_memory_bytes`
for workloads with highly fragmented or unordered reads. Reassembly slots
now count against these limits. Exceeding a limit can close the connection
even when buffered payload bytes are low. See the [API guide](docs/api.md).

## 0.3.1

- Fix client handshakes that require a TLS HelloRetryRequest, including AWS-LC
  clients connecting to servers with a different preferred key exchange group.

## 0.3.0

- Add `Endpoint::client_from_socket`, `Endpoint::server_from_socket`, and
  `quion_udp::UdpSocket::from_std` for bound, unconnected UDP sockets.
- Wake concurrent stream, datagram, accept, and close waiters independently.
- Release congestion-window capacity when an MTU probe is lost so stream
  transfers can continue after packet loss.
- Use the configured Retry lifetime for replay detection. Preserve retained
  entries when resizing the cache and omit Retry keys from debug output.
- Bound UDP batch buffer reuse and Linux GSO payloads. Preserve IPv6 peer scope
  IDs on Unix and look up Winsock receive extensions per socket. Receive full
  Linux GRO aggregates before applying the per-datagram buffer limit.
- Check wire lengths on 32-bit targets, correct QUIC v2 Initial key derivation,
  and pass packet number spaces to rustls when processing handshake data.
- Complete fragmented ClientHello handshakes with Retry, including the default
  AWS-LC hybrid key exchange. Discard duplicate Retry packets.
- Update TLS and runtime dependencies and fix early connection closure in the
  standalone examples.

## 0.2.2

- Fix UDP sends on Windows with an unspecified source IP by omitting
  source-address control messages and letting the kernel choose the source.
- Add IPv4 and IPv6 loopback regression coverage for single and batch sends
  with unspecified source addresses and ECN combinations.

## 0.2.1

- Fix UDP sends to IPv4-mapped destinations on Linux dual-stack sockets by
  selecting IPv4 control messages for ECN and mapped source addresses and
  letting the kernel choose the source when an unspecified address is supplied.
- Add regression coverage for single and batch sends with source-address and
  ECN combinations.

## 0.2.0

- Add `Connection::export_keying_material` and `ExportKeyingMaterialError` for
  TLS 1.3 exporters with either rustls provider after the handshake.
- Add `RecvStream::final_size` and `RecvStream::received_final_size` to report
  or await the peer's final byte offset, including bytes discarded by a reset.
  Preserve this metadata after EOF or `stop` until the receive handle is dropped.
- Fix reliable stream reset handling for zero-length prefixes, unordered reads,
  retransmissions, flow-control accounting, acknowledgements, and STOP_SENDING.
- Expand the WebTransport adapter guide and regression coverage for transport
  prerequisites, session flow control, and session keying material.

Requires Rust 1.88 or later. HTTP/3 and WebTransport sessions remain unimplemented;
`quion-h3` remains unpublished. See [known limitations](docs/limitations.md).

## 0.1.0

Initial experimental release:

- QUIC v1 transport with a sans-I/O core and Tokio client/server API.
- TLS configuration through rustls, including PEM and native certificate roots.
- Bidirectional and unidirectional streams, datagrams, and flow control.
- Retry, version negotiation, NewReno and CUBIC congestion control.
- Opt-in 0-RTT and reliable stream resets.
- Connection statistics, memory diagnostics, and qlog support.
- Echo examples, interoperability tests, fuzz targets, and benchmarks.

Requires Rust 1.88 or later. HTTP/3 is not included. See
[known limitations](docs/limitations.md) before using quion in a deployment.
