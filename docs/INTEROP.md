# Interop with the Java implementation

The Java code in `frostwire/frostwire` (`common/.../search/relay`) is the authority. CI
(`.github/workflows/interop.yml`) builds it from a pinned commit with JDK 27 and checks three things
on every push and nightly:

1. **Vectors.** `tools/interop/regenerate_vectors.sh` regenerates `spec/vectors/*.json` from the
   production classes (FrostWire's own `IceBridgeVectorsTest` for the codecs, and
   `tools/interop/java/AuthVectorGen.java` for identity, handshake and per-packet protection) and
   CI diffs them against the committed copies. The Rust tests (`tests/test_wire_vectors.rs`,
   `tests/test_auth_vectors.rs`) reproduce every vector byte for byte.
2. **Live exchange.** `tools/interop/run.sh` starts the production Java transport in a child JVM
   (`tools/interop/java/JavaPeer.java`) and runs `tests/interop_java.rs` against a Rust node over
   real UDP on loopback, with `ICEBRIDGE_REQUIRE_JAVA=1` so a missing Java side fails the job.
3. **Desktop launcher.** `tools/interop/launcher.sh` runs FrostWire's `RustRelayLaunchTest` with
   the built relay path in `JAVA_TOOL_OPTIONS` so the Gradle test JVM receives it. The job checks
   the JUnit XML because Gradle can succeed when the tests skip.

## Matrix (what passes against Java today)

| Scenario | Result |
|---|---|
| Identity discovery by `ip:port` (HELLO with zero recipient, HELLO_ACK, FINISH, READY) with the 20-bit proof of work enforced on both sides | passes |
| Rust to Java and Java to Rust application messages | passes |
| 120 KB and 90 KB messages (fragmentation and reassembly) both ways | passes |
| Java node as relay between two Rust leaves (RELAY_RESPONSE) | passes |
| Rust node as relay between two Java leaves | passes |
| 12 percent datagram loss both ways, adjacent datagrams swapped on the way to the Rust node, 10 fragmented messages sent one at a time and a 5 KB reply | passes. Reordering toward Java is not tested because Java cannot take it (next row), and a burst of messages through the lossy link outlasts the five retries on slow CI runners |
| Java acknowledges a new connection for the same key and still delivers to the original Rust node while the handshake is unfinished | passes |
| Rust restarts with the same key on a new port, registers that address with Java and exchanges messages both ways | passes |
| Hostile packets and the fuzz corpus replayed against the Java node | not done |
| Burst of 30 under heavy reordering | Java to Java collapses (15 to 19 of 30 delivered in 25 s at 50 % delayed); a Rust receiver delivers all 30 in under 0.3 s because it buffers ahead of a gap; a Java receiver still limits what Rust sends it (numbers in `docs/PERFORMANCE.md`) |
| A Java client searches a Rust node (signed request, 14 rows in 3 signed chunks, an empty answer for a miss), verified by Java's own `SearchResponseVerifier` | passes |
| A Java `CatalogBrowser` browses a Rust node's catalog (12 rows, paged and signed) | passes |
| A Java `MeshTorrentMetadataFetcher` fetches a multi-chunk `.torrent` from a Rust node and Java accepts the info hash; a missing torrent is refused with a signed `NOT_FOUND` | passes |
| A Rust client searches, browses and fetches from a Java node (`IncomingSearchRequestHandler`, `RelaySearchService`) | passes |
| Index digest, cluster digest and `NODE_META` announcements: codecs and bits | vectors only (Java directory not driven live) |
| FrostWire's own `IceBridgeClient` drives the Rust node's control API: `/health`, `rudpPort` from `/metrics`, a signed `/register` (proof of work and clock checked), `/route`, `/lookup`, `/send` through the node to a second Rust node, `/consumer`, and `/poll` collecting a message relayed to the registered local endpoint | passes |
| Desktop starts the Rust relay, respawns it after a crash and stops it on close | Linux, macOS and Windows. Linux and macOS also check that switching back to the JAR stops a stale Rust child |
| Karma | not an IBP1 protocol: it travels on the DHT and Bitcoin header anchors (see ROADMAP) |
| Identity records (versions 1 to 4), BIP39 seed phrases, `identity.dat` (JDK and BouncyCastle X25519 encodings), LAN beacon, host cache file, DHT topic names | Java vectors, every case Java accepts or refuses |
| DHT rendezvous (BEP 5 announce and lookup, BEP 44 identity records) over `frostwire-dht` | private DHT of Rust nodes on loopback in CI. Public DHT by hand on 2026-12-30: relays announced, an independent node found them and read their records, and each relay completed handshakes with nodes it found. A handshake with a relay at its announced address, from another network, is not tested |
| Android (JNI) and desktop in-process use | not implemented (see ROADMAP) |

## Differences and discoveries

* The Java node's `NodeMetaPayload.decode` returns -1 for an invalid payload and a capability mask
  with the top bit set is a negative long; the Rust decoder maps both to `None`.
* The wire carries a `u32` fragment index; Java reads it as a signed int, so a "negative" index is
  just a value at or above 2^31 and is rejected like any index at or above the fragment total.
* For an existing connection ID, both nodes answer a repeated HELLO only from the address
  that opened the connection.
* A HELLO carries no destination address, so it can be replayed. Both nodes can acknowledge a
  new connection ID from another address while keeping the authenticated session. The replacement
  takes over only after HELLO_FINISH proves possession of the key. Rust then moves the queue,
  excluding the tail of a fragmented message whose head was already acknowledged.
* One association per peer: an inbound handshake that authenticates replaces every other session
  with that key. After a lossy simultaneous open the node with the lower key does not finish the
  inbound handshake while its own dial is answered, so both ends keep the lower key's dial. Java
  keeps it too, because it drops its own dial when it answers a HELLO.
* Both nodes bound unfinished handshakes during replacement. Rust keeps at most four per key
  and allows up to 32 extra sessions above the global and subnet limits.
* A source over its own HELLO quota takes nothing from the global HELLO budget, and HELLO_ACKs are
  admitted only for a dial in progress, from a budget of their own. Java charges the global budget
  first, for every HELLO and HELLO_ACK.
* Application messages are IBP1 envelopes inside rUDP DATA payloads. The Rust `Service` unwraps and
  wraps them itself; answers go to the requester's key through the registry, as in Java, so a
  loopback peer that opened the session must still be registered (loopback endpoints are not
  learned from sessions, public ones are).
* The JSON codecs read every number as a double, as Gson does for untyped maps. Where Java's
  decoder is lenient on purpose (a row's `s` and `fc` are truncated from doubles, `pc` may be a
  string or a number, a nonce may carry base64 padding) the Rust decoder is lenient in the same
  way, and the vectors pin each case. Where it differs: JSON strings with lone surrogates are
  refused, a catalog `ih`/`n` must be a string (Java also takes a one-element array), and
  `CatalogManifestPages.catalogName` cuts at a character boundary instead of possibly splitting a
  surrogate pair.
* A `.torrent` fetch re-stamps chunks of a re-request to the first nonce before assembling, as
  `MeshTorrentMetadataFetcher` does.
* The relay's global admission limit (2000 packets per second) is configurable in Rust and kept at
  Java's value by default.

## Receiver strategy (reordering)

Java's `RudpSessionManager` accepts only `receivedThroughRemote + 1`, drops everything else
without acknowledging it, and its sender retransmits every unacknowledged packet on a
500 ms * 2^min(retries, 3) schedule until 5 retries or 15 s. A burst reordered by a few
milliseconds therefore loses all packets that overtook the delayed one, and recovery costs a
retransmission round per hole.

The best strategy that stays wire-compatible with Java senders is receiver-side only: buffer
verified packets that arrive ahead of a gap (at most the 32-packet send window; Java never has
more in flight), keep the acknowledgement cumulative (never selective, the wire has no field for
it), deliver the run when the gap closes, and acknowledge once through the end of the run. A Java
sender cannot tell: it sees the same cumulative acks, only sooner. The Rust node does this. A
buffered packet that the application later refuses discards the packets behind it (the sender
retransmits them). Control packets are never buffered.

Duplicate-ack fast retransmit was considered and not built: Java receivers do not send duplicate
acks for out-of-order packets (they send nothing), so it could only help Rust to Rust, and the
Rust sender keeps Java's retransmission schedule by default (maintainer decision). A tuned
schedule (RTT-based retransmission timeout) would help Rust-to-Java reordering and loss and is a
candidate for a non-default profile.

## Relay frames nobody can take

When no forwarder takes a frame, or its target does not answer and its queue is full, the frame is
acknowledged and dropped. Java refuses it without a word. The sender then repeats it up to five
times, packets behind it wait because they are accepted in order, and in the end the session is
dropped. The packet format is the same, so Java senders benefit as they are.

Frames with a forged source or a TTL over the limit are still refused. So are frames for a peer
that is connected but has a full queue, and messages this node's own application has no room for:
those can succeed when they are sent again.

## Standalone relay

`run` requires either `--seed FILE` or `--identity-file FILE`. The latter reads a complete
FrostWire `identity.dat` without creating or repairing it. The Ed25519 key determines the
node ID. Discovery publishes the file's separate X25519 public key in the signed record.
IceBridge authenticates packets with Ed25519 and sends their contents in cleartext.

With `--forward-searches`, the relay shares no files and sends no empty replies.
It acknowledges empty single-chunk SEARCH answers for other peers without
forwarding them. It forwards every chunk of a multi-chunk answer.
The default relay and embedded mode pass these answers through. A peer running
the search service sends an empty reply only for a direct request with TTL 1,
so the requester can finish waiting.

The standalone search relay maintains a directory of peers.
It imports up to 100 registry peers at startup and every five seconds. Registry roles
supply initial capabilities. Peer announcements take precedence. Holders sign their own
results, which can return over the mesh. Without this flag the relay leaves application
searches to control consumers or discards them.

With `--control`, a registered consumer for the socket identity gets direct deliveries
first. Otherwise the service handles search, catalog, metadata, peer announcements and
digests. Remaining traffic goes to the shared poll queue. Local routes still go to
their target's consumer.

## Desktop child process

`embedded` uses the same UDP runtime and HTTP server as `run`. The desktop supplies
all nine options. Its contract uses `--no-dht` and `--relay-port 0`. Discovery,
search and the local index stay in the app.

| Option | Default | Effect |
|---|---|---|
| `--host` | `0.0.0.0` | UDP bind host. HTTP always uses IPv4 loopback. |
| `--rudp-port` | 6889 | UDP port, or 0 to let the OS choose. |
| `--control-http-port` | 8081 | TCP port, or 0 to let the OS choose. |
| `--relay-port` | 6888 | Zero disables the shared queue. A positive value enables it for forwarders. No extra socket. |
| `--role` | FORWARDER | CLIENT samples up to 6 forwarders per flood. BOTH and FORWARDER sample up to 32. |
| `--identity-file` | `identity.dat` | Java Ed25519 and X25519 key pairs. Existing keys keep their node ID. |
| `--no-dht` | Desktop owns discovery | This command never starts a DHT driver. |
| `--parent-pid` | Unset | Watch this positive PID. Without it the process runs until terminated. |
| `--auth-tokens-file` | `icebridge-tokens.txt` | Reload when modified. Use one printable ASCII token per line, up to 256 characters each, 128 distinct tokens and 64 KiB total. |

All roles allow 1,024 sessions and 10,000 peers, with a 300-second peer TTL and
30 registrations per second per key. First launch mines a 20-bit identity. Java's
four length-prefixed keys are stored together with owner-only permissions on Unix.
An unreadable or malformed identity is a startup error. The child reports errors
on stderr and exits nonzero. After both binds it flushes exactly
`ICEBRIDGE_CONTROL_PORT=<port>` plus a newline on stdout.

Provide the app's token before launch. An empty token set gets a private in-memory token.
The child never prints or appends it. Only `GET /health` needs no token. Use
`POST /consumer` with the public key and `enabled=true`, then `GET /poll?pub=<key>`.
Direct delivery to the socket identity uses its registered consumer first. Local routes
require their own consumer. Locally originated routed messages have an empty `sourcePub`.

The parent watcher arms before mining and waits on one OS notification. Linux requires
pidfd support (kernel 5.3 or later). macOS uses kqueue and Windows waits on a process
handle. Failure to subscribe stops startup. In one 60-second idle comparison on Apple
silicon, `ps` showed no increase in CPU time at 0.01 s resolution for either process.
Resident memory was 2,608 KiB with the watcher and 2,592 KiB without it.

Run `cargo test --release --test test_embedded -- --include-ignored --test-threads=1`
to include both full-difficulty mining tests. The normal suite includes killing a
launcher process and observing the child's stdout close and HTTP listener disappear.

## The control API

`icebridge::control` serves the HTTP/JSON surface of FrostWire's `ControlServer` (loopback, bearer
token in `X-IceBridge-Token`, URL-safe base64, `{"ok":..,"data"|"error":..}`), so the Java client
works unchanged against `icebridge-relay run --control 127.0.0.1:6891`.

`GET /poll` returns queued messages immediately. A positive `waitMs` lets an empty shared or
registered consumer queue wait for a message for up to 25,000 ms. Missing, invalid or nonpositive
values and unregistered consumers return immediately. A timeout, another poll for the same queue,
consumer removal or disabling the shared queue ends the wait with an empty list. Direct Rust
`Api::handle` calls always return immediately.

`GET /events` returns the newest matching events first from a 5,000-entry history.
Each has `timestampMs`, `level`, `category`, `peerPub` and `message`. Registrations,
routes, consumer changes, queued messages and refusals are recorded without request
bodies or credentials. Filter by minimum `level`, comma-separated `category`, message
substring `q`, peer substring `peer`, inclusive Unix milliseconds `since` and
`limit` (default 100, clamped to 1–1,000). Text matching ignores case.

Differences from standalone Java:

* `GET /catalog` and `GET /torrent` are
  validated and then refused with the message the Java daemon gives when no fetcher is attached.
  The metrics fields this node does not measure (`relayRateLimited`, `searchRateLimited`,
  `powRejected`, `spamMarkedDropped`, `evicted`, the `transport*` and `requestWork*` counters,
  `verifyFailures`) are 0.
* Requests must carry `Content-Length` (chunked request bodies are refused); the server is
  threaded, not Netty.
* The API refuses to bind a public address unless `--control-public` is passed.
* `deliver_local` messages (the client registered at the node's own address) reach the client's
  `/poll` queue only after `POST /consumer` (the Java client does that on `register`).

## What libtorrent's uTP does (the reference for the receiver design)

Read in `src/utp_stream.cpp` of the copy vendored in `~/workspace/rlibtorrent/vendor/libtorrent`
(commit `2fdc87690`). It is the mature answer to the same problem, on a transport that has the
fields rUDP v2 lacks:

* **Reorder buffer.** An out-of-order data packet is stored (payload only) in `m_inbuf`, a ring
  indexed by sequence number, unless it was already delivered or is already held, or the advertised
  receive window would be exceeded. Packets further ahead of `m_ack_nr` than
  `max(16, receive_buffer_capacity / 1100)` packets are dropped as an attack or a broken
  connection. When the missing packet arrives, the buffered run is delivered and `m_ack_nr`
  jumps past it. The Rust node does the same, bounded by rUDP's 32-packet send window (Java never
  has more in flight), and the packets it keeps have already passed signature verification.
* **Selective ACK.** Every ACK sent while `m_inbuf` is non-empty carries an extension header: a
  bitmask, one bit per sequence number after the cumulative ack, set for each packet held in the
  reorder buffer (`write_sack`, sized to fit the MTU).
* **Fast resend.** The sender reads the bitmask (`parse_sack`) and counts acked packets beyond the
  first unacked one. Only when more than `dup_ack_limit = 3` packets past a hole are acknowledged
  is the hole resent at once (once per packet, tracked by `m_fast_resend_seq_nr`), and the window
  is cut once per loss event. Plain duplicate cumulative acks also count (each acked packet in a
  SACK counts as a duplicate).
* **Timeout.** The retransmission timeout is `max(min_timeout, rtt_mean + 2 * rtt_deviation)`,
  doubled by one second per consecutive timeout (capped at 60 s), not a fixed schedule.

What this means here:

* The receiver half (buffer within a bounded window, deliver the run when the gap closes) is what
  the Rust node does, and it needs no wire change. It is the part that fixes the Java-to-Rust
  numbers in `docs/PERFORMANCE.md`.
* The sender half cannot be borrowed on the current wire. rUDP v2 acknowledgements are cumulative
  only: there is no selective-ack field, so a sender cannot learn that packets after a hole
  arrived, and Java receivers never send duplicate acks for out-of-order data. A sender's only
  signals are the cumulative ack and the timer.
* A selective-ack extension (the uTP bitmask) plus fast resend on three packets past a hole, and an
  RTT-based timeout, are the right content for a future rUDP v3 (already listed as an open decision
  in `docs/ROADMAP.md`). Against Java peers the Rust sender keeps Java's fixed 500 ms schedule, as
  decided; an RTT-based timeout is the one sender-side change that stays wire-compatible and would
  help Rust-to-Java loss recovery, for a non-default profile.
