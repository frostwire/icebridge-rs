# Performance

Measured on one machine (Apple silicon, macOS, a busy shared workstation with load average 5 to 7,
so absolute numbers are pessimistic and noisy; ratios are what to read). Reproduce everything below
with the commands given; CI runs the Criterion benchmarks and prints the medians in the run
summary (compare absolute medians between runs, shared runners are noisy).

The measurements below used a relay that acknowledged each receive burst. The current
`--relay-profile` uses `AckPolicy::Timed` across bursts. It acknowledges each session after
eight packets or 100 ms from its first unacknowledged packet, whichever comes first.
A duplicate gets an immediate reply. A reply carrying the latest acknowledgement saves a
separate packet.

## What dominates

Every authenticated packet carries an Ed25519 signature, so the packet path is the cost of one
verification, plus one signature when the packet is acknowledged. Parsing, session lookup and
timers are nanoseconds.

| Benchmark (`cargo bench`) | Median |
|---|---:|
| `codec/packet_decode_*` (borrowed view, no allocation) | 0.8 ns |
| `codec/packet_encode_1024` | 13.5 ns |
| `node/datagram_unknown_cid_*` (session table miss, 1 and 1000 sessions) | 3.2 ns |
| `crypto/protect_*` (one Ed25519 signature) | 9 to 11 us |
| `crypto/unprotect_*_cached_key` (one strict verification) | 22 us |
| `crypto/peer_key_parse` (what caching the key per session saves) | 2.2 us |

The whole authenticated DATA path (lookup, verify, deliver to the application, acknowledge), per
packet, and it does not grow with the number of sessions (1 versus 1000 is the same within noise):

| Configuration | 100 B | 1000 B |
|---|---:|---:|
| Java-compatible (one signed ack per packet, strict verification one by one) | 30.6 us | 31.6 us |
| `AckPolicy::Delayed` (one cumulative ack per 8 packets and per burst) | 22.8 us | 24.5 us |
| `AckPolicy::Delayed` + `batch_verify` (the earlier relay profile) | 11.1 us | 12.0 us |

That is 2.6 times less CPU per packet for a relay that opts in, about 85 000 packets per second
per core. The cumulative acknowledgement is wire-compatible (acks were always cumulative); batch
verification checks a random linear combination (2.5 times cheaper per signature at 32 per batch)
and falls back to strict one-by-one verification when a batch fails.

## Idle control server

The control thread woke **395 times in 10 seconds** at `a01c2b2` and **0 times** with blocking
accept. On macOS arm64, I temporarily printed one line to stderr immediately after each
`listener.accept()` returned, including errors. For each debug build I ran
`icebridge-relay run --seed FILE --difficulty 0 --bind 127.0.0.1:0 --control 127.0.0.1:0 --tokens FILE2`
with stdin open and no clients. One second after the relay printed `CONTROL`, I discarded the
startup lines and counted the next ten seconds of output before closing stdin. The count covers
only the accept thread and excludes the shutdown connection.

## Against the Java transport

`tools/bench/compare.py` starts a server (FrostWire's `RudpServer` + `RudpSessionManager` through
`tools/interop/java/JavaPeer.java`, or `icebridge-relay`), drives it with parallel `icebridge-load`
clients that complete the handshake and send authenticated messages, and reads the server process's
user + system CPU time before and after.

Equal offered load, 1000 messages per second, 100-byte messages, best of 3 (server CPU seconds per
million messages, lower is better):

| Server | CPU s per million messages |
|---|---:|
| FrostWire Java transport | 302 |
| `icebridge-relay` with default, Java-compatible settings | 154 |
| `icebridge-relay --relay-profile` | 150 |

At this rate the cost is mostly wake-ups and system calls, which is why the relay profile (which
saves signatures, not syscalls) does not help yet; the Rust node needs about half the CPU of the
JVM for the same traffic.

Saturation, two clients sending as fast as acknowledged:

| Server | messages per second | CPU s per million messages |
|---|---:|---:|
| FrostWire Java transport | 186 | 463 |
| `icebridge-relay` with default, Java-compatible settings | 181 | 112 |
| `icebridge-relay --relay-profile`, three clients | 8 059 | 46 |

The first two rows are not CPU-bound. The Java relay admits at most 2000 authenticated packets per
second across all sessions (`RudpSessionManager.packetGlobal`) and drops the rest, and the senders
only retransmit after 500 ms, 1 s, 2 s, 4 s, so the throughput collapses to a couple of hundred
messages per second (and the Rust node with the same limit collapses identically, which is a
faithfulness check, not a result). The relay profile raises that budget to 500 000 per second and is
bounded here by the three load generators and the machine, not by the relay. It is configurable
(`Config::packet_rate_global`) and off by default.

## Findings worth knowing

* The Java relay's global 2000 packets per second admission limit caps its throughput below its CPU
  capacity. Raising it is a Java-side decision; the Rust node leaves it at Java's value by default.
* Reordering. Java's receiver delivers in order and drops everything that arrives ahead of a gap
  (go-back-N). The Rust receiver now buffers packets that arrive ahead of a gap, up to the peer's
  32-packet window, and delivers them when the gap closes; its acknowledgements are the same
  cumulative ones, so it is wire-compatible. Measured with `tests/interop_java.rs`
  (`measure_*`, ignored by default), 30 small messages sent in a burst through a UDP shim that
  delays a share of the datagrams:

  | shim (share delayed, up to) | Java to Java | Java to Rust | Rust to Java |
  |---|---|---|---|
  | none | 30/30 in 0.1 s | | |
  | 10 %, 3 ms | 30/30 in 4.1 s | 30/30 in 0.05 s | 28/30 in 25 s (timeout) |
  | 30 %, 10 ms | 30/30 in 8.1 s | 30/30 in 0.06 s | 30/30 in 11.6 s |
  | 50 %, 20 ms | 19/30 in 25 s | 30/30 in 0.09 s | 20/30 in 25 s |
  | 50 %, 100 ms | 15/30 in 25 s | 30/30 in 0.27 s | 15/30 in 25 s |

  So heavy reordering collapses Java alone, a Rust receiver fixes the receiving direction, and a
  Java receiver stays the limit for what Rust sends it. Real networks reorder little, but multipath,
  mobile and NAT-rebinding paths do, and every lost packet already costs a Java sender a 500 ms
  retransmission round, so the buffer also shortens loss recovery for packets behind the hole.
* `Ed25519` verification is 22 us on this machine; nothing else in the packet path is above 15 ns.

## Profile of the relay under load (macOS `sample`)

Relay profile (`--relay-profile`), three `icebridge-load` clients sending 100-byte messages as fast
as acknowledged (about 9 000 messages per second in all), `sample <pid> 5` of the relay process
(1 ms interval, 5 s). The node thread, by top-of-stack function:

| Where the node thread's samples sit | Samples | Share |
|---|---:|---:|
| `recvfrom` (the blocking wait for the next datagram, and its syscall cost) | 1 997 | 56.6 % |
| `sendto` (one syscall per acknowledgement; `send_ack` accounts for 461 of the 961) | 961 | 27.2 % |
| `curve25519-dalek` field and scalar arithmetic, SHA-512, merlin and keccak (batch verification, signing acks) | about 530 | 15.0 % |
| everything else (memmove, parsing, timers) | under 20 | 0.6 % |

So even with batched verification and delayed acknowledgements, the node thread spends about twice
as long in `sendto` as in all the cryptography, and the blocking `recvfrom` share is mostly idle
time between bursts. Syscalls, not signatures, are what is left to remove, which supports
`sendmmsg` (several acknowledgements to different sessions in one syscall) and `recvmmsg` (a whole
burst in one syscall instead of one non-blocking `recv_from` per datagram).

## Not done yet

* `recvmmsg` / `sendmmsg`: **not implemented, deliberately.** They exist on Linux only (macOS has
  no public equivalent), this crate forbids `unsafe` (so the call would come through a dependency
  such as `nix`, Linux only), and the profile above is from macOS: the gain on Linux, where those
  syscalls are the cheap ones, has not been measured. Do it when a Linux run of
  `tools/bench/compare.py` shows `sendto`/`recvfrom` above the crypto share, and keep it behind
  `cfg(target_os = "linux")` with the portable loop as the fallback.
* A thread-per-core worker model with sharded session tables is not implemented. The per-session
  cost does not depend on the number of sessions, so sharding is straightforward, but it is
  untested and unmeasured; with one thread the relay profile does about 85 000 packets per second
  of CPU capacity (see the table above), far above what the three load generators offered here.
* No flamegraph (`perf`, `samply`) was taken; `sample` is what the build host has.

## Reproduce

```sh
cargo bench                         # Criterion, all hot paths
tools/interop/run.sh ~/workspace/frostwire   # (also builds the Java classpath)
# then, with ICEBRIDGE_JAVA_CP printed by your own build of the FrostWire classpath:
tools/bench/compare.py --java-cp "$ICEBRIDGE_JAVA_CP" --clients 1 --rate 1000 --messages 12000 --repeat 3
tools/bench/compare.py --targets rust-relay --clients 3 --messages 100000
```
