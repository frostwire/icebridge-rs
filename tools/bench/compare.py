#!/usr/bin/env python3
"""Throughput and CPU cost of a Rust node versus FrostWire's Java transport, on this machine.

usage: tools/bench/compare.py --java-cp CLASSPATH [--messages N] [--clients K] [--size B] [--rate R]
                              [--targets rust,rust-relay,java]

For each target it starts the server in a child process, drives it with K parallel
`icebridge-load` clients (each a Rust node with its own proof-of-work identity) that send N
authenticated messages of B bytes, and reports messages per second and the server's CPU seconds per
million messages (user + system time of the server process, read before and after the run).

Targets:
  rust        icebridge-relay with default settings: Java-compatible limits (2000 packets/s globally,
              one acknowledgement per packet, one-by-one signature checks)
  rust-relay  icebridge-relay --relay-profile: delayed cumulative acknowledgements, batch signature
              verification, a 500000 packets/s budget
  java        FrostWire's RudpServer + RudpSessionManager (tools/interop/java/JavaPeer.java)

The numbers depend on the machine; see docs/PERFORMANCE.md for how to read them.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "target", "release")


def cpu_seconds(pid):
    """User + system CPU seconds of a process (and its threads)."""
    stat = f"/proc/{pid}/stat"
    if os.path.exists(stat):
        fields = open(stat).read().rsplit(")", 1)[1].split()
        ticks = int(fields[11]) + int(fields[12])  # utime + stime
        return ticks / os.sysconf("SC_CLK_TCK")
    out = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    parts = out.replace("-", ":").split(":")
    seconds = 0.0
    for p in parts:
        seconds = seconds * 60 + float(p)
    return seconds


def mine_seeds(directory, count):
    """Mine `count` identities with 20 bits of work; returns the seed file paths."""
    paths = []
    for i in range(count):
        path = os.path.join(directory, f"client{i}.seed")
        subprocess.run([os.path.join(BIN, "icebridge-relay"), "mine", "--bits", "20", "--out", path],
                       check=True, capture_output=True)
        paths.append(path)
    return paths


def start_server(kind, directory, java_cp):
    """Start a server; returns (process, public key hex, port)."""
    seed = os.path.join(ROOT, "tests", "fixtures", "java-peer.seed" if kind == "java" else "rust-peer.seed")
    if kind == "java":
        cmd = ["java", "--enable-native-access=ALL-UNNAMED", "-cp", java_cp, "icebridge.interop.JavaPeer",
               open(seed).read().strip(), "127.0.0.1", "0", "quiet"]
    else:
        cmd = [os.path.join(BIN, "icebridge-relay"), "run", "--seed", seed, "--bind", "127.0.0.1:0"]
        if kind == "rust-relay":
            cmd.append("--relay-profile")
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = proc.stdout.readline().split()
    assert line[0] == "READY", line
    return proc, line[1], int(line[2])


def run_target(kind, args, seeds, java_cp):
    with tempfile.TemporaryDirectory() as directory:
        server, pub, port = start_server(kind, directory, java_cp)
        try:
            # Warm up (JIT, caches) with a short run before measuring.
            subprocess.run([os.path.join(BIN, "icebridge-load"), "--seed", seeds[0], "--target", f"127.0.0.1:{port}",
                            "--target-pub", pub, "--messages", str(args.warmup), "--size", str(args.size)],
                           capture_output=True, text=True, timeout=600)
            before = cpu_seconds(server.pid)
            wall = time.time()
            procs = [subprocess.Popen([os.path.join(BIN, "icebridge-load"), "--seed", s, "--target", f"127.0.0.1:{port}",
                                       "--target-pub", pub, "--messages", str(args.messages), "--size", str(args.size)] + (["--rate", str(args.rate)] if args.rate else []),
                                      stdout=subprocess.PIPE, text=True) for s in seeds[1:1 + args.clients]]
            results = [p.communicate(timeout=1200)[0] for p in procs]
            wall = time.time() - wall
            after = cpu_seconds(server.pid)
        finally:
            try:
                server.stdin.close()
            except Exception:
                pass
            try:
                server.wait(timeout=10)
            except Exception:
                server.kill()
    total = 0
    done = True
    for r in results:
        m = re.search(r"messages=(\d+).*complete=(\w+)", r)
        if not m:
            done = False
            continue
        total += int(m.group(1))
        done = done and m.group(2).lower() == "true"
    cpu = after - before
    return {"target": kind, "messages": total, "wall_s": wall, "msgs_per_s": total / wall if wall else 0,
            "server_cpu_s": cpu, "cpu_s_per_million": cpu / total * 1e6 if total else float("nan"), "complete": done}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--java-cp", default=os.environ.get("ICEBRIDGE_JAVA_CP", ""))
    ap.add_argument("--messages", type=int, default=20000, help="per client")
    ap.add_argument("--warmup", type=int, default=3000)
    ap.add_argument("--clients", type=int, default=2)
    ap.add_argument("--size", type=int, default=100)
    ap.add_argument("--rate", type=float, default=0, help="messages per second per client (0 = as fast as acknowledged)")
    ap.add_argument("--repeat", type=int, default=3, help="runs per target; the run with the least CPU is reported")
    ap.add_argument("--targets", default="rust,rust-relay,java")
    args = ap.parse_args()
    subprocess.run(["cargo", "build", "--release", "--bins"], cwd=ROOT, check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as directory:
        seeds = mine_seeds(directory, args.clients + 1)
        rows = []
        for kind in args.targets.split(","):
            if kind == "java" and not args.java_cp:
                print("skipping java: no --java-cp / ICEBRIDGE_JAVA_CP", file=sys.stderr)
                continue
            runs = [run_target(kind, args, seeds, args.java_cp) for _ in range(args.repeat)]
            rows.append(min(runs, key=lambda r: r["cpu_s_per_million"]))
    print(f"| target | messages | seconds | messages/s | server CPU s | CPU s per million msgs | all acked |")
    print("|---|---:|---:|---:|---:|---:|---|")
    for r in rows:
        print(f"| {r['target']} | {r['messages']} | {r['wall_s']:.1f} | {r['msgs_per_s']:.0f} | "
              f"{r['server_cpu_s']:.2f} | {r['cpu_s_per_million']:.1f} | {r['complete']} |")


if __name__ == "__main__":
    main()
