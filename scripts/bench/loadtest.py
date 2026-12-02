#!/usr/bin/env python3
"""Load test of OSTP over an emulated path, run as root on a Linux CI runner.

Two network namespaces joined by a veth pair shaped with netem: 100 Mbit/s and
20 ms each way (40 ms RTT) with a deep buffer. The server, an echo target and an
endless-download target run in `srv`; the clients (proxy mode) run in `cli`.
One idle client is the probe: it sends a byte through the tunnel every 100 ms
and times the echo, which is the delay a user's new request sees. The others
download (or upload) as fast as they can.

    sudo python3 loadtest.py <ostp-binary> [seconds] [suite]

Suites: `base` is the 100 Mbit/s set above (1 and 10 clients, unchanged since
the first run, so results stay comparable); `gbit` puts the path at 1 Gbit/s
and runs 8 and 16 clients, to find where the server itself stops scaling;
`all` (the default) runs both. With PERF=1 each `gbit` run also samples the
server with `perf` for 10 s and prints where its time went.
"""
import json
import os
import re
import statistics
import subprocess
import sys
import time

OSTP = os.path.abspath(sys.argv[1])
SECONDS = int(sys.argv[2]) if len(sys.argv) > 2 else 60
SUITE = sys.argv[3] if len(sys.argv) > 3 else "all"
PERF = os.environ.get("PERF") == "1"
SRV, CLI = "10.10.0.1", "10.10.0.2"
DIR = "/tmp/ostp-bench"
CLK = os.sysconf("SC_CLK_TCK")


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout


def ns(name, args, **kw):
    return subprocess.Popen(["ip", "netns", "exec", name] + args, **kw)


def set_rate(rate):
    for n, dev in (("srv", "vs"), ("cli", "vc")):
        sh(f"ip netns exec {n} tc qdisc change dev {dev} root netem delay 20ms rate {rate} limit 10000")


def setup_net():
    sh("ip netns del srv", False)
    sh("ip netns del cli", False)
    for c in ["ip netns add srv", "ip netns add cli",
              "ip link add vs type veth peer name vc",
              "ip link set vs netns srv", "ip link set vc netns cli",
              f"ip -n srv addr add {SRV}/24 dev vs", f"ip -n cli addr add {CLI}/24 dev vc",
              "ip -n srv link set vs up", "ip -n cli link set vc up",
              "ip -n srv link set lo up", "ip -n cli link set lo up"]:
        sh(c)
    # Offloads off: netem must see real packets, not 64 KB super-frames.
    sh("ip netns exec srv ethtool -K vs gso off gro off tso off")
    sh("ip netns exec cli ethtool -K vc gso off gro off tso off")
    for n, dev in (("srv", "vs"), ("cli", "vc")):
        sh(f"ip netns exec {n} tc qdisc add dev {dev} root netem delay 20ms rate 100mbit limit 10000")
        sh(f"ip netns exec {n} sysctl -qw net.core.rmem_max=33554432 net.core.wmem_max=33554432", False)


# Targets run inside `srv`: port 9000 echoes, 9001 sends without end,
# 9002 reads without end.
TARGETS = r"""
import socket, threading
def serve(port, fn):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen(256)
    while True:
        c, _ = s.accept(); threading.Thread(target=fn, args=(c,), daemon=True).start()
def echo(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except OSError: pass
def source(c):
    b = bytes(65536)
    try:
        while True: c.sendall(b)
    except OSError: pass
def sink(c):
    try:
        while c.recv(65536): pass
    except OSError: pass
for p, f in ((9000, echo), (9001, source)): threading.Thread(target=serve, args=(p, f), daemon=True).start()
serve(9002, sink)
"""

# A worker in `cli`: SOCKS5 CONNECT through a client's proxy, then probe,
# download or upload for a while, printing one JSON line.
WORKER = r"""
import json, socket, struct, sys, time
mode, proxy, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
port = {"probe": 9000, "down": 9001, "up": 9002}[mode]
def connect():
    s = socket.create_connection(("127.0.0.1", proxy), timeout=15)
    s.sendall(bytes([5, 1, 0])); s.recv(2)
    s.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton("10.10.0.1") + struct.pack(">H", port))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0: raise OSError("socks refused %r" % r)
    s.settimeout(30); return s
out = {"mode": mode, "bytes": 0, "rtts": [], "errors": 0}
try:
    s = connect(); start = time.time(); end = start + secs
    if mode == "probe":
        while time.time() < end:
            t = time.time(); s.sendall(b"x")
            if not s.recv(1): break
            out["rtts"].append([round(t - start, 2), round((time.time() - t) * 1000, 1)]); time.sleep(0.1)
    elif mode == "down":
        while time.time() < end:
            d = s.recv(65536)
            if not d: break
            out["bytes"] += len(d)
    else:
        b = bytes(16384)
        while time.time() < end:
            s.sendall(b); out["bytes"] += len(b)
except OSError as e:
    out["errors"] += 1; out["why"] = str(e)
print(json.dumps(out))
"""


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * p / 100))] if v else float("nan")


def cpu(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / CLK


def thread_cpu(pid):
    """CPU seconds of each thread of the process, by thread id."""
    out = {}
    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            f = open(f"/proc/{pid}/task/{tid}/stat").read().rsplit(")", 1)[1].split()
            out[tid] = (int(f[11]) + int(f[12])) / CLK
        except OSError:
            pass
    return out


def system_busy():
    """(busy, total) jiffies of all CPUs."""
    f = [int(x) for x in open("/proc/stat").readline().split()[1:]]
    idle = f[3] + f[4]
    return sum(f) - idle, sum(f)


def perf_sample(pid, secs):
    """Where the server's time goes: `perf` self time by symbol, top lines."""
    data = f"{DIR}/perf.data"
    sh(f"perf record -F 999 -p {pid} -o {data} -- sleep {secs}", False)
    by_dso = sh(f"perf report -i {data} --no-children --sort dso --stdio 2>/dev/null | grep -v '^#' | grep -v '^$' | head -12", False)
    by_sym = sh(f"perf report -i {data} --no-children --sort symbol --stdio 2>/dev/null | grep -v '^#' | grep -v '^$' | head -45", False)
    return by_dso, by_sym


def make_configs(n, carrier):
    os.makedirs(DIR, exist_ok=True)
    scfg = f"{DIR}/server.json"
    sh(f"{OSTP} init server --force --config {scfg}")
    raw = open(scfg).read()
    private = re.search(r'"server_key":\s*"([^"]+)"', raw).group(1)
    keys = [("%02d" % i) * 16 for i in range(n)]
    with open(scfg, "w") as f:
        json.dump({"mode": "server", "listen": f"{SRV}:50000", "access_keys": keys, "local_access": True,
                   "protocol": {"server_key": private, "accept_v5": False}}, f)
    links = sh(f"{OSTP} links --config {scfg}")
    pk = re.search(r"pk=([A-Za-z0-9_-]{43})", links).group(1)
    clients = []
    for i, k in enumerate(keys):
        p = f"{DIR}/client{i}.json"
        with open(p, "w") as f:
            json.dump({"mode": "client", "server": f"{SRV}:50000", "access_key": k, "server_pk": pk,
                       "carrier": {"mode": carrier}, "socks5_bind": f"127.0.0.1:{1100 + i}"}, f)
        clients.append(p)
    return scfg, clients


def run(carrier, load, n_load, seconds, perf=False):
    scfg, ccfgs = make_configs(n_load + 1, carrier)
    procs = []
    try:
        procs.append(ns("srv", ["python3", "-c", TARGETS]))
        server = ns("srv", [OSTP, "--config", scfg], stdout=open(f"{DIR}/server.log", "w"), stderr=subprocess.STDOUT)
        procs.append(server)
        time.sleep(1.5)
        for i, c in enumerate(ccfgs):
            procs.append(ns("cli", [OSTP, "--config", c], stdout=open(f"{DIR}/client{i}.log", "w"), stderr=subprocess.STDOUT))
        time.sleep(4)
        probe = ns("cli", ["python3", "-c", WORKER, "probe", "1100", str(seconds)], stdout=subprocess.PIPE, text=True)
        time.sleep(5)  # five idle seconds first: the delay with no load
        ping = ns("cli", ["ping", "-i", "0.2", "-w", str(seconds - 6), SRV], stdout=subprocess.PIPE, text=True)
        c0, t0 = cpu(server.pid), time.time()
        th0, sys0 = thread_cpu(server.pid), system_busy()
        workers = [ns("cli", ["python3", "-c", WORKER, load, str(1101 + i), str(seconds - 6)], stdout=subprocess.PIPE, text=True)
                   for i in range(n_load)]
        profile = None
        if PERF and perf:
            time.sleep(min(8, seconds / 4))
            profile = perf_sample(server.pid, 10)
        results = [json.loads(w.communicate(timeout=seconds + 60)[0] or '{"bytes":0,"errors":1}') for w in workers]
        c1, t1 = cpu(server.pid), time.time()
        th1, sys1 = thread_cpu(server.pid), system_busy()
        pr = json.loads(probe.communicate(timeout=60)[0])
        ping_out = ping.communicate(timeout=30)[0]
        idle = [r for t, r in pr["rtts"] if t < 4.5]
        busy = [r for t, r in pr["rtts"] if 8 <= t < seconds - 2]
        net = [float(m) for m in re.findall(r"time=([\d.]+)", ping_out)]
        total = sum(r["bytes"] for r in results) * 8 / (seconds - 6) / 1e6
        speeds = sorted(round(r["bytes"] * 8 / (seconds - 6) / 1e6, 1) for r in results)
        jitter = statistics.mean([abs(a - b) for a, b in zip(busy, busy[1:])]) if len(busy) > 1 else float("nan")
        print(f"\n## {carrier.upper()}  {n_load} x {load}")
        print(f"throughput total {total:.1f} Mbit/s, per client {speeds}"
              + (" (upload counts bytes handed to the proxy)" if load == "up" else ""))
        print(f"tunnel ping idle p50 {pct(idle, 50):.0f} ms | loaded p50 {pct(busy, 50):.0f} p95 {pct(busy, 95):.0f} "
              f"max {max(busy or [0]):.0f} ms, jitter {jitter:.0f} ms, samples {len(busy)}")
        print(f"network ping outside the tunnel p50 {pct(net, 50):.0f} p95 {pct(net, 95):.0f} ms")
        print(f"server CPU {100 * (c1 - c0) / (t1 - t0):.0f}% of one core; worker errors "
              f"{sum(r['errors'] for r in results)}, probe errors {pr['errors']} {pr.get('why', '')}")
        series = {}
        for t, r in pr["rtts"]:
            series.setdefault(int(t // 5) * 5, []).append(r)
        threads = sorted((100 * (th1[t] - th0.get(t, 0)) / (t1 - t0) for t in th1), reverse=True)
        busy_cpus = 100 * (sys1[0] - sys0[0]) / max(1, sys1[1] - sys0[1])
        print(f"server threads (% of one core, busiest first): {[round(x) for x in threads if x >= 1]}; "
              f"all CPUs of the runner {busy_cpus:.0f}% busy")
        if profile:
            print("perf, server time by object:")
            print(profile[0])
            print("perf, server time by symbol:")
            print(profile[1])
        print("ping over time (second: median ms): " + ", ".join(f"{k}:{pct(v, 50):.0f}" for k, v in sorted(series.items())))
        sys.stdout.flush()
    finally:
        for p in procs:
            p.kill()
        for p in procs:
            p.wait()
        time.sleep(1)


if __name__ == "__main__":
    setup_net()
    suites = []
    if SUITE in ("base", "all"):
        suites.append(("100mbit", SECONDS, False, [(c, l, n) for c in ("udp", "uot")
                                                    for l, n in (("down", 1), ("down", 10), ("up", 1), ("up", 10))]))
    if SUITE in ("gbit", "all"):
        suites.append(("1000mbit", max(30, SECONDS // 2), True,
                       [("udp", "down", 8), ("udp", "down", 16), ("udp", "up", 8), ("udp", "up", 16),
                        ("uot", "down", 8), ("uot", "up", 8)]))
    for rate, secs, perf, scenarios in suites:
        set_rate(rate)
        print(f"\n# path: {rate[:-4]} Mbit/s and 20 ms each way, buffer 10000 packets; {secs} s per run; {os.cpu_count()} CPUs")
        for carrier, load, count in scenarios:
            try:
                run(carrier, load, count, secs, perf)
            except Exception as e:  # one failed scenario must not hide the others
                print(f"\n## {carrier.upper()} {count} x {load}: FAILED {e!r}")
                print(sh(f"tail -15 {DIR}/server.log; tail -8 {DIR}/client0.log", False))
