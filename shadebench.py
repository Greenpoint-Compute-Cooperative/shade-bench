#!/usr/bin/env python3
"""shadebench: the same small download over ShadeNet, regular Tor and a direct connection.

  python3 shadebench.py run [results.csv]        run the benchmark in config.json
  python3 shadebench.py report results.csv       print the table and write report.html

A block starts a new ShadeNet client and a new Tor circuit, then makes several requests.
The first request in a block is "cold", the rest are "warm". In every request all three systems start together.
Nothing is retried by this script, and every attempt is written to the CSV as soon as its request ends.
Python standard library only. Setup is in README.md.
"""
import csv, hashlib, html, json, os, pathlib, secrets, shutil, socket, statistics, subprocess, sys, tempfile
import threading, time, urllib.request
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
CFG = json.loads((HERE / "config.json").read_text())
SYSTEMS = [("shadenet", "ShadeNet"), ("tor", "Regular Tor"), ("direct", "Direct")]
FIELDS = ["block", "request", "phase", "system", "started_at", "destination_host", "destination_ip", "ok",
          "http_status", "payload_bytes", "payload_sha256", "tls_ready_s", "first_byte_s", "total_s", "curl_exit", "error"]
TOKEN_FILE = pathlib.Path(os.environ.get("SHADENET_PROXY_TOKEN_FILE", "~/.config/shadenet/proxy-token")).expanduser()
LISTEN = f"127.0.0.1:{CFG['shadenet_port']}"


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def start_shadenet(log):
    """Stock client, default settings except --no-warm, so nothing is opened before the first request."""
    proc = subprocess.Popen([os.environ.get("SHADENET_BIN", "shadenet"), "proxy", "--listen", LISTEN, "--no-warm"],
                            stdout=log, stderr=log)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline, last = time.monotonic() + CFG["ready_timeout_s"], "no answer"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"shadenet exited with {proc.returncode}, see the .log file")
        try:
            req = urllib.request.Request(f"http://{LISTEN}/_shadenet/status",
                                         headers={"Authorization": "Bearer " + TOKEN_FILE.read_text().strip()})
            s = json.load(opener.open(req, timeout=60))
            last = s["state"]
            if last == "ready" and s["torReady"]:
                return proc
        except (OSError, ValueError) as e:
            last = str(e)
        time.sleep(1)
    stop(proc)
    raise RuntimeError(f"shadenet not ready: {last}")


def start_tor(log, data):
    """Use TOR_SOCKS if set, otherwise start the tor on PATH with its default settings."""
    if os.environ.get("TOR_SOCKS"):
        return None, os.environ["TOR_SOCKS"]
    if not shutil.which("tor"):
        sys.exit("tor not found: install it, or set TOR_SOCKS=host:port")
    addr = f"127.0.0.1:{CFG['tor_port']}"
    out = pathlib.Path(data, "tor.log")
    proc = subprocess.Popen(["tor", "--SocksPort", addr, "--DataDirectory", str(pathlib.Path(data, "tor")),
                             "--Log", f"notice file {out}"], stdout=log, stderr=log)
    for _ in range(CFG["ready_timeout_s"]):
        if out.exists() and "Bootstrapped 100" in out.read_text():
            return proc, addr
        time.sleep(1)
    stop(proc)
    sys.exit("tor did not start")


def fetch(system, ip, tor, tor_user, barrier, out):
    host, size = CFG["host"], CFG["payload_bytes"]
    fd, path = tempfile.mkstemp(prefix="shadebench-")
    os.close(fd)
    cmd = ["curl", "-q", "-sS", "-o", path, "-m", str(CFG["timeout_s"]), "-r", f"0-{size - 1}", "--noproxy", "",
           "--connect-to", f"{host}:443:{ip}:443", "-K", "-",
           "-w", "%{http_code}\t%{time_appconnect}\t%{time_starttransfer}\t%{time_total}\t%{size_download}"]
    conf = ""   # on stdin, so the proxy token is not visible in the process list
    if system == "shadenet":
        conf = f'proxy = "http://{LISTEN}"\nproxy-user = "shadenet:{TOKEN_FILE.read_text().strip()}"\n'
    elif system == "tor":
        conf = f'proxy = "socks5h://{tor}"\nproxy-user = "{tor_user}:x"\n'   # a new name gets its own circuit
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    barrier.wait()
    started = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    p = subprocess.run(cmd + [f"https://{host}{CFG['path']}"], input=conf, capture_output=True, text=True, env=env)
    code, tls, first, total, got = p.stdout.split("\t")
    body = pathlib.Path(path).read_bytes()
    os.unlink(path)
    out[system] = {"system": system, "started_at": started, "destination_host": host, "destination_ip": ip,
                   "ok": int(p.returncode == 0 and code == "206" and len(body) == size), "http_status": code,
                   "payload_bytes": got, "payload_sha256": hashlib.sha256(body).hexdigest() if body else "",
                   "tls_ready_s": tls, "first_byte_s": first, "total_s": total, "curl_exit": p.returncode,
                   "error": p.stderr.strip().replace("\n", " ")[:160]}


def run(path):
    ip = socket.getaddrinfo(CFG["host"], 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    names = [k for k, _ in SYSTEMS]
    with open(path, "x", newline="") as f, open(f"{path}.log", "w") as log, tempfile.TemporaryDirectory() as data:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        tor_proc, tor = start_tor(log, data)
        shade = None
        try:
            for block in range(1, CFG["blocks"] + 1):
                shade, tor_user = start_shadenet(log), secrets.token_hex(8)
                for n in range(1, CFG["requests_per_block"] + 1):
                    t0, out, barrier = time.monotonic(), {}, threading.Barrier(len(names))
                    ts = [threading.Thread(target=fetch, args=(s, ip, tor, tor_user, barrier, out)) for s in names]
                    [t.start() for t in ts]
                    [t.join() for t in ts]
                    want = out["direct"]["payload_sha256"]
                    for s in names:   # same bytes as the direct download, or it does not count
                        if out[s]["ok"] and out["direct"]["ok"] and out[s]["payload_sha256"] != want:
                            out[s].update(ok=0, error="payload differs from direct")
                        w.writerow({"block": block, "request": n, "phase": "cold" if n == 1 else "warm", **out[s]})
                    f.flush()
                    print(f"{block}.{n}", *(f"{s}={'ok' if out[s]['ok'] else 'FAIL'}:{float(out[s]['total_s']):.2f}s"
                                            for s in names), flush=True)
                    if n < CFG["requests_per_block"]:
                        time.sleep(max(0, CFG["spacing_s"] - (time.monotonic() - t0)))
                stop(shade)
        finally:
            stop(shade)
            stop(tor_proc)


def sec(x):
    return "none" if x is None else f"{x:.2f} s" if x < 10 else f"{x:.1f} s"


def report(path, out=None, planned=None):
    rows = list(csv.DictReader(open(path)))
    n = len(rows) // len(SYSTEMS)
    keys = {(r["block"], r["request"], r["system"]) for r in rows}
    if not rows or len(keys) != len(rows) or len(rows) % len(SYSTEMS):
        sys.exit("incomplete or duplicate rows, refusing to build a report")
    cards, table = "", []
    for title, note, phase in (("Success rate", "Full download within the time limit", None),
                               ("Cold", "Median time, first request in a block", "cold"),
                               ("Warm", "Median time, later requests in a block", "warm")):
        cells = ""
        for key, name in SYSTEMS:
            mine = [r for r in rows if r["system"] == key and phase in (None, r["phase"])]
            good = [float(r["total_s"]) for r in mine if r["ok"] == "1"]
            value = (f"{100 * len(good) / len(mine):.0f}%" if mine else "none") if phase is None \
                else sec(statistics.median(good) if good else None)
            table.append((title, name, value, f"{len(good)}/{len(mine)}"))
            cells += f'<div class="row {key}"><dt>{name}</dt><dd>{value} <small>{len(good)}/{len(mine)}</small></dd></div>'
        cards += f'<section class="stat"><h2>{title}</h2><p>{note}</p><dl>{cells}</dl></section>'
    for t in table:
        print("{:<13} {:<12} {:>8}  {}".format(*t))
    planned = planned or CFG["blocks"] * CFG["requests_per_block"]
    t = [r["started_at"][:16].replace("T", " ") for r in rows]
    state = "" if n >= planned else f"Run in progress: {n} of {planned} requests. "
    page = (HERE / "template.html").read_text()
    for k, v in {"CARDS": cards, "KIB": str(CFG["payload_bytes"] // 1024), "PER": str(CFG["requests_per_block"]),
                 "TIMEOUT": str(CFG["timeout_s"]), "RUN": html.escape(
                     f"{state}{n} requests per system, {min(t)} to {max(t)} UTC. "
                     f"Destination {rows[0]['destination_host']}, {rows[0]['destination_ip']}.")}.items():
        page = page.replace("{{" + k + "}}", v)
    out = pathlib.Path(out or "report.html")
    out.write_text(page)
    if pathlib.Path(path).resolve() != (out.parent / "results.csv").resolve():
        shutil.copy(path, out.parent / "results.csv")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "run":
        dest = sys.argv[2] if len(sys.argv) > 2 else "results.csv"
        run(dest)
        report(dest)
    elif len(sys.argv) >= 3 and sys.argv[1] == "report":
        report(sys.argv[2], *sys.argv[3:4])
    else:
        sys.exit(__doc__)
