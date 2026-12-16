"""Network probes. Plain functions, never raise, return {"ok", "ms", "error", ...}."""
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor

DNS_NAMES = ["www.google.com", "www.cloudflare.com", "ipv6.google.com"]
TCP_HOSTS = ["2606:4700:4700::1111", "2001:4860:4860::8888", "1.1.1.1", "8.8.8.8"]
TLS_HOST = "www.cloudflare.com"


def _result(ok, t0, error=None, **extra):
    ms = round((time.monotonic() - t0) * 1000, 1) if ok else None
    return {"ok": ok, "ms": ms, "error": error, **extra}


def dns_aaaa(name, timeout=5.0):
    # shortcut: getaddrinfo has no timeout, the system resolver's own limit applies
    t0 = time.monotonic()
    try:
        socket.getaddrinfo(name, 443, socket.AF_INET6, socket.SOCK_STREAM)
        return _result(True, t0)
    except Exception as e:
        return _result(False, t0, f"{type(e).__name__}: {e}")


def tcp_connect(host, port=443, timeout=3.0):
    """Connect over IPv6 if host is a v6 literal, else over IPv4."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    t0 = time.monotonic()
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
        return _result(True, t0)
    except Exception as e:
        return _result(False, t0, f"{type(e).__name__}: {e}")


def tls_fetch(host, family, timeout=5.0, want=20000):
    """TLS GET / over IPv4 or IPv6; reads ~want bytes. A stall after the
    handshake is the PMTU blackhole symptom."""
    fam = socket.AF_INET6 if family == 6 else socket.AF_INET
    t0 = time.monotonic()
    handshake, got = False, 0
    try:
        addr = socket.getaddrinfo(host, 443, fam, socket.SOCK_STREAM)[0][4]
        with socket.socket(fam, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect(addr)
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                handshake = True
                tls.sendall(
                    f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: v6doctor\r\n"
                    "Accept-Encoding: identity\r\nConnection: close\r\n\r\n".encode()
                )
                while got < want:
                    if time.monotonic() - t0 > timeout * 2:
                        raise TimeoutError("read too slow")
                    chunk = tls.recv(16384)
                    if not chunk:
                        break
                    got += len(chunk)
        return _result(True, t0, handshake=True, bytes=got)
    except Exception as e:
        return _result(False, t0, f"{type(e).__name__}: {e}", handshake=handshake, bytes=got)


def run_probes(p=None):
    """Run all probes through module/namespace p (default: this module)."""
    p = p or sys.modules[__name__]
    with ThreadPoolExecutor(max_workers=12) as ex:
        dns = {n: ex.submit(p.dns_aaaa, n, 5.0) for n in DNS_NAMES}
        tcp = {h: ex.submit(p.tcp_connect, h, 443, 3.0) for h in TCP_HOSTS}
        tls6 = ex.submit(p.tls_fetch, TLS_HOST, 6, 5.0)
        tls4 = ex.submit(p.tls_fetch, TLS_HOST, 4, 5.0)
        return {
            "dns": {k: v.result() for k, v in dns.items()},
            "tcp": {k: v.result() for k, v in tcp.items()},
            "tls6": tls6.result(),
            "tls4": tls4.result(),
        }
