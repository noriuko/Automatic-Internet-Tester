from __future__ import annotations

import argparse
import csv
import ctypes
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from collections import deque
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import winsound
    HAS_WINSOUND = True
except ImportError:
    HAS_WINSOUND = False


CREATE_NO_WINDOW = 0x08000000
APP_NAME = "Automatic Internet Tester"
APP_VERSION = "v3.0.01.12"
HISTORY_LEN = 60
MAX_RAW_LOGS = 20000
MAX_UI_LOG_RETURN = 300
DEFAULT_PORT = 8765

if getattr(sys, "frozen", False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

BUNDLE_DIR = getattr(sys, "_MEIPASS", APP_DIR)
CONFIG_FILE = os.path.join(APP_DIR, "AITconfig.json")
LOG_DIR = os.path.join(APP_DIR, "logs")

DEFAULT_SETTINGS = {
    "ping_interval_sec": 1.0,
    "timeout_ms": 1000,
    "outage_threshold": 2,
    "spike_multiplier": 2.0,
    "spike_min_delta_ms": 15.0,
    "payload_size": 32,
    "dont_fragment": False,
    "auto_log_to_file": True,
    "sound_alerts": False,
}

DEFAULT_CONFIG = {
    "gateway": "",
    "targets": [
        {"name": "Cloudflare DNS", "host": "1.1.1.1", "role": "wan"},
        {"name": "Google", "host": "google.com", "role": "wan"},
    ],
    "settings": dict(DEFAULT_SETTINGS),
}

HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
PING_TIME_RE = re.compile(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


# --- Validation, Role Inference & Network Probing ---

def validate_host(host: str) -> tuple[bool, str]:
    """Validate an IPv4/IPv6 address or hostname against injection/typos."""
    cleaned = host.strip()
    if not cleaned:
        return False, "Host cannot be empty."
    if cleaned.startswith("-"):
        return False, "Host cannot start with '-'."
    if any(ch.isspace() for ch in cleaned):
        return False, "Host cannot contain whitespace."
    try:
        ipaddress.ip_address(cleaned)
        return True, ""
    except ValueError:
        pass
    if len(cleaned) <= 253 and HOSTNAME_RE.match(cleaned):
        return True, ""
    return False, "Invalid IP address or hostname."


def infer_target_role(host: str) -> str:
    """Infer 'lan' for RFC1918/loopback/link-local IPs, else 'wan'."""
    cleaned = host.strip()
    try:
        ip = ipaddress.ip_address(cleaned)
        if ip.version == 4 and ip in CGNAT_NET:
            return "wan"
        if ip.is_loopback or ip.is_link_local or ip.is_private:
            return "lan"
        return "wan"
    except ValueError:
        lower = cleaned.lower()
        if lower == "localhost" or lower.endswith(".local") or lower.endswith(".lan"):
            return "lan"
        return "wan"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _resolve_host_ipv4(host: str) -> tuple[str | None, str]:
    """Resolve host to an IPv4 string, distinguishing DNS failure from IPv6-only."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0], "OK"
    except socket.gaierror:
        pass
    try:
        infos_any = socket.getaddrinfo(host, None, socket.AF_UNSPEC)
        if infos_any:
            return None, "IPV6_ONLY"
    except socket.gaierror:
        return None, "DNS"
    return None, "DNS"


if sys.platform == "win32":
    class _IPOptionInformation(ctypes.Structure):
        _fields_ = [
            ("Ttl", ctypes.c_ubyte),
            ("Tos", ctypes.c_ubyte),
            ("Flags", ctypes.c_ubyte),
            ("OptionsSize", ctypes.c_ubyte),
            ("OptionsData", ctypes.c_void_p),
        ]

    class _ICMPEchoReply(ctypes.Structure):
        _fields_ = [
            ("Address", ctypes.c_uint32),
            ("Status", ctypes.c_uint32),
            ("RoundTripTime", ctypes.c_uint32),
            ("DataSize", ctypes.c_uint16),
            ("Reserved", ctypes.c_uint16),
            ("Data", ctypes.c_void_p),
            ("Options", _IPOptionInformation),
        ]

    try:
        _iphlpapi = ctypes.WinDLL("Iphlpapi", use_last_error=True)
        _iphlpapi.IcmpCreateFile.restype = ctypes.c_void_p
        _iphlpapi.IcmpCreateFile.argtypes = []
        _iphlpapi.IcmpCloseHandle.restype = ctypes.c_bool
        _iphlpapi.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        _iphlpapi.IcmpSendEcho.restype = ctypes.c_uint32
        _iphlpapi.IcmpSendEcho.argtypes = [
            ctypes.c_void_p,   # IcmpHandle
            ctypes.c_uint32,   # DestinationAddress
            ctypes.c_void_p,   # RequestData
            ctypes.c_uint16,   # RequestSize
            ctypes.c_void_p,   # RequestOptions
            ctypes.c_void_p,   # ReplyBuffer
            ctypes.c_uint32,   # ReplySize
            ctypes.c_uint32,   # Timeout
        ]
        HAS_NATIVE_ICMP = True
    except Exception:
        _iphlpapi = None
        HAS_NATIVE_ICMP = False
else:
    _iphlpapi = None
    HAS_NATIVE_ICMP = False

_INVALID_HANDLE = ctypes.c_void_p(-1).value
_IP_FLAG_DF = 0x02


def _build_icmp_payload(payload_size: int) -> bytes:
    size = max(1, min(65500, int(payload_size)))
    seed = b"AITv3Probe"
    return (seed * ((size // len(seed)) + 1))[:size]


def _native_icmp_ping_ipv4(
    ip_str: str,
    timeout_ms: int,
    payload_size: int = 32,
    dont_fragment: bool = False,
) -> dict | None:
    """Send an IPv4 ICMP echo with custom size and optional DF flag via Iphlpapi.dll."""
    if not HAS_NATIVE_ICMP or _iphlpapi is None:
        return None
    handle = _iphlpapi.IcmpCreateFile()
    if not handle or handle == _INVALID_HANDLE:
        return None
    try:
        size = max(1, min(65500, int(payload_size)))
        payload = _build_icmp_payload(size)
        dest_addr = struct.unpack("<I", socket.inet_aton(ip_str))[0]
        reply_size = ctypes.sizeof(_ICMPEchoReply) + size + 64
        reply_buf = ctypes.create_string_buffer(reply_size)
        req_buf = ctypes.create_string_buffer(payload, size)

        opts_ptr = None
        if dont_fragment:
            # Ttl must be non-zero whenever RequestOptions is non-NULL.
            opts = _IPOptionInformation(Ttl=128, Tos=0, Flags=_IP_FLAG_DF, OptionsSize=0, OptionsData=None)
            opts_ptr = ctypes.byref(opts)

        t0 = time.perf_counter()
        count = _iphlpapi.IcmpSendEcho(
            handle,
            dest_addr,
            req_buf,
            size,
            opts_ptr,
            reply_buf,
            reply_size,
            max(100, int(timeout_ms)),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if count > 0:
            reply = _ICMPEchoReply.from_buffer_copy(reply_buf.raw[: ctypes.sizeof(_ICMPEchoReply)])
            if reply.Status == 0:
                rtt = float(reply.RoundTripTime)
                if rtt <= 0.0:
                    rtt = max(0.1, round(elapsed_ms, 1))
                return {
                    "ok": True,
                    "ms": rtt,
                    "error_type": "NONE",
                    "detail": "",
                    "payload_size": size,
                    "df": bool(dont_fragment),
                }
            if reply.Status == 11009:
                return {
                    "ok": False,
                    "ms": None,
                    "error_type": "MTU_EXCEEDED",
                    "detail": "Packet needs fragmentation (DF set)",
                    "payload_size": size,
                    "df": bool(dont_fragment),
                }
            if reply.Status == 11010:
                return {
                    "ok": False,
                    "ms": None,
                    "error_type": "TIMEOUT",
                    "detail": "Request timed out",
                    "payload_size": size,
                    "df": bool(dont_fragment),
                }
            return {
                "ok": False,
                "ms": None,
                "error_type": "TIMEOUT",
                "detail": f"ICMP status {reply.Status}",
                "payload_size": size,
                "df": bool(dont_fragment),
            }

        err = ctypes.get_last_error()
        if err == 11009:
            return {
                "ok": False,
                "ms": None,
                "error_type": "MTU_EXCEEDED",
                "detail": "Packet needs fragmentation (DF set)",
                "payload_size": size,
                "df": bool(dont_fragment),
            }
        if err in (11010, 0):
            return {
                "ok": False,
                "ms": None,
                "error_type": "TIMEOUT",
                "detail": "Request timed out",
                "payload_size": size,
                "df": bool(dont_fragment),
            }
        return {
            "ok": False,
            "ms": None,
            "error_type": "TIMEOUT",
            "detail": f"ICMP error {err}",
            "payload_size": size,
            "df": bool(dont_fragment),
        }
    except Exception:
        return None
    finally:
        _iphlpapi.IcmpCloseHandle(handle)


def _subprocess_ping(
    host: str,
    timeout_ms: int,
    payload_size: int = 32,
    dont_fragment: bool = False,
) -> dict:
    """Locale-tolerant subprocess ping fallback with size, DF flag, and Python timeout."""
    size = max(1, min(65500, int(payload_size)))
    timeout_sec = (max(200, int(timeout_ms)) / 1000.0) + 3.0

    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(max(100, int(timeout_ms))), "-l", str(size)]
        if dont_fragment:
            cmd.append("-f")
        cmd.append(host)
    else:
        sec = max(1, int(round(timeout_ms / 1000.0)))
        cmd = ["ping", "-c", "1", "-W", str(sec), "-s", str(size)]
        if dont_fragment and sys.platform.startswith("linux"):
            cmd.extend(["-M", "do"])
        cmd.append(host)

    try:
        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "timeout": timeout_sec,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        res = subprocess.run(cmd, **kwargs)
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        low = out.lower()

        if "could not find host" in low or "name or service not known" in low:
            return {
                "ok": False,
                "ms": None,
                "error_type": "DNS",
                "detail": "DNS resolution failed",
                "payload_size": size,
                "df": bool(dont_fragment),
            }
        if "needs to be fragmented" in low or "df set" in low or "fragmentiert" in low or "message too long" in low:
            return {
                "ok": False,
                "ms": None,
                "error_type": "MTU_EXCEEDED",
                "detail": "Packet needs fragmentation (DF set)",
                "payload_size": size,
                "df": bool(dont_fragment),
            }

        if res.returncode == 0 and ("ttl=" in low or "bytes from" in low or "time=" in low or "time<" in low):
            match = PING_TIME_RE.search(out)
            ms_val = float(match.group(1)) if match else 1.0
            if "<1" in out and ms_val == 1.0:
                ms_val = 0.5
            return {
                "ok": True,
                "ms": ms_val,
                "error_type": "NONE",
                "detail": "",
                "payload_size": size,
                "df": bool(dont_fragment),
            }

        return {
            "ok": False,
            "ms": None,
            "error_type": "TIMEOUT",
            "detail": "Request timed out",
            "payload_size": size,
            "df": bool(dont_fragment),
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "ms": None,
            "error_type": "TIMEOUT",
            "detail": "Ping process timed out",
            "payload_size": size,
            "df": bool(dont_fragment),
        }
    except Exception as exc:
        return {
            "ok": False,
            "ms": None,
            "error_type": "ERROR",
            "detail": str(exc),
            "payload_size": size,
            "df": bool(dont_fragment),
        }


def probe_host(
    host: str,
    timeout_ms: int = 1000,
    payload_size: int = 32,
    dont_fragment: bool = False,
) -> dict:
    """Probe a host once with configurable payload size and Don't Fragment option."""
    cleaned = host.strip()
    size = max(1, min(65500, int(payload_size)))
    if not cleaned:
        return {
            "ok": False,
            "ms": None,
            "error_type": "ERROR",
            "detail": "Empty host",
            "payload_size": size,
            "df": bool(dont_fragment),
        }

    target_ip = None
    if _is_ip_literal(cleaned):
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.version == 4:
            target_ip = cleaned
        else:
            return _subprocess_ping(cleaned, timeout_ms, size, dont_fragment)
    else:
        resolved_ip, status = _resolve_host_ipv4(cleaned)
        if status == "DNS":
            return {
                "ok": False,
                "ms": None,
                "error_type": "DNS",
                "detail": "DNS resolution failed",
                "payload_size": size,
                "df": bool(dont_fragment),
            }
        if status == "IPV6_ONLY":
            return _subprocess_ping(cleaned, timeout_ms, size, dont_fragment)
        target_ip = resolved_ip

    if target_ip and sys.platform == "win32":
        native_res = _native_icmp_ping_ipv4(target_ip, timeout_ms, size, dont_fragment)
        if native_res is not None:
            return native_res

    return _subprocess_ping(cleaned, timeout_ms, size, dont_fragment)


def probe_tcp_port(host: str, port: int, timeout_ms: int = 2000) -> dict:
    """Test TCP port reachability with DNS vs refused vs timeout classification."""
    cleaned = host.strip()
    timeout_sec = max(0.2, int(timeout_ms) / 1000.0)
    try:
        infos = socket.getaddrinfo(cleaned, int(port), socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {
            "ok": False,
            "host": cleaned,
            "port": int(port),
            "ms": None,
            "error_type": "DNS",
            "detail": f"DNS resolution failed: {exc}",
        }

    last_err = ("TIMEOUT", "Connection timed out")
    for family, socktype, proto, _canonname, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout_sec)
            t0 = time.perf_counter()
            sock.connect(sockaddr)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {
                "ok": True,
                "host": cleaned,
                "port": int(port),
                "ms": max(0.1, elapsed_ms),
                "error_type": "NONE",
                "detail": f"Connected ({sockaddr[0]})",
            }
        except ConnectionRefusedError:
            last_err = ("REFUSED", "Connection refused (port closed or blocked)")
        except (socket.timeout, TimeoutError):
            last_err = ("TIMEOUT", "TCP handshake timed out")
        except OSError as exc:
            last_err = ("ERROR", str(exc))
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    return {
        "ok": False,
        "host": cleaned,
        "port": int(port),
        "ms": None,
        "error_type": last_err[0],
        "detail": last_err[1],
    }


def detect_default_gateway() -> str | None:
    """Detect the lowest-metric IPv4 default gateway from the Windows routing table."""
    if sys.platform != "win32":
        return None
    try:
        res = subprocess.run(
            ["route", "print", "0.0.0.0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
            creationflags=CREATE_NO_WINDOW,
        )
        candidates: list[tuple[int, str]] = []
        for line in (res.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                gw = parts[2]
                metric_str = parts[4]
                try:
                    ipaddress.IPv4Address(gw)
                    metric = int(metric_str) if metric_str.isdigit() else 9999
                    if gw != "0.0.0.0":
                        candidates.append((metric, gw))
                except ValueError:
                    continue
        if candidates:
            candidates.sort(key=lambda item: item[0])
            return candidates[0][1]
    except Exception:
        pass
    return None


def compute_rolling_metrics(history: deque) -> dict:
    """Compute rolling avg, jitter, min, max, and loss % from a sample deque."""
    total = len(history)
    if total == 0:
        return {
            "rolling_avg": None,
            "jitter": 0.0,
            "recent_loss_pct": 0.0,
            "rolling_min": None,
            "rolling_max": None,
            "valid_count": 0,
        }

    valid = [x for x in history if x is not None]
    valid_count = len(valid)
    drops = total - valid_count
    recent_loss_pct = (drops / total) * 100.0

    if valid_count == 0:
        return {
            "rolling_avg": None,
            "jitter": 0.0,
            "recent_loss_pct": recent_loss_pct,
            "rolling_min": None,
            "rolling_max": None,
            "valid_count": 0,
        }

    rolling_avg = sum(valid) / valid_count
    rolling_min = min(valid)
    rolling_max = max(valid)

    diffs = []
    prev = None
    for sample in history:
        if sample is not None:
            if prev is not None:
                diffs.append(abs(sample - prev))
            prev = sample
        else:
            prev = None
    jitter = (sum(diffs) / len(diffs)) if diffs else 0.0

    return {
        "rolling_avg": rolling_avg,
        "jitter": jitter,
        "recent_loss_pct": recent_loss_pct,
        "rolling_min": rolling_min,
        "rolling_max": rolling_max,
        "valid_count": valid_count,
    }


def _summarize_probe_list(samples: list[dict]) -> dict:
    sent = len(samples)
    valid = [float(s["ms"]) for s in samples if s.get("ok") and s.get("ms") is not None]
    lost = sent - len(valid)
    loss_pct = round((lost / sent) * 100.0, 1) if sent > 0 else 0.0
    diffs = [abs(valid[i] - valid[i - 1]) for i in range(1, len(valid))]
    return {
        "sent": sent,
        "lost": lost,
        "loss_pct": loss_pct,
        "min_ms": round(min(valid), 1) if valid else None,
        "avg_ms": round(sum(valid) / len(valid), 1) if valid else None,
        "max_ms": round(max(valid), 1) if valid else None,
        "jitter_ms": round(sum(diffs) / len(diffs), 1) if diffs else 0.0,
    }


# --- Deep Analysis: Root-Cause Synthesizer & Automated 6-Stage Diagnostic ---

def synthesize_diagnosis(stages: dict) -> dict:
    """Analyze results from all 6 diagnostic stages and identify what is likely wrong."""
    gw = stages.get("gateway", {})
    wan_ip = stages.get("wan_ip", {})
    dns = stages.get("dns", {})
    mtu = stages.get("mtu", {})
    payload = stages.get("payload", {})
    tcp = stages.get("tcp", {})

    causes: list[str] = []
    recs: list[str] = []
    severity = "healthy"
    headline = "Connection looks healthy across LAN, WAN, DNS, MTU, and TCP services."

    gw_configured = bool(gw.get("host"))
    gw_loss = float(gw.get("loss_pct", 0.0)) if gw_configured else 0.0
    gw_jitter = float(gw.get("jitter_ms", 0.0)) if gw_configured else 0.0

    wan_loss = float(wan_ip.get("loss_pct", 0.0))
    wan_jitter = float(wan_ip.get("jitter_ms", 0.0))

    dns_total = int(dns.get("total", 0))
    dns_ok = int(dns.get("ok_count", 0))
    dns_avg_ms = dns.get("avg_ms")

    mtu_est = mtu.get("estimated_mtu")
    mtu_exceeded = bool(mtu.get("mtu_exceeded_detected", False))
    max_ok_payload = mtu.get("max_ok_payload")

    p32 = payload.get("small", {})
    p1400 = payload.get("large", {})
    p32_loss = float(p32.get("loss_pct", 0.0))
    p1400_loss = float(p1400.get("loss_pct", 0.0))
    p32_avg = p32.get("avg_ms")
    p1400_avg = p1400.get("avg_ms")

    tcp_results = tcp.get("results", [])
    tcp_https_ok = any(r.get("ok") and r.get("port") in (443, 80) for r in tcp_results)
    tcp_any_ok = any(r.get("ok") for r in tcp_results)
    tcp_failed = [r for r in tcp_results if not r.get("ok")]

    # Evaluate primary failure layers top-down
    if gw_configured and gw_loss >= 100.0:
        severity = "critical"
        headline = "Local Gateway / Router is unreachable."
        causes.append(f"Gateway ({gw.get('host')}) dropped 100% of ICMP probes.")
        recs.append("Check your Ethernet cable, Wi-Fi association, or reboot your router/modem.")
        recs.append("Verify the gateway IP address is correct (use Auto-Detect Gateway).")
    elif gw_configured and (gw_loss > 5.0 or gw_jitter > 15.0):
        severity = "warning"
        headline = "Local Network (LAN / Wi-Fi) instability detected."
        causes.append(
            f"Gateway ({gw.get('host')}) shows {gw_loss:.1f}% packet loss and {gw_jitter:.1f}ms jitter."
        )
        recs.append("If on Wi-Fi, test closer to the router, switch to 5GHz/6GHz, or test over Ethernet.")
        recs.append("Check for local bandwidth saturation or a failing switch/cable.")

    if not (gw_configured and gw_loss >= 100.0):
        if wan_loss >= 100.0 and tcp_https_ok:
            if severity == "healthy":
                severity = "warning"
                headline = "ICMP ping is blocked, but TCP internet traffic works."
            causes.append("Direct WAN ICMP pings to 1.1.1.1 and 8.8.8.8 failed, while TCP port 443/80 succeeded.")
            recs.append("A firewall, VPN, or ISP policy is blocking ICMP echo packets; web/app traffic is operational.")
        elif wan_loss >= 100.0 and not tcp_any_ok:
            severity = "critical"
            headline = "ISP / WAN outage — gateway responds, but internet is unreachable."
            causes.append("Both WAN ICMP (1.1.1.1 / 8.8.8.8) and TCP port connections (443 / 80 / 53) failed.")
            recs.append("Check modem WAN/DSL/fiber link lights and ISP outage status, or restart your modem/ONT.")
        elif wan_loss > 5.0 or wan_jitter > 25.0:
            if severity == "healthy":
                severity = "warning"
                headline = "Upstream WAN instability or congestion detected."
            causes.append(f"WAN probes show {wan_loss:.1f}% loss and {wan_jitter:.1f}ms jitter.")
            recs.append("Check for heavy downloads/uploads (bufferbloat) or contact your ISP about line noise/congestion.")

    # DNS layer
    if wan_loss < 100.0 or tcp_https_ok:
        if dns_total > 0 and dns_ok == 0:
            if severity == "healthy":
                severity = "critical"
                headline = "DNS resolution is failing while direct IP connectivity works."
            causes.append("All DNS lookups failed even though IP-level connectivity is present.")
            recs.append("Switch your DNS server to 1.1.1.1 (Cloudflare) or 8.8.8.8 (Google) in Windows or router settings.")
        elif dns_total > 0 and dns_ok < dns_total:
            if severity == "healthy":
                severity = "warning"
                headline = "Intermittent DNS resolution failures detected."
            causes.append(f"Only {dns_ok}/{dns_total} DNS lookups succeeded.")
            recs.append("Try switching to a reliable resolver (1.1.1.1 or 8.8.8.8) and flushing DNS (`ipconfig /flushdns`).")
        elif dns_avg_ms is not None and dns_avg_ms > 200.0:
            if severity == "healthy":
                severity = "warning"
                headline = "Slow DNS resolver is adding page-load delays."
            causes.append(f"Average DNS resolution took {dns_avg_ms:.1f}ms (healthy is typically < 60ms).")
            recs.append("Test switching your DNS resolver to 1.1.1.1 or 8.8.8.8.")

    # MTU / DF layer
    if mtu_exceeded or (max_ok_payload is not None and max_ok_payload < 1472 and wan_loss < 100.0):
        if severity == "healthy":
            severity = "warning"
            headline = f"Path MTU restriction detected (estimated MTU ~{mtu_est or 'unknown'} bytes)."
        causes.append(
            f"Don't Fragment sweep topped out at {max_ok_payload}B payload (MTU ~{mtu_est}B instead of standard 1500B)."
        )
        recs.append("This is common on PPPoE, CGNAT, or VPN tunnels; ensure Path MTU Discovery (ICMP) is not blocked or lower WAN/VPN MTU.")

    # Payload sensitivity / bufferbloat
    if p32_avg is not None and p1400_avg is not None:
        delta_ms = p1400_avg - p32_avg
        if p1400_loss >= p32_loss + 20.0:
            if severity == "healthy":
                severity = "warning"
                headline = "Large packets are dropping disproportionately."
            causes.append(f"1400B probes lost {p1400_loss:.1f}% vs {p32_loss:.1f}% for 32B probes.")
            recs.append("Check for MTU/fragmentation issues, VPN overhead, or faulty NIC/router QoS settings.")
        elif delta_ms > 40.0:
            if severity == "healthy":
                severity = "warning"
                headline = "Large-packet latency spike (possible congestion/bufferbloat)."
            causes.append(f"1400B avg ({p1400_avg:.1f}ms) is {delta_ms:.1f}ms slower than 32B avg ({p32_avg:.1f}ms).")
            recs.append("Enable SQM/QoS on your router or pause heavy background uploads/downloads.")

    # TCP port filtering when WAN ICMP is alive
    if wan_loss < 100.0 and tcp_results and len(tcp_failed) == len(tcp_results):
        if severity == "healthy":
            severity = "critical"
            headline = "TCP ports are blocked while ICMP ping works."
        causes.append("All tested TCP ports timed out or were refused despite successful ICMP responses.")
        recs.append("Check Windows Firewall, antivirus web shield, proxy settings, or ISP/corporate port filtering.")
    elif wan_loss < 100.0 and tcp_failed:
        blocked_desc = ", ".join(f"{r['host']}:{r['port']} ({r['error_type']})" for r in tcp_failed[:4])
        causes.append(f"Some TCP ports failed: {blocked_desc}.")
        recs.append("Verify whether a firewall or target service outage is blocking the failed port(s).")

    if not causes:
        causes.append("No packet loss, DNS errors, MTU bottlenecks, or TCP port blocks were detected.")
        recs.append("If an application still stutters, use the Custom Probe tab to test that server's exact IP and port.")

    return {
        "severity": severity,
        "headline": headline,
        "likely_causes": causes,
        "recommendations": recs,
        "metrics_summary": {
            "gateway_loss_pct": gw_loss if gw_configured else None,
            "wan_loss_pct": wan_loss,
            "wan_avg_ms": wan_ip.get("avg_ms"),
            "wan_jitter_ms": wan_jitter,
            "dns_ok": f"{dns_ok}/{dns_total}",
            "dns_avg_ms": dns_avg_ms,
            "estimated_mtu": mtu_est,
            "p32_avg_ms": p32_avg,
            "p1400_avg_ms": p1400_avg,
            "tcp_ok": f"{len(tcp_results) - len(tcp_failed)}/{len(tcp_results)}",
        },
    }


def _parse_ports(raw_ports) -> list[int]:
    if isinstance(raw_ports, list):
        items = raw_ports
    elif isinstance(raw_ports, str):
        items = [p.strip() for p in re.split(r"[,\s;]+", raw_ports) if p.strip()]
    else:
        return []
    result: list[int] = []
    seen = set()
    for item in items:
        try:
            p = int(item)
            if 1 <= p <= 65535 and p not in seen:
                seen.add(p)
                result.append(p)
        except (TypeError, ValueError):
            continue
    return result[:12]


class DeepAnalysisManager:
    """Manages asynchronous 6-stage diagnostics and custom probe jobs."""

    def __init__(self, get_gateway_fn):
        self._get_gateway_fn = get_gateway_fn
        self._lock = threading.Lock()
        self._diag_jobs: dict[str, dict] = {}
        self._probe_jobs: dict[str, dict] = {}

    def start_diagnostic(self, custom_host: str = "", custom_ports_raw="", timeout_ms: int = 1200) -> str:
        job_id = uuid.uuid4().hex[:10]
        custom_ports = _parse_ports(custom_ports_raw)
        stage_names = [
            ("gateway", "1. Gateway / LAN Health"),
            ("wan_ip", "2. WAN Direct IP Connectivity"),
            ("dns", "3. DNS Resolution & Speed"),
            ("mtu", "4. MTU / Fragmentation Path Test (DF Sweep)"),
            ("payload", "5. Payload Sensitivity (32B vs 1400B)"),
            ("tcp", "6. TCP Port & Service Reachability"),
        ]
        job = {
            "job_id": job_id,
            "status": "running",
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": None,
            "progress_pct": 0,
            "current_stage": stage_names[0][1],
            "custom_host": custom_host.strip(),
            "custom_ports": custom_ports,
            "stages_order": [s[0] for s in stage_names],
            "stages": {
                k: {"key": k, "title": title, "status": "pending", "summary": "Waiting...", "data": {}}
                for k, title in stage_names
            },
            "diagnosis": None,
        }
        with self._lock:
            self._diag_jobs[job_id] = job

        threading.Thread(
            target=self._run_diagnostic_worker,
            args=(job_id, custom_host.strip(), custom_ports, max(300, min(5000, int(timeout_ms)))),
            daemon=True,
        ).start()
        return job_id

    def get_diagnostic(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._diag_jobs.get(job_id)
            return json.loads(json.dumps(job)) if job else None

    def _update_stage(self, job_id: str, key: str, **fields):
        with self._lock:
            job = self._diag_jobs.get(job_id)
            if job and key in job["stages"]:
                job["stages"][key].update(fields)

    def _set_job_progress(self, job_id: str, pct: int, current_stage: str):
        with self._lock:
            job = self._diag_jobs.get(job_id)
            if job:
                job["progress_pct"] = pct
                job["current_stage"] = current_stage

    def _run_diagnostic_worker(self, job_id: str, custom_host: str, custom_ports: list[int], timeout_ms: int):
        stages_data: dict[str, dict] = {}
        try:
            # Stage 1: Gateway / LAN Health
            self._update_stage(job_id, "gateway", status="running", summary="Probing default gateway...")
            self._set_job_progress(job_id, 8, "1. Gateway / LAN Health")
            gw_host = (self._get_gateway_fn() or "").strip() or (detect_default_gateway() or "")
            if gw_host:
                gw_samples = [probe_host(gw_host, timeout_ms=timeout_ms, payload_size=32) for _ in range(5)]
                gw_sum = _summarize_probe_list(gw_samples)
                gw_data = {"host": gw_host, **gw_sum}
                gw_status = "fail" if gw_sum["loss_pct"] >= 100.0 else ("warn" if gw_sum["loss_pct"] > 5.0 or gw_sum["jitter_ms"] > 15.0 else "ok")
                gw_msg = f"GW {gw_host}: Avg {gw_sum['avg_ms'] or 'N/A'}ms | Loss {gw_sum['loss_pct']}% | Jitter {gw_sum['jitter_ms']}ms"
            else:
                gw_data = {"host": "", "loss_pct": 0.0, "avg_ms": None, "jitter_ms": 0.0, "sent": 0, "lost": 0}
                gw_status = "warn"
                gw_msg = "No gateway configured or detected; skipped."
            stages_data["gateway"] = gw_data
            self._update_stage(job_id, "gateway", status=gw_status, summary=gw_msg, data=gw_data)

            # Stage 2: WAN Direct IP Connectivity
            self._update_stage(job_id, "wan_ip", status="running", summary="Probing 1.1.1.1 & 8.8.8.8...")
            self._set_job_progress(job_id, 24, "2. WAN Direct IP Connectivity")
            wan_targets = ["1.1.1.1", "8.8.8.8"]
            wan_samples = []
            per_host = {}
            for wh in wan_targets:
                hs = [probe_host(wh, timeout_ms=timeout_ms, payload_size=32) for _ in range(4)]
                wan_samples.extend(hs)
                per_host[wh] = _summarize_probe_list(hs)
            wan_sum = _summarize_probe_list(wan_samples)
            wan_data = {"hosts": per_host, **wan_sum}
            wan_status = "fail" if wan_sum["loss_pct"] >= 100.0 else ("warn" if wan_sum["loss_pct"] > 5.0 or wan_sum["jitter_ms"] > 25.0 else "ok")
            wan_msg = f"Avg {wan_sum['avg_ms'] or 'N/A'}ms | Loss {wan_sum['loss_pct']}% | Jitter {wan_sum['jitter_ms']}ms"
            stages_data["wan_ip"] = wan_data
            self._update_stage(job_id, "wan_ip", status=wan_status, summary=wan_msg, data=wan_data)

            # Stage 3: DNS Resolution & Speed
            self._update_stage(job_id, "dns", status="running", summary="Testing DNS resolution...")
            self._set_job_progress(job_id, 42, "3. DNS Resolution & Speed")
            domains = ["google.com", "cloudflare.com", "github.com"]
            if custom_host and not _is_ip_literal(custom_host) and custom_host.lower() not in domains:
                domains.append(custom_host)
            dns_rows = []
            dns_times = []
            for dom in domains:
                t0 = time.perf_counter()
                try:
                    infos = socket.getaddrinfo(dom, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
                    dt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    ips = sorted({i[4][0] for i in infos})[:2]
                    dns_times.append(dt_ms)
                    dns_rows.append({"domain": dom, "ok": True, "ms": dt_ms, "ips": ips})
                except socket.gaierror as exc:
                    dns_rows.append({"domain": dom, "ok": False, "ms": None, "error": str(exc)})
            dns_ok = sum(1 for r in dns_rows if r["ok"])
            dns_avg = round(sum(dns_times) / len(dns_times), 1) if dns_times else None
            dns_data = {"total": len(dns_rows), "ok_count": dns_ok, "avg_ms": dns_avg, "lookups": dns_rows}
            dns_status = "fail" if dns_ok == 0 else ("warn" if dns_ok < len(dns_rows) or (dns_avg or 0) > 200.0 else "ok")
            dns_msg = f"Resolved {dns_ok}/{len(dns_rows)} domains | Avg {dns_avg or 'N/A'}ms"
            stages_data["dns"] = dns_data
            self._update_stage(job_id, "dns", status=dns_status, summary=dns_msg, data=dns_data)

            # Stage 4: MTU / Fragmentation Path Test (DF Sweep)
            mtu_target = custom_host if custom_host else "1.1.1.1"
            self._update_stage(job_id, "mtu", status="running", summary=f"Sweeping DF packet sizes to {mtu_target}...")
            self._set_job_progress(job_id, 60, "4. MTU / Fragmentation Path Test (DF Sweep)")
            df_sizes = [32, 512, 1024, 1400, 1452, 1472]
            sweep_rows = []
            max_ok_payload = None
            mtu_exceeded = False
            for sz in df_sizes:
                attempts = [probe_host(mtu_target, timeout_ms=timeout_ms, payload_size=sz, dont_fragment=True) for _ in range(2)]
                ok_any = any(a["ok"] for a in attempts)
                ok_ms = [a["ms"] for a in attempts if a["ok"] and a["ms"] is not None]
                errs = [a["error_type"] for a in attempts if not a["ok"]]
                if "MTU_EXCEEDED" in errs:
                    mtu_exceeded = True
                if ok_any:
                    max_ok_payload = sz
                sweep_rows.append({
                    "payload_size": sz,
                    "ip_packet_size": sz + 28,
                    "ok": ok_any,
                    "avg_ms": round(sum(ok_ms) / len(ok_ms), 1) if ok_ms else None,
                    "error_type": "NONE" if ok_any else (errs[0] if errs else "TIMEOUT"),
                })
                if not ok_any and "MTU_EXCEEDED" in errs:
                    break
            est_mtu = (max_ok_payload + 28) if max_ok_payload is not None else None
            mtu_data = {
                "target": mtu_target,
                "max_ok_payload": max_ok_payload,
                "estimated_mtu": est_mtu,
                "mtu_exceeded_detected": mtu_exceeded,
                "sweep": sweep_rows,
            }
            if max_ok_payload is None:
                mtu_status = "fail"
                mtu_msg = f"All DF probes to {mtu_target} failed (ICMP may be blocked)."
            elif max_ok_payload < 1472:
                mtu_status = "warn"
                mtu_msg = f"Max DF payload {max_ok_payload}B (~{est_mtu}B MTU on {mtu_target})"
            else:
                mtu_status = "ok"
                mtu_msg = f"Full 1472B DF payload passed (~1500B standard MTU on {mtu_target})"
            stages_data["mtu"] = mtu_data
            self._update_stage(job_id, "mtu", status=mtu_status, summary=mtu_msg, data=mtu_data)

            # Stage 5: Payload Sensitivity (32B vs 1400B, fragmentation allowed)
            self._update_stage(job_id, "payload", status="running", summary=f"Comparing 32B vs 1400B probes to {mtu_target}...")
            self._set_job_progress(job_id, 78, "5. Payload Sensitivity (32B vs 1400B)")
            s32 = [probe_host(mtu_target, timeout_ms=timeout_ms, payload_size=32, dont_fragment=False) for _ in range(5)]
            s1400 = [probe_host(mtu_target, timeout_ms=timeout_ms, payload_size=1400, dont_fragment=False) for _ in range(5)]
            sum32 = _summarize_probe_list(s32)
            sum1400 = _summarize_probe_list(s1400)
            payload_data = {"target": mtu_target, "small": sum32, "large": sum1400}
            delta_ms = (
                round(sum1400["avg_ms"] - sum32["avg_ms"], 1)
                if sum32["avg_ms"] is not None and sum1400["avg_ms"] is not None
                else None
            )
            if sum32["loss_pct"] >= 100.0 and sum1400["loss_pct"] >= 100.0:
                p_status = "fail"
            elif sum1400["loss_pct"] >= sum32["loss_pct"] + 20.0 or (delta_ms is not None and delta_ms > 40.0):
                p_status = "warn"
            else:
                p_status = "ok"
            p_msg = (
                f"32B: {sum32['avg_ms'] or 'N/A'}ms ({sum32['loss_pct']}% loss) vs "
                f"1400B: {sum1400['avg_ms'] or 'N/A'}ms ({sum1400['loss_pct']}% loss)"
            )
            stages_data["payload"] = payload_data
            self._update_stage(job_id, "payload", status=p_status, summary=p_msg, data=payload_data)

            # Stage 6: TCP Port & Service Reachability
            self._update_stage(job_id, "tcp", status="running", summary="Checking preset & custom TCP ports...")
            self._set_job_progress(job_id, 92, "6. TCP Port & Service Reachability")
            port_checks = [
                ("1.1.1.1", 53, "Cloudflare DNS/TCP"),
                ("1.1.1.1", 443, "Cloudflare HTTPS"),
                ("google.com", 443, "Google HTTPS"),
                ("google.com", 80, "Google HTTP"),
            ]
            custom_tcp_target = custom_host if custom_host else "1.1.1.1"
            for cp in custom_ports:
                port_checks.append((custom_tcp_target, cp, f"Custom :{cp}"))
            tcp_results = []
            for thost, tport, label in port_checks:
                res = probe_tcp_port(thost, tport, timeout_ms=max(1500, timeout_ms))
                res["label"] = label
                tcp_results.append(res)
            ok_tcp = sum(1 for r in tcp_results if r["ok"])
            tcp_data = {"results": tcp_results}
            tcp_status = "fail" if ok_tcp == 0 else ("warn" if ok_tcp < len(tcp_results) else "ok")
            tcp_msg = f"{ok_tcp}/{len(tcp_results)} TCP ports reachable"
            stages_data["tcp"] = tcp_data
            self._update_stage(job_id, "tcp", status=tcp_status, summary=tcp_msg, data=tcp_data)

            diagnosis = synthesize_diagnosis(stages_data)
            with self._lock:
                job = self._diag_jobs.get(job_id)
                if job:
                    job["status"] = "completed"
                    job["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    job["progress_pct"] = 100
                    job["current_stage"] = "Completed"
                    job["diagnosis"] = diagnosis
        except Exception as exc:
            with self._lock:
                job = self._diag_jobs.get(job_id)
                if job:
                    job["status"] = "error"
                    job["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    job["current_stage"] = f"Error: {exc}"

    def start_custom_probe(
        self,
        host: str,
        size: int = 32,
        df: bool = False,
        count: int = 5,
        timeout_ms: int = 1000,
        ports_raw="",
    ) -> str:
        job_id = uuid.uuid4().hex[:10]
        clean_size = max(1, min(65500, int(size)))
        clean_count = max(1, min(20, int(count)))
        clean_timeout = max(200, min(5000, int(timeout_ms)))
        ports = _parse_ports(ports_raw)

        job = {
            "job_id": job_id,
            "status": "running",
            "host": host.strip(),
            "payload_size": clean_size,
            "dont_fragment": bool(df),
            "count": clean_count,
            "timeout_ms": clean_timeout,
            "ports": ports,
            "icmp_results": [],
            "port_results": [],
            "summary": None,
            "started_at": datetime.now().strftime("%H:%M:%S"),
        }
        with self._lock:
            self._probe_jobs[job_id] = job

        threading.Thread(
            target=self._run_custom_probe_worker,
            args=(job_id,),
            daemon=True,
        ).start()
        return job_id

    def get_custom_probe(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._probe_jobs.get(job_id)
            return json.loads(json.dumps(job)) if job else None

    def _run_custom_probe_worker(self, job_id: str):
        with self._lock:
            job = self._probe_jobs.get(job_id)
            if not job:
                return
            host = job["host"]
            size = job["payload_size"]
            df = job["dont_fragment"]
            count = job["count"]
            timeout_ms = job["timeout_ms"]
            ports = list(job["ports"])

        icmp_rows = []
        for idx in range(1, count + 1):
            res = probe_host(host, timeout_ms=timeout_ms, payload_size=size, dont_fragment=df)
            row = {"seq": idx, **res}
            icmp_rows.append(row)
            with self._lock:
                if job_id in self._probe_jobs:
                    self._probe_jobs[job_id]["icmp_results"].append(row)
                    self._probe_jobs[job_id]["summary"] = _summarize_probe_list(icmp_rows)
            if idx < count:
                time.sleep(0.15)

        port_rows = []
        for port in ports:
            pres = probe_tcp_port(host, port, timeout_ms=max(1500, timeout_ms))
            port_rows.append(pres)
            with self._lock:
                if job_id in self._probe_jobs:
                    self._probe_jobs[job_id]["port_results"].append(pres)

        with self._lock:
            if job_id in self._probe_jobs:
                self._probe_jobs[job_id]["summary"] = _summarize_probe_list(icmp_rows)
                self._probe_jobs[job_id]["status"] = "completed"


def format_diagnostic_text(job: dict) -> str:
    diag = job.get("diagnosis") or {}
    lines = [
        "=" * 84,
        f"{APP_NAME} {APP_VERSION} — DEEP DIAGNOSTIC REPORT",
        "=" * 84,
        f"Job ID      : {job.get('job_id')}",
        f"Started     : {job.get('started_at')}",
        f"Finished    : {job.get('finished_at')}",
        f"Custom Host : {job.get('custom_host') or '(Default presets)'}",
        f"Severity    : {str(diag.get('severity', 'unknown')).upper()}",
        f"Verdict     : {diag.get('headline', 'N/A')}",
        "",
        "--- LIKELY CAUSES ---",
    ]
    for c in diag.get("likely_causes", []):
        lines.append(f"  * {c}")
    lines.extend(["", "--- RECOMMENDATIONS ---"])
    for r in diag.get("recommendations", []):
        lines.append(f"  * {r}")
    lines.extend(["", "--- STAGE RESULTS ---"])
    for key in job.get("stages_order", []):
        st = job.get("stages", {}).get(key, {})
        lines.append(f"[{str(st.get('status', '')).upper():<4}] {st.get('title')}: {st.get('summary')}")
    lines.append("=" * 84)
    return "\n".join(lines)


# --- Continuous Monitor & Server Application ---

class AutomaticInternetTesterV3:
    def __init__(self):
        self.running = True
        self.stop_event = threading.Event()
        self.session_start = datetime.now()
        self.targets: dict[str, dict] = {}
        self.outage_events: list[dict] = []
        self.raw_logs: deque[str] = deque(maxlen=MAX_RAW_LOGS)
        self.ui_logs: deque[dict] = deque(maxlen=MAX_UI_LOG_RETURN)
        self._log_seq: int = 0
        self.lock = threading.Lock()
        self._daily_log_lock = threading.Lock()
        self._last_alert_sound_at = 0.0
        self.http_server: ThreadingHTTPServer | None = None
        self.server_port: int = DEFAULT_PORT

        self.config = self._load_config()
        self.settings = dict(self.config["settings"])
        self.deep_manager = DeepAnalysisManager(self._get_gateway_host)

        gw_host = self.config.get("gateway", "").strip()
        self._register_target("Gateway", gw_host, role="gateway", save=False)

        for item in self.config.get("targets", []):
            name = str(item.get("name", "")).strip()
            host = str(item.get("host", "")).strip()
            role = str(item.get("role", "")).strip().lower()
            if role not in ("lan", "wan"):
                role = infer_target_role(host)
            if host:
                self._register_target(name or host, host, role=role, save=False)

        self._log_event(
            f"{APP_NAME} {APP_VERSION} initialized (Native ICMP: {'ON' if HAS_NATIVE_ICMP else 'OFF'}). "
            f"Config: {CONFIG_FILE}"
        )

    def _get_gateway_host(self) -> str:
        with self.lock:
            gw = self.targets.get("GATEWAY")
            return gw["host"] if gw else ""

    # --- Config ---

    def _load_config(self) -> dict:
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    merged_settings = dict(DEFAULT_SETTINGS)
                    if isinstance(data.get("settings"), dict):
                        for k in DEFAULT_SETTINGS:
                            if k in data["settings"]:
                                merged_settings[k] = data["settings"][k]
                    targets = data.get("targets", DEFAULT_CONFIG["targets"])
                    if not isinstance(targets, list):
                        targets = list(DEFAULT_CONFIG["targets"])
                    return {
                        "gateway": str(data.get("gateway", "") or ""),
                        "targets": targets,
                        "settings": merged_settings,
                    }
            except Exception:
                pass
        cfg = {
            "gateway": DEFAULT_CONFIG["gateway"],
            "targets": list(DEFAULT_CONFIG["targets"]),
            "settings": dict(DEFAULT_SETTINGS),
        }
        self._write_config(cfg)
        return cfg

    def _write_config(self, data: dict):
        try:
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
        except Exception as exc:
            print(f"Failed to save config: {exc}")

    def _save_current_config(self):
        with self.lock:
            gw = self.targets["GATEWAY"]["host"] if "GATEWAY" in self.targets else ""
            extras = [
                {"name": d["name"], "host": d["host"], "role": d["role"]}
                for d in self.targets.values()
                if not d["is_gw"] and d["active"]
            ]
            settings_copy = dict(self.settings)
        self.config = {"gateway": gw, "targets": extras, "settings": settings_copy}
        self._write_config(self.config)

    # --- Target State & Workers ---

    def _new_target_state(self, name: str, host: str, role: str) -> dict:
        return {
            "name": name,
            "host": host,
            "role": role,
            "is_gw": role == "gateway",
            "active": True,
            "sent": 0,
            "lost": 0,
            "consecutive_drops": 0,
            "streak_start": None,
            "in_outage": False,
            "outage_start": None,
            "outage_scope": None,
            "last_error_type": "NONE",
            "ms_display": "---",
            "last_ms": None,
            "online": True,
            "history": deque(maxlen=HISTORY_LEN),
            "total_ms_sum": 0.0,
            "total_ms_count": 0,
            "min_ms": None,
            "max_ms": None,
            "avg": 0.0,
            "jitter": 0.0,
            "recent_loss_pct": 0.0,
        }

    def _register_target(self, name: str, host: str, role: str = "wan", save: bool = True) -> str:
        key = "GATEWAY" if role == "gateway" else f"{role}_{host}_{time.time_ns()}"
        with self.lock:
            self.targets[key] = self._new_target_state(name, host, role)
        if save:
            self._save_current_config()
        threading.Thread(target=self._ping_worker, args=(key,), daemon=True).start()
        return key

    def set_gateway(self, new_gw: str) -> tuple[bool, str]:
        cleaned = new_gw.strip()
        if cleaned:
            ok, err = validate_host(cleaned)
            if not ok:
                return False, err
        with self.lock:
            self.targets["GATEWAY"] = self._new_target_state("Gateway", cleaned, "gateway")
        self._save_current_config()
        self._log_event(f"Gateway set to: {cleaned if cleaned else 'None (Disabled)'}")
        return True, cleaned

    def add_target(self, name: str, host: str, role_choice: str = "auto") -> tuple[bool, str]:
        cleaned_host = host.strip()
        cleaned_name = name.strip() or cleaned_host
        ok, err = validate_host(cleaned_host)
        if not ok:
            return False, err

        with self.lock:
            for d in self.targets.values():
                if not d["is_gw"] and d["active"] and d["host"].lower() == cleaned_host.lower():
                    return False, f"'{cleaned_host}' is already being monitored."

        role_norm = role_choice.strip().lower()
        if role_norm not in ("lan", "wan"):
            role_norm = infer_target_role(cleaned_host)

        key = self._register_target(cleaned_name, cleaned_host, role=role_norm, save=True)
        self._log_event(f"Added target: {cleaned_name} ({cleaned_host}) [{role_norm.upper()}]")
        return True, key

    def remove_target(self, key: str) -> bool:
        if key == "GATEWAY":
            return False
        removed = False
        name = ""
        host = ""
        with self.lock:
            if key in self.targets:
                name = self.targets[key]["name"]
                host = self.targets[key]["host"]
                self.targets[key]["active"] = False
                del self.targets[key]
                removed = True
        if removed:
            self._log_event(f"Removed target: {name} ({host})")
            self._save_current_config()
        return removed

    def reset_stats(self):
        with self.lock:
            self.session_start = datetime.now()
            self.outage_events.clear()
            for d in self.targets.values():
                d["sent"] = 0
                d["lost"] = 0
                d["consecutive_drops"] = 0
                d["streak_start"] = None
                d["in_outage"] = False
                d["outage_start"] = None
                d["outage_scope"] = None
                d["last_error_type"] = "NONE"
                d["ms_display"] = "---"
                d["last_ms"] = None
                d["online"] = True
                d["history"].clear()
                d["total_ms_sum"] = 0.0
                d["total_ms_count"] = 0
                d["min_ms"] = None
                d["max_ms"] = None
                d["avg"] = 0.0
                d["jitter"] = 0.0
                d["recent_loss_pct"] = 0.0
        self._log_event("Session statistics reset.")

    def clear_log(self):
        with self.lock:
            self.raw_logs.clear()
            self.ui_logs.clear()
            self.outage_events.clear()
        self._log_event("Session log cleared.")

    def toggle_running(self) -> bool:
        self.running = not self.running
        self._log_event("Monitoring resumed." if self.running else "Monitoring paused.")
        return self.running

    def update_settings(self, payload: dict) -> tuple[bool, str | dict]:
        try:
            with self.lock:
                cur = dict(self.settings)
            interval = float(payload.get("ping_interval_sec", cur["ping_interval_sec"]))
            timeout_ms = int(float(payload.get("timeout_ms", cur["timeout_ms"])))
            threshold = int(payload.get("outage_threshold", cur["outage_threshold"]))
            spike_mult = float(payload.get("spike_multiplier", cur["spike_multiplier"]))
            spike_delta = float(payload.get("spike_min_delta_ms", cur["spike_min_delta_ms"]))
            payload_size = int(payload.get("payload_size", cur["payload_size"]))
            dont_fragment = bool(payload.get("dont_fragment", cur["dont_fragment"]))
            auto_log = bool(payload.get("auto_log_to_file", cur["auto_log_to_file"]))
            sound_alerts = bool(payload.get("sound_alerts", cur["sound_alerts"]))

            if (
                interval < 0.2
                or timeout_ms < 100
                or threshold < 1
                or spike_mult < 1.1
                or spike_delta < 1.0
                or not (1 <= payload_size <= 65500)
            ):
                return False, "Settings values are out of valid bounds."

            updated = {
                "ping_interval_sec": round(interval, 2),
                "timeout_ms": timeout_ms,
                "outage_threshold": threshold,
                "spike_multiplier": round(spike_mult, 2),
                "spike_min_delta_ms": round(spike_delta, 1),
                "payload_size": payload_size,
                "dont_fragment": dont_fragment,
                "auto_log_to_file": auto_log,
                "sound_alerts": sound_alerts,
            }
            with self.lock:
                self.settings.update(updated)
            self._save_current_config()
            self._log_event(
                f"Settings updated (Interval={updated['ping_interval_sec']}s, Timeout={updated['timeout_ms']}ms, "
                f"Size={updated['payload_size']}B, DF={'ON' if updated['dont_fragment'] else 'OFF'})."
            )
            return True, updated
        except (TypeError, ValueError):
            return False, "Invalid numeric setting."

    # --- Logging & Alerts ---

    def _write_daily_log(self, line: str):
        if not self.settings.get("auto_log_to_file", True):
            return
        try:
            with self._daily_log_lock:
                os.makedirs(LOG_DIR, exist_ok=True)
                fpath = os.path.join(LOG_DIR, f"AIT_{datetime.now().strftime('%Y-%m-%d')}.log")
                with open(fpath, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except Exception:
            pass

    def _log_event(self, message: str):
        now_dt = datetime.now()
        full_line = f"[{now_dt.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
        level = "info"
        if message.startswith("OUTAGE:"):
            level = "outage"
        elif message.startswith("RECOVERED:"):
            level = "recovered"
        elif message.startswith("SPIKE:"):
            level = "spike"
        with self.lock:
            self._log_seq += 1
            self.raw_logs.append(full_line)
            self.ui_logs.append({
                "id": self._log_seq,
                "ts": now_dt.strftime("%H:%M:%S"),
                "level": level,
                "message": message,
            })
        self._write_daily_log(full_line)

    def _maybe_beep(self, is_outage: bool):
        if not HAS_WINSOUND or not self.settings.get("sound_alerts", False):
            return
        now = time.monotonic()
        if now - self._last_alert_sound_at < 2.0:
            return
        self._last_alert_sound_at = now
        try:
            winsound.MessageBeep(winsound.MB_ICONHAND if is_outage else winsound.MB_OK)
        except Exception:
            pass

    # --- Outage Scope Classification & Escalation ---

    def _is_target_healthy_locked(self, d: dict) -> bool:
        return not d["in_outage"] and d["consecutive_drops"] == 0

    def _classify_outage_scope_locked(self, target_key: str, error_type: str = "TIMEOUT") -> str:
        target = self.targets.get(target_key)
        if not target:
            return "Single Target / External Route Drop"

        gw = self.targets.get("GATEWAY")
        gw_configured = bool(gw and gw["host"])
        gw_healthy = self._is_target_healthy_locked(gw) if gw_configured else True

        if gw_configured and not gw_healthy:
            return "Local Gateway / Router Drop"

        if target["role"] == "lan":
            return "Local Network (LAN) Drop"

        wan_targets = [
            d for d in self.targets.values()
            if d["active"] and d["role"] == "wan" and d["host"]
        ]
        any_wan_healthy = any(self._is_target_healthy_locked(d) for d in wan_targets) if wan_targets else True

        if error_type == "DNS":
            ip_wan_healthy = any(
                self._is_target_healthy_locked(d) and _is_ip_literal(d["host"])
                for d in wan_targets
            )
            if ip_wan_healthy or not wan_targets:
                return "DNS Resolution Failure"

        if wan_targets and not any_wan_healthy:
            return "ISP / Complete WAN Outage (Gateway OK)"

        return "Single Target / External Route Drop"

    def _escalate_active_outages_locked(self):
        gw = self.targets.get("GATEWAY")
        gw_configured = bool(gw and gw["host"])
        gw_down = gw_configured and not self._is_target_healthy_locked(gw)

        wan_targets = [
            d for d in self.targets.values()
            if d["active"] and d["role"] == "wan" and d["host"]
        ]
        all_wan_down = bool(wan_targets) and not any(self._is_target_healthy_locked(d) for d in wan_targets)

        for d in self.targets.values():
            if not d["in_outage"]:
                continue
            if gw_down:
                d["outage_scope"] = "Local Gateway / Router Drop"
            elif d["role"] == "wan" and all_wan_down and d["outage_scope"] == "Single Target / External Route Drop":
                d["outage_scope"] = "ISP / Complete WAN Outage (Gateway OK)"

    # --- Ping Worker ---

    def _ping_worker(self, key: str):
        while not self.stop_event.is_set():
            with self.lock:
                if key not in self.targets or not self.targets[key]["active"]:
                    break
                d = self.targets[key]
                host = d["host"].strip()
                name = d["name"]
                interval_sec = float(self.settings.get("ping_interval_sec", 1.0))
                timeout_ms = int(self.settings.get("timeout_ms", 1000))
                outage_threshold = int(self.settings.get("outage_threshold", 2))
                spike_mult = float(self.settings.get("spike_multiplier", 2.0))
                spike_delta = float(self.settings.get("spike_min_delta_ms", 15.0))
                payload_size = int(self.settings.get("payload_size", 32))
                dont_fragment = bool(self.settings.get("dont_fragment", False))

            if self.running and host:
                probe = probe_host(
                    host,
                    timeout_ms=timeout_ms,
                    payload_size=payload_size,
                    dont_fragment=dont_fragment,
                )
                now_dt = datetime.now()
                log_msgs: list[str] = []
                beep_mode: str | None = None

                with self.lock:
                    if key not in self.targets or not self.targets[key]["active"]:
                        break
                    d = self.targets[key]
                    if d["host"].strip() != host:
                        continue

                    d["sent"] += 1

                    if probe["ok"]:
                        ms_val = float(probe["ms"] if probe["ms"] is not None else 1.0)
                        d["last_ms"] = ms_val
                        d["ms_display"] = f"{ms_val:.1f}ms" if ms_val < 10 else f"{ms_val:.0f}ms"
                        d["last_error_type"] = "NONE"
                        d["online"] = True
                        d["consecutive_drops"] = 0
                        d["streak_start"] = None

                        if d["in_outage"]:
                            outage_start = d["outage_start"] or now_dt
                            dur = (now_dt - outage_start).total_seconds()
                            scope = d["outage_scope"] or self._classify_outage_scope_locked(key, "TIMEOUT")
                            self.outage_events.append({
                                "target": f"{name} ({host})",
                                "start": outage_start.strftime("%Y-%m-%d %H:%M:%S"),
                                "end": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
                                "duration": f"{dur:.1f}s",
                                "scope": scope,
                            })
                            log_msgs.append(
                                f"RECOVERED: {name} ({host}) back online in {d['ms_display']} "
                                f"(Down {dur:.1f}s | {scope})"
                            )
                            d["in_outage"] = False
                            d["outage_start"] = None
                            d["outage_scope"] = None
                            beep_mode = "recover"

                        pre_metrics = compute_rolling_metrics(d["history"])
                        if pre_metrics["valid_count"] >= 5 and pre_metrics["rolling_avg"] is not None:
                            r_avg = pre_metrics["rolling_avg"]
                            threshold = max(r_avg * spike_mult, r_avg + spike_delta)
                            if ms_val > threshold:
                                log_msgs.append(
                                    f"SPIKE: {name} ({host}) hit {d['ms_display']} (60-ping Avg: {r_avg:.1f}ms)"
                                )

                        d["history"].append(ms_val)
                        d["total_ms_sum"] += ms_val
                        d["total_ms_count"] += 1
                        d["avg"] = d["total_ms_sum"] / d["total_ms_count"]
                        d["min_ms"] = ms_val if d["min_ms"] is None else min(d["min_ms"], ms_val)
                        d["max_ms"] = ms_val if d["max_ms"] is None else max(d["max_ms"], ms_val)
                    else:
                        err_type = probe["error_type"]
                        d["lost"] += 1
                        d["last_ms"] = None
                        d["last_error_type"] = err_type
                        if err_type == "DNS":
                            d["ms_display"] = "DNS ERR"
                        elif err_type == "MTU_EXCEEDED":
                            d["ms_display"] = "MTU ERR"
                        else:
                            d["ms_display"] = "TIMEOUT"
                        d["online"] = False
                        d["history"].append(None)

                        d["consecutive_drops"] += 1
                        if d["consecutive_drops"] == 1:
                            d["streak_start"] = now_dt

                        if not d["in_outage"] and d["consecutive_drops"] >= outage_threshold:
                            d["in_outage"] = True
                            d["outage_start"] = d["streak_start"] or now_dt
                            scope = self._classify_outage_scope_locked(key, err_type)
                            d["outage_scope"] = scope
                            self._escalate_active_outages_locked()
                            scope = d["outage_scope"]
                            if err_type == "DNS":
                                reason = "DNS resolution failed"
                            elif err_type == "MTU_EXCEEDED":
                                reason = f"Packet size {payload_size}B exceeded MTU (DF set)"
                            else:
                                reason = f"{d['consecutive_drops']} consecutive drops"
                            log_msgs.append(f"OUTAGE: {name} ({host}) {reason}! [Scope: {scope}]")
                            beep_mode = "outage"

                    post_metrics = compute_rolling_metrics(d["history"])
                    d["jitter"] = post_metrics["jitter"]
                    d["recent_loss_pct"] = post_metrics["recent_loss_pct"]

                for msg in log_msgs:
                    self._log_event(msg)
                if beep_mode:
                    self._maybe_beep(beep_mode == "outage")

            self.stop_event.wait(max(0.2, interval_sec))

    # --- State Snapshot & Exports ---

    def get_state_snapshot(self, since_log_id: int = 0) -> dict:
        now_dt = datetime.now()
        runtime = str(now_dt - self.session_start).split(".")[0]

        with self.lock:
            gw_configured = False
            gw_healthy = True
            wan_states: list[tuple[bool, str, bool]] = []
            lan_states: list[bool] = []
            targets_out: list[dict] = []

            for key, d in self.targets.items():
                sent = d["sent"]
                lost = d["lost"]
                uptime_pct = ((sent - lost) / sent * 100.0) if sent > 0 else 100.0
                healthy = self._is_target_healthy_locked(d)

                if not d["host"]:
                    status = "UNSET"
                elif d["online"]:
                    status = "ONLINE"
                elif d["last_error_type"] == "DNS":
                    status = "DNS"
                elif d["last_error_type"] == "MTU_EXCEEDED":
                    status = "MTU"
                elif d["in_outage"]:
                    status = "DROP"
                else:
                    status = "WARN"

                r_metrics = compute_rolling_metrics(d["history"])
                targets_out.append({
                    "key": key,
                    "name": d["name"],
                    "host": d["host"],
                    "role": d["role"],
                    "is_gw": d["is_gw"],
                    "status": status,
                    "online": d["online"],
                    "in_outage": d["in_outage"],
                    "ms_display": d["ms_display"],
                    "last_ms": d["last_ms"],
                    "avg_ms": round(d["avg"], 1) if d["total_ms_count"] > 0 else None,
                    "jitter_ms": round(d["jitter"], 1) if d["total_ms_count"] > 1 else None,
                    "min_ms": round(d["min_ms"], 1) if d["min_ms"] is not None else None,
                    "max_ms": round(d["max_ms"], 1) if d["max_ms"] is not None else None,
                    "uptime_pct": round(uptime_pct, 2),
                    "sent": sent,
                    "lost": lost,
                    "recent_loss_pct": round(d["recent_loss_pct"], 1),
                    "rolling_avg_ms": round(r_metrics["rolling_avg"], 1) if r_metrics["rolling_avg"] is not None else None,
                    "history": list(d["history"]),
                })

                if not d["host"]:
                    continue
                if d["is_gw"]:
                    gw_configured = True
                    gw_healthy = healthy
                elif d["role"] == "lan":
                    lan_states.append(healthy)
                else:
                    wan_states.append((healthy, d["last_error_type"], _is_ip_literal(d["host"])))

            if since_log_id > 0:
                logs_out = [entry for entry in self.ui_logs if entry["id"] > since_log_id]
            else:
                logs_out = list(self.ui_logs)
            last_log_id = self._log_seq
            settings_copy = dict(self.settings)
            outage_count = len(self.outage_events) + sum(1 for d in self.targets.values() if d["in_outage"])

        if not self.running:
            banner = {"level": "paused", "text": "Paused — Monitoring suspended"}
        else:
            any_wan_ok = any(h for h, _, _ in wan_states) if wan_states else True
            all_wan_ok = all(h for h, _, _ in wan_states) if wan_states else True
            all_lan_ok = all(lan_states) if lan_states else True
            dns_only_fail = (
                bool(wan_states)
                and any((not h and err == "DNS") for h, err, _ in wan_states)
                and any((h and is_ip) for h, _, is_ip in wan_states)
            )
            if gw_configured and not gw_healthy:
                banner = {"level": "critical", "text": "ALERT: Local Gateway / Router Drop!"}
            elif not all_wan_ok and not any_wan_ok:
                banner = {"level": "critical", "text": "ISP / Complete WAN Outage (Local Gateway OK)"}
            elif dns_only_fail:
                banner = {"level": "warning", "text": "DNS Failure — Direct IP Connectivity OK"}
            elif not all_wan_ok:
                banner = {"level": "warning", "text": "Partial Drop — Specific External Route Failing"}
            elif not all_lan_ok:
                banner = {"level": "warning", "text": "LAN Alert — Local Network Target Unreachable"}
            else:
                gw_note = "Gateway & " if gw_configured else ""
                banner = {"level": "healthy", "text": f"Healthy — {gw_note}All Targets Active"}

        return {
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "running": self.running,
            "native_icmp": HAS_NATIVE_ICMP,
            "runtime": runtime,
            "now": now_dt.strftime("%H:%M:%S"),
            "outage_count": outage_count,
            "banner": banner,
            "gateway": self._get_gateway_host(),
            "settings": settings_copy,
            "targets": targets_out,
            "logs": logs_out,
            "last_log_id": last_log_id,
        }

    def build_export_txt(self) -> str:
        now_dt = datetime.now()
        duration_str = str(now_dt - self.session_start).split(".")[0]
        lines = [
            "=" * 96,
            f"{APP_NAME} {APP_VERSION} — DIAGNOSTIC REPORT",
            "=" * 96,
            f"Session Start : {self.session_start.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Export Time   : {now_dt.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Total Runtime : {duration_str}",
            "",
            "--- 1. TARGET SUMMARY ---",
            f"{'Target Name':<20} | {'Role':<7} | {'Host / IP':<18} | {'Avg':<8} | {'Jitter':<8} | {'Min/Max':<12} | {'Uptime %':<9} | {'Lost/Sent'}",
            "-" * 96,
        ]
        with self.lock:
            for _key, d in self.targets.items():
                if not d["host"]:
                    lines.append(f"{d['name']:<20} | {d['role'].upper():<7} | {'Not Configured':<18} | {'N/A':<8} | {'N/A':<8} | {'N/A':<12} | {'N/A':<9} | 0/0")
                    continue
                sent = d["sent"]
                lost = d["lost"]
                uptime = ((sent - lost) / sent * 100.0) if sent > 0 else 100.0
                avg_ping = f"{(d['total_ms_sum'] / d['total_ms_count']):.1f}ms" if d["total_ms_count"] > 0 else "N/A"
                jitter_s = f"{d['jitter']:.1f}ms" if d["total_ms_count"] > 1 else "N/A"
                minmax_s = (
                    f"{d['min_ms']:.0f}/{d['max_ms']:.0f}ms"
                    if d["min_ms"] is not None and d["max_ms"] is not None
                    else "N/A"
                )
                lines.append(
                    f"{d['name'][:20]:<20} | {d['role'].upper():<7} | {d['host'][:18]:<18} | "
                    f"{avg_ping:<8} | {jitter_s:<8} | {minmax_s:<12} | {uptime:>7.2f}% | {lost}/{sent}"
                )

            lines.extend(["", "--- 2. OUTAGE TIMING & SCOPE LOG ---"])
            all_outages = list(self.outage_events)
            for key, d in self.targets.items():
                if d["in_outage"] and d["outage_start"] is not None:
                    dur = (now_dt - d["outage_start"]).total_seconds()
                    all_outages.append({
                        "target": f"{d['name']} ({d['host']})",
                        "start": d["outage_start"].strftime("%Y-%m-%d %H:%M:%S"),
                        "end": "ONGOING",
                        "duration": f"{dur:.1f}s+",
                        "scope": d["outage_scope"] or self._classify_outage_scope_locked(key, d["last_error_type"]),
                    })
            raw_copy = list(self.raw_logs)

        if not all_outages:
            lines.append("No outages recorded during this session.")
        else:
            lines.append(f"{'Start Time':<20} | {'End Time':<20} | {'Duration':<10} | {'Target':<24} | {'Scope'}")
            lines.append("-" * 110)
            for ev in all_outages:
                lines.append(
                    f"{ev['start']:<20} | {ev['end']:<20} | {ev['duration']:<10} | {ev['target'][:24]:<24} | {ev['scope']}"
                )

        lines.extend(["", "--- 3. CHRONOLOGICAL EVENT LOG ---"])
        lines.extend(raw_copy)
        lines.append("=" * 96)
        return "\n".join(lines)

    def build_export_csv(self) -> str:
        now_dt = datetime.now()
        buf = io.StringIO()
        writer = csv.writer(buf)
        with self.lock:
            targets_snap = list(self.targets.items())
            outages_snap = list(self.outage_events)
            for key, d in targets_snap:
                if d["in_outage"] and d["outage_start"] is not None:
                    dur = (now_dt - d["outage_start"]).total_seconds()
                    outages_snap.append({
                        "target": f"{d['name']} ({d['host']})",
                        "start": d["outage_start"].strftime("%Y-%m-%d %H:%M:%S"),
                        "end": "ONGOING",
                        "duration": f"{dur:.1f}s+",
                        "scope": d["outage_scope"] or self._classify_outage_scope_locked(key, d["last_error_type"]),
                    })

        writer.writerow(["Section", "Target", "Host", "Role", "Avg_ms", "Jitter_ms", "Min_ms", "Max_ms", "Uptime_Pct", "Lost", "Sent"])
        for _k, d in targets_snap:
            if not d["host"]:
                continue
            sent = d["sent"]
            lost = d["lost"]
            uptime = ((sent - lost) / sent * 100.0) if sent > 0 else 100.0
            avg_v = f"{(d['total_ms_sum'] / d['total_ms_count']):.2f}" if d["total_ms_count"] > 0 else ""
            min_v = f"{d['min_ms']:.1f}" if d["min_ms"] is not None else ""
            max_v = f"{d['max_ms']:.1f}" if d["max_ms"] is not None else ""
            writer.writerow([
                "SUMMARY", d["name"], d["host"], d["role"].upper(), avg_v,
                f"{d['jitter']:.2f}", min_v, max_v, f"{uptime:.2f}", lost, sent,
            ])
        writer.writerow([])
        writer.writerow(["Section", "Start", "End", "Duration", "Target", "Scope"])
        for ev in outages_snap:
            writer.writerow(["OUTAGE", ev["start"], ev["end"], ev["duration"], ev["target"], ev["scope"]])
        return buf.getvalue()

    # --- HTTP Server Lifecycle ---

    def _load_ui_html(self) -> bytes:
        for base in (BUNDLE_DIR, APP_DIR):
            candidate = os.path.join(base, "AITv3_ui.html")
            if os.path.exists(candidate):
                with open(candidate, "rb") as f:
                    return f.read()
        return b"<h1>AITv3_ui.html not found</h1>"

    def start_http_server(self, port: int = DEFAULT_PORT) -> int:
        app = self

        class AITHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                return

            def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict | None = None):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, status: int, data: dict):
                self._send_bytes(status, "application/json; charset=utf-8", json.dumps(data).encode("utf-8"))

            def _read_json_body(self) -> dict:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                raw = self.rfile.read(min(length, 1048576))
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                qs = urllib.parse.parse_qs(parsed.query)

                if path == "/" or path == "/index.html":
                    self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", app._load_ui_html())
                    return

                if path == "/api/state":
                    try:
                        since_id = int(qs.get("since_log", ["0"])[0] or "0")
                    except ValueError:
                        since_id = 0
                    self._send_json(HTTPStatus.OK, app.get_state_snapshot(since_log_id=since_id))
                    return

                if path == "/api/export":
                    fmt = (qs.get("format", ["txt"])[0] or "txt").lower()
                    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    if fmt == "csv":
                        body = app.build_export_csv().encode("utf-8")
                        self._send_bytes(
                            HTTPStatus.OK,
                            "text/csv; charset=utf-8",
                            body,
                            {"Content-Disposition": f'attachment; filename="AIT_Report_{stamp}.csv"'},
                        )
                    else:
                        body = app.build_export_txt().encode("utf-8")
                        self._send_bytes(
                            HTTPStatus.OK,
                            "text/plain; charset=utf-8",
                            body,
                            {"Content-Disposition": f'attachment; filename="AIT_Report_{stamp}.txt"'},
                        )
                    return

                if path == "/api/deep/diagnostic/status":
                    job_id = qs.get("job_id", [""])[0]
                    job = app.deep_manager.get_diagnostic(job_id)
                    if not job:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Diagnostic job not found."})
                    else:
                        self._send_json(HTTPStatus.OK, job)
                    return

                if path == "/api/deep/diagnostic/export":
                    job_id = qs.get("job_id", [""])[0]
                    fmt = (qs.get("format", ["txt"])[0] or "txt").lower()
                    job = app.deep_manager.get_diagnostic(job_id)
                    if not job:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Diagnostic job not found."})
                        return
                    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    if fmt == "json":
                        body = json.dumps(job, indent=2).encode("utf-8")
                        self._send_bytes(
                            HTTPStatus.OK,
                            "application/json; charset=utf-8",
                            body,
                            {"Content-Disposition": f'attachment; filename="AIT_DeepDiag_{stamp}.json"'},
                        )
                    else:
                        body = format_diagnostic_text(job).encode("utf-8")
                        self._send_bytes(
                            HTTPStatus.OK,
                            "text/plain; charset=utf-8",
                            body,
                            {"Content-Disposition": f'attachment; filename="AIT_DeepDiag_{stamp}.txt"'},
                        )
                    return

                if path == "/api/deep/probe/status":
                    job_id = qs.get("job_id", [""])[0]
                    job = app.deep_manager.get_custom_probe(job_id)
                    if not job:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Probe job not found."})
                    else:
                        self._send_json(HTTPStatus.OK, job)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

            def do_POST(self):
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                try:
                    data = self._read_json_body()
                except Exception:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})
                    return

                if path == "/api/gateway":
                    ok, res = app.set_gateway(str(data.get("gateway", "")))
                    if ok:
                        self._send_json(HTTPStatus.OK, {"ok": True, "gateway": res})
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": res})
                    return

                if path == "/api/gateway/auto":
                    gw = detect_default_gateway()
                    if not gw:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Could not detect an IPv4 default gateway."})
                        return
                    ok, res = app.set_gateway(gw)
                    self._send_json(HTTPStatus.OK, {"ok": ok, "gateway": res})
                    return

                if path == "/api/targets":
                    ok, res = app.add_target(
                        str(data.get("name", "")),
                        str(data.get("host", "")),
                        str(data.get("role", "auto")),
                    )
                    if ok:
                        self._send_json(HTTPStatus.OK, {"ok": True, "key": res})
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": res})
                    return

                if path == "/api/control":
                    action = str(data.get("action", "")).lower()
                    if action == "toggle":
                        running = app.toggle_running()
                        self._send_json(HTTPStatus.OK, {"ok": True, "running": running})
                    elif action == "reset_stats":
                        app.reset_stats()
                        self._send_json(HTTPStatus.OK, {"ok": True})
                    elif action == "clear_log":
                        app.clear_log()
                        self._send_json(HTTPStatus.OK, {"ok": True})
                    elif action == "quit":
                        self._send_json(HTTPStatus.OK, {"ok": True})
                        threading.Thread(target=app.shutdown, daemon=True).start()
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Unknown action."})
                    return

                if path == "/api/settings":
                    ok, res = app.update_settings(data)
                    if ok:
                        self._send_json(HTTPStatus.OK, {"ok": True, "settings": res})
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": res})
                    return

                if path == "/api/deep/diagnostic/start":
                    custom_host = str(data.get("custom_host", "")).strip()
                    if custom_host:
                        ok, err = validate_host(custom_host)
                        if not ok:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
                            return
                    job_id = app.deep_manager.start_diagnostic(
                        custom_host=custom_host,
                        custom_ports_raw=data.get("custom_ports", ""),
                        timeout_ms=int(data.get("timeout_ms", 1200) or 1200),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "job_id": job_id})
                    return

                if path == "/api/deep/probe/start":
                    host = str(data.get("host", "")).strip()
                    ok, err = validate_host(host)
                    if not ok:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
                        return
                    try:
                        size = int(data.get("size", 32))
                        count = int(data.get("count", 5))
                        timeout_ms = int(data.get("timeout_ms", 1000))
                    except (TypeError, ValueError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid numeric probe parameters."})
                        return
                    job_id = app.deep_manager.start_custom_probe(
                        host=host,
                        size=size,
                        df=bool(data.get("df", False)),
                        count=count,
                        timeout_ms=timeout_ms,
                        ports_raw=data.get("ports", ""),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "job_id": job_id})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

            def do_DELETE(self):
                parsed = urllib.parse.urlparse(self.path)
                prefix = "/api/targets/"
                if parsed.path.startswith(prefix):
                    key = urllib.parse.unquote(parsed.path[len(prefix):])
                    removed = app.remove_target(key)
                    if removed:
                        self._send_json(HTTPStatus.OK, {"ok": True})
                    else:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Target not found or protected."})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        try:
            self.http_server = ThreadingHTTPServer(("127.0.0.1", port), AITHandler)
        except OSError:
            self.http_server = ThreadingHTTPServer(("127.0.0.1", 0), AITHandler)
        self.server_port = self.http_server.server_address[1]
        return self.server_port

    def serve_forever(self):
        if self.http_server is None:
            raise RuntimeError("HTTP server not started")
        try:
            self.http_server.serve_forever(poll_interval=0.3)
        finally:
            self.stop_event.set()
            try:
                self.http_server.server_close()
            except Exception:
                pass

    def shutdown(self):
        self.stop_event.set()
        if self.http_server is not None:
            try:
                self.http_server.shutdown()
            except Exception:
                pass


def _find_app_browser() -> str | None:
    """Locate Edge or Chrome executable for lightweight --app window mode."""
    if sys.platform != "win32":
        return shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("microsoft-edge")
    candidates = [
        shutil.which("msedge"),
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("LocalAppData", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        shutil.which("chrome"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("LocalAppData", ""), "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def open_ui(url: str, mode: str = "app"):
    """Open the UI in a lightweight Chromium --app window (or default browser)."""
    if mode == "app":
        exe = _find_app_browser()
        if exe:
            try:
                profile_dir = os.path.join(APP_DIR, ".ait_ui_profile")
                subprocess.Popen(
                    [
                        exe,
                        f"--app={url}",
                        f"--user-data-dir={profile_dir}",
                        "--window-size=1180,840",
                        "--no-first-run",
                        "--no-default-browser-check",
                        "--disable-extensions",
                        "--disable-sync",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
            except Exception:
                pass
    webbrowser.open(url)


def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} {APP_VERSION}")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Local HTTP port (0 for random)")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the UI window")
    parser.add_argument("--ui-mode", choices=("app", "browser"), default="app", help="Open as lightweight app window or default browser")
    args = parser.parse_args()

    app = AutomaticInternetTesterV3()
    port = app.start_http_server(port=args.port)
    url = f"http://127.0.0.1:{port}/"
    print(f"{APP_NAME} {APP_VERSION} running at {url}")

    if not args.no_browser:
        threading.Timer(0.25, lambda: open_ui(url, mode=args.ui_mode)).start()

    try:
        app.serve_forever()
    except KeyboardInterrupt:
        app.shutdown()


if __name__ == "__main__":
    main()
