from __future__ import annotations

import csv
import ctypes
import ipaddress
import json
import os
import queue
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from tkinter import filedialog, messagebox

try:
    import winsound
    HAS_WINSOUND = True
except ImportError:
    HAS_WINSOUND = False

try:
    import customtkinter as ctk
    import tkinter as tk
    USE_CTK = True
except ImportError:
    import tkinter as tk
    USE_CTK = False

try:
    import pystray
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:
    HAS_TRAY = False


CREATE_NO_WINDOW = 0x08000000
APP_NAME = "Automatic Internet Tester"
APP_VERSION = "v2.0"
MAX_UI_LOG_LINES = 1000
HISTORY_LEN = 60

if getattr(sys, "frozen", False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

CONFIG_FILE = os.path.join(APP_DIR, "AITconfig.json")
LOG_DIR = os.path.join(APP_DIR, "logs")

DEFAULT_SETTINGS = {
    "ping_interval_sec": 1.0,
    "timeout_ms": 1000,
    "outage_threshold": 2,
    "spike_multiplier": 2.0,
    "spike_min_delta_ms": 15.0,
    "auto_log_to_file": True,
    "sound_alerts": False,
    "minimize_to_tray": False,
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


# Windows Iphlpapi.dll native ICMP structures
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
_ICMP_PAYLOAD = b"AITv2EchoProbe00"


def _native_icmp_ping_ipv4(ip_str: str, timeout_ms: int) -> dict | None:
    """Send a single IPv4 ICMP echo using Windows Iphlpapi.dll without spawning ping.exe."""
    if not HAS_NATIVE_ICMP or _iphlpapi is None:
        return None
    handle = _iphlpapi.IcmpCreateFile()
    if not handle or handle == _INVALID_HANDLE:
        return None
    try:
        dest_addr = struct.unpack("<I", socket.inet_aton(ip_str))[0]
        reply_size = ctypes.sizeof(_ICMPEchoReply) + len(_ICMP_PAYLOAD) + 16
        reply_buf = ctypes.create_string_buffer(reply_size)
        req_buf = ctypes.create_string_buffer(_ICMP_PAYLOAD, len(_ICMP_PAYLOAD))

        t0 = time.perf_counter()
        count = _iphlpapi.IcmpSendEcho(
            handle,
            dest_addr,
            req_buf,
            len(_ICMP_PAYLOAD),
            None,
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
                return {"ok": True, "ms": rtt, "error_type": "NONE", "detail": ""}
            if reply.Status == 11010:
                return {"ok": False, "ms": None, "error_type": "TIMEOUT", "detail": "Request timed out"}
            return {"ok": False, "ms": None, "error_type": "TIMEOUT", "detail": f"ICMP status {reply.Status}"}

        err = ctypes.get_last_error()
        if err in (11010, 0):
            return {"ok": False, "ms": None, "error_type": "TIMEOUT", "detail": "Request timed out"}
        return {"ok": False, "ms": None, "error_type": "TIMEOUT", "detail": f"ICMP error {err}"}
    except Exception:
        return None
    finally:
        _iphlpapi.IcmpCloseHandle(handle)


def _subprocess_ping(host: str, timeout_ms: int) -> dict:
    """Locale-tolerant subprocess ping fallback with strict Python timeout."""
    timeout_sec = (max(200, int(timeout_ms)) / 1000.0) + 3.0
    cmd = ["ping", "-n", "1", "-w", str(max(100, int(timeout_ms))), host]
    if sys.platform != "win32":
        sec = max(1, int(round(timeout_ms / 1000.0)))
        cmd = ["ping", "-c", "1", "-W", str(sec), host]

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
            return {"ok": False, "ms": None, "error_type": "DNS", "detail": "DNS resolution failed"}

        if res.returncode == 0 and ("ttl=" in low or "bytes from" in low or "time=" in low or "time<" in low):
            match = PING_TIME_RE.search(out)
            ms_val = float(match.group(1)) if match else 1.0
            if "<1" in out and ms_val == 1.0:
                ms_val = 0.5
            return {"ok": True, "ms": ms_val, "error_type": "NONE", "detail": ""}

        return {"ok": False, "ms": None, "error_type": "TIMEOUT", "detail": "Request timed out"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "ms": None, "error_type": "TIMEOUT", "detail": "Ping process timed out"}
    except Exception as exc:
        return {"ok": False, "ms": None, "error_type": "ERROR", "detail": str(exc)}


def probe_host(host: str, timeout_ms: int = 1000) -> dict:
    """Probe a host once, separating DNS resolution failures from ICMP timeouts."""
    cleaned = host.strip()
    if not cleaned:
        return {"ok": False, "ms": None, "error_type": "ERROR", "detail": "Empty host"}

    target_ip = None
    if _is_ip_literal(cleaned):
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.version == 4:
            target_ip = cleaned
        else:
            return _subprocess_ping(cleaned, timeout_ms)
    else:
        resolved_ip, status = _resolve_host_ipv4(cleaned)
        if status == "DNS":
            return {"ok": False, "ms": None, "error_type": "DNS", "detail": "DNS resolution failed"}
        if status == "IPV6_ONLY":
            return _subprocess_ping(cleaned, timeout_ms)
        target_ip = resolved_ip

    if target_ip and sys.platform == "win32":
        native_res = _native_icmp_ping_ipv4(target_ip, timeout_ms)
        if native_res is not None:
            return native_res

    return _subprocess_ping(cleaned, timeout_ms)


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
    """Compute rolling avg, jitter, min, max, and loss % from a 60-sample deque."""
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


# --- Settings Dialog ---

class SettingsDialog:
    """Modal settings editor for AITv2 configuration."""

    def __init__(self, parent, settings: dict, on_save):
        self.on_save = on_save
        self.top = ctk.CTkToplevel(parent) if USE_CTK else tk.Toplevel(parent)
        self.top.title("AIT Settings")
        self.top.geometry("420x440")
        self.top.resizable(False, False)
        self.top.transient(parent)
        self.top.grab_set()

        if not USE_CTK:
            self.top.configure(bg="#18181b")

        self.vars = {}
        self._build(settings)

    def _build(self, settings: dict):
        if USE_CTK:
            frame = ctk.CTkFrame(self.top, corner_radius=10)
            frame.pack(fill="both", expand=True, padx=14, pady=14)
            frame.grid_columnconfigure(1, weight=1)
        else:
            frame = tk.Frame(self.top, bg="#18181b", padx=12, pady=12)
            frame.pack(fill="both", expand=True)
            frame.grid_columnconfigure(1, weight=1)

        numeric_fields = [
            ("ping_interval_sec", "Ping Interval (seconds):", str(settings["ping_interval_sec"])),
            ("timeout_ms", "Ping Timeout (ms):", str(settings["timeout_ms"])),
            ("outage_threshold", "Drops Before Outage Alert:", str(settings["outage_threshold"])),
            ("spike_multiplier", "Spike Multiplier (x Avg):", str(settings["spike_multiplier"])),
            ("spike_min_delta_ms", "Spike Min Delta (ms):", str(settings["spike_min_delta_ms"])),
        ]

        row = 0
        for key, label, initial in numeric_fields:
            if USE_CTK:
                ctk.CTkLabel(frame, text=label, font=("Segoe UI", 12)).grid(
                    row=row, column=0, sticky="w", padx=12, pady=7
                )
                entry = ctk.CTkEntry(frame, font=("Consolas", 12))
                entry.insert(0, initial)
                entry.grid(row=row, column=1, sticky="ew", padx=12, pady=7)
            else:
                tk.Label(frame, text=label, font=("Segoe UI", 9), fg="white", bg="#18181b").grid(
                    row=row, column=0, sticky="w", padx=6, pady=6
                )
                entry = tk.Entry(frame, font=("Consolas", 10), bg="#111111", fg="white", insertbackground="white")
                entry.insert(0, initial)
                entry.grid(row=row, column=1, sticky="ew", padx=6, pady=6)
            self.vars[key] = entry
            row += 1

        self.auto_log_var = tk.BooleanVar(value=bool(settings.get("auto_log_to_file", True)))
        self.sound_var = tk.BooleanVar(value=bool(settings.get("sound_alerts", False)))
        self.tray_var = tk.BooleanVar(value=bool(settings.get("minimize_to_tray", False)) and HAS_TRAY)

        checks = [
            (self.auto_log_var, "Auto-save daily log files (./logs/)", True),
            (self.sound_var, "Sound alerts on outage & recovery", HAS_WINSOUND),
            (
                self.tray_var,
                "Minimize to system tray on close" + ("" if HAS_TRAY else " (requires pystray & pillow)"),
                HAS_TRAY,
            ),
        ]

        for var, text, enabled in checks:
            if USE_CTK:
                cb = ctk.CTkCheckBox(frame, text=text, variable=var)
                if not enabled:
                    cb.configure(state="disabled")
                cb.grid(row=row, column=0, columnspan=2, sticky="w", padx=12, pady=6)
            else:
                cb = tk.Checkbutton(
                    frame,
                    text=text,
                    variable=var,
                    bg="#18181b",
                    fg="white",
                    selectcolor="#27272a",
                    activebackground="#18181b",
                    activeforeground="white",
                    state="normal" if enabled else "disabled",
                )
                cb.grid(row=row, column=0, columnspan=2, sticky="w", padx=6, pady=5)
            row += 1

        if USE_CTK:
            btn_row = ctk.CTkFrame(frame, fg_color="transparent")
            btn_row.grid(row=row, column=0, columnspan=2, sticky="ew", padx=12, pady=(16, 10))
            btn_row.grid_columnconfigure((0, 1), weight=1)
            ctk.CTkButton(btn_row, text="Cancel", fg_color="#374151", hover_color="#4b5563", command=self.top.destroy).grid(
                row=0, column=0, sticky="ew", padx=(0, 6)
            )
            ctk.CTkButton(btn_row, text="Save Settings", fg_color="#16a34a", hover_color="#15803d", command=self._save).grid(
                row=0, column=1, sticky="ew", padx=(6, 0)
            )
        else:
            btn_row = tk.Frame(frame, bg="#18181b")
            btn_row.grid(row=row, column=0, columnspan=2, sticky="ew", pady=(14, 4))
            btn_row.grid_columnconfigure((0, 1), weight=1)
            tk.Button(btn_row, text="Cancel", command=self.top.destroy, bg="#374151", fg="white", relief="flat").grid(
                row=0, column=0, sticky="ew", padx=4
            )
            tk.Button(btn_row, text="Save Settings", command=self._save, bg="#16a34a", fg="white", relief="flat").grid(
                row=0, column=1, sticky="ew", padx=4
            )

    def _save(self):
        try:
            interval = float(self.vars["ping_interval_sec"].get().strip())
            timeout_ms = int(float(self.vars["timeout_ms"].get().strip()))
            threshold = int(self.vars["outage_threshold"].get().strip())
            spike_mult = float(self.vars["spike_multiplier"].get().strip())
            spike_delta = float(self.vars["spike_min_delta_ms"].get().strip())
            if interval < 0.2 or timeout_ms < 100 or threshold < 1 or spike_mult < 1.1 or spike_delta < 1.0:
                raise ValueError("Values out of valid range.")
        except ValueError:
            messagebox.showerror(
                "Invalid Settings",
                "Check numeric inputs:\n"
                "- Interval >= 0.2s\n"
                "- Timeout >= 100ms\n"
                "- Drop Threshold >= 1\n"
                "- Spike Multiplier >= 1.1\n"
                "- Spike Delta >= 1ms",
                parent=self.top,
            )
            return

        updated = {
            "ping_interval_sec": round(interval, 2),
            "timeout_ms": timeout_ms,
            "outage_threshold": threshold,
            "spike_multiplier": round(spike_mult, 2),
            "spike_min_delta_ms": round(spike_delta, 1),
            "auto_log_to_file": bool(self.auto_log_var.get()),
            "sound_alerts": bool(self.sound_var.get()),
            "minimize_to_tray": bool(self.tray_var.get()) if HAS_TRAY else False,
        }
        self.on_save(updated)
        self.top.destroy()


# --- Main Application ---

class AutomaticInternetTester:
    def __init__(self):
        self.running = True
        self.stop_event = threading.Event()
        self.session_start = datetime.now()
        self.targets: dict[str, dict] = {}
        self.ui_cards: dict[str, dict] = {}
        self.outage_events: list[dict] = []
        self.raw_logs: deque[str] = deque(maxlen=20000)
        self.ui_queue: queue.Queue = queue.Queue()
        self.lock = threading.Lock()
        self._daily_log_lock = threading.Lock()
        self._ui_line_count = 0

        self.tray_icon = None
        self.tray_thread = None
        self._last_tray_state = None
        self._last_alert_sound_at = 0.0

        self.config = self._load_config()
        self.settings = dict(self.config["settings"])

        if USE_CTK:
            ctk.set_appearance_mode("dark")
            ctk.set_default_color_theme("blue")
            self.root = ctk.CTk()
        else:
            self.root = tk.Tk()
            self.root.configure(bg="#121212")

        self.root.title(f"{APP_NAME} {APP_VERSION}")
        self.root.geometry("760x820")
        self.root.minsize(640, 600)
        self.root.resizable(True, True)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()

        # Register Primary Gateway
        gw_host = self.config.get("gateway", "").strip()
        self._register_target("Gateway", gw_host, role="gateway", save=False)

        # Register Saved Targets from AITconfig.json
        for item in self.config.get("targets", []):
            name = str(item.get("name", "")).strip()
            host = str(item.get("host", "")).strip()
            role = str(item.get("role", "")).strip().lower()
            if role not in ("lan", "wan"):
                role = infer_target_role(host)
            if host:
                self._register_target(name or host, host, role=role, save=False)

        if HAS_TRAY and self.settings.get("minimize_to_tray", False):
            self._ensure_tray_started()

        self._log_event(
            f"{APP_NAME} {APP_VERSION} initialized (Native ICMP: {'ON' if HAS_NATIVE_ICMP else 'OFF'}). "
            f"Config: {CONFIG_FILE}"
        )
        self.root.after(250, self._ui_tick)

    # --- Configuration Management ---

    def _load_config(self) -> dict:
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    merged_settings = dict(DEFAULT_SETTINGS)
                    if isinstance(data.get("settings"), dict):
                        for k, default_val in DEFAULT_SETTINGS.items():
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

    # --- UI Construction ---

    def _build_ui(self):
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(2, weight=3)
        self.root.grid_rowconfigure(4, weight=2)

        if USE_CTK:
            # Row 0: Header & Diagnostic Banner
            header_frame = ctk.CTkFrame(self.root, corner_radius=10, fg_color="#1e293b")
            header_frame.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 6))
            header_frame.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                header_frame,
                text=f"{APP_NAME}  {APP_VERSION}",
                font=("Segoe UI", 16, "bold"),
                text_color="#f8fafc",
            ).grid(row=0, column=0, sticky="w", padx=14, pady=(8, 2))

            self.diag_lbl = ctk.CTkLabel(
                header_frame,
                text="Initializing probes...",
                font=("Segoe UI", 12, "bold"),
                text_color="#38bdf8",
            )
            self.diag_lbl.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 8))

            # Row 1: Configuration Controls
            ctrl = ctk.CTkFrame(self.root, corner_radius=10)
            ctrl.grid(row=1, column=0, sticky="ew", padx=16, pady=6)
            ctrl.grid_columnconfigure(1, weight=1)
            ctrl.grid_columnconfigure(2, weight=1)

            ctk.CTkLabel(ctrl, text="Gateway IP:", font=("Segoe UI", 12, "bold")).grid(
                row=0, column=0, sticky="w", padx=(12, 8), pady=(10, 6)
            )
            self.gw_entry = ctk.CTkEntry(
                ctrl, placeholder_text="e.g. 192.168.1.1 or 100.64.65.1", font=("Consolas", 12)
            )
            if self.config.get("gateway"):
                self.gw_entry.insert(0, self.config["gateway"])
            self.gw_entry.grid(row=0, column=1, columnspan=2, sticky="ew", padx=4, pady=(10, 6))
            self.gw_entry.bind("<Return>", lambda _e: self._update_gateway())

            self.auto_gw_btn = ctk.CTkButton(
                ctrl, text="Auto", width=70, fg_color="#475569", hover_color="#334155", command=self._auto_detect_gateway
            )
            self.auto_gw_btn.grid(row=0, column=3, padx=(6, 4), pady=(10, 6))

            ctk.CTkButton(ctrl, text="Set Gateway", width=115, command=self._update_gateway).grid(
                row=0, column=4, padx=(4, 12), pady=(10, 6)
            )

            ctk.CTkLabel(ctrl, text="New Target:", font=("Segoe UI", 12, "bold")).grid(
                row=1, column=0, sticky="w", padx=(12, 8), pady=(4, 10)
            )
            self.new_name_entry = ctk.CTkEntry(ctrl, placeholder_text="Label (e.g. Riot EUW)", font=("Segoe UI", 12))
            self.new_name_entry.grid(row=1, column=1, sticky="ew", padx=4, pady=(4, 10))
            self.new_name_entry.bind("<Return>", lambda _e: self._add_custom_target())

            self.new_host_entry = ctk.CTkEntry(ctrl, placeholder_text="Host/IP (e.g. 8.8.8.8)", font=("Consolas", 12))
            self.new_host_entry.grid(row=1, column=2, sticky="ew", padx=4, pady=(4, 10))
            self.new_host_entry.bind("<Return>", lambda _e: self._add_custom_target())

            self.role_var = tk.StringVar(value="Auto")
            self.role_menu = ctk.CTkOptionMenu(ctrl, values=["Auto", "WAN", "LAN"], variable=self.role_var, width=70)
            self.role_menu.grid(row=1, column=3, padx=(6, 4), pady=(4, 10))

            ctk.CTkButton(
                ctrl,
                text="+ Add Target",
                width=115,
                fg_color="#16a34a",
                hover_color="#15803d",
                command=self._add_custom_target,
            ).grid(row=1, column=4, padx=(4, 12), pady=(4, 10))

            # Row 2: Scrollable Active Targets List
            self.cards_container = ctk.CTkScrollableFrame(
                self.root, corner_radius=10, label_text="Active Ping Targets", label_font=("Segoe UI", 12, "bold")
            )
            self.cards_container.grid(row=2, column=0, sticky="nsew", padx=16, pady=6)
            self.cards_container.grid_columnconfigure(0, weight=1)

            # Row 3: Action Bar
            btn_frame = ctk.CTkFrame(self.root, fg_color="transparent")
            btn_frame.grid(row=3, column=0, sticky="ew", padx=16, pady=4)
            btn_frame.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)

            self.btn = ctk.CTkButton(btn_frame, text="Pause All", height=32, command=self._toggle)
            self.btn.grid(row=0, column=0, sticky="ew", padx=(0, 4))

            ctk.CTkButton(
                btn_frame, text="Reset Stats", height=32, fg_color="#6366f1", hover_color="#4f46e5", command=self._reset_stats
            ).grid(row=0, column=1, sticky="ew", padx=4)

            ctk.CTkButton(
                btn_frame, text="Settings", height=32, fg_color="#475569", hover_color="#334155", command=self._open_settings
            ).grid(row=0, column=2, sticky="ew", padx=4)

            ctk.CTkButton(
                btn_frame,
                text="Export (.txt/.csv)",
                height=32,
                fg_color="#0284c7",
                hover_color="#0369a1",
                command=self._export_logs,
            ).grid(row=0, column=3, sticky="ew", padx=4)

            ctk.CTkButton(
                btn_frame, text="Clear Log", height=32, fg_color="#374151", hover_color="#4b5563", command=self._clear_log
            ).grid(row=0, column=4, sticky="ew", padx=(4, 0))

            # Row 4: Event & Outage Log
            log_frame = ctk.CTkFrame(self.root, corner_radius=10)
            log_frame.grid(row=4, column=0, sticky="nsew", padx=16, pady=(6, 14))
            log_frame.grid_columnconfigure(0, weight=1)
            log_frame.grid_rowconfigure(1, weight=1)

            ctk.CTkLabel(log_frame, text="Outage, Scope & High-Spike Log", font=("Segoe UI", 12, "bold")).grid(
                row=0, column=0, sticky="w", padx=12, pady=(8, 4)
            )
            self.log_box = ctk.CTkTextbox(log_frame, font=("Consolas", 11), activate_scrollbars=True)
            self.log_box.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
            self.log_box.configure(state="disabled")

        else:
            # Standard Tkinter Fallback
            header_frame = tk.Frame(self.root, bg="#1e293b", padx=12, pady=8)
            header_frame.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))
            tk.Label(header_frame, text=f"{APP_NAME} {APP_VERSION}", font=("Segoe UI", 13, "bold"), fg="white", bg="#1e293b").pack(anchor="w")
            self.diag_lbl = tk.Label(header_frame, text="Initializing probes...", font=("Segoe UI", 10, "bold"), fg="#38bdf8", bg="#1e293b")
            self.diag_lbl.pack(anchor="w")

            ctrl = tk.Frame(self.root, bg="#262626", padx=10, pady=8)
            ctrl.grid(row=1, column=0, sticky="ew", padx=14, pady=4)
            ctrl.grid_columnconfigure(1, weight=1)
            ctrl.grid_columnconfigure(2, weight=1)

            tk.Label(ctrl, text="Gateway IP:", font=("Segoe UI", 9, "bold"), fg="white", bg="#262626").grid(row=0, column=0, sticky="w")
            self.gw_entry = tk.Entry(ctrl, font=("Consolas", 10), bg="#111111", fg="white", insertbackground="white")
            self.gw_entry.insert(0, self.config.get("gateway", ""))
            self.gw_entry.grid(row=0, column=1, columnspan=2, sticky="ew", padx=6, pady=3)
            self.gw_entry.bind("<Return>", lambda _e: self._update_gateway())

            self.auto_gw_btn = tk.Button(ctrl, text="Auto", command=self._auto_detect_gateway, bg="#475569", fg="white", relief="flat")
            self.auto_gw_btn.grid(row=0, column=3, sticky="ew", padx=2)
            tk.Button(ctrl, text="Set Gateway", command=self._update_gateway, bg="#2563eb", fg="white", relief="flat").grid(row=0, column=4, sticky="ew", padx=2)

            tk.Label(ctrl, text="New Target:", font=("Segoe UI", 9, "bold"), fg="white", bg="#262626").grid(row=1, column=0, sticky="w")
            self.new_name_entry = tk.Entry(ctrl, font=("Segoe UI", 9), bg="#111111", fg="white", insertbackground="white")
            self.new_name_entry.grid(row=1, column=1, sticky="ew", padx=6, pady=3)
            self.new_name_entry.bind("<Return>", lambda _e: self._add_custom_target())
            self.new_host_entry = tk.Entry(ctrl, font=("Consolas", 9), bg="#111111", fg="white", insertbackground="white")
            self.new_host_entry.grid(row=1, column=2, sticky="ew", padx=6, pady=3)
            self.new_host_entry.bind("<Return>", lambda _e: self._add_custom_target())

            self.role_var = tk.StringVar(value="Auto")
            role_menu = tk.OptionMenu(ctrl, self.role_var, "Auto", "WAN", "LAN")
            role_menu.configure(bg="#334155", fg="white", highlightthickness=0, relief="flat")
            role_menu.grid(row=1, column=3, sticky="ew", padx=2)
            tk.Button(ctrl, text="+ Add Target", command=self._add_custom_target, bg="#16a34a", fg="white", relief="flat").grid(row=1, column=4, sticky="ew", padx=2)

            # Scrollable canvas wrapper for cards
            scroll_wrap = tk.Frame(self.root, bg="#121212")
            scroll_wrap.grid(row=2, column=0, sticky="nsew", padx=14, pady=6)
            scroll_wrap.grid_columnconfigure(0, weight=1)
            scroll_wrap.grid_rowconfigure(0, weight=1)

            self._cards_canvas = tk.Canvas(scroll_wrap, bg="#121212", highlightthickness=0)
            scrollbar = tk.Scrollbar(scroll_wrap, orient="vertical", command=self._cards_canvas.yview)
            self.cards_container = tk.Frame(self._cards_canvas, bg="#121212")
            self.cards_container.bind(
                "<Configure>",
                lambda _e: self._cards_canvas.configure(scrollregion=self._cards_canvas.bbox("all")),
            )
            self._cards_canvas_win = self._cards_canvas.create_window((0, 0), window=self.cards_container, anchor="nw")
            self._cards_canvas.bind(
                "<Configure>",
                lambda e: self._cards_canvas.itemconfigure(self._cards_canvas_win, width=e.width),
            )
            self._cards_canvas.configure(yscrollcommand=scrollbar.set)
            self._cards_canvas.grid(row=0, column=0, sticky="nsew")
            scrollbar.grid(row=0, column=1, sticky="ns")

            btn_frame = tk.Frame(self.root, bg="#121212")
            btn_frame.grid(row=3, column=0, sticky="ew", padx=14, pady=4)
            btn_frame.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)
            self.btn = tk.Button(btn_frame, text="Pause All", command=self._toggle, bg="#2563eb", fg="white", relief="flat")
            self.btn.grid(row=0, column=0, sticky="ew", padx=2)
            tk.Button(btn_frame, text="Reset Stats", command=self._reset_stats, bg="#6366f1", fg="white", relief="flat").grid(row=0, column=1, sticky="ew", padx=2)
            tk.Button(btn_frame, text="Settings", command=self._open_settings, bg="#475569", fg="white", relief="flat").grid(row=0, column=2, sticky="ew", padx=2)
            tk.Button(btn_frame, text="Export (.txt/.csv)", command=self._export_logs, bg="#0284c7", fg="white", relief="flat").grid(row=0, column=3, sticky="ew", padx=2)
            tk.Button(btn_frame, text="Clear Log", command=self._clear_log, bg="#374151", fg="white", relief="flat").grid(row=0, column=4, sticky="ew", padx=2)

            self.log_box = tk.Text(self.root, height=8, font=("Consolas", 9), bg="#111111", fg="#e5e5e5", state="disabled")
            self.log_box.grid(row=4, column=0, sticky="nsew", padx=14, pady=(4, 12))

    # --- Target Registration & Card UI ---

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

    def _register_target(self, name: str, host: str, role: str = "wan", save: bool = True):
        key = "GATEWAY" if role == "gateway" else f"{role}_{host}_{time.time_ns()}"
        with self.lock:
            self.targets[key] = self._new_target_state(name, host, role)

        self._create_card_ui(key, name, host, role)
        if save:
            self._save_current_config()

        t = threading.Thread(target=self._ping_worker, args=(key,), daemon=True)
        t.start()

    def _create_card_ui(self, key: str, name: str, host: str, role: str):
        disp_host = host if host else "Not Set — Enter IP above"
        badge = f"[{role.upper()}] "
        is_gw = role == "gateway"

        if USE_CTK:
            card = ctk.CTkFrame(self.cards_container, corner_radius=8, fg_color="#1f2937")
            card.pack(fill="x", padx=6, pady=4)
            card.grid_columnconfigure(0, weight=1)

            top_row = ctk.CTkFrame(card, fg_color="transparent")
            top_row.grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 2))
            top_row.grid_columnconfigure(0, weight=1)

            title_lbl = ctk.CTkLabel(
                top_row, text=f"{badge}{name} ({disp_host})", font=("Segoe UI", 13, "bold"), anchor="w"
            )
            title_lbl.grid(row=0, column=0, sticky="w")

            if not is_gw:
                del_btn = ctk.CTkButton(
                    top_row,
                    text="✕",
                    width=26,
                    height=24,
                    fg_color="#dc2626",
                    hover_color="#b91c1c",
                    command=lambda k=key: self._remove_target(k),
                )
                del_btn.grid(row=0, column=1, sticky="e")

            stat_lbl = ctk.CTkLabel(
                card,
                text="Awaiting gateway IP..." if (is_gw and not host) else "Probing...",
                font=("Consolas", 11),
                text_color="#9ca3af",
                anchor="w",
            )
            stat_lbl.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 4))

            spark = tk.Canvas(card, height=32, bg="#0f172a", highlightthickness=1, highlightbackground="#334155")
            spark.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 8))
        else:
            card = tk.Frame(self.cards_container, bg="#1f2937", padx=10, pady=6)
            card.pack(fill="x", pady=3)
            top_row = tk.Frame(card, bg="#1f2937")
            top_row.pack(fill="x")
            title_lbl = tk.Label(
                top_row, text=f"{badge}{name} ({disp_host})", font=("Segoe UI", 9, "bold"), fg="white", bg="#1f2937"
            )
            title_lbl.pack(side="left")
            if not is_gw:
                tk.Button(
                    top_row, text="X", command=lambda k=key: self._remove_target(k), bg="#dc2626", fg="white", relief="flat", padx=4
                ).pack(side="right")
            stat_lbl = tk.Label(
                card,
                text="Awaiting gateway IP..." if (is_gw and not host) else "Probing...",
                font=("Consolas", 9),
                fg="#9ca3af",
                bg="#1f2937",
            )
            stat_lbl.pack(anchor="w", pady=(2, 4))
            spark = tk.Canvas(card, height=30, bg="#0f172a", highlightthickness=1, highlightbackground="#334155")
            spark.pack(fill="x")

        self.ui_cards[key] = {"frame": card, "title": title_lbl, "stat": stat_lbl, "spark": spark}

    # --- User Actions ---

    def _auto_detect_gateway(self):
        self.auto_gw_btn.configure(state="disabled")

        def worker():
            gw = detect_default_gateway()
            self.ui_queue.put(("auto_gw_result", gw))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_auto_gw_result(self, gw: str | None):
        self.auto_gw_btn.configure(state="normal")
        if gw:
            self.gw_entry.delete(0, "end")
            self.gw_entry.insert(0, gw)
            self._update_gateway()
        else:
            self._log_event("Auto-detect gateway failed: no active IPv4 default route found.")
            messagebox.showwarning("Gateway Auto-Detect", "Could not detect an IPv4 default gateway.", parent=self.root)

    def _update_gateway(self):
        new_gw = self.gw_entry.get().strip()
        if new_gw:
            ok, err = validate_host(new_gw)
            if not ok:
                messagebox.showerror("Invalid Gateway", err, parent=self.root)
                return

        with self.lock:
            if "GATEWAY" in self.targets:
                self.targets["GATEWAY"] = self._new_target_state("Gateway", new_gw, "gateway")

        disp = new_gw if new_gw else "Not Set — Enter IP above"
        if "GATEWAY" in self.ui_cards:
            self._set_label(self.ui_cards["GATEWAY"]["title"], f"[GATEWAY] Gateway ({disp})", "#ffffff")
            if not new_gw:
                self._set_label(self.ui_cards["GATEWAY"]["stat"], "Awaiting gateway IP...", "#9ca3af")
                self.ui_cards["GATEWAY"]["spark"].delete("all")

        self._save_current_config()
        self._log_event(f"Gateway set to: {new_gw if new_gw else 'None (Disabled)'}")

    def _add_custom_target(self):
        host = self.new_host_entry.get().strip()
        name = self.new_name_entry.get().strip() or host
        ok, err = validate_host(host)
        if not ok:
            messagebox.showerror("Invalid Target", err, parent=self.root)
            return

        with self.lock:
            for d in self.targets.values():
                if not d["is_gw"] and d["active"] and d["host"].lower() == host.lower():
                    messagebox.showinfo("Duplicate Target", f"'{host}' is already being monitored.", parent=self.root)
                    return

        selected_role = self.role_var.get().strip().lower()
        role = infer_target_role(host) if selected_role == "auto" else selected_role

        self._register_target(name, host, role=role, save=True)
        self._log_event(f"Added target: {name} ({host}) [{role.upper()}]")
        self.new_name_entry.delete(0, "end")
        self.new_host_entry.delete(0, "end")

    def _remove_target(self, key: str):
        with self.lock:
            if key in self.targets:
                name = self.targets[key]["name"]
                host = self.targets[key]["host"]
                self.targets[key]["active"] = False
                del self.targets[key]
                self._log_event(f"Removed target: {name} ({host})")
        if key in self.ui_cards:
            self.ui_cards[key]["frame"].destroy()
            del self.ui_cards[key]
        self._save_current_config()

    def _reset_stats(self):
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

        for card in self.ui_cards.values():
            card["spark"].delete("all")
        self._log_event("Session statistics reset.")

    def _open_settings(self):
        with self.lock:
            current = dict(self.settings)

        def on_save(updated: dict):
            with self.lock:
                self.settings.update(updated)
            self._save_current_config()
            if HAS_TRAY and updated.get("minimize_to_tray"):
                self._ensure_tray_started()
            self._log_event(
                f"Settings updated (Interval={updated['ping_interval_sec']}s, "
                f"Timeout={updated['timeout_ms']}ms, DropThreshold={updated['outage_threshold']})."
            )

        SettingsDialog(self.root, current, on_save)

    # --- Logging, Alerts & Export ---

    def _write_daily_log(self, line: str):
        if not self.settings.get("auto_log_to_file", True):
            return
        try:
            with self._daily_log_lock:
                os.makedirs(LOG_DIR, exist_ok=True)
                fname = f"AIT_{datetime.now().strftime('%Y-%m-%d')}.log"
                fpath = os.path.join(LOG_DIR, fname)
                with open(fpath, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except Exception:
            pass

    def _log_event(self, message: str):
        now_dt = datetime.now()
        full_line = f"[{now_dt.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
        short_line = f"[{now_dt.strftime('%H:%M:%S')}] {message}\n"
        with self.lock:
            self.raw_logs.append(full_line)
        self._write_daily_log(full_line)
        self.ui_queue.put(("log", short_line))

    def _append_log_ui(self, entry: str):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", entry)
        self._ui_line_count += 1
        if self._ui_line_count > MAX_UI_LOG_LINES:
            excess = self._ui_line_count - MAX_UI_LOG_LINES
            self.log_box.delete("1.0", f"{excess + 1}.0")
            self._ui_line_count = MAX_UI_LOG_LINES
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")
        self._ui_line_count = 0
        with self.lock:
            self.raw_logs.clear()
            self.outage_events.clear()
        self._log_event("Session log cleared.")

    def _maybe_beep(self, is_outage: bool):
        if not HAS_WINSOUND or not self.settings.get("sound_alerts", False):
            return
        now = time.monotonic()
        if now - self._last_alert_sound_at < 2.0:
            return
        self._last_alert_sound_at = now
        try:
            flag = winsound.MB_ICONHAND if is_outage else winsound.MB_OK
            winsound.MessageBeep(flag)
        except Exception:
            pass

    # --- Outage Scope Classification & Escalation (must be called with self.lock held) ---

    def _is_target_healthy_locked(self, d: dict) -> bool:
        return not d["in_outage"] and d["consecutive_drops"] == 0

    def _classify_outage_scope_locked(self, target_key: str, error_type: str = "TIMEOUT") -> str:
        """Determine outage scope from current target states while lock is held."""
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
        """Upgrade ongoing outage scopes if gateway or all WAN targets subsequently dropped."""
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

    # --- Export (.txt / .csv) ---

    def _export_logs(self):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"Internet_Test_Log_{stamp}.txt",
            filetypes=[("Text Report", "*.txt"), ("CSV Data", "*.csv"), ("All Files", "*.*")],
            title="Export Network Diagnostic Log",
        )
        if not filepath:
            return

        if filepath.lower().endswith(".csv"):
            self._export_csv(filepath)
        else:
            self._export_txt(filepath)

    def _export_csv(self, filepath: str):
        now_dt = datetime.now()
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

        try:
            with open(filepath, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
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
            self._log_event(f"CSV exported to {os.path.basename(filepath)}")
        except Exception as exc:
            self._log_event(f"CSV export failed: {exc}")

    def _export_txt(self, filepath: str):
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

        try:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            self._log_event(f"Log exported to {os.path.basename(filepath)}")
        except Exception as exc:
            self._log_event(f"Export failed: {exc}")

    # --- Controls & Helpers ---

    def _toggle(self):
        self.running = not self.running
        btn_text = "Pause All" if self.running else "Resume All"
        if USE_CTK:
            self.btn.configure(text=btn_text, fg_color="#1f6aa5" if self.running else "#4b5563")
        else:
            self.btn.configure(text=btn_text)
        self._log_event("Monitoring resumed." if self.running else "Monitoring paused.")

    def _set_label(self, widget, text: str, color: str):
        if USE_CTK:
            widget.configure(text=text, text_color=color)
        else:
            widget.configure(text=text, fg=color)

    # --- Worker Thread ---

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

            if self.running and host:
                probe = probe_host(host, timeout_ms=timeout_ms)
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
                        d["ms_display"] = "DNS ERR" if err_type == "DNS" else "TIMEOUT"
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
                            reason = "DNS resolution failed" if err_type == "DNS" else f"{d['consecutive_drops']} consecutive drops"
                            log_msgs.append(f"OUTAGE: {name} ({host}) {reason}! [Scope: {scope}]")
                            beep_mode = "outage"

                    post_metrics = compute_rolling_metrics(d["history"])
                    d["jitter"] = post_metrics["jitter"]
                    d["recent_loss_pct"] = post_metrics["recent_loss_pct"]

                for msg in log_msgs:
                    self._log_event(msg)
                if beep_mode:
                    self.ui_queue.put(("beep", beep_mode == "outage"))

            self.stop_event.wait(max(0.2, interval_sec))

    # --- UI Tick, Sparklines & Tray ---

    def _ui_tick(self):
        if self.stop_event.is_set():
            return

        while True:
            try:
                kind, payload = self.ui_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                self._append_log_ui(payload)
            elif kind == "beep":
                self._maybe_beep(bool(payload))
            elif kind == "auto_gw_result":
                self._apply_auto_gw_result(payload)
            elif kind == "tray_show":
                self._show_from_tray()
            elif kind == "tray_toggle":
                self._toggle()
            elif kind == "tray_quit":
                self._quit_app()
                return

        self._refresh_ui()
        if not self.stop_event.is_set():
            self.root.after(250, self._ui_tick)

    def _draw_sparkline(self, canvas: tk.Canvas, history: list, rolling_avg: float | None):
        canvas.delete("all")
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        if w < 20 or h < 12 or not history:
            return

        pad_x = 3
        pad_y = 3
        usable_w = max(1, w - pad_x * 2)
        usable_h = max(1, h - pad_y * 2)
        n = len(history)
        valid = [v for v in history if v is not None]
        max_v = max(valid) if valid else 10.0
        scale_max = max(max_v * 1.15, 25.0)

        if rolling_avg is not None:
            avg_y = pad_y + usable_h - (min(rolling_avg, scale_max) / scale_max) * usable_h
            canvas.create_line(pad_x, avg_y, w - pad_x, avg_y, fill="#334155", dash=(2, 3))

        step = usable_w / max(1, HISTORY_LEN - 1)
        offset_x = pad_x + (HISTORY_LEN - n) * step

        prev_pt = None
        for idx, sample in enumerate(history):
            x = offset_x + idx * step
            if sample is None:
                canvas.create_line(x, pad_y, x, h - pad_y, fill="#ef4444", width=2)
                prev_pt = None
            else:
                y = pad_y + usable_h - (min(sample, scale_max) / scale_max) * usable_h
                color = "#22c55e"
                if rolling_avg is not None and sample > max(rolling_avg * 2.0, rolling_avg + 15.0):
                    color = "#f59e0b"
                if prev_pt is not None:
                    canvas.create_line(prev_pt[0], prev_pt[1], x, y, fill=color, width=1.8)
                else:
                    canvas.create_oval(x - 1.5, y - 1.5, x + 1.5, y + 1.5, fill=color, outline="")
                prev_pt = (x, y)

    def _refresh_ui(self):
        now = datetime.now().strftime("%H:%M:%S")
        if not self.running:
            self._set_label(self.diag_lbl, f"[{now}] Paused — Monitoring suspended", "#94a3b8")
            self._update_tray_state("paused", "AIT: Paused")
            return

        with self.lock:
            gw_configured = False
            gw_healthy = True
            wan_states: list[tuple[bool, str, bool]] = []  # (healthy, error_type, is_ip)
            lan_states: list[bool] = []
            card_snapshots: list[tuple] = []

            for key, d in self.targets.items():
                if key not in self.ui_cards or not d["host"]:
                    continue

                sent = d["sent"]
                lost = d["lost"]
                uptime_pct = ((sent - lost) / sent * 100.0) if sent > 0 else 100.0
                healthy = self._is_target_healthy_locked(d)

                if d["online"]:
                    status = "ONLINE"
                    color = "#22c55e"
                elif d["last_error_type"] == "DNS":
                    status = "DNS"
                    color = "#f59e0b" if not d["in_outage"] else "#ef4444"
                elif d["in_outage"]:
                    status = "DROP"
                    color = "#ef4444"
                else:
                    status = "WARN"
                    color = "#f59e0b"

                avg_str = f"{d['avg']:.1f}ms" if d["total_ms_count"] > 0 else "---"
                jit_str = f"{d['jitter']:.1f}ms" if d["total_ms_count"] > 1 else "---"
                minmax_str = (
                    f"{d['min_ms']:.0f}/{d['max_ms']:.0f}"
                    if d["min_ms"] is not None and d["max_ms"] is not None
                    else "-/-"
                )

                text = (
                    f"[{status:<6}] Ping: {d['ms_display']:<8} | Avg: {avg_str:<7} | "
                    f"Jit: {jit_str:<6} | Min/Max: {minmax_str:<7} | "
                    f"Up: {uptime_pct:>6.2f}% ({lost}/{sent}) | 1m Loss: {d['recent_loss_pct']:>4.1f}%"
                )

                hist_copy = list(d["history"])
                r_avg = compute_rolling_metrics(d["history"])["rolling_avg"]
                card_snapshots.append((key, text, color, hist_copy, r_avg))

                if d["is_gw"]:
                    gw_configured = True
                    gw_healthy = healthy
                elif d["role"] == "lan":
                    lan_states.append(healthy)
                else:
                    wan_states.append((healthy, d["last_error_type"], _is_ip_literal(d["host"])))

        for key, text, color, hist_copy, r_avg in card_snapshots:
            card = self.ui_cards.get(key)
            if card:
                self._set_label(card["stat"], text, color)
                self._draw_sparkline(card["spark"], hist_copy, r_avg)

        any_wan_ok = any(h for h, _, _ in wan_states) if wan_states else True
        all_wan_ok = all(h for h, _, _ in wan_states) if wan_states else True
        all_lan_ok = all(lan_states) if lan_states else True
        dns_only_fail = (
            bool(wan_states)
            and any((not h and err == "DNS") for h, err, _ in wan_states)
            and any((h and is_ip) for h, _, is_ip in wan_states)
        )

        if gw_configured and not gw_healthy:
            self._set_label(self.diag_lbl, f"[{now}] ALERT: Local Gateway / Router Drop!", "#ef4444")
            self._update_tray_state("red", "AIT: Gateway Drop!")
        elif not all_wan_ok and not any_wan_ok:
            self._set_label(self.diag_lbl, f"[{now}] ISP / Complete WAN Outage (Local Gateway OK)", "#ef4444")
            self._update_tray_state("red", "AIT: ISP / WAN Outage")
        elif dns_only_fail:
            self._set_label(self.diag_lbl, f"[{now}] DNS Failure — Direct IP Connectivity OK", "#f59e0b")
            self._update_tray_state("amber", "AIT: DNS Failure")
        elif not all_wan_ok:
            self._set_label(self.diag_lbl, f"[{now}] Partial Drop — Specific External Route Failing", "#f59e0b")
            self._update_tray_state("amber", "AIT: Partial Route Drop")
        elif not all_lan_ok:
            self._set_label(self.diag_lbl, f"[{now}] LAN Alert — Local Network Target Unreachable", "#f59e0b")
            self._update_tray_state("amber", "AIT: LAN Target Drop")
        else:
            gw_note = "Gateway & " if gw_configured else ""
            self._set_label(self.diag_lbl, f"[{now}] Healthy — {gw_note}All Targets Active", "#22c55e")
            self._update_tray_state("green", "AIT: Healthy")

    # --- System Tray Support ---

    def _make_tray_image(self, state: str):
        colors = {
            "green": "#22c55e",
            "amber": "#f59e0b",
            "red": "#ef4444",
            "paused": "#64748b",
        }
        fill = colors.get(state, "#38bdf8")
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        draw.ellipse((6, 6, 58, 58), fill=fill, outline="#0f172a", width=4)
        return img

    def _ensure_tray_started(self):
        if not HAS_TRAY or self.tray_icon is not None:
            return
        menu = pystray.Menu(
            pystray.MenuItem("Show Window", lambda _icon, _item: self.ui_queue.put(("tray_show", None)), default=True),
            pystray.MenuItem("Pause / Resume", lambda _icon, _item: self.ui_queue.put(("tray_toggle", None))),
            pystray.MenuItem("Quit", lambda _icon, _item: self.ui_queue.put(("tray_quit", None))),
        )
        self.tray_icon = pystray.Icon("AITv2", self._make_tray_image("green"), f"{APP_NAME} {APP_VERSION}", menu)
        self.tray_thread = threading.Thread(target=self.tray_icon.run, daemon=True)
        self.tray_thread.start()

    def _update_tray_state(self, state: str, title: str):
        if not HAS_TRAY or self.tray_icon is None or state == self._last_tray_state:
            return
        self._last_tray_state = state
        try:
            self.tray_icon.icon = self._make_tray_image(state)
            self.tray_icon.title = title
        except Exception:
            pass

    def _show_from_tray(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _on_close(self):
        if HAS_TRAY and self.settings.get("minimize_to_tray", False):
            self._ensure_tray_started()
            self.root.withdraw()
            return
        self._quit_app()

    def _quit_app(self):
        self.stop_event.set()
        if self.tray_icon is not None:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
            self.tray_icon = None
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    AutomaticInternetTester().run()
