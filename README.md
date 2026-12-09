# Automatic Internet Tester (AIT)

A lightweight Windows-first network and internet connectivity monitor with a local web UI, real-time ICMP/TCP probing, outage & latency spike detection, and deep diagnostic analysis.

## Features (v3.0)

- **Live Monitor & Deep Analysis UI** (`AITv3_ui.html`):
  - Real-time latency, packet loss, jitter, and rolling metrics per target.
  - Multi-stage **Deep Analysis** diagnostics and custom host/port probes.
- **Native ICMP & TCP Probing**:
  - Uses native Windows ICMP (`IcmpSendEcho`) when available, with automatic `ping` subprocess fallback.
  - Supports custom payload sizes, Don't Fragment (`DF`) flag, and TCP port reachability checks.
- **LAN vs. WAN Diagnosis**:
  - Tracks your default gateway alongside LAN and WAN targets to help distinguish local network issues from ISP/upstream outages.
- **Lightweight App Window**:
  - Serves a local HTTP dashboard on `127.0.0.1:8765` and launches Microsoft Edge or Google Chrome in `--app` window mode (or falls back to your default browser).
- **Logging & Configuration**:
  - Automatically generates `AITconfig.json` on first run and writes daily logs to `logs/` when `auto_log_to_file` is enabled.

## Requirements

- **Python 3.10+** (uses Python standard library only; no external `pip` dependencies required)
- **Windows** (recommended for native ICMP and Edge/Chrome `--app` window integration; works cross-platform with subprocess ping fallback)

## Usage

Run the latest version:

```bash
python AITv3.py
```

### CLI Options

- `--port PORT` — Local HTTP port (default: `8765`, or `0` for a random available port)
- `--no-browser` — Start the local server without opening the UI window automatically
- `--ui-mode {app,browser}` — Open as a standalone `--app` window (default) or in your default web browser

## Repository Contents

| File | Description |
| --- | --- |
| `AITv3.py` | Main v3.0 application server and network probe engine |
| `AITv3_ui.html` | Web dashboard UI for v3.0 |
| `AITv3.0.012 - TESTING.pyw` | v3.0.01.12 testing variant |
| `AITv2.pyw` | Legacy v2 desktop GUI |
| `AITv1.5.pyw` | Legacy v1.5 desktop GUI |
| `LICENSE` | MIT License |

## License

This project is licensed under the [MIT License](LICENSE).
