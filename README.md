# Network Monitor

A real-time network diagnostic tool with latency graphs, anomaly detection, and jitter tracking. Built with Python/Tkinter.

![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS-lightgrey.svg)

## Features

- **Real-time monitoring** - Continuous ping to router and internet (1 ping/sec)
- **Latency graphs** - Visual history of last 60 samples
- **Anomaly detection** - Automatic spike and packet drop detection
- **Jitter tracking** - Average variation between pings (critical for video calls)
- **Hiccup counters** - Spikes/min, drops/min, max spike, jitter status

## Quick Start

```bash
python network_diagnostic.py
```

No dependencies required - uses only Python standard library.

## What It Monitors

| Component | What's Checked |
|-----------|----------------|
| **Adapter** | Wireless adapter status, SSID, signal strength |
| **Router** | Default gateway ping, latency |
| **Internet** | 8.8.8.8 (Google DNS) ping, latency |

## Hiccup Stats

| Metric | Description | Good | Fair | Poor |
|--------|-------------|------|------|------|
| **Spikes** | Latency anomalies (>2σ or >2x avg) | 0/min | 1-2/min | >3/min |
| **Drops** | Lost packets | 0% | <3% | >5% |
| **Jitter** | Ping-to-ping variation | <30ms | <50ms | >50ms |
| **Max Spike** | Highest latency recorded | <100ms | <200ms | >200ms |

## Video Call Quality Guide

For Teams/Zoom/Meet calls:

- **Jitter <30ms + 0 drops** = Smooth calls
- **Jitter 30-50ms** = Occasional minor glitches
- **Jitter >50ms or drops >1%** = Likely audio/video issues
- **Spikes >200ms** = Brief freezes or "robot voice"

## Platform Notes

### Windows
Works out of the box. Uses `netsh`, `ipconfig`, and `ping`.

### macOS
Requires minor modifications to system commands. The ping and gateway detection work differently:
- Uses `networksetup` instead of `netsh`
- Uses `route -n get default` instead of `ipconfig`

## License

MIT
