#!/usr/bin/env python3
"""
Network Diagnostic Tool
A monitoring dashboard for diagnosing network connectivity issues with
historical data, latency graphs, and anomaly detection.
"""

import tkinter as tk
from tkinter import ttk
import subprocess
import socket
import threading
import time
import re
import urllib.request
from collections import deque
from statistics import mean, stdev


class AnomalyTracker:
    """Tracks network anomalies (spikes and drops) over time."""

    def __init__(self):
        self.spike_times = deque(maxlen=1000)  # Timestamps of spikes
        self.drop_times = deque(maxlen=1000)   # Timestamps of drops
        self.total_spikes = 0
        self.total_drops = 0
        self.max_spike_latency = 0  # Highest latency recorded during a spike
        self.start_time = time.time()
        # Jitter tracking (last 60 samples)
        self.recent_latencies = deque(maxlen=60)

    def record_spike(self, latency=None):
        """Record a latency spike with its value."""
        self.spike_times.append(time.time())
        self.total_spikes += 1
        if latency and latency > self.max_spike_latency:
            self.max_spike_latency = latency

    def record_drop(self):
        """Record a dropped packet."""
        self.drop_times.append(time.time())
        self.total_drops += 1

    def record_latency(self, latency):
        """Record a latency for jitter calculation."""
        if latency is not None:
            self.recent_latencies.append(latency)

    def get_jitter(self):
        """Calculate jitter (average variation between consecutive pings)."""
        if len(self.recent_latencies) < 2:
            return 0
        latencies = list(self.recent_latencies)
        diffs = [abs(latencies[i] - latencies[i-1]) for i in range(1, len(latencies))]
        return mean(diffs) if diffs else 0

    def get_rate(self, event_times, window_seconds=60):
        """Get events per minute within the time window."""
        now = time.time()
        cutoff = now - window_seconds
        recent = sum(1 for t in event_times if t > cutoff)
        return recent  # Events in last minute

    def get_stats(self):
        """Get anomaly statistics."""
        uptime = time.time() - self.start_time
        uptime_mins = max(uptime / 60, 1)

        return {
            'total_spikes': self.total_spikes,
            'total_drops': self.total_drops,
            'spikes_per_min': self.get_rate(self.spike_times),
            'drops_per_min': self.get_rate(self.drop_times),
            'avg_spikes_per_min': self.total_spikes / uptime_mins,
            'avg_drops_per_min': self.total_drops / uptime_mins,
            'uptime_mins': uptime_mins,
            'max_spike': self.max_spike_latency,
            'jitter': self.get_jitter(),
        }

    def reset(self):
        """Reset all counters."""
        self.spike_times.clear()
        self.drop_times.clear()
        self.recent_latencies.clear()
        self.total_spikes = 0
        self.total_drops = 0
        self.max_spike_latency = 0
        self.start_time = time.time()


class PingHistory:
    """Stores ping history for a target with anomaly detection."""

    def __init__(self, max_samples=120, anomaly_tracker=None):
        self.max_samples = max_samples
        self.latencies = deque(maxlen=max_samples)  # None = dropped packet
        self.timestamps = deque(maxlen=max_samples)
        self.anomaly_tracker = anomaly_tracker
        self.baseline_avg = None
        self.baseline_stdev = None
        self.last_was_spike = False  # Prevent counting same spike multiple times

    def add(self, latency):
        """Add a ping result (latency in ms, or None for dropped)."""
        self.latencies.append(latency)
        self.timestamps.append(time.time())

        # Track anomalies
        if self.anomaly_tracker:
            # Record latency for jitter calculation
            self.anomaly_tracker.record_latency(latency)

            if latency is None:
                self.anomaly_tracker.record_drop()
                self.last_was_spike = False
            else:
                # Check for spike
                is_spike = self._is_spike(latency)
                if is_spike and not self.last_was_spike:
                    self.anomaly_tracker.record_spike(latency)
                self.last_was_spike = is_spike

    def _is_spike(self, latency):
        """Check if a latency value is a spike."""
        valid = [l for l in self.latencies if l is not None]
        if len(valid) < 10:
            return False

        avg = mean(valid)
        if len(valid) > 1:
            sd = stdev(valid)
            threshold = avg + (2 * sd)
            # Also use absolute threshold for very stable connections
            threshold = max(threshold, avg * 2, 50)
            return latency > threshold
        return False

    def get_stats(self):
        """Get current statistics."""
        if not self.latencies:
            return None

        valid = [l for l in self.latencies if l is not None]
        total = len(self.latencies)
        dropped = total - len(valid)

        stats = {
            'total': total,
            'dropped': dropped,
            'loss_pct': (dropped / total * 100) if total > 0 else 0,
            'current': valid[-1] if valid else None,
            'avg': mean(valid) if valid else None,
            'min': min(valid) if valid else None,
            'max': max(valid) if valid else None,
            'stdev': stdev(valid) if len(valid) > 1 else 0,
        }

        # Detect if currently spiking
        if len(valid) > 10 and stats['avg'] and stats['stdev']:
            threshold = stats['avg'] + (2 * stats['stdev'])
            threshold = max(threshold, stats['avg'] * 2, 50)
            recent = list(self.latencies)[-3:]
            stats['has_spike'] = any(l and l > threshold for l in recent)
            stats['spike_threshold'] = threshold
        else:
            stats['has_spike'] = False
            stats['spike_threshold'] = None

        return stats

    def get_data_for_graph(self):
        """Get latency data for graphing."""
        return list(self.latencies)


class NetworkDiagnostic:
    """Core diagnostic engine for network checks."""

    @staticmethod
    def check_adapter():
        """Check wireless adapter status using netsh."""
        result = {
            'status': 'unknown',
            'name': 'Unknown',
            'ssid': None,
            'signal': None,
            'state': 'Not detected'
        }

        try:
            output = subprocess.run(
                ['netsh', 'wlan', 'show', 'interfaces'],
                capture_output=True, text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )

            if output.returncode != 0 or 'no wireless' in output.stdout.lower():
                # No wireless - check for ethernet
                result['status'] = 'warning'
                result['name'] = 'No wireless adapter'
                result['state'] = 'Check Ethernet'
                return result

            lines = output.stdout.split('\n')
            for line in lines:
                line = line.strip()
                if line.startswith('Name'):
                    result['name'] = line.split(':', 1)[1].strip()
                elif line.startswith('State'):
                    state = line.split(':', 1)[1].strip().lower()
                    result['state'] = state.capitalize()
                    if 'connected' in state:
                        result['status'] = 'success'
                    elif 'disconnected' in state:
                        result['status'] = 'error'
                    else:
                        result['status'] = 'warning'
                elif line.startswith('SSID') and 'BSSID' not in line:
                    result['ssid'] = line.split(':', 1)[1].strip()
                elif line.startswith('Signal'):
                    signal_str = line.split(':', 1)[1].strip().replace('%', '')
                    try:
                        signal = int(signal_str)
                        result['signal'] = signal
                    except ValueError:
                        pass

        except subprocess.TimeoutExpired:
            result['status'] = 'error'
            result['state'] = 'Timeout'
        except Exception as e:
            result['status'] = 'error'
            result['state'] = f'Error'

        return result

    @staticmethod
    def get_gateway():
        """Get the default gateway IP address using multiple methods."""
        # Method 1: Parse ipconfig for Default Gateway
        try:
            output = subprocess.run(
                ['ipconfig'],
                capture_output=True, text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )

            lines = output.stdout.split('\n')
            for line in lines:
                if 'Default Gateway' in line:
                    parts = line.split(':')
                    if len(parts) >= 2:
                        gateway = parts[-1].strip()
                        if re.match(r'\d+\.\d+\.\d+\.\d+', gateway):
                            return gateway
        except Exception:
            pass

        # Method 2: Parse route print
        try:
            output = subprocess.run(
                ['route', 'print', '0.0.0.0'],
                capture_output=True, text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )

            for line in output.stdout.split('\n'):
                if '0.0.0.0' in line:
                    parts = line.split()
                    for part in parts:
                        if re.match(r'\d+\.\d+\.\d+\.\d+', part) and part != '0.0.0.0':
                            return part
        except Exception:
            pass

        # Method 3: Try common gateway addresses
        common_gateways = ['192.168.1.1', '192.168.0.1', '10.0.0.1', '172.16.0.1']
        for gw in common_gateways:
            if NetworkDiagnostic.quick_ping(gw):
                return gw

        return None

    @staticmethod
    def quick_ping(host, timeout_ms=500):
        """Quick ping check - returns True if reachable."""
        try:
            output = subprocess.run(
                ['ping', '-n', '1', '-w', str(timeout_ms), host],
                capture_output=True, text=True, timeout=2,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            return output.returncode == 0 and 'TTL=' in output.stdout
        except Exception:
            return False

    @staticmethod
    def ping(host, count=1, timeout_ms=2000):
        """Ping a host and return latency in ms, or None if failed."""
        try:
            output = subprocess.run(
                ['ping', '-n', str(count), '-w', str(timeout_ms), host],
                capture_output=True, text=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW
            )

            if output.returncode == 0 and 'TTL=' in output.stdout:
                # Parse time from output
                match = re.search(r'time[=<](\d+)ms', output.stdout)
                if match:
                    return int(match.group(1))
                return 1  # Success but couldn't parse time (< 1ms)
            return None
        except Exception:
            return None

    @staticmethod
    def speed_test():
        """Perform a simple download speed test."""
        result = {
            'status': 'unknown',
            'speed': None,
            'unit': 'Mbps'
        }

        test_urls = [
            ('http://speedtest.tele2.net/1MB.zip', 1),
            ('http://proof.ovh.net/files/1Mb.dat', 1),
        ]

        for url, size_mb in test_urls:
            try:
                start_time = time.time()
                req = urllib.request.Request(url, headers={'User-Agent': 'NetworkDiagnostic/1.0'})
                with urllib.request.urlopen(req, timeout=30) as response:
                    data = response.read()
                elapsed = time.time() - start_time

                if elapsed > 0:
                    bytes_downloaded = len(data)
                    bits = bytes_downloaded * 8
                    speed_mbps = (bits / elapsed) / 1_000_000

                    result['status'] = 'success'
                    result['speed'] = round(speed_mbps, 1)
                    return result

            except Exception:
                continue

        result['status'] = 'error'
        result['speed'] = None
        return result


class LatencyGraph(tk.Canvas):
    """A canvas widget that displays latency history as a line graph."""

    def __init__(self, parent, width=380, height=80, **kwargs):
        super().__init__(parent, width=width, height=height,
                         bg='#1e1e1e', highlightthickness=1,
                         highlightbackground='#555555', **kwargs)
        self.width = width
        self.height = height
        self.data = []
        self.max_points = 60

    def update_data(self, data):
        """Update the graph with new data."""
        self.data = data[-self.max_points:] if len(data) > self.max_points else data
        self._redraw()

    def _redraw(self):
        """Redraw the graph."""
        self.delete('all')

        if not self.data:
            self.create_text(self.width // 2, self.height // 2,
                           text='No data yet', fill='#666666',
                           font=('Segoe UI', 9))
            return

        # Filter valid latencies for scaling
        valid = [d for d in self.data if d is not None]
        if not valid:
            self.create_text(self.width // 2, self.height // 2,
                           text='All packets dropped', fill='#f44336',
                           font=('Segoe UI', 9))
            return

        # Calculate scale
        max_val = max(valid) * 1.2  # 20% headroom
        min_val = 0
        padding = 5

        # Draw horizontal grid lines
        for i in range(3):
            y = padding + (i * (self.height - 2 * padding) / 2)
            self.create_line(padding, y, self.width - padding, y,
                           fill='#333333', dash=(2, 4))

        # Calculate point positions
        points = []
        x_step = (self.width - 2 * padding) / max(len(self.data) - 1, 1)

        for i, val in enumerate(self.data):
            x = padding + i * x_step

            if val is None:
                # Draw red X for dropped packet
                self.create_text(x, self.height // 2, text='×',
                               fill='#f44336', font=('Segoe UI', 10, 'bold'))
                points.append(None)
            else:
                # Scale y value
                y = self.height - padding - ((val - min_val) / (max_val - min_val)) * (self.height - 2 * padding)
                y = max(padding, min(self.height - padding, y))
                points.append((x, y))

        # Draw line connecting valid points
        prev_point = None
        for point in points:
            if point is not None:
                if prev_point is not None:
                    # Color based on latency
                    latency = self.data[points.index(point)]
                    if latency and latency > 100:
                        color = '#ff9800'  # Orange for high latency
                    elif latency and latency > 200:
                        color = '#f44336'  # Red for very high
                    else:
                        color = '#4caf50'  # Green for normal

                    self.create_line(prev_point[0], prev_point[1],
                                   point[0], point[1],
                                   fill=color, width=2)
                prev_point = point
            else:
                prev_point = None

        # Draw scale labels
        self.create_text(self.width - padding - 20, padding + 5,
                        text=f'{int(max_val)}ms', fill='#888888',
                        font=('Segoe UI', 7), anchor='e')
        self.create_text(self.width - padding - 20, self.height - padding - 5,
                        text='0ms', fill='#888888',
                        font=('Segoe UI', 7), anchor='e')


class MonitorCard(tk.Frame):
    """A card widget displaying a monitored target with graph."""

    COLORS = {
        'success': '#4caf50',
        'warning': '#ff9800',
        'error': '#f44336',
        'unknown': '#757575'
    }

    def __init__(self, parent, title, show_graph=True, **kwargs):
        super().__init__(parent, bg='#3c3c3c', **kwargs)

        self.title = title

        # Header row
        header = tk.Frame(self, bg='#3c3c3c')
        header.pack(fill='x', padx=15, pady=(12, 5))

        self.title_label = tk.Label(
            header, text=title.upper(),
            font=('Segoe UI', 10, 'bold'),
            fg='#888888', bg='#3c3c3c'
        )
        self.title_label.pack(side='left')

        self.status_indicator = tk.Label(
            header, text='●',
            font=('Segoe UI', 12),
            fg=self.COLORS['unknown'], bg='#3c3c3c'
        )
        self.status_indicator.pack(side='right')

        # Stats row
        stats_frame = tk.Frame(self, bg='#3c3c3c')
        stats_frame.pack(fill='x', padx=15, pady=(0, 5))

        self.target_label = tk.Label(
            stats_frame, text='--',
            font=('Segoe UI', 11),
            fg='#ffffff', bg='#3c3c3c'
        )
        self.target_label.pack(side='left')

        self.latency_label = tk.Label(
            stats_frame, text='',
            font=('Segoe UI', 10),
            fg='#aaaaaa', bg='#3c3c3c'
        )
        self.latency_label.pack(side='right')

        # Detail stats row
        detail_frame = tk.Frame(self, bg='#3c3c3c')
        detail_frame.pack(fill='x', padx=15, pady=(0, 8))

        self.stats_label = tk.Label(
            detail_frame, text='',
            font=('Segoe UI', 9),
            fg='#888888', bg='#3c3c3c'
        )
        self.stats_label.pack(side='left')

        self.loss_label = tk.Label(
            detail_frame, text='',
            font=('Segoe UI', 9),
            fg='#888888', bg='#3c3c3c'
        )
        self.loss_label.pack(side='right')

        # Graph
        if show_graph:
            self.graph = LatencyGraph(self, width=380, height=60)
            self.graph.pack(padx=15, pady=(0, 12))
        else:
            self.graph = None

    def update_status(self, status, target, current_latency=None, stats=None, graph_data=None):
        """Update the card with new data."""
        color = self.COLORS.get(status, self.COLORS['unknown'])
        self.status_indicator.config(fg=color)
        self.target_label.config(text=target)

        if current_latency is not None:
            self.latency_label.config(text=f'{current_latency}ms')
        else:
            self.latency_label.config(text='--')

        if stats:
            # Format stats
            if stats['avg'] is not None:
                stats_text = f"avg: {stats['avg']:.0f}ms  min: {stats['min']:.0f}ms  max: {stats['max']:.0f}ms"
            else:
                stats_text = ''
            self.stats_label.config(text=stats_text)

            # Format loss
            loss_pct = stats['loss_pct']
            if loss_pct > 0:
                self.loss_label.config(
                    text=f"Loss: {loss_pct:.1f}% ({stats['dropped']}/{stats['total']})",
                    fg='#f44336' if loss_pct > 5 else '#ff9800'
                )
            else:
                self.loss_label.config(text='Loss: 0%', fg='#4caf50')

            # Check for spikes
            if stats.get('has_spike'):
                self.status_indicator.config(fg='#ff9800')
        else:
            self.stats_label.config(text='')
            self.loss_label.config(text='')

        if self.graph and graph_data:
            self.graph.update_data(graph_data)


class AdapterCard(tk.Frame):
    """Simplified card for adapter status (no graph needed)."""

    COLORS = {
        'success': '#4caf50',
        'warning': '#ff9800',
        'error': '#f44336',
        'unknown': '#757575'
    }

    def __init__(self, parent, **kwargs):
        super().__init__(parent, bg='#3c3c3c', **kwargs)

        # Header row
        header = tk.Frame(self, bg='#3c3c3c')
        header.pack(fill='x', padx=15, pady=(12, 5))

        self.title_label = tk.Label(
            header, text='ADAPTER',
            font=('Segoe UI', 10, 'bold'),
            fg='#888888', bg='#3c3c3c'
        )
        self.title_label.pack(side='left')

        self.status_indicator = tk.Label(
            header, text='●',
            font=('Segoe UI', 12),
            fg=self.COLORS['unknown'], bg='#3c3c3c'
        )
        self.status_indicator.pack(side='right')

        self.state_label = tk.Label(
            header, text='',
            font=('Segoe UI', 10),
            fg='#aaaaaa', bg='#3c3c3c'
        )
        self.state_label.pack(side='right', padx=(0, 10))

        # Details row
        detail_frame = tk.Frame(self, bg='#3c3c3c')
        detail_frame.pack(fill='x', padx=15, pady=(0, 12))

        self.name_label = tk.Label(
            detail_frame, text='--',
            font=('Segoe UI', 10),
            fg='#ffffff', bg='#3c3c3c'
        )
        self.name_label.pack(side='left')

        self.signal_label = tk.Label(
            detail_frame, text='',
            font=('Segoe UI', 10),
            fg='#aaaaaa', bg='#3c3c3c'
        )
        self.signal_label.pack(side='right')

    def update_status(self, adapter_info):
        """Update adapter status."""
        color = self.COLORS.get(adapter_info['status'], self.COLORS['unknown'])
        self.status_indicator.config(fg=color)
        self.state_label.config(text=adapter_info['state'])
        self.name_label.config(text=adapter_info['name'])

        if adapter_info['ssid']:
            ssid_text = f"SSID: {adapter_info['ssid']}"
            if adapter_info['signal']:
                ssid_text += f"  Signal: {adapter_info['signal']}%"
            self.signal_label.config(text=ssid_text)
        else:
            self.signal_label.config(text='')


class NetworkDiagnosticApp:
    """Main application window."""

    def __init__(self):
        self.root = tk.Tk()
        self.root.title('Network Diagnostic Tool')
        self.root.geometry('420x880')
        self.root.configure(bg='#2b2b2b')
        self.root.resizable(False, False)

        # Bring window to front
        self.root.lift()
        self.root.attributes('-topmost', True)
        self.root.after(100, lambda: self.root.attributes('-topmost', False))
        self.root.focus_force()

        # State
        self.monitoring = False
        self.monitor_thread = None
        self.stop_event = threading.Event()

        # Anomaly tracking
        self.anomaly_tracker = AnomalyTracker()

        # Ping history (shared anomaly tracker)
        self.gateway_ip = None
        self.gateway_history = PingHistory(max_samples=120, anomaly_tracker=self.anomaly_tracker)
        self.internet_history = PingHistory(max_samples=120, anomaly_tracker=self.anomaly_tracker)

        self._setup_ui()

        # Auto-start monitoring
        self.root.after(500, self._start_monitoring)

    def _setup_ui(self):
        """Set up the user interface."""
        # Main container with scrollable area
        main_frame = tk.Frame(self.root, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=15, pady=15)

        # Title
        title_label = tk.Label(
            main_frame, text='Network Monitor',
            font=('Segoe UI', 14, 'bold'),
            fg='#ffffff', bg='#2b2b2b'
        )
        title_label.pack(pady=(0, 15))

        # Adapter card
        self.adapter_card = AdapterCard(main_frame)
        self.adapter_card.pack(fill='x', pady=(0, 8))

        # Router card with graph
        self.router_card = MonitorCard(main_frame, 'Router', show_graph=True)
        self.router_card.pack(fill='x', pady=(0, 8))

        # Internet card with graph
        self.internet_card = MonitorCard(main_frame, 'Internet', show_graph=True)
        self.internet_card.pack(fill='x', pady=(0, 8))

        # Anomaly counter panel
        anomaly_frame = tk.Frame(main_frame, bg='#3c3c3c')
        anomaly_frame.pack(fill='x', pady=(0, 12))

        # Header
        anomaly_header = tk.Frame(anomaly_frame, bg='#3c3c3c')
        anomaly_header.pack(fill='x', padx=15, pady=(12, 8))

        tk.Label(
            anomaly_header, text='HICCUPS',
            font=('Segoe UI', 10, 'bold'),
            fg='#888888', bg='#3c3c3c'
        ).pack(side='left')

        self.uptime_label = tk.Label(
            anomaly_header, text='Uptime: 0m',
            font=('Segoe UI', 9),
            fg='#666666', bg='#3c3c3c'
        )
        self.uptime_label.pack(side='right')

        # Counters row 1 (Spikes and Drops)
        counters_row1 = tk.Frame(anomaly_frame, bg='#3c3c3c')
        counters_row1.pack(fill='x', padx=15, pady=(0, 5))

        # Spikes counter
        spike_frame = tk.Frame(counters_row1, bg='#2b2b2b', padx=15, pady=8)
        spike_frame.pack(side='left', expand=True, fill='x', padx=(0, 3))

        tk.Label(
            spike_frame, text='SPIKES',
            font=('Segoe UI', 8, 'bold'),
            fg='#ff9800', bg='#2b2b2b'
        ).pack()

        self.spike_count_label = tk.Label(
            spike_frame, text='0',
            font=('Segoe UI', 18, 'bold'),
            fg='#ffffff', bg='#2b2b2b'
        )
        self.spike_count_label.pack()

        self.spike_rate_label = tk.Label(
            spike_frame, text='0 /min',
            font=('Segoe UI', 9),
            fg='#888888', bg='#2b2b2b'
        )
        self.spike_rate_label.pack()

        # Drops counter
        drop_frame = tk.Frame(counters_row1, bg='#2b2b2b', padx=15, pady=8)
        drop_frame.pack(side='left', expand=True, fill='x', padx=(3, 0))

        tk.Label(
            drop_frame, text='DROPS',
            font=('Segoe UI', 8, 'bold'),
            fg='#f44336', bg='#2b2b2b'
        ).pack()

        self.drop_count_label = tk.Label(
            drop_frame, text='0',
            font=('Segoe UI', 18, 'bold'),
            fg='#ffffff', bg='#2b2b2b'
        )
        self.drop_count_label.pack()

        self.drop_rate_label = tk.Label(
            drop_frame, text='0 /min',
            font=('Segoe UI', 9),
            fg='#888888', bg='#2b2b2b'
        )
        self.drop_rate_label.pack()

        # Counters row 2 (Jitter and Max Spike)
        counters_row2 = tk.Frame(anomaly_frame, bg='#3c3c3c')
        counters_row2.pack(fill='x', padx=15, pady=(0, 12))

        # Jitter counter
        jitter_frame = tk.Frame(counters_row2, bg='#2b2b2b', padx=15, pady=8)
        jitter_frame.pack(side='left', expand=True, fill='x', padx=(0, 3))

        tk.Label(
            jitter_frame, text='JITTER',
            font=('Segoe UI', 8, 'bold'),
            fg='#9c27b0', bg='#2b2b2b'
        ).pack()

        self.jitter_label = tk.Label(
            jitter_frame, text='0ms',
            font=('Segoe UI', 18, 'bold'),
            fg='#ffffff', bg='#2b2b2b'
        )
        self.jitter_label.pack()

        self.jitter_status_label = tk.Label(
            jitter_frame, text='Good',
            font=('Segoe UI', 9),
            fg='#4caf50', bg='#2b2b2b'
        )
        self.jitter_status_label.pack()

        # Max Spike counter
        max_frame = tk.Frame(counters_row2, bg='#2b2b2b', padx=15, pady=8)
        max_frame.pack(side='left', expand=True, fill='x', padx=(3, 0))

        tk.Label(
            max_frame, text='MAX SPIKE',
            font=('Segoe UI', 8, 'bold'),
            fg='#ff5722', bg='#2b2b2b'
        ).pack()

        self.max_spike_label = tk.Label(
            max_frame, text='0ms',
            font=('Segoe UI', 18, 'bold'),
            fg='#ffffff', bg='#2b2b2b'
        )
        self.max_spike_label.pack()

        self.max_spike_status_label = tk.Label(
            max_frame, text='--',
            font=('Segoe UI', 9),
            fg='#888888', bg='#2b2b2b'
        )
        self.max_spike_status_label.pack()

        # Control buttons
        button_frame = tk.Frame(main_frame, bg='#2b2b2b')
        button_frame.pack(fill='x', pady=(0, 10))

        self.monitor_btn = tk.Button(
            button_frame, text='Stop Monitoring',
            font=('Segoe UI', 10),
            bg='#f44336', fg='white',
            activebackground='#e53935',
            relief='flat', padx=15, pady=6,
            command=self._toggle_monitoring
        )
        self.monitor_btn.pack(side='left', padx=(0, 8))

        self.speed_btn = tk.Button(
            button_frame, text='Speed Test',
            font=('Segoe UI', 10),
            bg='#2196f3', fg='white',
            activebackground='#1e88e5',
            relief='flat', padx=15, pady=6,
            command=self._run_speed_test
        )
        self.speed_btn.pack(side='left', padx=(0, 8))

        self.reset_btn = tk.Button(
            button_frame, text='Reset Stats',
            font=('Segoe UI', 10),
            bg='#555555', fg='white',
            activebackground='#666666',
            relief='flat', padx=15, pady=6,
            command=self._reset_stats
        )
        self.reset_btn.pack(side='left')

        # Status bar
        self.status_label = tk.Label(
            main_frame, text='Starting...',
            font=('Segoe UI', 9),
            fg='#888888', bg='#2b2b2b'
        )
        self.status_label.pack(pady=(5, 0))

        # Speed test result
        self.speed_label = tk.Label(
            main_frame, text='',
            font=('Segoe UI', 10),
            fg='#4caf50', bg='#2b2b2b'
        )
        self.speed_label.pack(pady=(5, 0))

    def _update_status(self, text):
        """Update the status bar text (thread-safe)."""
        self.root.after(0, lambda: self.status_label.config(text=text))

    def _check_adapter(self):
        """Check adapter and update UI."""
        adapter = NetworkDiagnostic.check_adapter()
        self.root.after(0, lambda: self.adapter_card.update_status(adapter))

    def _ping_targets(self):
        """Ping router and internet, record results."""
        # Find gateway if not known
        if not self.gateway_ip:
            self.gateway_ip = NetworkDiagnostic.get_gateway()

        # Ping gateway
        if self.gateway_ip:
            latency = NetworkDiagnostic.ping(self.gateway_ip)
            self.gateway_history.add(latency)
            stats = self.gateway_history.get_stats()

            status = 'success' if latency else 'error'
            if stats and stats['loss_pct'] > 5:
                status = 'warning'
            if stats and stats.get('has_spike'):
                status = 'warning'

            self.root.after(0, lambda: self.router_card.update_status(
                status,
                f'Gateway: {self.gateway_ip}',
                latency,
                stats,
                self.gateway_history.get_data_for_graph()
            ))
        else:
            self.root.after(0, lambda: self.router_card.update_status(
                'error', 'Gateway not found', None, None, None
            ))

        # Ping internet (8.8.8.8)
        internet_target = '8.8.8.8'
        latency = NetworkDiagnostic.ping(internet_target)
        self.internet_history.add(latency)
        stats = self.internet_history.get_stats()

        status = 'success' if latency else 'error'
        if stats and stats['loss_pct'] > 5:
            status = 'warning'
        if stats and stats.get('has_spike'):
            status = 'warning'

        self.root.after(0, lambda: self.internet_card.update_status(
            status,
            f'Target: {internet_target} (Google DNS)',
            latency,
            stats,
            self.internet_history.get_data_for_graph()
        ))

    def _update_anomaly_counters(self):
        """Update the anomaly counter display."""
        stats = self.anomaly_tracker.get_stats()

        # Update spike counter
        self.spike_count_label.config(text=str(stats['total_spikes']))
        spike_rate = stats['spikes_per_min']
        self.spike_rate_label.config(
            text=f"{spike_rate} /min",
            fg='#ff9800' if spike_rate > 0 else '#888888'
        )

        # Update drop counter
        self.drop_count_label.config(text=str(stats['total_drops']))
        drop_rate = stats['drops_per_min']
        self.drop_rate_label.config(
            text=f"{drop_rate} /min",
            fg='#f44336' if drop_rate > 0 else '#888888'
        )

        # Update jitter
        jitter = stats['jitter']
        self.jitter_label.config(text=f"{jitter:.0f}ms")
        if jitter < 30:
            self.jitter_status_label.config(text='Good', fg='#4caf50')
        elif jitter < 50:
            self.jitter_status_label.config(text='Fair', fg='#ff9800')
        else:
            self.jitter_status_label.config(text='Poor', fg='#f44336')

        # Update max spike
        max_spike = stats['max_spike']
        if max_spike > 0:
            self.max_spike_label.config(text=f"{max_spike}ms")
            if max_spike < 100:
                self.max_spike_status_label.config(text='Normal', fg='#4caf50')
            elif max_spike < 200:
                self.max_spike_status_label.config(text='High', fg='#ff9800')
            else:
                self.max_spike_status_label.config(text='Severe', fg='#f44336')
        else:
            self.max_spike_label.config(text='--')
            self.max_spike_status_label.config(text='No spikes', fg='#888888')

        # Update uptime
        mins = int(stats['uptime_mins'])
        if mins < 60:
            uptime_text = f"Uptime: {mins}m"
        else:
            hours = mins // 60
            mins = mins % 60
            uptime_text = f"Uptime: {hours}h {mins}m"
        self.uptime_label.config(text=uptime_text)

    def _monitor_loop(self):
        """Main monitoring loop."""
        ping_count = 0
        while not self.stop_event.is_set():
            # Check adapter every 10 pings
            if ping_count % 10 == 0:
                self._check_adapter()

            # Ping targets
            self._ping_targets()
            ping_count += 1

            # Update anomaly counters
            self.root.after(0, self._update_anomaly_counters)

            self._update_status(f'Monitoring... ({ping_count} pings)')

            # Wait 1 second between pings
            for _ in range(10):
                if self.stop_event.is_set():
                    break
                time.sleep(0.1)

    def _start_monitoring(self):
        """Start continuous monitoring."""
        if self.monitoring:
            return

        self.monitoring = True
        self.stop_event.clear()
        self.monitor_btn.config(text='Stop Monitoring', bg='#f44336', activebackground='#e53935')

        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()

    def _stop_monitoring(self):
        """Stop continuous monitoring."""
        self.monitoring = False
        self.stop_event.set()
        self.monitor_btn.config(text='Start Monitoring', bg='#4caf50', activebackground='#45a049')
        self._update_status('Monitoring stopped.')

    def _toggle_monitoring(self):
        """Toggle monitoring on/off."""
        if self.monitoring:
            self._stop_monitoring()
        else:
            self._start_monitoring()

    def _reset_stats(self):
        """Reset all statistics."""
        self.anomaly_tracker.reset()
        self.gateway_history = PingHistory(max_samples=120, anomaly_tracker=self.anomaly_tracker)
        self.internet_history = PingHistory(max_samples=120, anomaly_tracker=self.anomaly_tracker)
        self.gateway_ip = None
        self._update_anomaly_counters()
        self._update_status('Statistics reset.')

    def _run_speed_test(self):
        """Run speed test in background."""
        self.speed_btn.config(state='disabled')
        self.speed_label.config(text='Running speed test...', fg='#888888')

        def run():
            result = NetworkDiagnostic.speed_test()
            if result['status'] == 'success':
                text = f"Download: {result['speed']} Mbps"
                color = '#4caf50'
            else:
                text = "Speed test failed"
                color = '#f44336'

            self.root.after(0, lambda: self.speed_label.config(text=text, fg=color))
            self.root.after(0, lambda: self.speed_btn.config(state='normal'))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()

    def run(self):
        """Run the application."""
        self.root.mainloop()


if __name__ == '__main__':
    print('Starting Network Monitor...')
    app = NetworkDiagnosticApp()
    print('Window opened. Close the window to exit.')
    app.run()
