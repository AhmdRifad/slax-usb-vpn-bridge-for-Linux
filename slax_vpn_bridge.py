#!/usr/bin/env python3
"""
Slax USB VPN Bridge v2.0
Shares an Android phone's SNI-tunneled VPN connection to Slax (Debian-based)
over USB Tethering (usb0/rndis0/enx*) or ADB port forwarding using tun2socks.

Features:
- Modern Tkinter GUI with live RX/TX speed & session data meter
- Optional iptables Kill Switch (prevents raw cellular/ISP leaks)
- Auto-Reconnect Watchdog & Keep-Alive Ping
- Persistent JSON config (~/.config/slax-vpn-bridge.json)
- Headless CLI mode (--cli) for udev hotplug or terminal use
"""

import argparse
import atexit
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import messagebox, scrolledtext, ttk
    HAS_TK = True
except ImportError:
    HAS_TK = False


TUN_DEV = "tun0"
TUN_ADDR = "198.18.0.1/15"
RESOLV_PATH = Path("/etc/resolv.conf")
RESOLV_BACKUP = Path("/tmp/slax_vpn_bridge_resolv.conf.bak")
CONFIG_PATH = Path.home() / ".config" / "slax-vpn-bridge.json"

DEFAULT_CONFIG = {
    "mode": "usb",
    "host": "192.168.42.129",
    "port": "1080",
    "proto": "socks5",
    "dns": "1.1.1.1",
    "kill_switch": False,
    "watchdog": True,
    "keepalive": True,
}


def load_config():
    try:
        if CONFIG_PATH.is_file():
            data = json.loads(CONFIG_PATH.read_text())
            merged = dict(DEFAULT_CONFIG)
            merged.update(data)
            return merged
    except Exception:
        pass
    return dict(DEFAULT_CONFIG)


def save_config(cfg):
    try:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
    except Exception:
        pass


def run_cmd(cmd, check=False, capture=True):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        check=check,
    )


def find_tun2socks():
    for candidate in (
        shutil.which("tun2socks"),
        "/usr/local/bin/tun2socks",
        "/usr/bin/tun2socks",
        str(Path.home() / ".local/bin/tun2socks"),
    ):
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def detect_usb_interfaces():
    results = []
    res = run_cmd(["ip", "-o", "link", "show"])
    if res.returncode != 0:
        return results

    ifaces = []
    for line in res.stdout.splitlines():
        m = re.match(r"^\d+:\s+([^:@]+)[@:]", line)
        if not m:
            continue
        name = m.group(1).strip()
        if name.startswith(("usb", "rndis", "enx")) or re.match(r"^enp\d+s\d+u\d+", name):
            ifaces.append(name)

    for iface in ifaces:
        addr_res = run_cmd(["ip", "-4", "-o", "addr", "show", "dev", iface])
        ip_match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", addr_res.stdout)
        local_ip = ip_match.group(1) if ip_match else None

        route_res = run_cmd(["ip", "route", "show", "dev", iface])
        gw = None
        for rline in route_res.stdout.splitlines():
            gm = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", rline)
            if gm:
                gw = gm.group(1)
                break
        if not gw and local_ip:
            prefix = ".".join(local_ip.split("/")[0].split(".")[:3])
            gw = f"{prefix}.129"

        results.append({"iface": iface, "ip": local_ip, "gateway": gw})
    return results


def test_tcp_port(host, port, timeout=2.5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def read_tun_stats():
    """Return (rx_bytes, tx_bytes) for tun0, or (0, 0) if unavailable."""
    base = Path(f"/sys/class/net/{TUN_DEV}/statistics")
    try:
        rx = int((base / "rx_bytes").read_text().strip())
        tx = int((base / "tx_bytes").read_text().strip())
        return rx, tx
    except Exception:
        return 0, 0


def fmt_bytes(num):
    for unit in ("B", "KB", "MB", "GB"):
        if abs(num) < 1024.0:
            return f"{num:.1f} {unit}" if unit != "B" else f"{int(num)} B"
        num /= 1024.0
    return f"{num:.2f} TB"


class VPNBridgeEngine:
    """Manages tun2socks lifecycle, routing, iptables kill switch, and DNS."""

    KILL_CHAIN = "SLAX_VPN_KILLSWITCH"

    def __init__(self, log_cb=None):
        self.log = log_cb or (lambda msg: print(msg, flush=True))
        self.proc = None
        self.connected = False
        self.mode = "usb"
        self.gateway_ip = None
        self.usb_iface = None
        self.adb_port = None
        self.proxy_port = None
        self.dns_server = "1.1.1.1"
        self.kill_switch_active = False

    def connect(self, mode, proxy_host, proxy_port, proxy_proto="socks5",
                usb_iface=None, dns_server="1.1.1.1", kill_switch=False):
        if self.connected:
            self.log("Already connected.")
            return False

        if os.geteuid() != 0:
            raise PermissionError("Root privileges required. Run with sudo or pkexec.")

        tun2socks_bin = find_tun2socks()
        if not tun2socks_bin:
            raise FileNotFoundError(
                "tun2socks binary not found. Run install.sh to install it to /usr/local/bin/tun2socks."
            )

        self.mode = mode
        self.usb_iface = usb_iface
        self.proxy_port = int(proxy_port)
        self.dns_server = dns_server

        if mode == "adb":
            if not shutil.which("adb"):
                raise FileNotFoundError("adb is not installed. Install with: apt install adb")
            self.log(f"Setting up ADB port forward tcp:{proxy_port} -> tcp:{proxy_port}...")
            adb_res = run_cmd(["adb", "forward", f"tcp:{proxy_port}", f"tcp:{proxy_port}"])
            if adb_res.returncode != 0:
                raise RuntimeError(f"ADB forward failed: {adb_res.stderr.strip()}")
            self.adb_port = int(proxy_port)
            target_host = "127.0.0.1"
        else:
            target_host = proxy_host
            self.gateway_ip = proxy_host

        self.log(f"Checking phone proxy at {target_host}:{proxy_port}...")
        if not test_tcp_port(target_host, proxy_port):
            if mode == "adb":
                run_cmd(["adb", "forward", "--remove", f"tcp:{proxy_port}"])
            raise ConnectionError(
                f"Cannot reach {target_host}:{proxy_port}. "
                "Verify your phone's VPN and Every Proxy / LAN Proxy are enabled."
            )

        self.log("Loading tun kernel module...")
        run_cmd(["modprobe", "tun"])
        run_cmd(["ip", "link", "delete", TUN_DEV])

        self.log(f"Creating {TUN_DEV} ({TUN_ADDR})...")
        run_cmd(["ip", "tuntap", "add", "mode", "tun", "dev", TUN_DEV], check=True)
        run_cmd(["ip", "addr", "add", TUN_ADDR, "dev", TUN_DEV], check=True)
        run_cmd(["ip", "link", "set", "dev", TUN_DEV, "up"], check=True)

        proxy_url = f"{proxy_proto}://{target_host}:{proxy_port}"
        cmd = [tun2socks_bin, "--device", TUN_DEV, "--proxy", proxy_url]
        if mode == "usb" and usb_iface:
            cmd.extend(["--interface", usb_iface])

        self.log(f"Starting tun2socks -> {proxy_url}")
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        time.sleep(0.8)
        if self.proc.poll() is not None:
            out = self.proc.stdout.read() if self.proc.stdout else ""
            self._cleanup_tun()
            raise RuntimeError(f"tun2socks exited early:\n{out}")

        threading.Thread(target=self._stream_logs, daemon=True).start()

        if mode == "usb" and self.gateway_ip and usb_iface:
            self.log(f"Adding host route for {self.gateway_ip} via {usb_iface}...")
            run_cmd(["ip", "route", "replace", f"{self.gateway_ip}/32", "dev", usb_iface])

        self.log("Routing all IPv4 traffic through tun0...")
        run_cmd(["ip", "route", "replace", "0.0.0.0/1", "dev", TUN_DEV])
        run_cmd(["ip", "route", "replace", "128.0.0.0/1", "dev", TUN_DEV])

        self._set_dns(dns_server)

        if kill_switch and mode == "usb" and usb_iface and self.gateway_ip:
            self._enable_kill_switch(usb_iface, self.gateway_ip, proxy_port)

        self.connected = True
        self.log("Connected! Traffic is routed through your phone's SNI VPN.")
        return True

    def is_tunnel_alive(self):
        return self.connected and self.proc is not None and self.proc.poll() is None

    def _stream_logs(self):
        if not self.proc or not self.proc.stdout:
            return
        for line in self.proc.stdout:
            line = line.strip()
            if line:
                self.log(f"[tun2socks] {line}")

    def _enable_kill_switch(self, usb_iface, gateway_ip, proxy_port):
        if not shutil.which("iptables"):
            self.log("Warning: iptables not found; Kill Switch skipped.")
            return
        self._disable_kill_switch()
        run_cmd(["iptables", "-N", self.KILL_CHAIN])
        # Allow traffic only to the phone's proxy IP:port over the USB interface
        run_cmd([
            "iptables", "-A", self.KILL_CHAIN,
            "-o", usb_iface, "-d", gateway_ip, "-p", "tcp", "--dport", str(proxy_port),
            "-j", "ACCEPT",
        ])
        # Drop any other direct outbound traffic on the USB interface
        run_cmd(["iptables", "-A", self.KILL_CHAIN, "-o", usb_iface, "-j", "DROP"])
        run_cmd(["iptables", "-I", "OUTPUT", "1", "-j", self.KILL_CHAIN])
        self.kill_switch_active = True
        self.log(f"Kill Switch enabled: blocked non-VPN traffic on {usb_iface}.")

    def _disable_kill_switch(self):
        if not shutil.which("iptables"):
            return
        run_cmd(["iptables", "-D", "OUTPUT", "-j", self.KILL_CHAIN])
        run_cmd(["iptables", "-F", self.KILL_CHAIN])
        run_cmd(["iptables", "-X", self.KILL_CHAIN])
        if self.kill_switch_active:
            self.log("Kill Switch disabled.")
        self.kill_switch_active = False

    def _set_dns(self, dns_server):
        try:
            if RESOLV_PATH.exists() or RESOLV_PATH.is_symlink():
                content = RESOLV_PATH.read_text(errors="ignore")
                RESOLV_BACKUP.write_text(content)
                if RESOLV_PATH.is_symlink():
                    RESOLV_PATH.unlink()
            RESOLV_PATH.write_text(
                f"# Managed by Slax USB VPN Bridge\nnameserver {dns_server}\nnameserver 8.8.8.8\n"
            )
            self.log(f"DNS set to {dns_server} (backup saved).")
        except Exception as exc:
            self.log(f"Warning: could not update {RESOLV_PATH}: {exc}")

    def _restore_dns(self):
        try:
            if RESOLV_BACKUP.exists():
                RESOLV_PATH.write_text(RESOLV_BACKUP.read_text())
                RESOLV_BACKUP.unlink()
                self.log("Restored original DNS configuration.")
        except Exception as exc:
            self.log(f"Warning: could not restore {RESOLV_PATH}: {exc}")

    def _cleanup_tun(self):
        run_cmd(["ip", "route", "del", "0.0.0.0/1", "dev", TUN_DEV])
        run_cmd(["ip", "route", "del", "128.0.0.0/1", "dev", TUN_DEV])
        if self.gateway_ip and self.usb_iface:
            run_cmd(["ip", "route", "del", f"{self.gateway_ip}/32", "dev", self.usb_iface])
        run_cmd(["ip", "link", "set", "dev", TUN_DEV, "down"])
        run_cmd(["ip", "link", "delete", TUN_DEV])

    def disconnect(self, keep_kill_switch=False):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

        self._cleanup_tun()
        self._restore_dns()
        if not keep_kill_switch:
            self._disable_kill_switch()

        if self.mode == "adb" and self.adb_port:
            run_cmd(["adb", "forward", "--remove", f"tcp:{self.adb_port}"])
            self.adb_port = None

        self.connected = False
        self.log("Disconnected.")


class VPNBridgeGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Slax USB VPN Bridge")
        self.root.geometry("680x640")
        self.root.minsize(620, 560)
        self.root.configure(bg="#f1f5f9")

        self.cfg = load_config()
        self.engine = VPNBridgeEngine(log_cb=self.append_log)
        self.ifaces_data = []
        self.closing = False
        self.user_disconnected = True

        self.connect_time = None
        self.last_rx = 0
        self.last_tx = 0
        self.last_tick = time.time()
        self.last_keepalive = 0.0

        self._setup_styles()
        self._build_ui()
        self.refresh_interfaces()

        atexit.register(self._atexit_cleanup)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(1000, self._tick_loop)

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Card.TLabelframe", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("Card.TLabelframe.Label", background="#ffffff", foreground="#0f172a", font=("Sans", 10, "bold"))
        style.configure("Card.TFrame", background="#ffffff")
        style.configure("Card.TLabel", background="#ffffff", foreground="#334155", font=("Sans", 9))
        style.configure("Card.TCheckbutton", background="#ffffff", foreground="#1e293b", font=("Sans", 9))
        style.configure("Card.TRadiobutton", background="#ffffff", foreground="#1e293b", font=("Sans", 9))
        style.configure("Primary.TButton", font=("Sans", 10, "bold"), padding=(14, 7))
        style.configure("Secondary.TButton", font=("Sans", 9), padding=(10, 6))

    def _build_ui(self):
        # Header Banner
        header = tk.Frame(self.root, bg="#0f172a", padx=16, pady=12)
        header.pack(fill="x")

        title_col = tk.Frame(header, bg="#0f172a")
        title_col.pack(side="left")
        tk.Label(
            title_col, text="Slax USB VPN Bridge", bg="#0f172a", fg="#f8fafc",
            font=("Sans", 13, "bold")
        ).pack(anchor="w")
        tk.Label(
            title_col, text="Share Android SNI-tunneled VPN via USB Tethering or ADB",
            bg="#0f172a", fg="#94a3b8", font=("Sans", 9)
        ).pack(anchor="w")

        self.status_badge = tk.Label(
            header, text="DISCONNECTED", bg="#334155", fg="#f8fafc",
            font=("Sans", 9, "bold"), padx=10, pady=4
        )
        self.status_badge.pack(side="right")

        # Telemetry Strip
        stats_frame = tk.Frame(self.root, bg="#f1f5f9", padx=12, pady=8)
        stats_frame.pack(fill="x")
        for i in range(4):
            stats_frame.columnconfigure(i, weight=1)

        self.stat_down = self._make_stat_card(stats_frame, 0, "DOWNLOAD", "0.0 KB/s")
        self.stat_up = self._make_stat_card(stats_frame, 1, "UPLOAD", "0.0 KB/s")
        self.stat_total = self._make_stat_card(stats_frame, 2, "SESSION DATA", "0 B")
        self.stat_uptime = self._make_stat_card(stats_frame, 3, "UPTIME", "00:00:00")

        # Connection Settings Card
        cfg = ttk.LabelFrame(self.root, text="Connection Settings", style="Card.TLabelframe", padding=12)
        cfg.pack(fill="x", padx=12, pady=4)

        ttk.Label(cfg, text="Transport Mode:", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        self.mode_var = tk.StringVar(value=self.cfg["mode"])
        mode_frame = ttk.Frame(cfg, style="Card.TFrame")
        mode_frame.grid(row=0, column=1, columnspan=3, sticky="w")
        ttk.Radiobutton(
            mode_frame, text="USB Tethering (usb0 / rndis0)", variable=self.mode_var,
            value="usb", style="Card.TRadiobutton", command=self._toggle_mode
        ).pack(side="left", padx=(0, 14))
        ttk.Radiobutton(
            mode_frame, text="ADB Forward (USB Debug)", variable=self.mode_var,
            value="adb", style="Card.TRadiobutton", command=self._toggle_mode
        ).pack(side="left")

        ttk.Label(cfg, text="USB Interface:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        self.iface_var = tk.StringVar()
        self.iface_combo = ttk.Combobox(cfg, textvariable=self.iface_var, width=22, state="readonly")
        self.iface_combo.grid(row=1, column=1, sticky="w", pady=4)
        self.iface_combo.bind("<<ComboboxSelected>>", self._on_iface_selected)
        ttk.Button(cfg, text="Refresh", style="Secondary.TButton", command=self.refresh_interfaces).grid(
            row=1, column=2, padx=8, sticky="w"
        )

        ttk.Label(cfg, text="Phone Proxy IP:", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        self.host_var = tk.StringVar(value=self.cfg["host"])
        self.host_entry = ttk.Entry(cfg, textvariable=self.host_var, width=24)
        self.host_entry.grid(row=2, column=1, sticky="w", pady=4)

        ttk.Label(cfg, text="Port & Protocol:", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=4)
        port_frame = ttk.Frame(cfg, style="Card.TFrame")
        port_frame.grid(row=3, column=1, columnspan=2, sticky="w", pady=4)
        self.port_var = tk.StringVar(value=str(self.cfg["port"]))
        ttk.Entry(port_frame, textvariable=self.port_var, width=10).pack(side="left", padx=(0, 8))
        self.proto_var = tk.StringVar(value=self.cfg["proto"])
        ttk.Combobox(
            port_frame, textvariable=self.proto_var, values=["socks5", "http"],
            width=8, state="readonly"
        ).pack(side="left")

        ttk.Label(cfg, text="Tunnel DNS:", style="Card.TLabel").grid(row=4, column=0, sticky="w", pady=4)
        self.dns_var = tk.StringVar(value=self.cfg["dns"])
        ttk.Entry(cfg, textvariable=self.dns_var, width=24).grid(row=4, column=1, sticky="w", pady=4)

        # Smart Options Card
        opts = ttk.LabelFrame(self.root, text="Protection & Automation", style="Card.TLabelframe", padding=10)
        opts.pack(fill="x", padx=12, pady=4)
        self.kill_var = tk.BooleanVar(value=bool(self.cfg["kill_switch"]))
        self.watchdog_var = tk.BooleanVar(value=bool(self.cfg["watchdog"]))
        self.keepalive_var = tk.BooleanVar(value=bool(self.cfg["keepalive"]))

        ttk.Checkbutton(
            opts, text="Kill Switch (block raw USB data leaks)", variable=self.kill_var, style="Card.TCheckbutton"
        ).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(
            opts, text="Auto-Reconnect Watchdog", variable=self.watchdog_var, style="Card.TCheckbutton"
        ).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(
            opts, text="Keep-Alive Ping", variable=self.keepalive_var, style="Card.TCheckbutton"
        ).pack(side="left")

        # Controls Row
        ctrl = tk.Frame(self.root, bg="#f1f5f9", padx=12, pady=6)
        ctrl.pack(fill="x")
        self.btn_connect = ttk.Button(
            ctrl, text="Connect VPN Bridge", style="Primary.TButton", command=self.toggle_connect
        )
        self.btn_connect.pack(side="left", padx=(0, 8))
        ttk.Button(ctrl, text="Check External IP", style="Secondary.TButton", command=self.check_ip).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(ctrl, text="Clear Logs", style="Secondary.TButton", command=self.clear_logs).pack(side="right")

        # Dark Log Console
        log_frame = ttk.LabelFrame(self.root, text="Tunnel Logs", style="Card.TLabelframe", padding=6)
        log_frame.pack(fill="both", expand=True, padx=12, pady=(4, 12))
        self.log_box = scrolledtext.ScrolledText(
            log_frame, height=11, state="disabled",
            bg="#0f172a", fg="#e2e8f0", insertbackground="#e2e8f0",
            font=("monospace", 9), relief="flat"
        )
        self.log_box.pack(fill="both", expand=True)

        self._toggle_mode()

    def _make_stat_card(self, parent, col, label, initial):
        card = tk.Frame(parent, bg="#ffffff", highlightbackground="#cbd5e1", highlightthickness=1, padx=10, pady=6)
        card.grid(row=0, column=col, sticky="ew", padx=4)
        tk.Label(card, text=label, bg="#ffffff", fg="#64748b", font=("Sans", 7, "bold")).pack(anchor="w")
        val = tk.Label(card, text=initial, bg="#ffffff", fg="#0f172a", font=("Sans", 11, "bold"))
        val.pack(anchor="w")
        return val

    def _toggle_mode(self):
        if self.mode_var.get() == "adb":
            self.host_entry.configure(state="disabled")
            self.iface_combo.configure(state="disabled")
        else:
            self.host_entry.configure(state="normal")
            self.iface_combo.configure(state="readonly")

    def refresh_interfaces(self):
        self.ifaces_data = detect_usb_interfaces()
        names = [d["iface"] for d in self.ifaces_data]
        self.iface_combo["values"] = names
        if names:
            self.iface_combo.current(0)
            self._on_iface_selected()
            self.append_log(f"Detected USB interface(s): {', '.join(names)}")
        else:
            self.iface_var.set("")
            self.append_log("No USB tethering interface detected. Plug in phone & enable USB Tethering.")

    def _on_iface_selected(self, _event=None):
        sel = self.iface_var.get()
        for d in self.ifaces_data:
            if d["iface"] == sel and d["gateway"]:
                self.host_var.set(d["gateway"])
                break

    def append_log(self, text):
        if self.closing:
            return

        def _write():
            if self.closing:
                return
            self.log_box.configure(state="normal")
            self.log_box.insert("end", f"[{time.strftime('%H:%M:%S')}] {text}\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

        try:
            self.root.after(0, _write)
        except Exception:
            pass

    def clear_logs(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _save_current_settings(self):
        save_config({
            "mode": self.mode_var.get(),
            "host": self.host_var.get().strip(),
            "port": self.port_var.get().strip(),
            "proto": self.proto_var.get().strip(),
            "dns": self.dns_var.get().strip(),
            "kill_switch": self.kill_var.get(),
            "watchdog": self.watchdog_var.get(),
            "keepalive": self.keepalive_var.get(),
        })

    def toggle_connect(self):
        if not self.engine.connected and self.user_disconnected:
            self._save_current_settings()
            self.user_disconnected = False
            self._start_connect_thread()
        else:
            self.user_disconnected = True
            self.engine.disconnect(keep_kill_switch=False)
            self._set_connected_ui(False)

    def _start_connect_thread(self, is_reconnect=False):
        mode = self.mode_var.get()
        host = self.host_var.get().strip()
        port = self.port_var.get().strip()
        proto = self.proto_var.get().strip()
        iface = self.iface_var.get().strip() or None
        dns = self.dns_var.get().strip() or "1.1.1.1"
        kill_switch = self.kill_var.get()

        if mode == "usb" and not iface:
            self.refresh_interfaces()
            iface = self.iface_var.get().strip() or None
            host = self.host_var.get().strip()
            if not iface:
                if not is_reconnect:
                    self.user_disconnected = True
                    messagebox.showwarning("No USB Interface", "Enable USB Tethering on your phone and click Refresh.")
                return

        self.btn_connect.configure(state="disabled")

        def _worker():
            try:
                self.engine.connect(mode, host, port, proto, iface, dns, kill_switch)
                self.connect_time = time.time()
                self.last_rx, self.last_tx = read_tun_stats()
                self.last_tick = time.time()
                self.root.after(0, self._set_connected_ui, True)
            except Exception as exc:
                err_msg = str(exc)
                self.append_log(f"ERROR: {err_msg}")
                if not is_reconnect:
                    self.user_disconnected = True
                    self.root.after(0, lambda m=err_msg: messagebox.showerror("Connection Failed", m))
                self.root.after(0, self._set_connected_ui, False)

        threading.Thread(target=_worker, daemon=True).start()

    def _set_connected_ui(self, is_connected):
        if self.closing:
            return
        self.btn_connect.configure(state="normal")
        if is_connected:
            self.btn_connect.configure(text="Disconnect")
            self.status_badge.configure(text="CONNECTED (tun0)", bg="#15803d")
        else:
            self.connect_time = None
            self.stat_down.configure(text="0.0 KB/s")
            self.stat_up.configure(text="0.0 KB/s")
            self.stat_uptime.configure(text="00:00:00")
            if not self.user_disconnected and self.watchdog_var.get():
                self.btn_connect.configure(text="Cancel Reconnect")
                self.status_badge.configure(text="RECONNECTING...", bg="#b45309")
            else:
                self.btn_connect.configure(text="Connect VPN Bridge")
                self.status_badge.configure(text="DISCONNECTED", bg="#334155")

    def _tick_loop(self):
        if self.closing:
            return

        now = time.time()
        if self.engine.connected:
            if not self.engine.is_tunnel_alive():
                self.append_log("Tunnel dropped unexpectedly!")
                self.engine.disconnect(keep_kill_switch=self.kill_var.get())
                self._set_connected_ui(False)
            else:
                rx, tx = read_tun_stats()
                dt = max(now - self.last_tick, 0.1)
                down_spd = max(0, rx - self.last_rx) / dt
                up_spd = max(0, tx - self.last_tx) / dt
                self.last_rx, self.last_tx, self.last_tick = rx, tx, now

                self.stat_down.configure(text=f"{fmt_bytes(down_spd)}/s")
                self.stat_up.configure(text=f"{fmt_bytes(up_spd)}/s")
                self.stat_total.configure(text=fmt_bytes(rx + tx))

                if self.connect_time:
                    elapsed = int(now - self.connect_time)
                    h, rem = divmod(elapsed, 3600)
                    m, s = divmod(rem, 60)
                    self.stat_uptime.configure(text=f"{h:02d}:{m:02d}:{s:02d}")

                if self.keepalive_var.get() and (now - self.last_keepalive) >= 25:
                    self.last_keepalive = now
                    target = "127.0.0.1" if self.engine.mode == "adb" else self.engine.gateway_ip
                    if target and self.engine.proxy_port:
                        threading.Thread(
                            target=test_tcp_port, args=(target, self.engine.proxy_port, 2.0), daemon=True
                        ).start()
        elif not self.user_disconnected and self.watchdog_var.get():
            if int(now) % 4 == 0:
                self._start_connect_thread(is_reconnect=True)

        self.root.after(1000, self._tick_loop)

    def check_ip(self):
        def _fetch():
            try:
                with urllib.request.urlopen("https://api.ipify.org", timeout=6) as resp:
                    ip = resp.read().decode().strip()
                self.append_log(f"External IP: {ip}")
            except Exception as exc:
                self.append_log(f"IP check failed: {exc}")
        threading.Thread(target=_fetch, daemon=True).start()

    def _atexit_cleanup(self):
        if self.engine.connected or self.engine.kill_switch_active:
            self.engine.disconnect(keep_kill_switch=False)

    def on_close(self):
        self.closing = True
        self.user_disconnected = True
        self._save_current_settings()
        if self.engine.connected or self.engine.kill_switch_active:
            self.engine.disconnect(keep_kill_switch=False)
        self.root.destroy()


def run_cli(args):
    cfg = load_config()
    mode = args.mode or cfg["mode"]
    port = args.port or int(cfg["port"])
    proto = args.proto or cfg["proto"]
    dns = args.dns or cfg["dns"]
    kill_switch = args.kill_switch or cfg["kill_switch"]
    watchdog = args.watchdog

    engine = VPNBridgeEngine()

    def _sig_handler(_sig, _frame):
        engine.disconnect(keep_kill_switch=False)
        sys.exit(0)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    while True:
        iface = args.iface
        host = args.host
        if mode == "usb" and (not iface or not host):
            detected = detect_usb_interfaces()
            if not detected:
                if not watchdog:
                    print("Error: No USB tethering interface detected.", file=sys.stderr)
                    sys.exit(1)
                time.sleep(3)
                continue
            iface = iface or detected[0]["iface"]
            host = host or detected[0]["gateway"]

        try:
            engine.connect(mode, host, port, proto, iface, dns, kill_switch)
            while engine.is_tunnel_alive():
                time.sleep(2)
            if not watchdog:
                break
            engine.disconnect(keep_kill_switch=kill_switch)
            print("Tunnel dropped; retrying in 3s...")
            time.sleep(3)
        except Exception as exc:
            if not watchdog:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(1)
            print(f"Waiting for connection ({exc})...")
            time.sleep(3)


def main():
    parser = argparse.ArgumentParser(description="Slax USB VPN Bridge (SNI Share)")
    parser.add_argument("--cli", action="store_true", help="Run in headless CLI mode")
    parser.add_argument("--mode", choices=["usb", "adb"], help="Transport mode")
    parser.add_argument("--iface", help="USB interface name (e.g. usb0)")
    parser.add_argument("--host", help="Phone proxy IP (e.g. 192.168.42.129)")
    parser.add_argument("--port", type=int, help="Phone proxy port (e.g. 1080 or 10808)")
    parser.add_argument("--proto", choices=["socks5", "http"], help="Proxy protocol")
    parser.add_argument("--dns", help="DNS server inside tunnel")
    parser.add_argument("--kill-switch", action="store_true", help="Block non-VPN traffic on USB interface")
    parser.add_argument("--watchdog", action="store_true", help="Auto-reconnect if tunnel drops")
    args = parser.parse_args()

    if args.cli or not HAS_TK or not os.environ.get("DISPLAY"):
        if not args.cli and not HAS_TK:
            print("Tkinter not found; falling back to CLI mode. (Install python3-tk for GUI.)")
        run_cli(args)
    else:
        root = tk.Tk()
        VPNBridgeGUI(root)
        root.mainloop()


if __name__ == "__main__":
    main()
