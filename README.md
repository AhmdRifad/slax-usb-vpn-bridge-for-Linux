# Slax USB VPN Bridge v2.0

Share your Android phone's SNI-tunneled VPN connection (TLS Tunnel, v2rayNG, HTTP Injector, etc.) to **Slax (Debian-based)** over USB tethering—without rooting your phone.

## 1. Configure Your Android Phone

Because Android's built-in USB tethering bypasses the phone's `tun0` VPN interface, your phone must expose a local proxy inside the VPN:

- **TLS Tunnel:** Leave `Use Proxy` unchecked inside TLS Tunnel and connect normally with your SNI host. Then install **Every Proxy** from Google Play, turn on **SOCKS5** (default port `1080`, host `0.0.0.0`).
- **v2rayNG / NekoBox:** Enable **Allow Connections from LAN** in Settings (default SOCKS5 port `10808`).
- **HTTP Injector:** Enable **Tools → Tethering Tools → Hotshare** (note its HTTP/SOCKS port).

### Keep Android from Dropping the Connection
When your phone screen locks, Android's battery saver can kill Every Proxy or TLS Tunnel:
1. Open Android **Settings → Apps → TLS Tunnel → Battery** → set to **Unrestricted**.
2. Repeat for **Every Proxy** (**Settings → Apps → Every Proxy → Battery → Unrestricted**).
3. Lock both apps in your Android Recent Apps switcher (tap the app icon in Recents → **Lock** / **Keep open**) so Android doesn't close them in the background.

## 2. Install on Slax

Extract the archive and run:

```bash
sudo bash install.sh
```

Launch the upgraded GUI:

```bash
sudo slax-vpn-bridge
```

## 3. New Features in v2.0

- **Live Speed & Session Meter:** Real-time download/upload speeds, total session data, and tunnel uptime.
- **Kill Switch:** Blocks direct outbound traffic on `usb0` except to your phone's proxy IP, preventing accidental un-tunneled mobile data leaks if the proxy stops.
- **Auto-Reconnect Watchdog:** Automatically reconnects `tun2socks` if the USB cable is bumped or tethering briefly drops.
- **Keep-Alive Ping:** Sends a lightweight check every 25 seconds to keep the SNI TLS tunnel active.
- **Saved Settings:** Remembers your port, protocol, DNS, and toggles in `~/.config/slax-vpn-bridge.json`.
- **Optional USB Hotplug Auto-Start:** To start the headless VPN bridge automatically whenever you plug in your phone and turn on USB Tethering, run:
  ```bash
  sudo touch /etc/slax-vpn-autoconnect
  ```
  *(Remove that file with `sudo rm /etc/slax-vpn-autoconnect` to disable auto-start.)*
