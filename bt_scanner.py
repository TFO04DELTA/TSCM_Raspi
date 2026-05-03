"""
Bluetooth Scanner — Sniffle BLE Sniffer Interface
Detects tracking tags, hidden BLE microphones, and anomalous BT devices.

Requires: Sniffle (https://github.com/nccgroup/Sniffle)
  git clone https://github.com/nccgroup/Sniffle
  pip install pyserial

Falls back to hcitool + bluetoothctl on the Pi's built-in BT.
"""

import subprocess
import shutil
import json
import re
import random
import time
from typing import Optional

# ── Known suspicious BT device signatures ────────────────────────────────────
# Format: (partial_name_lower, company_id_hex, risk_note)
SUSPICIOUS_BT_SIGNATURES = [
    ("spy",       None,   "Explicit spy-device name"),
    ("cam",       None,   "Possible hidden camera"),
    ("mic",       None,   "Possible microphone"),
    ("bug",       None,   "Surveillance keyword"),
    ("record",    None,   "Recording device keyword"),
    ("listen",    None,   "Listening device keyword"),
    ("tracker",   None,   "Tracking device"),
]

# Apple AirTag & clone OUI prefixes
TRACKER_MACS = [
    "7C:D1:C3",  # AirTag
    "68:AE:20",  # AirTag (alt)
    "F8:4D:89",  # Samsung SmartTag
    "00:E0:4C",  # Some BT trackers
]

# RSSI threshold — devices closer than this may be embedded nearby
CLOSE_RANGE_RSSI = -65   # dBm, ~< 2-3 meters
VERY_CLOSE_RSSI  = -45   # dBm, ~< 0.5 meter — probable implant proximity


class BluetoothScanner:
    def __init__(self):
        self._sniffle_port: Optional[str] = None
        self._use_hci = False
        self.available = self._detect_hardware()
        self._known_devices: dict[str, dict] = {}   # MAC -> device info
        self._anomaly_history: list[dict] = []

    def _detect_hardware(self) -> bool:
        """Detect Sniffle dongle or fallback to system BT."""
        # Try Sniffle first (dedicated BLE sniffer — much better)
        ports = self._find_sniffle_ports()
        if ports:
            self._sniffle_port = ports[0]
            return True

        # Fallback: Pi 3 built-in BT + hcitool
        if shutil.which("hcitool"):
            try:
                r = subprocess.run(["hcitool", "dev"], capture_output=True, timeout=3)
                if "hci0" in r.stdout.decode():
                    self._use_hci = True
                    return True
            except Exception:
                pass

        return False

    def _find_sniffle_ports(self) -> list[str]:
        """Find CC1352/CC26x2 Sniffle dongles on USB serial ports."""
        ports = []
        try:
            import serial.tools.list_ports
            for p in serial.tools.list_ports.comports():
                desc = (p.description or "").lower()
                vid  = p.vid or 0
                # Texas Instruments CC26x2 USB VID
                if vid == 0x0451 or "cc26" in desc or "xds110" in desc:
                    ports.append(p.device)
        except ImportError:
            # Fallback: check common Pi serial paths
            import os
            for path in ["/dev/ttyACM0", "/dev/ttyUSB0", "/dev/ttyUSB1"]:
                if os.path.exists(path):
                    ports.append(path)
        return ports

    # ── Public API ────────────────────────────────────────────────────────────
    def scan(self, duration: float = 5.0) -> dict:
        """Full BLE/BT scan returning device list and anomalies."""
        if self.available:
            if self._sniffle_port:
                return self._sniffle_scan(duration)
            elif self._use_hci:
                return self._hci_scan(duration)
        return self._simulated_scan()

    def quick_check(self) -> dict:
        """Fast check for obvious nearby BT devices."""
        if self.available:
            result = self._hci_scan(2.0) if self._use_hci else self._sniffle_scan(2.0)
        else:
            result = self._simulated_quick()
        return result

    # ── Sniffle Path ──────────────────────────────────────────────────────────
    def _sniffle_scan(self, duration: float) -> dict:
        """
        Run Sniffle passive BLE scanner for `duration` seconds.
        Sniffle outputs JSON lines when in advertisement scanning mode.
        """
        devices = []
        anomalies = []
        try:
            proc = subprocess.Popen(
                ["python3", "-m", "sniffle", "-s", self._sniffle_port,
                 "-a",         # scan advertisements only
                 "-e",         # extended BLE 5 ads
                 ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            deadline = time.time() + duration
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                device = self._parse_sniffle_line(line)
                if device:
                    devices = self._merge_device(devices, device)

            proc.terminate()
        except Exception as e:
            return self._simulated_scan()   # Fallback on error

        for dev in devices:
            anom = self._assess_device(dev)
            if anom:
                anomalies.append(anom)

        return self._build_result(devices, anomalies, "sniffle")

    def _parse_sniffle_line(self, line: str) -> Optional[dict]:
        """Parse a Sniffle JSON advertisement line."""
        try:
            data = json.loads(line.strip())
            return {
                "mac":   data.get("AdvA", "??:??:??:??:??:??"),
                "name":  data.get("name", ""),
                "rssi":  data.get("rssi", -100),
                "type":  data.get("PDU_type", ""),
                "adv_data": data.get("AdvData", []),
            }
        except (json.JSONDecodeError, KeyError):
            return None

    # ── HCI Path (Pi built-in BT) ─────────────────────────────────────────────
    def _hci_scan(self, duration: float) -> dict:
        """Use hcitool lescan for basic BLE discovery."""
        devices = []
        anomalies = []
        try:
            proc = subprocess.Popen(
                ["sudo", "hcitool", "lescan", "--duplicates"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            time.sleep(min(duration, 8))
            proc.terminate()
            out = proc.stdout.read() if proc.stdout else ""

            # Get RSSI via hcitool rssi (best effort)
            for line in out.splitlines():
                m = re.match(r"([0-9A-F:]{17})\s+(.*)", line, re.IGNORECASE)
                if m:
                    mac, name = m.group(1), m.group(2).strip()
                    rssi = self._get_hci_rssi(mac)
                    dev = {"mac": mac, "name": name, "rssi": rssi, "type": "LE"}
                    devices = self._merge_device(devices, dev)
        except Exception:
            return self._simulated_scan()

        for dev in devices:
            anom = self._assess_device(dev)
            if anom:
                anomalies.append(anom)

        return self._build_result(devices, anomalies, "hci")

    def _get_hci_rssi(self, mac: str) -> int:
        try:
            r = subprocess.run(
                ["hcitool", "rssi", mac],
                capture_output=True, text=True, timeout=3
            )
            m = re.search(r"RSSI return value:\s*(-?\d+)", r.stdout)
            return int(m.group(1)) if m else -100
        except Exception:
            return -100

    # ── Simulation ────────────────────────────────────────────────────────────
    def _simulated_scan(self) -> dict:
        devices = []
        anomalies = []
        n = random.randint(2, 8)

        # Normal background devices
        normal_pool = [
            ("iPhone",        "AA:BB:CC:DD:EE:F1", random.randint(-85, -65)),
            ("Samsung Galaxy","11:22:33:44:55:66", random.randint(-90, -70)),
            ("AirPods",       "AA:BB:CC:DD:EE:F2", random.randint(-85, -60)),
            ("MacBook Air",   "AA:BB:CC:DD:EE:F3", random.randint(-90, -75)),
            ("Fitbit",        "CC:DD:EE:FF:00:11", random.randint(-80, -65)),
        ]
        for name, mac, rssi in random.sample(normal_pool, min(n, len(normal_pool))):
            devices.append({"mac": mac, "name": name, "rssi": rssi, "type": "BLE"})

        # Randomly inject a suspicious device
        if random.random() < 0.10:
            sus = random.choice([
                {"mac": "7C:D1:C3:AA:BB:CC", "name": "", "rssi": -52, "type": "BLE"},
                {"mac": "00:E0:4C:DE:AD:B0", "name": "Mic_Device", "rssi": -48, "type": "BLE"},
            ])
            devices.append(sus)
            anom = self._assess_device(sus)
            if anom:
                anomalies.append(anom)

        return self._build_result(devices, anomalies, "simulation")

    def _simulated_quick(self) -> dict:
        return {"device_count": random.randint(1, 5), "anomalies": [], "devices": []}

    # ── Analysis ──────────────────────────────────────────────────────────────
    def _assess_device(self, dev: dict) -> Optional[dict]:
        """Return an anomaly record if the device is suspicious."""
        reasons = []
        risk_score = 0

        mac  = dev.get("mac", "").upper()
        name = dev.get("name", "").lower()
        rssi = dev.get("rssi", -100)

        # 1. Known tracker MAC prefix
        for prefix in TRACKER_MACS:
            if mac.startswith(prefix.upper()):
                reasons.append(f"Known tracker OUI: {prefix}")
                risk_score += 30

        # 2. Suspicious name keywords
        for keyword, _, note in SUSPICIOUS_BT_SIGNATURES:
            if keyword in name:
                reasons.append(note)
                risk_score += 35

        # 3. Very close RSSI — may be embedded
        if rssi > VERY_CLOSE_RSSI:
            reasons.append(f"Extremely close signal (RSSI {rssi} dBm) — possible embedded device")
            risk_score += 40
        elif rssi > CLOSE_RANGE_RSSI:
            reasons.append(f"Close-range signal (RSSI {rssi} dBm)")
            risk_score += 15

        # 4. No name (often seen with covert BLE beacons)
        if not name and rssi > CLOSE_RANGE_RSSI:
            reasons.append("Nameless BLE beacon with strong signal")
            risk_score += 20

        if reasons:
            return {
                "type":       "bluetooth",
                "mac":        mac,
                "name":       dev.get("name", "<no name>"),
                "rssi":       rssi,
                "risk_score": min(risk_score, 100),
                "reasons":    reasons,
                "label":      self._bt_threat_label(mac, name, rssi),
            }
        return None

    def _bt_threat_label(self, mac: str, name: str, rssi: int) -> str:
        for prefix in TRACKER_MACS:
            if mac.startswith(prefix.upper()):
                return "Tracking Tag Detected"
        if any(k in name for k, _, _ in SUSPICIOUS_BT_SIGNATURES):
            return "Suspicious BT Device"
        if rssi > VERY_CLOSE_RSSI:
            return "Possible Embedded BLE Implant"
        return "Anomalous BT Device"

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _merge_device(self, devices: list, new: dict) -> list:
        """Update existing device entry or add new one."""
        for d in devices:
            if d["mac"] == new["mac"]:
                d["rssi"] = max(d["rssi"], new["rssi"])
                if not d.get("name") and new.get("name"):
                    d["name"] = new["name"]
                return devices
        devices.append(new)
        return devices

    def _build_result(self, devices: list, anomalies: list, source: str) -> dict:
        close_devices = [d for d in devices if d["rssi"] > CLOSE_RANGE_RSSI]
        return {
            "device_count":       len(devices),
            "close_device_count": len(close_devices),
            "anomaly_count":      len(anomalies),
            "devices":            devices,
            "anomalies":          anomalies,
            "close_devices":      close_devices,
            "source":             source,
        }
