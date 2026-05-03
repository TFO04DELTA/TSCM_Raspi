"""
WiFi Scanner — Alfa Network Adapter (Monitor Mode)
Detects hidden cameras, rogue APs, and unknown wireless devices.

Requires: aircrack-ng suite, iwconfig
  sudo apt install aircrack-ng
  Alfa adapter must support monitor mode (AWUS036ACH recommended)
"""

import subprocess
import shutil
import re
import os
import time
import random
import csv
import io
import tempfile
from typing import Optional

# ── RF channels to sweep ──────────────────────────────────────────────────────
WIFI_CHANNELS_2GHZ = list(range(1, 14))
WIFI_CHANNELS_5GHZ = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 149, 153, 157, 161]

# ── Suspicious SSID patterns (hidden cam vendors, etc.) ──────────────────────
SUSPICIOUS_SSIDS = [
    r"(?i)cam",
    r"(?i)ipcam",
    r"(?i)spy",
    r"(?i)hidden",
    r"(?i)mini.*cam",
    r"(?i)vstarcam",
    r"(?i)hikvision",
    r"(?i)dahua",
    r"(?i)reolink",
    r"(?i)icsee",
    r"(?i)xmeye",
    r"(?i)ipc\d+",
    r"(?i)yoosee",
    r"(?i)autobot",
    r"(?i)wificam",
    r"(?i)p2pipcam",
    r"(?i)tenvis",
]

# ── Known hidden cam / bug manufacturer OUIs ─────────────────────────────────
SUSPICIOUS_OUIS = {
    "E8:AB:FA": "Hikvision IP Camera",
    "C0:56:E3": "Hikvision IP Camera",
    "D0:C0:BF": "Dahua Camera",
    "4C:11:AE": "Vstarcam WiFi Camera",
    "00:12:FB": "Samsung IoT (possible cam)",
    "18:FE:34": "Espressif (DIY bug common chip)",
    "AC:67:B2": "Espressif (DIY IoT/bug)",
    "24:62:AB": "Espressif",
    "60:01:94": "Espressif",
    "30:AE:A4": "Espressif",
    "B4:E6:2D": "Espressif",
    "A0:20:A6": "Espressif / SoC module",
}

# Signal thresholds
CLOSE_RANGE_DBM = -65
VERY_CLOSE_DBM  = -50


class WifiScanner:
    def __init__(self):
        self._iface: Optional[str] = None
        self._monitor_iface: Optional[str] = None
        self.available = self._detect_alfa()

    def _detect_alfa(self) -> bool:
        """Find the Alfa adapter (or any monitor-capable interface)."""
        if not shutil.which("iwconfig"):
            return False
        try:
            r = subprocess.run(["iwconfig"], capture_output=True, text=True, timeout=5)
            # Look for wlan interfaces
            matches = re.findall(r"(wlan\d+)", r.stdout)
            for iface in matches:
                if self._can_monitor(iface):
                    self._iface = iface
                    return True
        except Exception:
            pass
        return False

    def _can_monitor(self, iface: str) -> bool:
        """Check if interface supports monitor mode."""
        try:
            r = subprocess.run(
                ["iw", "phy", f"phy{iface[-1]}", "info"],
                capture_output=True, text=True, timeout=3
            )
            return "monitor" in r.stdout.lower()
        except Exception:
            try:
                r = subprocess.run(
                    ["iwconfig", iface], capture_output=True, text=True, timeout=3
                )
                return "Monitor" in r.stdout or "IEEE 802.11" in r.stdout
            except Exception:
                return False

    # ── Public API ────────────────────────────────────────────────────────────
    def scan(self, duration: float = 10.0) -> dict:
        if self.available:
            return self._airodump_scan(duration)
        return self._simulated_scan()

    def quick_check(self) -> dict:
        if self.available:
            return self._airodump_scan(4.0)
        return self._simulated_quick()

    # ── Airodump-ng Scan ──────────────────────────────────────────────────────
    def _airodump_scan(self, duration: float) -> dict:
        tmpdir = tempfile.mkdtemp()
        prefix = os.path.join(tmpdir, "tscm_scan")
        mon_iface = self._enable_monitor_mode()
        if not mon_iface:
            return self._simulated_scan()

        try:
            proc = subprocess.Popen([
                "airodump-ng",
                "--write", prefix,
                "--output-format", "csv",
                "--band", "abg",
                mon_iface,
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            time.sleep(min(duration, 15))
            proc.terminate()

            csv_file = f"{prefix}-01.csv"
            if os.path.exists(csv_file):
                aps, clients = self._parse_airodump_csv(csv_file)
            else:
                aps, clients = [], []

        except Exception:
            aps, clients = [], []
        finally:
            self._disable_monitor_mode(mon_iface)
            # Cleanup temp
            try:
                import shutil as sh
                sh.rmtree(tmpdir, ignore_errors=True)
            except Exception:
                pass

        return self._build_result(aps, clients)

    def _enable_monitor_mode(self) -> Optional[str]:
        """Put the Alfa adapter into monitor mode."""
        if not self._iface:
            return None
        mon = self._iface + "mon"
        try:
            subprocess.run(["sudo", "airmon-ng", "start", self._iface],
                           capture_output=True, timeout=10)
            self._monitor_iface = mon
            return mon
        except Exception:
            # Try iw method
            try:
                subprocess.run(["sudo", "ip", "link", "set", self._iface, "down"],
                               capture_output=True, timeout=5)
                subprocess.run(["sudo", "iw", self._iface, "set", "monitor", "control"],
                               capture_output=True, timeout=5)
                subprocess.run(["sudo", "ip", "link", "set", self._iface, "up"],
                               capture_output=True, timeout=5)
                self._monitor_iface = self._iface
                return self._iface
            except Exception:
                return None

    def _disable_monitor_mode(self, mon_iface: str):
        try:
            subprocess.run(["sudo", "airmon-ng", "stop", mon_iface],
                           capture_output=True, timeout=10)
        except Exception:
            try:
                subprocess.run(["sudo", "iw", mon_iface, "set", "managed"],
                               capture_output=True, timeout=5)
            except Exception:
                pass

    def _parse_airodump_csv(self, path: str) -> tuple[list, list]:
        """Parse airodump-ng CSV output into AP and client lists."""
        aps = []
        clients = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()

            # Split into AP section and Client section
            parts = content.split("Station MAC")
            ap_section = parts[0]
            client_section = parts[1] if len(parts) > 1 else ""

            # Parse APs
            for row in csv.DictReader(io.StringIO(ap_section)):
                bssid = (row.get("BSSID") or "").strip()
                if not re.match(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", bssid):
                    continue
                try:
                    pwr = int((row.get(" Power") or row.get("Power") or "-100").strip())
                except ValueError:
                    pwr = -100
                essid = (row.get(" ESSID") or "").strip()
                channel = (row.get(" channel") or row.get("channel") or "0").strip()
                privacy = (row.get(" Privacy") or "").strip()
                aps.append({
                    "bssid":   bssid,
                    "essid":   essid,
                    "power":   pwr,
                    "channel": channel,
                    "privacy": privacy,
                })

            # Parse clients
            for row in csv.DictReader(io.StringIO(client_section)):
                mac = (row.get("Station MAC") or "").strip()
                if not re.match(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac):
                    continue
                try:
                    pwr = int((row.get(" Power") or "-100").strip())
                except ValueError:
                    pwr = -100
                bssid = (row.get(" BSSID") or "not associated").strip()
                clients.append({"mac": mac, "power": pwr, "bssid": bssid})

        except Exception:
            pass

        return aps, clients

    # ── Analysis ──────────────────────────────────────────────────────────────
    def _build_result(self, aps: list, clients: list) -> dict:
        anomalies = []
        for ap in aps:
            anom = self._assess_ap(ap)
            if anom:
                anomalies.append(anom)

        close_aps = [ap for ap in aps if ap.get("power", -100) > CLOSE_RANGE_DBM]
        hidden_aps = [ap for ap in aps if not ap.get("essid")]

        return {
            "ap_count":       len(aps),
            "client_count":   len(clients),
            "close_ap_count": len(close_aps),
            "hidden_ap_count": len(hidden_aps),
            "anomaly_count":  len(anomalies),
            "aps":            aps,
            "clients":        clients,
            "anomalies":      anomalies,
            "source":         "hardware" if self.available else "simulation",
        }

    def _assess_ap(self, ap: dict) -> Optional[dict]:
        reasons = []
        risk = 0

        bssid  = ap.get("bssid", "").upper()
        essid  = ap.get("essid", "")
        power  = ap.get("power", -100)
        oui    = bssid[:8]

        # 1. Suspicious OUI (hidden cam manufacturers)
        if oui in SUSPICIOUS_OUIS:
            reasons.append(f"Known camera/IoT OUI: {SUSPICIOUS_OUIS[oui]}")
            risk += 40

        # 2. Suspicious SSID pattern
        for pattern in SUSPICIOUS_SSIDS:
            if re.search(pattern, essid):
                reasons.append(f"SSID matches camera/surveillance pattern: '{essid}'")
                risk += 35
                break

        # 3. Hidden network (no SSID broadcast) with strong signal
        if not essid and power > CLOSE_RANGE_DBM:
            reasons.append("Hidden network with strong signal — common in covert devices")
            risk += 25

        # 4. Very strong signal — device may be physically embedded
        if power > VERY_CLOSE_DBM:
            reasons.append(f"Extremely strong signal ({power} dBm) — likely within 1 meter")
            risk += 30
        elif power > CLOSE_RANGE_DBM:
            reasons.append(f"Strong signal ({power} dBm) — device likely within 3 meters")
            risk += 15

        # 5. No encryption (open network) from unknown device
        if ap.get("privacy", "").upper() in ("", "OPN", "OPEN") and power > CLOSE_RANGE_DBM:
            reasons.append("Open/unencrypted network with close-range signal")
            risk += 10

        if reasons:
            return {
                "type":       "wifi",
                "bssid":      bssid,
                "essid":      essid or "<hidden>",
                "power":      power,
                "risk_score": min(risk, 100),
                "reasons":    reasons,
                "label":      "WiFi Camera / Covert AP Detected",
            }
        return None

    # ── Simulation ────────────────────────────────────────────────────────────
    def _simulated_scan(self) -> dict:
        aps = []
        # Normal APs
        for essid, bssid, pwr in [
            ("HomeNetwork",     "AA:BB:CC:11:22:33", -72),
            ("xfinitywifi",     "AA:BB:CC:11:22:34", -80),
            ("Neighbor_5G",     "AA:BB:CC:11:22:35", -85),
            ("Office_WiFi",     "AA:BB:CC:11:22:36", -78),
        ]:
            aps.append({"bssid": bssid, "essid": essid, "power": pwr,
                        "channel": str(random.choice([1,6,11])), "privacy": "WPA2"})

        # Inject suspicious cam AP with low probability
        if random.random() < 0.10:
            aps.append({
                "bssid":   "4C:11:AE:DE:AD:BB",
                "essid":   "IPC_Camera_Hd",
                "power":   -51,
                "channel": "6",
                "privacy": "OPN",
            })

        return self._build_result(aps, [])

    def _simulated_quick(self) -> dict:
        return {"ap_count": random.randint(2, 7), "anomaly_count": 0, "anomalies": []}
