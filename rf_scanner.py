"""
RF Scanner — RTL-SDR dongle interface
Sweeps known surveillance / bug frequency bands and flags anomalies.

Requires: rtl-sdr, rtl_power, pyrtlsdr (optional)
  sudo apt install rtl-sdr
  pip install pyrtlsdr
"""

import subprocess
import shutil
import random
import math
import time
import re
from typing import Optional

# ── Known surveillance frequency bands ───────────────────────────────────────
TSCM_BANDS = [
    {"name": "FM Bug Band",       "start":    88e6, "end":   108e6, "risk_mult": 1.4},
    {"name": "VHF Surveillance",  "start":   130e6, "end":   174e6, "risk_mult": 1.6},
    {"name": "ISM 315 MHz",       "start": 314.9e6, "end": 315.1e6, "risk_mult": 1.5},
    {"name": "ISM 433 MHz",       "start": 433.0e6, "end": 434.0e6, "risk_mult": 1.8},
    {"name": "ISM 868 MHz",       "start": 868.0e6, "end": 868.8e6, "risk_mult": 1.5},
    {"name": "GSM 900",           "start": 880.0e6, "end": 960.0e6, "risk_mult": 2.0},
    {"name": "Cellular Implant",  "start": 1710e6,  "end": 1880e6,  "risk_mult": 2.2},
    {"name": "GPS L1",            "start": 1575e6,  "end": 1576e6,  "risk_mult": 1.3},
    {"name": "2.4GHz Video Bug",  "start": 2400e6,  "end": 2500e6,  "risk_mult": 1.9},
    {"name": "5.8GHz Video TX",   "start": 5725e6,  "end": 5850e6,  "risk_mult": 1.7},
]

# Frequencies that are almost always suspicious in an indoor sweep
SUSPICIOUS_FREQ_RANGES = [
    (315e6,  316e6,  "Unknown 315 MHz TX"),
    (418e6,  419e6,  "418 MHz Surveillance Bug"),
    (433e6,  434e6,  "433 MHz Wireless Implant"),
    (868e6,  870e6,  "868 MHz Remote Bug"),
    (915e6,  930e6,  "GSM 900 Transmitter"),
]

# Noise floor threshold — signals this far above noise floor are flagged
ANOMALY_THRESHOLD_DB = 12.0
STRONG_SIGNAL_DB     = -60.0   # Absolute threshold for strong signal alert


class RFScanner:
    def __init__(self):
        self.available = self._detect_rtlsdr()
        self._noise_floor: dict[str, float] = {}   # band -> baseline dBm
        self._history: list[dict] = []

    def _detect_rtlsdr(self) -> bool:
        """Check if RTL-SDR is present via rtl_test or rtl_power."""
        if shutil.which("rtl_power"):
            try:
                r = subprocess.run(
                    ["rtl_test", "-t"],
                    capture_output=True, timeout=3
                )
                return r.returncode == 0
            except Exception:
                # rtl_test failed but rtl_power exists — hardware may still work
                return shutil.which("rtl_power") is not None
        return False

    # ── Public API ────────────────────────────────────────────────────────────
    def scan(self) -> dict:
        """Full TSCM RF sweep across all surveillance bands."""
        if self.available:
            return self._live_scan()
        return self._simulated_scan()

    def quick_check(self) -> dict:
        """Lightweight single-band check for passive monitoring."""
        if self.available:
            return self._live_quick_check()
        return self._simulated_quick()

    # ── Live Hardware Path ────────────────────────────────────────────────────
    def _live_scan(self) -> dict:
        """Run rtl_power across all TSCM bands and parse results."""
        results = []
        peak_dbm = -120.0
        peak_freq = 0.0
        anomalies = []
        band_results = []

        for band in TSCM_BANDS[:6]:   # Limit to first 6 bands per sweep on Pi3
            try:
                bdata = self._scan_band(band)
                band_results.append(bdata)
                if bdata["peak_dbm"] > peak_dbm:
                    peak_dbm  = bdata["peak_dbm"]
                    peak_freq = bdata["peak_freq"]
                anomalies.extend(bdata.get("anomalies", []))
            except Exception as e:
                band_results.append({
                    "band": band["name"],
                    "error": str(e),
                    "peak_dbm": -120,
                })

        return {
            "peak_dbm":    peak_dbm,
            "peak_freq":   peak_freq,
            "peak_freq_mhz": peak_freq / 1e6,
            "anomaly_count": len(anomalies),
            "anomalies":   anomalies,
            "bands":       band_results,
            "source":      "hardware",
        }

    def _scan_band(self, band: dict, dwell: float = 0.5) -> dict:
        """Use rtl_power to sweep a single frequency band."""
        start_mhz = band["start"] / 1e6
        end_mhz   = band["end"]   / 1e6
        step_khz  = max(25, int((end_mhz - start_mhz) * 1000 / 100))  # ~100 bins

        cmd = [
            "rtl_power",
            "-f", f"{start_mhz:.3f}M:{end_mhz:.3f}M:{step_khz}k",
            "-g", "40",      # 40 dB gain
            "-i", "1",       # 1 second integration
            "-1",            # single pass
            "-",             # stdout
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return self._parse_rtl_power(proc.stdout, band)

    def _parse_rtl_power(self, raw: str, band: dict) -> dict:
        """Parse rtl_power CSV output."""
        peaks = []
        anomalies = []
        noise_key = band["name"]

        for line in raw.strip().splitlines():
            parts = line.split(",")
            if len(parts) < 7:
                continue
            try:
                freq_low  = float(parts[2])
                freq_high = float(parts[3])
                step      = float(parts[4])
                dbm_vals  = [float(v) for v in parts[6:] if v.strip()]
                if not dbm_vals:
                    continue
                avg_dbm   = sum(dbm_vals) / len(dbm_vals)
                max_dbm   = max(dbm_vals)
                max_idx   = dbm_vals.index(max_dbm)
                max_freq  = freq_low + max_idx * step

                peaks.append({"freq": max_freq, "dbm": max_dbm})

                # Update noise floor with moving minimum
                if noise_key not in self._noise_floor:
                    self._noise_floor[noise_key] = avg_dbm
                else:
                    self._noise_floor[noise_key] = min(
                        self._noise_floor[noise_key], avg_dbm
                    )

                floor = self._noise_floor[noise_key]
                if (max_dbm - floor) > ANOMALY_THRESHOLD_DB or max_dbm > STRONG_SIGNAL_DB:
                    label = self._classify_freq(max_freq)
                    anomalies.append({
                        "freq_mhz": round(max_freq / 1e6, 3),
                        "dbm":      round(max_dbm, 1),
                        "above_noise": round(max_dbm - floor, 1),
                        "label":    label,
                        "band":     band["name"],
                        "risk_mult": band["risk_mult"],
                    })
            except (ValueError, IndexError):
                continue

        peak_dbm  = max((p["dbm"] for p in peaks), default=-120.0)
        peak_freq = next((p["freq"] for p in peaks if p["dbm"] == peak_dbm), 0.0)

        return {
            "band":       band["name"],
            "peak_dbm":   peak_dbm,
            "peak_freq":  peak_freq,
            "anomalies":  anomalies,
            "source":     "hardware",
        }

    def _live_quick_check(self) -> dict:
        """Single fast sweep of 433 MHz (most common bug frequency)."""
        try:
            band = TSCM_BANDS[3]   # ISM 433
            result = self._scan_band(band, dwell=0.3)
            return {
                "peak_dbm":      result["peak_dbm"],
                "anomaly_count": len(result["anomalies"]),
                "anomalies":     result["anomalies"],
            }
        except Exception:
            return {"peak_dbm": -120, "anomaly_count": 0, "anomalies": []}

    # ── Simulation Path (no hardware) ─────────────────────────────────────────
    def _simulated_scan(self) -> dict:
        """
        Realistic simulation when RTL-SDR is not connected.
        Occasionally injects a synthetic 'bug' signal for demo purposes.
        """
        bands = []
        anomalies = []
        peak_dbm  = -120.0
        peak_freq = 0.0

        inject_bug = random.random() < 0.12   # 12% chance of a synthetic bug

        for band in TSCM_BANDS:
            noise = random.gauss(-95, 4)
            local_peak = noise + random.gauss(3, 2)

            band_anomalies = []

            # Synthetic bug injection
            if inject_bug and band["name"] in ("ISM 433 MHz", "GSM 900", "FM Bug Band"):
                bug_dbm  = random.uniform(-75, -55)
                bug_freq = random.uniform(band["start"], band["end"])
                band_anomalies.append({
                    "freq_mhz":    round(bug_freq / 1e6, 3),
                    "dbm":         round(bug_dbm, 1),
                    "above_noise": round(bug_dbm - noise, 1),
                    "label":       self._classify_freq(bug_freq),
                    "band":        band["name"],
                    "risk_mult":   band["risk_mult"],
                })
                local_peak = bug_dbm
                inject_bug = False   # only one bug per sweep

            if local_peak > peak_dbm:
                peak_dbm  = local_peak
                peak_freq = random.uniform(band["start"], band["end"])

            anomalies.extend(band_anomalies)
            bands.append({
                "band":      band["name"],
                "peak_dbm":  round(local_peak, 1),
                "noise_floor": round(noise, 1),
                "anomalies": band_anomalies,
            })

        return {
            "peak_dbm":      round(peak_dbm, 1),
            "peak_freq":     peak_freq,
            "peak_freq_mhz": round(peak_freq / 1e6, 3),
            "anomaly_count": len(anomalies),
            "anomalies":     anomalies,
            "bands":         bands,
            "source":        "simulation",
        }

    def _simulated_quick(self) -> dict:
        return {
            "peak_dbm":      round(random.gauss(-95, 5), 1),
            "anomaly_count": 0,
            "anomalies":     [],
        }

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _classify_freq(self, freq_hz: float) -> str:
        """Return a human-readable classification for a frequency."""
        for lo, hi, label in SUSPICIOUS_FREQ_RANGES:
            if lo <= freq_hz <= hi:
                return label

        mhz = freq_hz / 1e6
        if 88   <= mhz <= 108:  return "FM Band Transmitter"
        if 130  <= mhz <= 174:  return "VHF Surveillance TX"
        if 174  <= mhz <= 216:  return "VHF High-Band"
        if 380  <= mhz <= 400:  return "Tactical Radio Band"
        if 450  <= mhz <= 470:  return "UHF Surveillance"
        if 870  <= mhz <= 960:  return "GSM/GPRS Transmitter"
        if 1710 <= mhz <= 1880: return "LTE/GSM-1800 Implant"
        if 2400 <= mhz <= 2500: return "2.4GHz Wireless TX"
        if 5725 <= mhz <= 5875: return "5.8GHz Video TX"
        return f"Unknown TX @ {mhz:.1f} MHz"
