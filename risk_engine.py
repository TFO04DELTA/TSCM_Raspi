"""
Risk Engine — TSCM Threat Assessment
Multi-signal fusion scoring for surveillance device detection.

Scoring methodology modeled on TSCM professional practice:
  - RF anomaly weighting (frequency specificity, signal strength)
  - Bluetooth proximity and device classification
  - WiFi device fingerprinting and proximity
  - Corroboration bonus: multiple sensors confirming same area
"""

from typing import Optional

# ── Scoring weights ───────────────────────────────────────────────────────────
RF_WEIGHT   = 0.40   # RF is the most reliable indicator
BT_WEIGHT   = 0.30
WIFI_WEIGHT = 0.30

# Per-anomaly contribution caps
RF_ANOMALY_BASE   = 55
BT_ANOMALY_BASE   = 50
WIFI_ANOMALY_BASE = 50

# Corroboration bonus (multiple sensors agree)
CORROBORATION_BONUS = 20

# ── Threat class definitions ──────────────────────────────────────────────────
THREAT_CLASSES = {
    "RF_BUG":          {"label": "RF Transmitting Bug",         "severity": "CRITICAL"},
    "GSM_IMPLANT":     {"label": "Cellular (GSM) Implant",      "severity": "CRITICAL"},
    "BLE_TRACKER":     {"label": "BLE Tracking Device",         "severity": "HIGH"},
    "BLE_MIC":         {"label": "BLE Microphone / Bug",        "severity": "CRITICAL"},
    "WIFI_CAM":        {"label": "WiFi Hidden Camera",          "severity": "HIGH"},
    "COVERT_AP":       {"label": "Covert Wireless Access Point","severity": "HIGH"},
    "VIDEO_TX":        {"label": "Wireless Video Transmitter",  "severity": "HIGH"},
    "UNKNOWN_TX":      {"label": "Unknown Transmitter",         "severity": "MEDIUM"},
    "ANOMALOUS_DEVICE":{"label": "Anomalous Wireless Device",   "severity": "MEDIUM"},
}


class RiskEngine:
    """Fuses RF, Bluetooth and WiFi sensor data into a unified risk score."""

    def score(self, rf: dict, bt: dict, wifi: dict) -> float:
        """
        Return a 0–100 risk score for a given sensor bundle.
        Higher = higher probability of a surveillance device present.
        """
        rf_score   = self._score_rf(rf)
        bt_score   = self._score_bt(bt)
        wifi_score = self._score_wifi(wifi)

        base = (
            rf_score   * RF_WEIGHT +
            bt_score   * BT_WEIGHT +
            wifi_score * WIFI_WEIGHT
        )

        # Corroboration bonus: if 2+ sensors flag something, add bonus
        flagged = sum([
            1 if rf_score   > 30 else 0,
            1 if bt_score   > 30 else 0,
            1 if wifi_score > 30 else 0,
        ])
        if flagged >= 2:
            base = min(100, base + CORROBORATION_BONUS)

        return round(base, 1)

    def identify_threats(self, rf: dict, bt: dict, wifi: dict) -> list[dict]:
        """Return a list of specific threat records from sensor data."""
        threats = []

        # RF threats
        for anom in rf.get("anomalies", []):
            threat = self._classify_rf_anomaly(anom)
            if threat:
                threats.append(threat)

        # BT threats
        for anom in bt.get("anomalies", []):
            threat = self._classify_bt_anomaly(anom)
            if threat:
                threats.append(threat)

        # WiFi threats
        for anom in wifi.get("anomalies", []):
            threat = self._classify_wifi_anomaly(anom)
            if threat:
                threats.append(threat)

        return threats

    # ── Individual Sensor Scoring ─────────────────────────────────────────────
    def _score_rf(self, rf: dict) -> float:
        if not rf:
            return 0.0
        score = 0.0
        anomalies = rf.get("anomalies", [])
        if anomalies:
            # Use the highest-risk anomaly as the primary signal
            max_mult = max(a.get("risk_mult", 1.0) for a in anomalies)
            above    = max(a.get("above_noise", 0) for a in anomalies)
            score = min(RF_ANOMALY_BASE * max_mult, 100)
            # Boost for strong signal anomaly
            if above > 25:
                score = min(score + 20, 100)
        # Absolute signal strength contribution
        peak = rf.get("peak_dbm", -120)
        if peak > -60:
            score = min(score + 25, 100)
        elif peak > -75:
            score = min(score + 10, 100)
        return score

    def _score_bt(self, bt: dict) -> float:
        if not bt:
            return 0.0
        score = 0.0
        anomalies = bt.get("anomalies", [])
        if anomalies:
            max_risk = max(a.get("risk_score", 0) for a in anomalies)
            score = min(max_risk * 0.9, 100)
        # Close devices add ambient risk even without classification
        close = bt.get("close_device_count", 0)
        if close > 0:
            score = min(score + close * 5, 100)
        return score

    def _score_wifi(self, wifi: dict) -> float:
        if not wifi:
            return 0.0
        score = 0.0
        anomalies = wifi.get("anomalies", [])
        if anomalies:
            max_risk = max(a.get("risk_score", 0) for a in anomalies)
            score = min(max_risk * 0.9, 100)
        # Hidden APs nearby
        hidden = wifi.get("hidden_ap_count", 0)
        if hidden > 0:
            score = min(score + hidden * 8, 100)
        return score

    # ── Threat Classification ─────────────────────────────────────────────────
    def _classify_rf_anomaly(self, anom: dict) -> Optional[dict]:
        freq_mhz = anom.get("freq_mhz", 0)
        dbm      = anom.get("dbm", -120)
        band     = anom.get("band", "")
        label    = anom.get("label", "")
        mult     = anom.get("risk_mult", 1.0)

        threat_key = "UNKNOWN_TX"

        if "GSM" in band or "Cellular" in band or "LTE" in label:
            threat_key = "GSM_IMPLANT"
        elif "433" in band or "315" in band or "868" in band:
            threat_key = "RF_BUG"
        elif "FM Bug" in band or "VHF" in band:
            threat_key = "RF_BUG"
        elif "2.4GHz Video" in band or "5.8GHz" in band:
            threat_key = "VIDEO_TX"
        else:
            threat_key = "UNKNOWN_TX"

        tc = THREAT_CLASSES[threat_key]
        return {
            "threat_id":  threat_key,
            "label":      tc["label"],
            "severity":   tc["severity"],
            "sensor":     "RF",
            "freq_mhz":   freq_mhz,
            "signal_dbm": dbm,
            "detail":     f"{label} @ {freq_mhz:.3f} MHz  |  {dbm:.1f} dBm",
            "risk_score": min(int(60 * mult), 100),
        }

    def _classify_bt_anomaly(self, anom: dict) -> Optional[dict]:
        reasons = anom.get("reasons", [])
        risk    = anom.get("risk_score", 0)
        label   = anom.get("label", "Anomalous BT Device")

        if "tracker" in label.lower() or any("tracker" in r.lower() for r in reasons):
            threat_key = "BLE_TRACKER"
        elif any(k in label.lower() for k in ("mic", "microphone", "bug", "listen")):
            threat_key = "BLE_MIC"
        else:
            threat_key = "ANOMALOUS_DEVICE"

        tc = THREAT_CLASSES[threat_key]
        return {
            "threat_id":  threat_key,
            "label":      tc["label"],
            "severity":   tc["severity"],
            "sensor":     "Bluetooth",
            "mac":        anom.get("mac", ""),
            "signal_dbm": anom.get("rssi", -100),
            "detail":     " | ".join(reasons[:3]),
            "risk_score": risk,
        }

    def _classify_wifi_anomaly(self, anom: dict) -> Optional[dict]:
        reasons = anom.get("reasons", [])
        risk    = anom.get("risk_score", 0)
        essid   = anom.get("essid", "")

        if any("camera" in r.lower() or "cam" in r.lower() for r in reasons):
            threat_key = "WIFI_CAM"
        elif any("hidden" in r.lower() for r in reasons):
            threat_key = "COVERT_AP"
        else:
            threat_key = "ANOMALOUS_DEVICE"

        tc = THREAT_CLASSES[threat_key]
        return {
            "threat_id":  threat_key,
            "label":      tc["label"],
            "severity":   tc["severity"],
            "sensor":     "WiFi",
            "bssid":      anom.get("bssid", ""),
            "essid":      essid,
            "signal_dbm": anom.get("power", -100),
            "detail":     " | ".join(reasons[:3]),
            "risk_score": risk,
        }

    # ── Utility ───────────────────────────────────────────────────────────────
    @staticmethod
    def risk_color(score: float) -> str:
        """CSS-friendly color for a risk score."""
        if score >= 80: return "#FF2D2D"   # red
        if score >= 60: return "#FF8C00"   # orange
        if score >= 40: return "#FFD700"   # yellow
        if score >= 20: return "#7FFF00"   # lime
        return "#00FF7F"                    # green

    @staticmethod
    def severity_order(severity: str) -> int:
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(severity, 4)
