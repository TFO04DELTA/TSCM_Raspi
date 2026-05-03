"""
TSCM Sweep Tool v2 — Flask + SocketIO backend
RTL-SDR | Sniffle BT | Alfa WiFi | Camera Detector
"""
import os, json, time, threading
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from scanners.rf_scanner      import RFScanner
from scanners.bt_scanner      import BluetoothScanner
from scanners.wifi_scanner    import WifiScanner
from scanners.camera_detector import CameraDetector
from scanners.risk_engine     import RiskEngine

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

rf_scanner   = RFScanner()
bt_scanner   = BluetoothScanner()
wifi_scanner = WifiScanner()
cam_detector = CameraDetector()
risk_engine  = RiskEngine()
lock         = threading.Lock()

sweep_state = {
    "active": False, "mode": "idle",
    "grid_cols": 8,  "grid_rows": 8,
    "cur_x": 0,      "cur_y": 0,
    "readings": [],   "heat_data": [],
    "threats": [],    "scan_count": 0,
    "start_time": None,
}

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/status")
def status():
    return jsonify({
        "rf":   rf_scanner.available,
        "bt":   bt_scanner.available,
        "wifi": wifi_scanner.available,
        "cam":  cam_detector.available,
        "network": cam_detector._network,
        "local_ip": cam_detector._local_ip,
        "active": sweep_state["active"],
    })

@app.route("/api/sweep/start", methods=["POST"])
def start_sweep():
    data = request.get_json() or {}
    with lock:
        if sweep_state["active"]:
            return jsonify({"error": "Already running"}), 400
        sweep_state.update({
            "active": True, "mode": "sweeping",
            "grid_cols": int(data.get("cols", 8)),
            "grid_rows": int(data.get("rows", 8)),
            "readings": [], "heat_data": [], "threats": [],
            "scan_count": 0, "start_time": time.time(),
        })
    threading.Thread(target=_background_worker, daemon=True).start()
    return jsonify({"ok": True})

@app.route("/api/sweep/stop", methods=["POST"])
def stop_sweep():
    with lock:
        sweep_state["active"] = False
        sweep_state["mode"] = "complete"
    socketio.emit("sweep_complete", _summary())
    return jsonify({"ok": True})

@app.route("/api/sweep/log", methods=["POST"])
def log_pos():
    data = request.get_json() or {}
    x, y = int(data.get("x", 0)), int(data.get("y", 0))
    sweep_state["cur_x"] = x
    sweep_state["cur_y"] = y
    threading.Thread(target=_take_reading, args=(x, y), daemon=True).start()
    return jsonify({"ok": True})

@app.route("/api/quick", methods=["POST"])
def quick():
    reading = _do_scan(0, 0)
    return jsonify(reading)

@app.route("/api/camera/scan", methods=["POST"])
def camera_scan():
    socketio.emit("camera_scanning", {"status": "scanning"})
    result = cam_detector.scan()
    for t in result.get("all_threats", []):
        _add_threat(t)
        socketio.emit("threat_detected", t)
    socketio.emit("camera_results", result)
    return jsonify(result)

@app.route("/api/results")
def results():
    return jsonify({
        "readings": sweep_state["readings"],
        "heat_data": sweep_state["heat_data"],
        "threats": sweep_state["threats"],
        "summary": _summary(),
    })

@app.route("/api/report")
def report():
    return jsonify({
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": _summary(),
        "threats": sweep_state["threats"],
        "heat_data": sweep_state["heat_data"],
        "sensors": {
            "rf": rf_scanner.available,
            "bt": bt_scanner.available,
            "wifi": wifi_scanner.available,
            "cam": cam_detector.available,
        },
    })

# ── Workers ───────────────────────────────────────────────────────────────────
def _background_worker():
    socketio.emit("sweep_status", {"mode": "sweeping", "msg": "Active sweep started"})
    while sweep_state["active"]:
        try:
            rf  = rf_scanner.quick_check()
            bt  = bt_scanner.quick_check()
            threats = risk_engine.identify_threats(rf, bt, {})
            for t in threats:
                if _add_threat(t):
                    socketio.emit("threat_detected", t)
        except Exception:
            pass
        time.sleep(3)

def _take_reading(x, y):
    socketio.emit("scanning_position", {"x": x, "y": y})
    reading = _do_scan(x, y)
    sweep_state["readings"].append(reading)
    sweep_state["scan_count"] += 1
    _update_heat(reading)
    socketio.emit("position_reading", reading)
    socketio.emit("heat_update", sweep_state["heat_data"])

def _do_scan(x, y):
    rf   = rf_scanner.scan()
    bt   = bt_scanner.scan()
    wifi = wifi_scanner.scan()
    risk = risk_engine.score(rf, bt, wifi)
    threats = risk_engine.identify_threats(rf, bt, wifi)
    for t in threats:
        if _add_threat(t):
            socketio.emit("threat_detected", t)
    return {
        "x": x, "y": y, "ts": time.time(),
        "rf": rf, "bt": bt, "wifi": wifi,
        "risk_score": risk,
        "risk_level": _lvl(risk),
        "threats": threats,
    }

def _update_heat(r):
    existing = next((h for h in sweep_state["heat_data"]
                     if h["x"] == r["x"] and h["y"] == r["y"]), None)
    if existing:
        existing["risk_score"] = (existing["risk_score"] + r["risk_score"]) / 2
    else:
        sweep_state["heat_data"].append({
            "x": r["x"], "y": r["y"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "threats": r["threats"],
        })

def _add_threat(t: dict) -> bool:
    key = f"{t.get('label')}-{t.get('ip','')}-{t.get('freq_mhz','')}-{t.get('mac','')}"
    if key not in [f"{x.get('label')}-{x.get('ip','')}-{x.get('freq_mhz','')}-{x.get('mac','')}"
                   for x in sweep_state["threats"]]:
        sweep_state["threats"].append(t)
        return True
    return False

def _summary():
    r = sweep_state["readings"]
    scores = [x["risk_score"] for x in r] or [0]
    return {
        "cells": len(r), "max_risk": max(scores), "avg_risk": sum(scores)/len(scores),
        "threats": len(sweep_state["threats"]),
        "elapsed": int(time.time() - (sweep_state["start_time"] or time.time())),
        "critical": sum(1 for t in sweep_state["threats"] if t.get("severity")=="CRITICAL"),
    }

def _lvl(s):
    if s>=80: return "CRITICAL"
    if s>=60: return "HIGH"
    if s>=40: return "MEDIUM"
    if s>=20: return "LOW"
    return "MINIMAL"

@socketio.on("connect")
def on_connect():
    emit("connected", {"msg": "TSCM v2 online"})

if __name__ == "__main__":
    print("="*55)
    print("  TSCM SWEEP v2  |  Raspberry Pi 3")
    print(f"  RF : {'ONLINE' if rf_scanner.available   else 'SIM'}")
    print(f"  BT : {'ONLINE' if bt_scanner.available   else 'SIM'}")
    print(f"  WiFi:{'ONLINE' if wifi_scanner.available else 'SIM'}")
    print(f"  CAM :{'ONLINE' if cam_detector.available else 'SIM'}")
    print("  Open http://0.0.0.0:5000")
    print("="*55)
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
