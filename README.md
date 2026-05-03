# TSCM Sweep Tool
### Technical Surveillance Countermeasures — Raspberry Pi 3

A professional-grade TSCM sweep platform that uses an RTL-SDR dongle, Sniffle BLE sniffer, and Alfa network adapter to detect hidden surveillance devices, listening bugs, and wireless implants. Results are displayed as a real-time risk heat map.

---

## Hardware Requirements

| Component | Purpose | Notes |
|-----------|---------|-------|
| Raspberry Pi 3B/3B+ | Host platform | Raspbian OS 64-bit recommended |
| RTL-SDR dongle (RTL2832U) | RF frequency sweep | Generic $25 SDR or NooElec NESDR |
| CC1352 / CC26x2 (Sniffle) | BLE/BT sniffer | Texas Instruments LaunchPad or any CC1352R1 board |
| Alfa AWUS036ACH / AWUS036ACS | WiFi monitor mode | Must support monitor mode & packet injection |

---

## What It Detects

### RF (RTL-SDR)
- **FM band bugs** (88–108 MHz) — classic cheap listening devices
- **VHF surveillance transmitters** (130–174 MHz)
- **ISM band bugs** (315, 418, 433, 868 MHz) — very common in commercial bugs
- **GSM/cellular implants** (900, 1800 MHz) — devices that call out via SIM
- **2.4 GHz video bugs** — wireless hidden camera transmitters
- **5.8 GHz AV transmitters** — higher-end video bugs

### Bluetooth (Sniffle)
- **AirTags & tracking clones** — OUI-based detection
- **Nameless close-proximity BLE beacons** — typical of covert BLE mics
- **BLE devices with suspicious names** — cam, mic, spy, bug, record, listen
- **RSSI proximity scoring** — very strong signal = device may be embedded nearby

### WiFi (Alfa)
- **IP cameras on WiFi** — Hikvision, Dahua, Vstarcam, ICSee, YooSee, etc.
- **Espressif (ESP32/ESP8266) devices** — common in DIY bugs
- **Hidden SSIDs with strong signal** — covert AP within the room
- **Open unencrypted networks** — no-auth devices often indicate IoT bugs

---

## Installation

```bash
# Clone or copy the project to your Pi
cd ~/tscm

# Run the installer (as pi user, with sudo available)
chmod +x install.sh
./install.sh

# Reboot to apply udev rules
sudo reboot

# Activate env and run
source venv/bin/activate
python app.py
```

Access the UI at `http://<pi-ip>:5000` from any device on the same network.

---

## Operational Guide (Room Sweep)

This tool mirrors professional TSCM sweep methodology:

### 1. Pre-Sweep Setup
- Define room dimensions in the UI (meters)
- Set grid resolution (8×8 is good for most rooms; 12×12 for large spaces)
- Connect all hardware, verify ONLINE status in the header

### 2. Start Sweep
- Click **BEGIN SWEEP** — this arms all sensors and starts passive background monitoring
- The grid map activates

### 3. Walk the Grid
- Physically move to each grid position in the room
- Use arrow keys or click the grid to set your current position
- Press **LOG THIS POSITION** (or SPACE/Enter) at each position
- The system runs a full RF + BT + WiFi scan and scores that cell

### 4. Sweep Pattern (CIA/Professional Method)
```
Follow an S-pattern (boustrophedon):
 0,0 → 1,0 → 2,0 → 3,0
                         ↓
 3,1 → 2,1 → 1,1 → 0,1
 ↓
 0,2 → 1,2 → 2,2 → 3,2
```
Cover walls, outlets, smoke detectors, light fixtures, and furniture last.

### 5. Interpreting the Heat Map

| Color | Risk Score | Meaning |
|-------|-----------|---------|
| 🟢 Green | 0–20 | Clean — no anomalies |
| 🟡 Yellow | 20–40 | Low — background noise |
| 🟠 Orange | 40–60 | Medium — investigate further |
| 🔴 Red | 60–100 | HIGH — likely surveillance device |

### 6. On Alert
- A CRITICAL threat flashes the screen border red
- Check the **Threat Analysis** panel for sensor, frequency, MAC, signal strength
- Physical search the red-coded area — prioritize:
  - Outlets, power strips
  - Smoke/CO detectors
  - Clocks, picture frames, USB chargers
  - Air vents, ceiling tiles

---

## Risk Scoring Algorithm

```
Risk = (RF × 0.40) + (BT × 0.30) + (WiFi × 0.30) + corroboration_bonus

RF score  = anomaly count × frequency risk multiplier + signal strength factor
BT score  = closest device RSSI + classification risk
WiFi score = OUI match + SSID pattern + proximity + encryption

Corroboration bonus = +20 pts if 2+ sensors flag the same area
```

---

## Project Structure

```
tscm/
├── app.py                  Main Flask + SocketIO server
├── requirements.txt
├── install.sh              Raspberry Pi setup script
├── scanners/
│   ├── rf_scanner.py       RTL-SDR sweep (88 MHz – 6 GHz)
│   ├── bt_scanner.py       Sniffle / hcitool BLE scanner
│   ├── wifi_scanner.py     Alfa / airodump-ng scanner
│   └── risk_engine.py      Multi-sensor threat scoring
└── templates/
    └── index.html          Tactical heat map UI
```

---

## Notes

- **Simulation mode** runs automatically when hardware is not detected — useful for familiarizing yourself with the UI before a real sweep
- The Pi 3's 1.2 GHz CPU can handle RTL-SDR + BT + WiFi simultaneously but will be busy — close all other apps before sweeping
- RTL-SDR cannot scan above ~1.7 GHz reliably on the V2 dongles; use an Airspy or SDRplay for 2.4/5.8 GHz RF coverage if budget allows
- For professional sweeps, start with a **baseline scan** in a known-clean room, then compare readings at the target location

---

## Legal

This tool is for **defensive** security use only — detecting surveillance devices that may have been placed without your knowledge or consent. Always ensure you have authorization to sweep the premises. Laws around RF monitoring vary by jurisdiction.
