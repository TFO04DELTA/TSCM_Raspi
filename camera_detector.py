"""
Camera Detector — TSCM FLIR / IP / Covert Camera Scanner
Detects hidden cameras via:
  1. Network port scan (nmap) for camera management ports
  2. RTSP stream probing (common hidden cam streams)
  3. SSDP/UPnP device discovery
  4. ONVIF WS-Discovery (IP camera standard)
  5. Known camera OUI database

Requires: nmap, python-nmap
  sudo apt install nmap && pip install python-nmap netifaces
"""

import subprocess, shutil, socket, random, time, re, threading
from typing import Optional

CAMERA_PORTS = {
    80:"HTTP cam UI", 443:"HTTPS cam UI", 554:"RTSP stream",
    1935:"RTMP", 7070:"RTSP alt", 8000:"HTTP alt", 8080:"HTTP proxy",
    8443:"HTTPS alt", 8554:"RTSP alt", 9000:"Cam mgmt",
    34567:"Dahua DVR", 37777:"Dahua DVR2",
}

RTSP_PATHS = [
    "/","/live","/live/ch00_0",
    "/cam/realmonitor?channel=1&subtype=0",
    "/h264/ch1/main/av_stream",
    "/stream1","/video1","/11","/12",
    "/ch0_unicast_firststream",
]

CAMERA_OUI_DB = {
    "E8:AB:FA":("Hikvision","CRITICAL"), "C0:56:E3":("Hikvision","CRITICAL"),
    "D0:C0:BF":("Hikvision","CRITICAL"), "44:19:B6":("Hikvision","CRITICAL"),
    "4C:11:AE":("Dahua","CRITICAL"),     "90:02:A9":("Dahua","CRITICAL"),
    "00:40:8C":("Axis","HIGH"),          "AC:CC:8E":("Axis","HIGH"),
    "EC:71:DB":("Reolink","HIGH"),       "C8:C2:FA":("Reolink","HIGH"),
    "18:FE:34":("Espressif/DIY","HIGH"), "AC:67:B2":("Espressif/DIY","HIGH"),
    "24:62:AB":("Espressif/DIY","HIGH"), "60:01:94":("Espressif/DIY","HIGH"),
    "30:AE:A4":("Espressif/DIY","HIGH"), "B4:E6:2D":("Espressif/DIY","HIGH"),
    "A0:20:A6":("Espressif/DIY","HIGH"), "8C:AA:B5":("Espressif/DIY","HIGH"),
    "C8:02:10":("Vstarcam","CRITICAL"),  "EC:1A:59":("Vstarcam","CRITICAL"),
    "9C:8E:CD":("Amcrest","HIGH"),       "2C:AA:8E":("Wyze","MEDIUM"),
    "50:02:91":("Generic IP Cam","HIGH"),"C4:6E:1F":("Generic IP Cam","HIGH"),
}

SSDP_MSG = (
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
    "MAN: \"ssdp:discover\"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n"
).encode()

WSD_PROBE = (
    '<?xml version="1.0"?><Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">'
    '<Header><wsa:MessageID xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    'uuid:a7d2d114-be56-4e00-b07b-24a3792b3b41</wsa:MessageID>'
    '<wsa:To xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    'urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
    '<wsa:Action xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action></Header>'
    '<Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
    '<Types>dn:NetworkVideoTransmitter</Types></Probe></Body></Envelope>'
).encode()


class CameraDetector:
    def __init__(self):
        self._nmap_ok = shutil.which("nmap") is not None
        self.available = True
        self._local_ip = "192.168.1.100"
        self._network  = "192.168.1.0/24"
        self._detect_network()

    def _detect_network(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            self._local_ip = s.getsockname()[0]
            s.close()
            p = self._local_ip.split(".")
            self._network = f"{p[0]}.{p[1]}.{p[2]}.0/24"
        except Exception:
            pass

    # ── Public API ────────────────────────────────────────────────────────────
    def scan(self) -> dict:
        if not self._nmap_ok:
            return self._simulated_scan()
        results = {
            "network_cameras": [], "rtsp_streams": [],
            "upnp_devices": [],    "onvif_cameras": [],
            "all_threats": [],     "scan_network": self._network,
            "local_ip": self._local_ip, "source": "hardware",
        }
        threads = [
            threading.Thread(target=self._nmap_scan,      args=(results,), daemon=True),
            threading.Thread(target=self._ssdp_discover,  args=(results,), daemon=True),
            threading.Thread(target=self._onvif_discover, args=(results,), daemon=True),
        ]
        for t in threads: t.start()
        for t in threads: t.join(timeout=35)
        self._rtsp_probe(results)
        results["all_threats"] = self._build_threats(results)
        return results

    def quick_check(self) -> dict:
        if not self._nmap_ok:
            return {"all_threats": [], "upnp_devices": [], "onvif_cameras": []}
        r = {"upnp_devices": [], "onvif_cameras": [], "all_threats": []}
        self._ssdp_discover(r, 3)
        self._onvif_discover(r, 3)
        r["all_threats"] = self._build_threats(r)
        return r

    # ── nmap ──────────────────────────────────────────────────────────────────
    def _nmap_scan(self, results: dict):
        try:
            import nmap
            nm = nmap.PortScanner()
            ports = ",".join(str(p) for p in CAMERA_PORTS)
            nm.scan(hosts=self._network,
                    arguments=f"-p {ports} --open -T4 --host-timeout 10s -sV",
                    timeout=60)
            cams = []
            for host in nm.all_hosts():
                if nm[host].state() != "up": continue
                open_p = []
                for port, info in nm[host].get("tcp", {}).items():
                    if info["state"] == "open":
                        open_p.append({"port": port,
                                       "product": info.get("product",""),
                                       "version": info.get("version","")})
                if not open_p: continue
                score, reasons = self._score_ports(open_p)
                if score > 0:
                    cams.append({"ip": host, "open_ports": open_p,
                                 "cam_score": score, "reasons": reasons,
                                 "severity": "CRITICAL" if score>=70 else "HIGH"})
            results["network_cameras"] = cams
        except Exception:
            results["network_cameras"] = []

    def _score_ports(self, ports):
        score, reasons = 0, []
        p_nums = {p["port"] for p in ports}
        if 554 in p_nums:
            score += 40; reasons.append("RTSP port 554 open")
        if 34567 in p_nums or 37777 in p_nums:
            score += 45; reasons.append("Dahua DVR port open")
        if 80 in p_nums and 554 in p_nums:
            score += 20; reasons.append("HTTP + RTSP — classic IP camera")
        for p in ports:
            prod = (p.get("product","")+" "+p.get("version","")).lower()
            if any(k in prod for k in ["hikvision","dahua","camera","vstarcam","axis"]):
                score += 40; reasons.append(f"Camera banner: {p['product']}"); break
        return score, reasons

    # ── RTSP probing ──────────────────────────────────────────────────────────
    def _rtsp_probe(self, results: dict):
        streams = []
        for cam in results.get("network_cameras", []):
            for path in RTSP_PATHS[:6]:
                s = self._try_rtsp(cam["ip"], 554, path)
                if s:
                    streams.append(s); break
        results["rtsp_streams"] = streams

    def _try_rtsp(self, host, port, path):
        try:
            s = socket.socket()
            s.settimeout(2)
            s.connect((host, port))
            s.sendall(f"OPTIONS rtsp://{host}{path} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
            r = s.recv(512).decode(errors="replace")
            s.close()
            if "RTSP/1.0" in r:
                return {"ip": host, "url": f"rtsp://{host}{path}", "banner": r[:100]}
        except Exception:
            pass
        return None

    # ── SSDP ─────────────────────────────────────────────────────────────────
    def _ssdp_discover(self, results: dict, timeout: float = 5.0):
        devices = []
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
            sock.settimeout(timeout)
            sock.sendto(SSDP_MSG, ("239.255.255.250", 1900))
            dead = time.time() + timeout
            while time.time() < dead:
                try:
                    data, addr = sock.recvfrom(4096)
                    resp = data.decode(errors="replace")
                    cam_kw = ["camera","ipcam","nvr","dvr","hikvision","dahua","vstarcam","foscam"]
                    is_cam = any(k in resp.lower() for k in cam_kw)
                    srv = re.search(r"SERVER:\s*(.+)", resp, re.I)
                    if is_cam or srv:
                        loc = re.search(r"LOCATION:\s*(.+)", resp, re.I)
                        devices.append({
                            "ip": addr[0],
                            "server": srv.group(1).strip() if srv else "",
                            "location": loc.group(1).strip() if loc else "",
                            "is_camera": is_cam,
                            "severity": "HIGH" if is_cam else "LOW",
                        })
                except socket.timeout:
                    break
            sock.close()
        except Exception:
            pass
        results["upnp_devices"] = devices

    # ── ONVIF ────────────────────────────────────────────────────────────────
    def _onvif_discover(self, results: dict, timeout: float = 5.0):
        cams = []
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
            sock.settimeout(timeout)
            sock.sendto(WSD_PROBE, ("239.255.255.250", 3702))
            dead = time.time() + timeout
            while time.time() < dead:
                try:
                    data, addr = sock.recvfrom(65535)
                    resp = data.decode(errors="replace")
                    if "NetworkVideoTransmitter" in resp or "onvif" in resp.lower():
                        url = re.search(r"(http://[\d.:]+(?:/\w+)*)", resp)
                        cams.append({
                            "ip": addr[0],
                            "url": url.group(1) if url else f"http://{addr[0]}",
                            "severity": "CRITICAL",
                        })
                except socket.timeout:
                    break
            sock.close()
        except Exception:
            pass
        results["onvif_cameras"] = cams

    # ── Threat build ──────────────────────────────────────────────────────────
    def _build_threats(self, results: dict) -> list:
        threats = []
        seen = set()
        for cam in results.get("network_cameras", []):
            ip = cam["ip"]
            if ip in seen: continue
            seen.add(ip)
            threats.append({
                "type":"camera","severity":cam.get("severity","HIGH"),
                "label":"Network Camera Detected","ip":ip,
                "detail":" | ".join(cam.get("reasons",[])[:2]),
                "risk_score":min(cam.get("cam_score",50),100),"sensor":"Network Scan",
            })
        for s in results.get("rtsp_streams",[]):
            ip = s["ip"]
            if ip in seen: continue
            seen.add(ip)
            threats.append({
                "type":"camera","severity":"CRITICAL",
                "label":"Live RTSP Video Stream","ip":ip,
                "detail":f"Active stream at {s['url']}",
                "risk_score":90,"sensor":"RTSP Probe",
            })
        for c in results.get("onvif_cameras",[]):
            ip = c["ip"]
            if ip in seen: continue
            seen.add(ip)
            threats.append({
                "type":"camera","severity":"CRITICAL",
                "label":"ONVIF Camera Discovered","ip":ip,
                "detail":"Confirmed by ONVIF WS-Discovery probe","risk_score":95,"sensor":"ONVIF",
            })
        for d in results.get("upnp_devices",[]):
            if d.get("is_camera") and d["ip"] not in seen:
                seen.add(d["ip"])
                threats.append({
                    "type":"camera","severity":"HIGH",
                    "label":"UPnP Camera Announced","ip":d["ip"],
                    "detail":f"UPnP server: {d.get('server','')}",
                    "risk_score":70,"sensor":"UPnP/SSDP",
                })
        return sorted(threats, key=lambda t: t.get("risk_score",0), reverse=True)

    # ── Simulation ────────────────────────────────────────────────────────────
    def _simulated_scan(self) -> dict:
        cams, rtsp, threats = [], [], []
        if random.random() < 0.12:
            ip = f"192.168.1.{random.randint(101,199)}"
            cams.append({"ip":ip,"open_ports":[{"port":554,"product":"Vstarcam","version":""},
                                                {"port":80,"product":"ICSee","version":""}],
                         "cam_score":88,"reasons":["RTSP port 554","Camera banner: Vstarcam"],
                         "severity":"CRITICAL"})
            rtsp.append({"ip":ip,"url":f"rtsp://{ip}/live","banner":"RTSP/1.0 200 OK"})
            threats.append({"type":"camera","severity":"CRITICAL",
                            "label":"Covert WiFi Camera Detected","ip":ip,
                            "detail":"RTSP port 554 | Camera banner: Vstarcam",
                            "risk_score":90,"sensor":"Simulation"})
        return {"network_cameras":cams,"rtsp_streams":rtsp,"upnp_devices":[],
                "onvif_cameras":[],"all_threats":threats,
                "scan_network":self._network,"local_ip":self._local_ip,"source":"simulation"}
