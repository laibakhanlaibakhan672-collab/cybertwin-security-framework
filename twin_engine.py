import os
import random
import re
from datetime import datetime
from urllib.parse import urlparse
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


class NetworkDigitalTwin:
    """
    Digital Twin Cybersecurity Engine with Hybrid Detection,
    URL/Link Inspection, Auto-Mitigation, and Persistent Attack Log Storage.
    """

    def __init__(self, detections_file="detected_attacks.csv"):
        self.detections_file = detections_file

        self.baseline = {
            "normal_packet_rate": 260,
            "max_failed_logins": 2,
            "normal_payload_kb": 850,
            "allowed_ports": [80, 443, 53, 8080],
        }

        self.twin_state = {
            "twin_id": "DT-NET-SEC-01",
            "sync_status": "SYNCHRONIZED",
            "health_status": "SECURE",
            "risk_score": 8,
            "total_packets_analyzed": 0,
            "total_attacks_detected": 0,
            "blocked_ips_count": 0,
            "last_sync_time": datetime.now().strftime("%H:%M:%S"),
        }

        self.traffic_logs = []
        self.alert_logs = self._load_saved_detections()
        self.blocked_ips = set(
            self.alert_logs["source_ip"].dropna().unique().tolist()
        ) if not self.alert_logs.empty and "source_ip" in self.alert_logs.columns else set()
        self.auto_mitigation = True

        if not self.alert_logs.empty:
            self.twin_state["total_attacks_detected"] = len(self.alert_logs)
            self.twin_state["blocked_ips_count"] = len(self.blocked_ips)

        self.ml_model = self._train_baseline_model()

    def _load_saved_detections(self):
        columns = [
            "timestamp", "source_ip", "target_url", "dest_port", "protocol",
            "packet_rate", "failed_logins", "payload_kb",
            "ml_status", "attack_type", "severity", "risk_score", "action_taken"
        ]
        if os.path.exists(self.detections_file):
            try:
                df = pd.read_csv(self.detections_file)
                if not df.empty:
                    for col in columns:
                        if col not in df.columns:
                            df[col] = "N/A"
                    return df[columns]
            except Exception:
                pass
        return pd.DataFrame(columns=columns)

    def _save_detection_record(self, record):
        df_row = pd.DataFrame([record])
        file_exists = os.path.exists(self.detections_file)
        df_row.to_csv(
            self.detections_file,
            mode="a",
            header=not file_exists,
            index=False
        )

    def _train_baseline_model(self):
        rng = np.random.RandomState(42)
        normal_data = pd.DataFrame({
            "packet_rate": rng.randint(100, 380, size=300),
            "failed_logins": rng.choice([0, 1, 2], size=300, p=[0.75, 0.20, 0.05]),
            "payload_kb": rng.randint(120, 1100, size=300),
            "is_allowed_port": np.ones(300)
        })
        model = IsolationForest(contamination=0.05, random_state=42)
        model.fit(normal_data)
        return model

    def generate_packet_stream(self, scenario="Auto"):
        if scenario == "Auto":
            scenario = random.choices(
                ["Normal", "DDoS Flood", "Brute-Force", "Port Scan", "Data Exfiltration"],
                weights=[0.62, 0.12, 0.10, 0.09, 0.07],
                k=1
            )[0]

        if scenario == "Normal":
            src_ip = f"192.168.10.{random.randint(15, 220)}"
            dest_port = random.choice(self.baseline["allowed_ports"])
            packet_rate = random.randint(110, 360)
            failed_logins = random.choice([0, 0, 1])
            payload_kb = random.randint(150, 950)
            protocol = random.choice(["HTTPS", "HTTP", "DNS"])
            target_url = f"https://gateway.local/api/v1/stream"

        elif scenario == "DDoS Flood":
            src_ip = f"45.83.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dest_port = random.choice([80, 443])
            packet_rate = random.randint(1100, 2800)
            failed_logins = random.randint(0, 2)
            payload_kb = random.randint(1400, 3200)
            protocol = "UDP/SYN"
            target_url = f"http://{src_ip}/flood-endpoint"

        elif scenario == "Brute-Force":
            src_ip = f"103.42.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dest_port = 22
            packet_rate = random.randint(320, 620)
            failed_logins = random.randint(6, 20)
            payload_kb = random.randint(200, 550)
            protocol = "SSH"
            target_url = f"ssh://{src_ip}:22/auth"

        elif scenario == "Port Scan":
            src_ip = f"185.220.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dest_port = random.choice([21, 23, 445, 3389, 1433, 5900])
            packet_rate = random.randint(420, 780)
            failed_logins = random.randint(1, 3)
            payload_kb = random.randint(40, 180)
            protocol = "TCP-SYN"
            target_url = f"tcp://{src_ip}:{dest_port}/probe"

        else:
            src_ip = f"192.168.10.{random.randint(200, 250)}"
            dest_port = 443
            packet_rate = random.randint(500, 820)
            failed_logins = 0
            payload_kb = random.randint(4800, 9500)
            protocol = "HTTPS-OUT"
            target_url = "https://external-sync.example/upload"

        return {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "source_ip": src_ip,
            "target_url": target_url,
            "dest_port": dest_port,
            "protocol": protocol,
            "packet_rate": packet_rate,
            "failed_logins": failed_logins,
            "payload_kb": payload_kb,
        }

    def analyze_url_and_detect(self, raw_url):
        """
        Inspects a user-submitted URL/link for suspicious indicators,
        converts telemetry into a Digital Twin event, and runs detection.
        """
        cleaned_url = (raw_url or "").strip()
        if not cleaned_url:
            return None

        if "://" not in cleaned_url:
            cleaned_url = "http://" + cleaned_url

        parsed = urlparse(cleaned_url)
        host = parsed.hostname or "unknown-host"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        protocol = (parsed.scheme or "http").upper()
        full_path = f"{parsed.path or '/'}?{parsed.query or ''}".lower()

        is_ip_host = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
        suspicious_keywords = [
            "login", "verify", "update", "free-gift", "cmd=", "exec=",
            "select+", "union+", "../", "base64", "ngrok", "bit.ly", "tinyurl"
        ]
        matched_keywords = [kw for kw in suspicious_keywords if kw in full_path or kw in host.lower()]
        risky_tlds = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip")
        has_risky_tld = any(host.lower().endswith(tld) for tld in risky_tlds)
        unusual_port = port not in self.baseline["allowed_ports"]

        threat_signals = int(is_ip_host) + len(matched_keywords) + int(has_risky_tld) + int(unusual_port)

        if threat_signals >= 2:
            attack_type = "Malicious / Suspicious URL Link"
            severity = "High" if threat_signals < 3 else "Critical"
            risk_score = min(98, 74 + threat_signals * 7)
            packet_rate = random.randint(880, 1450)
            payload_kb = random.randint(1600, 4900)
            failed_logins = random.randint(3, 8)
        elif threat_signals == 1:
            attack_type = "URL Policy / Port Anomaly"
            severity = "Medium"
            risk_score = 66
            packet_rate = random.randint(420, 650)
            payload_kb = random.randint(900, 1500)
            failed_logins = random.randint(1, 3)
        else:
            attack_type = "Normal Traffic"
            severity = "Low"
            risk_score = random.randint(8, 22)
            packet_rate = random.randint(140, 320)
            payload_kb = random.randint(180, 750)
            failed_logins = 0

        event = {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "source_ip": host,
            "target_url": cleaned_url,
            "dest_port": port,
            "protocol": protocol,
            "packet_rate": packet_rate,
            "failed_logins": failed_logins,
            "payload_kb": payload_kb,
        }
        return self.sync_and_detect(event, forced_attack=attack_type, forced_severity=severity, forced_risk=risk_score)

    def sync_and_detect(self, packet, forced_attack=None, forced_severity=None, forced_risk=None):
        is_allowed_port = 1 if packet["dest_port"] in self.baseline["allowed_ports"] else 0

        features = pd.DataFrame([{
            "packet_rate": packet["packet_rate"],
            "failed_logins": packet["failed_logins"],
            "payload_kb": packet["payload_kb"],
            "is_allowed_port": is_allowed_port
        }])
        ml_prediction = self.ml_model.predict(features)[0]

        attack_type = "Normal Traffic"
        severity = "Low"
        risk_score = random.randint(5, 18)
        action_taken = "Allowed"

        if forced_attack and forced_attack != "Normal Traffic":
            attack_type = forced_attack
            severity = forced_severity or "High"
            risk_score = forced_risk or 85
        elif packet["source_ip"] in self.blocked_ips:
            attack_type = "Blocked Malicious Source"
            severity = "High"
            risk_score = 88
            action_taken = "Dropped by Firewall"
        elif packet["packet_rate"] > 850:
            attack_type = "DDoS / Volumetric Flood"
            severity = "Critical"
            risk_score = 96
        elif packet["failed_logins"] >= 5:
            attack_type = "SSH / Auth Brute-Force"
            severity = "High"
            risk_score = 84
        elif not is_allowed_port:
            attack_type = "Reconnaissance / Port Scan"
            severity = "Medium"
            risk_score = 68
        elif packet["payload_kb"] > 4500:
            attack_type = "Data Exfiltration Attempt"
            severity = "Critical"
            risk_score = 91
        elif ml_prediction == -1:
            attack_type = "Behavioral Anomaly (ML)"
            severity = "Medium"
            risk_score = 72

        if attack_type != "Normal Traffic":
            self.twin_state["health_status"] = "UNDER ATTACK"
            if self.auto_mitigation:
                self.blocked_ips.add(packet["source_ip"])
                action_taken = "IP / Host Auto-Blocked"
            else:
                action_taken = "Alert Logged Only"
        else:
            self.twin_state["health_status"] = "SECURE"

        self.twin_state["total_packets_analyzed"] += packet["packet_rate"]
        self.twin_state["risk_score"] = risk_score
        self.twin_state["blocked_ips_count"] = len(self.blocked_ips)
        self.twin_state["last_sync_time"] = packet["timestamp"]

        record = {
            **packet,
            "ml_status": "Anomaly" if ml_prediction == -1 else "Normal",
            "attack_type": attack_type,
            "severity": severity,
            "risk_score": risk_score,
            "action_taken": action_taken
        }

        self.traffic_logs.append(record)

        if attack_type != "Normal Traffic":
            self._save_detection_record(record)
            self.alert_logs = self._load_saved_detections()
            self.twin_state["total_attacks_detected"] = len(self.alert_logs)

        return record

    def clear_saved_detections(self):
        if os.path.exists(self.detections_file):
            os.remove(self.detections_file)
        self.alert_logs = self._load_saved_detections()
        self.blocked_ips = set()
        self.twin_state["total_attacks_detected"] = 0
        self.twin_state["blocked_ips_count"] = 0

    def reset_twin(self):
        saved_file = self.detections_file
        self.__init__(detections_file=saved_file)
