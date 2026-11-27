import random
from datetime import datetime
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


class NetworkDigitalTwin:
    """
    Professional Digital Twin Cybersecurity Engine
    Combines Baseline Behavioral Modeling + Isolation Forest ML + Auto-Mitigation
    """

    def __init__(self):
        # 1. Digital Twin Normal Behavioral Baseline
        self.baseline = {
            "normal_packet_rate": 260,
            "max_failed_logins": 2,
            "normal_payload_kb": 850,
            "allowed_ports": [80, 443, 53, 8080],
        }

        # 2. Digital Twin Live Mirrored State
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

        # 3. Logs & Active Firewall State
        self.traffic_logs = []
        self.alert_logs = []
        self.blocked_ips = set()
        self.auto_mitigation = True

        # 4. Train Lightweight Anomaly Detection Model on Normal Baseline Data
        self.ml_model = self._train_baseline_model()

    def _train_baseline_model(self):
        """Trains an Isolation Forest model on synthetic normal network traffic."""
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
        """Simulates incoming traffic from the physical network infrastructure."""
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

        elif scenario == "DDoS Flood":
            src_ip = f"45.83.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dest_port = random.choice([80, 443])
            packet_rate = random.randint(1100, 2800)
            failed_logins = random.randint(0, 2)
            payload_kb = random.randint(1400, 3200)
            protocol = "UDP/SYN"

        elif scenario == "Brute-Force":
            src_ip = f"103.42.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dest_port = 22
            packet_rate = random.randint(320, 620)
            failed_logins = random.randint(6, 20)
            payload_kb = random.randint(200, 550)
            protocol = "SSH"

        elif scenario == "Port Scan":
            src_ip = f"185.220.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dest_port = random.choice([21, 23, 445, 3389, 1433, 5900])
            packet_rate = random.randint(420, 780)
            failed_logins = random.randint(1, 3)
            payload_kb = random.randint(40, 180)
            protocol = "TCP-SYN"

        else:  # Data Exfiltration
            src_ip = f"192.168.10.{random.randint(200, 250)}"
            dest_port = 443
            packet_rate = random.randint(500, 820)
            failed_logins = 0
            payload_kb = random.randint(4800, 9500)
            protocol = "HTTPS-OUT"

        return {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "source_ip": src_ip,
            "dest_port": dest_port,
            "protocol": protocol,
            "packet_rate": packet_rate,
            "failed_logins": failed_logins,
            "payload_kb": payload_kb,
        }

    def sync_and_detect(self, packet):
        """
        Mirrors the packet inside the Digital Twin and runs Hybrid Detection (ML + Rules).
        """
        is_allowed_port = 1 if packet["dest_port"] in self.baseline["allowed_ports"] else 0

        # ML Anomaly Score (-1 = Anomaly, 1 = Normal)
        features = pd.DataFrame([{
            "packet_rate": packet["packet_rate"],
            "failed_logins": packet["failed_logins"],
            "payload_kb": packet["payload_kb"],
            "is_allowed_port": is_allowed_port
        }])
        ml_prediction = self.ml_model.predict(features)[0]

        attack_type = "Normal Traffic"
        severity = "Safe"
        risk_score = random.randint(5, 18)
        action_taken = "Allowed"

        # Hybrid Signature + Behavioral Twin Checks
        if packet["source_ip"] in self.blocked_ips:
            attack_type = "Blocked Malicious Source"
            severity = "High"
            risk_score = 88
            action_taken = "Dropped by Twin Firewall"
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
            attack_type = "Zero-Day Behavioral Anomaly (ML)"
            severity = "Medium"
            risk_score = 72

        # Autonomous Mitigation in Digital Twin
        if attack_type != "Normal Traffic":
            self.twin_state["health_status"] = "UNDER ATTACK"
            self.twin_state["total_attacks_detected"] += 1
            if self.auto_mitigation:
                self.blocked_ips.add(packet["source_ip"])
                action_taken = "IP Auto-Blocked"
            else:
                action_taken = "Alert Logged Only"
        else:
            self.twin_state["health_status"] = "SECURE"

        # Update Twin Telemetry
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
            self.alert_logs.append(record)

        return record

    def reset_twin(self):
        self.__init__()
