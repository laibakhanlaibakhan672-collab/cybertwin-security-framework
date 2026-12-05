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
    URL Inspection, Custom Thresholds, What-If Simulation,
    Interactive Firewall Status Selection, Incident Reporting,
    Full History Persistence, Attack CSV Persistence,
    and Persistent Search History Table.
    """

    def __init__(
        self,
        detections_file="detected_attacks.csv",
        history_file="traffic_history.csv",
        search_history_file="search_history.csv",
    ):
        self.detections_file = detections_file
        self.history_file = history_file
        self.search_history_file = search_history_file

        self.history_columns = [
            "timestamp", "source_ip", "target_url", "dest_port", "protocol",
            "packet_rate", "failed_logins", "payload_kb",
            "ml_status", "attack_type", "severity", "risk_score", "action_taken"
        ]

        self.search_history_columns = [
            "searched_at", "searched_url", "host", "protocol", "port",
            "attack_type", "severity", "risk_score", "action_taken"
        ]

        self.baseline = {
            "normal_packet_rate": 260,
            "packet_rate_threshold": 850,
            "max_failed_logins": 5,
            "normal_payload_kb": 850,
            "max_payload_kb": 4500,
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

        self.traffic_logs = self._load_saved_history()
        self.alert_logs = self._load_saved_detections()
        self.search_history_logs = self._load_saved_search_history()

        self.blocked_ips = set(
            self.alert_logs["source_ip"].dropna().unique().tolist()
        ) if not self.alert_logs.empty and "source_ip" in self.alert_logs.columns else set()
        self.known_hosts = set(self.blocked_ips)
        if not self.traffic_logs.empty and "source_ip" in self.traffic_logs.columns:
            self.known_hosts.update(self.traffic_logs["source_ip"].dropna().unique().tolist())

        self.auto_mitigation = True

        if not self.traffic_logs.empty and "packet_rate" in self.traffic_logs.columns:
            self.twin_state["total_packets_analyzed"] = int(
                pd.to_numeric(self.traffic_logs["packet_rate"], errors="coerce").fillna(0).sum()
            )
            last_row = self.traffic_logs.iloc[-1]
            self.twin_state["risk_score"] = int(pd.to_numeric(last_row.get("risk_score", 8), errors="coerce") or 8)
            self.twin_state["last_sync_time"] = str(last_row.get("timestamp", datetime.now().strftime("%H:%M:%S")))

        if not self.alert_logs.empty:
            self.twin_state["total_attacks_detected"] = len(self.alert_logs)
        self._refresh_blocked_count()

        self.ml_model = self._train_baseline_model()

    def _load_csv_with_schema(self, filepath, columns):
        if os.path.exists(filepath):
            try:
                df = pd.read_csv(filepath)
                if not df.empty:
                    for col in columns:
                        if col not in df.columns:
                            df[col] = "N/A"
                    return df[columns]
            except Exception:
                pass
        return pd.DataFrame(columns=columns)

    def _load_saved_history(self):
        return self._load_csv_with_schema(self.history_file, self.history_columns)

    def _load_saved_detections(self):
        return self._load_csv_with_schema(self.detections_file, self.history_columns)

    def _load_saved_search_history(self):
        return self._load_csv_with_schema(self.search_history_file, self.search_history_columns)

    def _append_to_csv(self, filepath, record, columns):
        df_row = pd.DataFrame([record])[columns]
        file_exists = os.path.exists(filepath)
        df_row.to_csv(
            filepath,
            mode="a",
            header=not file_exists,
            index=False
        )

    def _save_history_record(self, record):
        self._append_to_csv(self.history_file, record, self.history_columns)

    def _save_detection_record(self, record):
        self._append_to_csv(self.detections_file, record, self.history_columns)

    def _save_search_record(self, record):
        self._append_to_csv(self.search_history_file, record, self.search_history_columns)

    def _refresh_blocked_count(self):
        self.twin_state["blocked_ips_count"] = len(self.blocked_ips)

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

    def update_thresholds(self, packet_rate_threshold=None, max_failed_logins=None):
        if packet_rate_threshold is not None:
            self.baseline["packet_rate_threshold"] = int(packet_rate_threshold)
        if max_failed_logins is not None:
            self.baseline["max_failed_logins"] = int(max_failed_logins)

    def block_host(self, host_or_ip):
        cleaned = (host_or_ip or "").strip()
        if cleaned:
            self.known_hosts.add(cleaned)
            self.blocked_ips.add(cleaned)
            self._refresh_blocked_count()
            return True
        return False

    def unblock_host(self, host_or_ip):
        cleaned = (host_or_ip or "").strip()
        if cleaned:
            self.known_hosts.add(cleaned)
            self.blocked_ips.discard(cleaned)
            self._refresh_blocked_count()
            return True
        return False

    def set_host_status(self, host_or_ip, status):
        if status == "Blocked":
            return self.block_host(host_or_ip)
        elif status == "Unblocked":
            return self.unblock_host(host_or_ip)
        return False

    def get_firewall_table_df(self):
        hosts = sorted(self.known_hosts | self.blocked_ips)
        rows = []
        for h in hosts:
            rows.append({
                "Host / IP": h,
                "Status": "Blocked" if h in self.blocked_ips else "Unblocked"
            })
        return pd.DataFrame(rows, columns=["Host / IP", "Status"])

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
            target_url = "https://gateway.local/api/v1/stream"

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
        cleaned_url = (raw_url or "").strip()
        if not cleaned_url:
            return None

        normalized_url = cleaned_url if "://" in cleaned_url else "http://" + cleaned_url

        parsed = urlparse(normalized_url)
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

        now_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        short_time = datetime.now().strftime("%H:%M:%S")

        event = {
            "timestamp": short_time,
            "source_ip": host,
            "target_url": normalized_url,
            "dest_port": port,
            "protocol": protocol,
            "packet_rate": packet_rate,
            "failed_logins": failed_logins,
            "payload_kb": payload_kb,
        }
        record = self.sync_and_detect(
            event,
            forced_attack=attack_type,
            forced_severity=severity,
            forced_risk=risk_score
        )

        search_entry = {
            "searched_at": now_time,
            "searched_url": cleaned_url,
            "host": host,
            "protocol": protocol,
            "port": port,
            "attack_type": record["attack_type"],
            "severity": record["severity"],
            "risk_score": record["risk_score"],
            "action_taken": record["action_taken"],
        }
        self._save_search_record(search_entry)
        self.search_history_logs = self._load_saved_search_history()

        return record

    def simulate_what_if(self, scenario, mitigation_enabled=True, rate_threshold=None, login_threshold=None):
        active_rate_thresh = int(rate_threshold) if rate_threshold is not None else self.baseline["packet_rate_threshold"]
        active_login_thresh = int(login_threshold) if login_threshold is not None else self.baseline["max_failed_logins"]

        sample_pkt = self.generate_packet_stream(scenario)
        is_allowed_port = sample_pkt["dest_port"] in self.baseline["allowed_ports"]

        detected_threat = "Normal Traffic"
        base_risk = 14

        if sample_pkt["packet_rate"] > active_rate_thresh:
            detected_threat = "DDoS / Volumetric Flood"
            base_risk = 95
        elif sample_pkt["failed_logins"] >= active_login_thresh:
            detected_threat = "SSH / Auth Brute-Force"
            base_risk = 84
        elif not is_allowed_port:
            detected_threat = "Reconnaissance / Port Scan"
            base_risk = 68
        elif sample_pkt["payload_kb"] > self.baseline["max_payload_kb"]:
            detected_threat = "Data Exfiltration Attempt"
            base_risk = 90

        if detected_threat == "Normal Traffic":
            post_mitigation_risk = base_risk
            outcome = "Allowed (Within Baseline)"
        elif mitigation_enabled:
            post_mitigation_risk = max(18, base_risk - 65)
            outcome = f"Mitigated: {sample_pkt['source_ip']} Blocked by Twin Policy"
        else:
            post_mitigation_risk = base_risk
            outcome = f"Unmitigated Exposure on {sample_pkt['source_ip']}"

        return {
            "scenario": scenario,
            "source_ip": sample_pkt["source_ip"],
            "packet_rate": sample_pkt["packet_rate"],
            "failed_logins": sample_pkt["failed_logins"],
            "detected_threat": detected_threat,
            "pre_mitigation_risk": base_risk,
            "post_mitigation_risk": post_mitigation_risk,
            "outcome": outcome
        }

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
        elif packet["packet_rate"] > self.baseline["packet_rate_threshold"]:
            attack_type = "DDoS / Volumetric Flood"
            severity = "Critical"
            risk_score = 96
        elif packet["failed_logins"] >= self.baseline["max_failed_logins"]:
            attack_type = "SSH / Auth Brute-Force"
            severity = "High"
            risk_score = 84
        elif not is_allowed_port:
            attack_type = "Reconnaissance / Port Scan"
            severity = "Medium"
            risk_score = 68
        elif packet["payload_kb"] > self.baseline["max_payload_kb"]:
            attack_type = "Data Exfiltration Attempt"
            severity = "Critical"
            risk_score = 91
        elif ml_prediction == -1:
            attack_type = "Behavioral Anomaly (ML)"
            severity = "Medium"
            risk_score = 72

        self.known_hosts.add(packet["source_ip"])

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
        self.twin_state["last_sync_time"] = packet["timestamp"]
        self._refresh_blocked_count()

        record = {
            **packet,
            "ml_status": "Anomaly" if ml_prediction == -1 else "Normal",
            "attack_type": attack_type,
            "severity": severity,
            "risk_score": risk_score,
            "action_taken": action_taken
        }

        self._save_history_record(record)
        self.traffic_logs = self._load_saved_history()

        if attack_type != "Normal Traffic":
            self._save_detection_record(record)
            self.alert_logs = self._load_saved_detections()
            self.twin_state["total_attacks_detected"] = len(self.alert_logs)

        return record

    def generate_incident_report_text(self):
        lines = [
            "DIGITAL TWIN CYBERSECURITY FRAMEWORK - INCIDENT SUMMARY REPORT",
            f"Generated At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Digital Twin ID: {self.twin_state['twin_id']}",
            f"Current Health Status: {self.twin_state['health_status']}",
            f"Current Risk Score: {self.twin_state['risk_score']} / 100",
            f"Total Packets Analyzed: {self.twin_state['total_packets_analyzed']}",
            f"Total History Records: {len(self.traffic_logs)}",
            f"Total Saved Searches: {len(self.search_history_logs)}",
            f"Total Saved Detections: {self.twin_state['total_attacks_detected']}",
            f"Blocked Hosts / IPs Count: {len(self.blocked_ips)}",
            "",
            "ACTIVE THRESHOLDS:",
            f"- Packet Rate Threshold: {self.baseline['packet_rate_threshold']} pkt/s",
            f"- Max Failed Logins Threshold: {self.baseline['max_failed_logins']}",
            f"- Allowed Ports: {self.baseline['allowed_ports']}",
            "",
            "BLOCKED HOSTS / IPS:",
        ]
        if self.blocked_ips:
            for item in sorted(self.blocked_ips):
                lines.append(f"- {item}")
        else:
            lines.append("- None")

        lines.append("")
        lines.append("RECENT SAVED DETECTIONS:")
        if not self.alert_logs.empty:
            for _, row in self.alert_logs.tail(20).iloc[::-1].iterrows():
                lines.append(
                    f"[{row.get('timestamp', 'N/A')}] {row.get('attack_type', 'N/A')} | "
                    f"Source: {row.get('source_ip', 'N/A')} | URL: {row.get('target_url', 'N/A')} | "
                    f"Severity: {row.get('severity', 'N/A')} | Risk: {row.get('risk_score', 'N/A')} | "
                    f"Action: {row.get('action_taken', 'N/A')}"
                )
        else:
            lines.append("- No recorded attacks.")

        return "\n".join(lines)

    def clear_search_history(self):
        if os.path.exists(self.search_history_file):
            os.remove(self.search_history_file)
        self.search_history_logs = self._load_saved_search_history()

    def clear_full_history(self):
        if os.path.exists(self.history_file):
            os.remove(self.history_file)
        self.traffic_logs = self._load_saved_history()
        self.twin_state["total_packets_analyzed"] = 0

    def clear_saved_detections(self):
        if os.path.exists(self.detections_file):
            os.remove(self.detections_file)
        self.alert_logs = self._load_saved_detections()
        self.blocked_ips = set()
        self.twin_state["total_attacks_detected"] = 0
        self._refresh_blocked_count()

    def reset_twin(self):
        det_file = self.detections_file
        hist_file = self.history_file
        search_file = self.search_history_file
        self.__init__(
            detections_file=det_file,
            history_file=hist_file,
            search_history_file=search_file,
        )
