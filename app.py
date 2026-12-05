import time
import pandas as pd
import streamlit as st
from twin_engine import NetworkDigitalTwin

st.set_page_config(
    page_title="Digital Twin Network Security Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    .stApp, .stMarkdown, p, label, input, button, select, textarea, table, th, td, [data-testid="stMetricValue"], [data-testid="stMetricLabel"] {
        font-family: Calibri, "Carlito", sans-serif !important;
        font-size: 15px !important;
    }

    [data-testid="stIconMaterial"], .material-icons, .material-symbols-rounded {
        font-family: "Material Symbols Rounded", "Material Icons" !important;
    }

    .stApp {
        background-color: #ffffff !important;
        color: #111111 !important;
    }

    [data-testid="stSidebar"] {
        background-color: #f4f4f4 !important;
        border-right: 1px solid #cccccc !important;
    }

    .top-banner {
        background-color: #111111 !important;
        color: #ffffff !important;
        padding: 18px 22px;
        border: 1px solid #111111;
        margin-bottom: 18px;
    }

    .top-banner h1 {
        color: #ffffff !important;
        font-size: 22px !important;
        font-weight: 700 !important;
        margin: 0 0 6px 0 !important;
        line-height: 1.3 !important;
    }

    .top-banner p {
        color: #f0f0f0 !important;
        font-size: 15px !important;
        margin: 0 !important;
        line-height: 1.4 !important;
    }

    .status-box {
        border: 1.5px solid #111111;
        padding: 10px 12px;
        text-align: center;
        font-weight: 700;
        background-color: #ffffff;
        color: #111111 !important;
    }

    .status-box-alert {
        border: 1.5px solid #111111;
        padding: 10px 12px;
        text-align: center;
        font-weight: 700;
        background-color: #111111;
        color: #ffffff !important;
    }

    div[data-testid="stMetricValue"] {
        font-size: 20px !important;
        font-weight: 700 !important;
        color: #111111 !important;
    }

    div[data-testid="stMetricLabel"] {
        font-size: 15px !important;
        color: #222222 !important;
    }

    [data-testid="stDataFrame"], [data-testid="stDataEditor"] {
        border: 1px solid #111111 !important;
    }

    [data-testid="stDataFrame"] [role="columnheader"], [data-testid="stDataEditor"] [role="columnheader"] {
        background-color: #111111 !important;
        color: #ffffff !important;
        font-weight: 700 !important;
        font-size: 15px !important;
    }

    [data-testid="stDataFrame"] [role="gridcell"], [data-testid="stDataEditor"] [role="gridcell"] {
        color: #111111 !important;
        background-color: #ffffff !important;
        font-size: 15px !important;
    }

    .stButton > button, .stDownloadButton > button {
        background-color: #ffffff !important;
        color: #111111 !important;
        border: 1px solid #111111 !important;
        border-radius: 2px !important;
        font-weight: 600 !important;
    }

    .stButton > button:hover, .stDownloadButton > button:hover {
        background-color: #111111 !important;
        color: #ffffff !important;
        border: 1px solid #111111 !important;
    }
</style>
""", unsafe_allow_html=True)

if "twin" not in st.session_state:
    st.session_state.twin = NetworkDigitalTwin()
    existing_logs = getattr(st.session_state.twin, "traffic_logs", [])
    is_empty = existing_logs.empty if hasattr(existing_logs, "empty") else len(existing_logs) == 0
    if is_empty:
        for _ in range(10):
            pkt = st.session_state.twin.generate_packet_stream("Normal")
            st.session_state.twin.sync_and_detect(pkt)

if "whatif_result" not in st.session_state:
    st.session_state.whatif_result = None

twin = st.session_state.twin
fw_current_df = twin.get_firewall_table_df()
unblocked_count = int((fw_current_df["Status"] == "Unblocked").sum()) if not fw_current_df.empty else 0

st.markdown("""
<div class="top-banner">
    <h1>Digital Twin-Based Cybersecurity Framework</h1>
    <p>Real-Time Network Traffic Monitoring, URL Inspection, What-If Simulation, and Automated Mitigation</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.subheader("Control Panel")
    st.write(f"Twin ID: {twin.twin_state['twin_id']}")
    st.write(f"Last Sync: {twin.twin_state['last_sync_time']}")

    twin.auto_mitigation = st.toggle("Enable Auto Blocking", value=twin.auto_mitigation)

    scenario = st.selectbox(
        "Traffic Scenario",
        ["Auto", "Normal", "DDoS Flood", "Brute-Force", "Port Scan", "Data Exfiltration"]
    )

    col_a, col_b = st.columns(2)
    with col_a:
        if st.button("Step Packet", use_container_width=True):
            pkt = twin.generate_packet_stream(scenario)
            twin.sync_and_detect(pkt)
    with col_b:
        if st.button("Run 10x", use_container_width=True):
            for _ in range(10):
                pkt = twin.generate_packet_stream(scenario)
                twin.sync_and_detect(pkt)

    live_stream = st.toggle("Live Stream Mode", value=False)

    st.divider()
    st.subheader("Detection Thresholds")
    rate_thresh = st.slider(
        "Packet Rate Threshold (pkt/s)",
        min_value=300,
        max_value=2000,
        value=int(twin.baseline["packet_rate_threshold"]),
        step=50
    )
    login_thresh = st.slider(
        "Max Failed Logins",
        min_value=2,
        max_value=15,
        value=int(twin.baseline["max_failed_logins"]),
        step=1
    )
    twin.update_thresholds(packet_rate_threshold=rate_thresh, max_failed_logins=login_thresh)

    st.divider()
    if st.button("Reset Session State", use_container_width=True):
        twin.reset_twin()
        st.session_state.whatif_result = None
        st.rerun()

    if st.button("Clear Saved Detections", use_container_width=True):
        twin.clear_saved_detections()
        st.rerun()

    if st.button("Clear Full History", use_container_width=True):
        twin.clear_full_history()
        st.rerun()

    if st.button("Clear Search History", use_container_width=True):
        twin.clear_search_history()
        st.rerun()

state = twin.twin_state
k1, k2, k3, k4, k5, k6 = st.columns(6)

with k1:
    st.write("System Status")
    if state["health_status"] == "SECURE":
        st.markdown('<div class="status-box">SECURE / SYNCED</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="status-box-alert">ATTACK DETECTED</div>', unsafe_allow_html=True)

with k2:
    st.metric("Risk Score", f"{state['risk_score']} / 100")

with k3:
    st.metric("Packets Analyzed", f"{state['total_packets_analyzed']:,}")

with k4:
    st.metric("Saved Detections", state["total_attacks_detected"])

with k5:
    st.metric("Blocked Hosts/IPs", state["blocked_ips_count"])

with k6:
    st.metric("Unblocked Hosts/IPs", unblocked_count)

st.divider()

st.subheader("URL / Link Threat Detection")
url_col, btn_col = st.columns([4, 1])
with url_col:
    target_link = st.text_input(
        "Enter Link / URL to Inspect",
        placeholder="e.g. https://example.com/login?redirect=http://185.220.10.5/auth"
    )
with btn_col:
    st.write("")
    st.write("")
    inspect_clicked = st.button("Scan Link", use_container_width=True)

if inspect_clicked:
    if target_link.strip():
        result = twin.analyze_url_and_detect(target_link)
        if result:
            if result["attack_type"] != "Normal Traffic":
                st.warning(
                    f"Detection: {result['attack_type']} | Severity: {result['severity']} | "
                    f"Risk Score: {result['risk_score']}/100 | Action: {result['action_taken']}"
                )
            else:
                st.info(
                    f"Result: {result['attack_type']} | Risk Score: {result['risk_score']}/100 | "
                    f"Status: Allowed"
                )
    else:
        st.error("Please enter a URL or link first.")

st.divider()

st.subheader("Digital Twin What-If Policy Simulation")
w1, w2, w3 = st.columns([2, 2, 1])
with w1:
    sim_scenario = st.selectbox(
        "Simulation Scenario",
        ["DDoS Flood", "Brute-Force", "Port Scan", "Data Exfiltration", "Normal"],
        key="whatif_scenario"
    )
with w2:
    sim_mitigation = st.selectbox(
        "Twin Mitigation Policy",
        ["Enabled (Auto-Block & Rate Cap)", "Disabled (Observe Only)"],
        key="whatif_mitigation"
    )
with w3:
    st.write("")
    st.write("")
    run_whatif = st.button("Run Simulation", use_container_width=True)

if run_whatif:
    st.session_state.whatif_result = twin.simulate_what_if(
        scenario=sim_scenario,
        mitigation_enabled=sim_mitigation.startswith("Enabled"),
        rate_threshold=rate_thresh,
        login_threshold=login_thresh
    )

if st.session_state.whatif_result:
    wr = st.session_state.whatif_result
    st.info(
        f"Scenario: {wr['scenario']} | Source: {wr['source_ip']} | Rate: {wr['packet_rate']} pkt/s | "
        f"Failed Logins: {wr['failed_logins']} | Detected: {wr['detected_threat']} | "
        f"Risk: {wr['pre_mitigation_risk']} -> {wr['post_mitigation_risk']} | Outcome: {wr['outcome']}"
    )

st.divider()

tab_dash, tab_saved, tab_history, tab_search = st.tabs([
    "Monitoring Dashboard",
    "Saved Detections, Blocklist & Report",
    "Full History",
    "Search History"
])

logs_df = pd.DataFrame(twin.traffic_logs) if not isinstance(twin.traffic_logs, pd.DataFrame) else twin.traffic_logs
saved_df = pd.DataFrame(twin.alert_logs) if not isinstance(twin.alert_logs, pd.DataFrame) else twin.alert_logs
search_df = (
    pd.DataFrame(twin.search_history_logs)
    if not isinstance(getattr(twin, "search_history_logs", pd.DataFrame()), pd.DataFrame)
    else getattr(twin, "search_history_logs", pd.DataFrame())
)

with tab_dash:
    st.subheader("Traffic & Threat Analytics")
    g1, g2, g3 = st.columns(3)

    with g1:
        st.caption("Packet Rate Over Time (pkt/s)")
        if not logs_df.empty:
            pkt_chart = logs_df.tail(25)[["timestamp", "packet_rate"]].set_index("timestamp")
            st.line_chart(pkt_chart, height=250)

    with g2:
        st.caption("Risk Score Trend (0-100)")
        if not logs_df.empty:
            risk_chart = logs_df.tail(25)[["timestamp", "risk_score"]].set_index("timestamp")
            st.line_chart(risk_chart, height=250)

    with g3:
        st.caption("Saved Detections by Category")
        if not saved_df.empty and "attack_type" in saved_df.columns:
            type_counts = saved_df["attack_type"].value_counts()
            st.bar_chart(type_counts, height=250)
        else:
            st.write("No saved attack records yet.")

    st.divider()

    st.subheader("Mirrored Network & URL Inspection Table")
    if not logs_df.empty:
        cols = [
            "timestamp", "source_ip", "target_url", "dest_port", "protocol",
            "packet_rate", "failed_logins", "payload_kb",
            "attack_type", "severity", "risk_score", "action_taken"
        ]
        clean_table = logs_df[cols].iloc[::-1].rename(columns={
            "timestamp": "Time",
            "source_ip": "Source / Host",
            "target_url": "Target URL",
            "dest_port": "Port",
            "protocol": "Protocol",
            "packet_rate": "Packet Rate",
            "failed_logins": "Failed Logins",
            "payload_kb": "Payload (KB)",
            "attack_type": "Attack Type",
            "severity": "Severity",
            "risk_score": "Risk Score",
            "action_taken": "Action"
        })
        st.dataframe(clean_table, use_container_width=True, height=340, hide_index=True)

with tab_saved:
    st.subheader("Persisted Detected Attacks & Incident Report")

    exp_c1, exp_c2 = st.columns(2)
    with exp_c1:
        if not saved_df.empty:
            csv_bytes = saved_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="Download Detected Attacks (CSV)",
                data=csv_bytes,
                file_name="detected_attacks.csv",
                mime="text/csv",
                use_container_width=True
            )
    with exp_c2:
        report_text = twin.generate_incident_report_text()
        st.download_button(
            label="Download Incident Summary Report (TXT)",
            data=report_text.encode("utf-8"),
            file_name="incident_summary_report.txt",
            mime="text/plain",
            use_container_width=True
        )

    if not saved_df.empty:
        st.dataframe(saved_df.iloc[::-1], use_container_width=True, height=280, hide_index=True)
    else:
        st.write("No detected attacks saved yet.")

    st.divider()

    st.subheader("Firewall Status Table (Select Blocked / Unblocked)")
    manual_block_val = st.text_input("Add Host or IP to Firewall Table", placeholder="e.g. 192.168.10.55 or evil.example.com")
    if st.button("Add & Block Host / IP", use_container_width=True):
        if twin.block_host(manual_block_val):
            st.success(f"Added and blocked: {manual_block_val.strip()}")
            st.rerun()
        else:
            st.error("Enter a valid IP or host.")

    fw_df = twin.get_firewall_table_df()
    if not fw_df.empty:
        edited_fw = st.data_editor(
            fw_df,
            use_container_width=True,
            hide_index=True,
            num_rows="fixed",
            column_config={
                "Host / IP": st.column_config.TextColumn("Host / IP", disabled=True),
                "Status": st.column_config.SelectboxColumn(
                    "Status",
                    options=["Blocked", "Unblocked"],
                    required=True
                )
            },
            key="firewall_status_editor"
        )

        changed = False
        for _, row in edited_fw.iterrows():
            host_val = row["Host / IP"]
            chosen_status = row["Status"]
            currently_blocked = host_val in twin.blocked_ips
            if chosen_status == "Unblocked" and currently_blocked:
                twin.unblock_host(host_val)
                changed = True
            elif chosen_status == "Blocked" and not currently_blocked:
                twin.block_host(host_val)
                changed = True

        if changed:
            st.rerun()

        st.subheader("Current Blocked & Unblocked Summary")
        s_col1, s_col2 = st.columns(2)
        with s_col1:
            st.write("Blocked Hosts / IPs")
            blocked_only = fw_df[fw_df["Status"] == "Blocked"]
            if not blocked_only.empty:
                st.dataframe(blocked_only, use_container_width=True, height=180, hide_index=True)
            else:
                st.write("None")
        with s_col2:
            st.write("Unblocked Hosts / IPs")
            unblocked_only = fw_df[fw_df["Status"] == "Unblocked"]
            if not unblocked_only.empty:
                st.dataframe(unblocked_only, use_container_width=True, height=180, hide_index=True)
            else:
                st.write("None")
    else:
        st.write("No hosts or IPs recorded yet.")

with tab_history:
    st.subheader("Complete Saved History (All Traffic, Attacks & URL Scans)")

    if not logs_df.empty:
        h_c1, h_c2 = st.columns(2)
        with h_c1:
            st.metric("Total Saved History Records", len(logs_df))
        with h_c2:
            history_csv = logs_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="Download Full History (CSV)",
                data=history_csv,
                file_name="traffic_history.csv",
                mime="text/csv",
                use_container_width=True
            )

        history_clean = logs_df.iloc[::-1].rename(columns={
            "timestamp": "Time",
            "source_ip": "Source / Host",
            "target_url": "Target URL",
            "dest_port": "Port",
            "protocol": "Protocol",
            "packet_rate": "Packet Rate",
            "failed_logins": "Failed Logins",
            "payload_kb": "Payload (KB)",
            "ml_status": "ML Status",
            "attack_type": "Event / Attack Type",
            "severity": "Severity",
            "risk_score": "Risk Score",
            "action_taken": "Action"
        })
        st.dataframe(history_clean, use_container_width=True, height=400, hide_index=True)
    else:
        st.write("No history records saved yet.")

with tab_search:
    st.subheader("Saved URL Search History (Persists Across Sessions)")

    if not search_df.empty:
        sh_c1, sh_c2 = st.columns(2)
        with sh_c1:
            st.metric("Total Searched Links", len(search_df))
        with sh_c2:
            search_csv = search_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="Download Search History (CSV)",
                data=search_csv,
                file_name="search_history.csv",
                mime="text/csv",
                use_container_width=True
            )

        search_clean = search_df.iloc[::-1].rename(columns={
            "searched_at": "Searched At",
            "searched_url": "Searched URL / Link",
            "host": "Host",
            "protocol": "Protocol",
            "port": "Port",
            "attack_type": "Detection Result",
            "severity": "Severity",
            "risk_score": "Risk Score",
            "action_taken": "Action Taken"
        })
        st.dataframe(search_clean, use_container_width=True, height=380, hide_index=True)
    else:
        st.write("No searched links recorded yet. Scan a link above to save it here.")

if live_stream:
    time.sleep(1.5)
    pkt = twin.generate_packet_stream(scenario)
    twin.sync_and_detect(pkt)
    st.rerun()
