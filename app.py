import time
import pandas as pd
import streamlit as st
from twin_engine import NetworkDigitalTwin

st.set_page_config(
    page_title="Digital Twin Network Security Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Black & White Theme with Calibri Font (excluding Material Icons)
st.markdown("""
<style>
    .stApp, .stMarkdown, p, label, input, button, select, table, th, td, [data-testid="stMetricValue"], [data-testid="stMetricLabel"] {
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

    /* Clean Table & Header Contrast */
    [data-testid="stDataFrame"] {
        border: 1px solid #111111 !important;
    }

    [data-testid="stDataFrame"] [role="columnheader"] {
        background-color: #111111 !important;
        color: #ffffff !important;
        font-weight: 700 !important;
        font-size: 15px !important;
    }

    [data-testid="stDataFrame"] [role="gridcell"] {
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
    for _ in range(10):
        pkt = st.session_state.twin.generate_packet_stream("Normal")
        st.session_state.twin.sync_and_detect(pkt)

twin = st.session_state.twin

# Top Header Banner
st.markdown("""
<div class="top-banner">
    <h1>Digital Twin-Based Cybersecurity Framework</h1>
    <p>Real-Time Network Traffic Monitoring, URL Inspection, Anomaly Detection, and Automated Mitigation</p>
</div>
""", unsafe_allow_html=True)

# Sidebar Controls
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
    if st.button("Reset Session State", use_container_width=True):
        twin.reset_twin()
        st.rerun()

    if st.button("Clear Saved Detections", use_container_width=True):
        twin.clear_saved_detections()
        st.rerun()

# KPI Summary Row
state = twin.twin_state
k1, k2, k3, k4, k5 = st.columns(5)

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

st.divider()

# URL / Link Detection Input Section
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

tab_dash, tab_saved = st.tabs(["Monitoring Dashboard", "Saved Detections & Blocklist"])

logs_df = pd.DataFrame(twin.traffic_logs)
saved_df = twin.alert_logs

with tab_dash:
    # Section 1: Graphs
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

    # Section 2: Clean Table Below Graphs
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
    st.subheader("Persisted Detected Attacks (Saved to CSV)")

    if not saved_df.empty:
        csv_bytes = saved_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="Download Detected Attacks (CSV)",
            data=csv_bytes,
            file_name="detected_attacks.csv",
            mime="text/csv"
        )
        st.dataframe(saved_df.iloc[::-1], use_container_width=True, height=300, hide_index=True)
    else:
        st.write("No detected attacks saved yet.")

    st.divider()

    st.subheader("Blocked Source IPs / Hosts")
    if twin.blocked_ips:
        blocked_table = pd.DataFrame({
            "Blocked Host / IP": sorted(twin.blocked_ips),
            "Status": "Blocked"
        })
        st.dataframe(blocked_table, use_container_width=True, height=220, hide_index=True)
    else:
        st.write("No hosts or IPs are currently blocked.")

if live_stream:
    time.sleep(1.5)
    pkt = twin.generate_packet_stream(scenario)
    twin.sync_and_detect(pkt)
    st.rerun()
