import time
import pandas as pd
import streamlit as st
from twin_engine import NetworkDigitalTwin

st.set_page_config(
    page_title="Digital Twin Network Security Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Black and White Theme, Calibri Font, Medium Size (15px)
st.markdown("""
<style>
    html, body, [class*="css"], .stApp, .stMarkdown, p, div, span, label, input, button, select, table, th, td {
        font-family: Calibri, "Carlito", sans-serif !important;
        font-size: 15px !important;
        color: #111111;
    }

    .stApp {
        background-color: #ffffff;
    }

    [data-testid="stSidebar"] {
        background-color: #f5f5f5;
        border-right: 1px solid #cccccc;
    }

    .top-banner {
        background-color: #111111;
        color: #ffffff;
        padding: 18px 22px;
        border: 1px solid #111111;
        margin-bottom: 18px;
    }

    .top-banner h1 {
        color: #ffffff !important;
        font-size: 22px !important;
        font-weight: 700;
        margin: 0 0 4px 0;
    }

    .top-banner p {
        color: #e0e0e0 !important;
        font-size: 15px !important;
        margin: 0;
    }

    .status-box {
        border: 1.5px solid #111111;
        padding: 10px 12px;
        text-align: center;
        font-weight: 700;
        background-color: #ffffff;
        color: #111111;
    }

    .status-box-alert {
        border: 1.5px solid #111111;
        padding: 10px 12px;
        text-align: center;
        font-weight: 700;
        background-color: #111111;
        color: #ffffff;
    }

    div[data-testid="stMetricValue"] {
        font-size: 20px !important;
        font-weight: 700 !important;
        color: #111111 !important;
    }

    div[data-testid="stMetricLabel"] {
        font-size: 15px !important;
        color: #333333 !important;
    }

    .stButton > button, .stDownloadButton > button {
        background-color: #ffffff;
        color: #111111;
        border: 1px solid #111111;
        border-radius: 2px;
        font-weight: 600;
    }

    .stButton > button:hover, .stDownloadButton > button:hover {
        background-color: #111111;
        color: #ffffff;
        border: 1px solid #111111;
    }
</style>
""", unsafe_allow_html=True)

if "twin" not in st.session_state:
    st.session_state.twin = NetworkDigitalTwin()
    for _ in range(10):
        pkt = st.session_state.twin.generate_packet_stream("Normal")
        st.session_state.twin.sync_and_detect(pkt)

twin = st.session_state.twin

# Header
st.markdown("""
<div class="top-banner">
    <h1>Digital Twin-Based Cybersecurity Framework</h1>
    <p>Real-Time Network Traffic Monitoring, Anomaly Detection, and Automated Mitigation Dashboard</p>
</div>
""", unsafe_allow_html=True)

# Sidebar Controls
with st.sidebar:
    st.subheader("Control Panel")
    st.write(f"Twin ID: {twin.twin_state['twin_id']}")
    st.write(f"Last Sync: {twin.twin_state['last_sync_time']}")

    twin.auto_mitigation = st.toggle("Enable Auto IP Blocking", value=twin.auto_mitigation)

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

# KPI Row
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
    st.metric("Blocked IPs", state["blocked_ips_count"])

st.divider()

# Dashboard & Saved Detections Views (Theory Removed)
tab_dash, tab_saved = st.tabs(["Monitoring Dashboard", "Saved Detections & Firewall"])

logs_df = pd.DataFrame(twin.traffic_logs)
saved_df = twin.alert_logs

with tab_dash:
    g1, g2 = st.columns(2)

    with g1:
        st.subheader("Packet Rate Over Time (pkt/s)")
        if not logs_df.empty:
            pkt_chart = logs_df.tail(25)[["timestamp", "packet_rate"]].set_index("timestamp")
            st.line_chart(pkt_chart, height=260)

    with g2:
        st.subheader("Risk Score Trend (0-100)")
        if not logs_df.empty:
            risk_chart = logs_df.tail(25)[["timestamp", "risk_score"]].set_index("timestamp")
            st.line_chart(risk_chart, height=260)

    g3, g4 = st.columns([1, 2])

    with g3:
        st.subheader("Saved Attacks by Type")
        if not saved_df.empty and "attack_type" in saved_df.columns:
            type_counts = saved_df["attack_type"].value_counts()
            st.bar_chart(type_counts, height=260)
        else:
            st.write("No saved attack records yet.")

    with g4:
        st.subheader("Live Mirrored Network Logs")
        if not logs_df.empty:
            cols = [
                "timestamp", "source_ip", "dest_port", "protocol",
                "packet_rate", "failed_logins", "payload_kb",
                "attack_type", "action_taken"
            ]
            st.dataframe(logs_df[cols].iloc[::-1], use_container_width=True, height=260)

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
        st.dataframe(saved_df.iloc[::-1], use_container_width=True, height=300)
    else:
        st.write("No detected attacks saved yet.")

    st.subheader("Blocked Source IPs")
    if twin.blocked_ips:
        blocked_table = pd.DataFrame({"Blocked IP Address": sorted(twin.blocked_ips), "Status": "Blocked"})
        st.dataframe(blocked_table, use_container_width=True, height=200)
    else:
        st.write("No source IPs are currently blocked.")

if live_stream:
    time.sleep(1.5)
    pkt = twin.generate_packet_stream(scenario)
    twin.sync_and_detect(pkt)
    st.rerun()
