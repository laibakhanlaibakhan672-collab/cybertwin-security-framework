import time
import pandas as pd
import streamlit as st
from twin_engine import NetworkDigitalTwin

# Page Configuration
st.set_page_config(
    page_title="CyberTwin SOC | Real-Time Network Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom SOC Dark Styling
st.markdown("""
<style>
    .main-header {
        background: linear-gradient(90deg, #0f172a 0%, #1e293b 100%);
        padding: 1.4rem 1.8rem;
        border-radius: 12px;
        border-left: 6px solid #38bdf8;
        margin-bottom: 1.2rem;
    }
    .main-header h1 {
        color: #f8fafc;
        font-size: 1.7rem;
        margin: 0;
    }
    .main-header p {
        color: #94a3b8;
        margin: 0.3rem 0 0 0;
        font-size: 0.95rem;
    }
    .status-secure {
        background-color: #064e3b;
        color: #6ee7b7;
        padding: 0.45rem 1rem;
        border-radius: 8px;
        font-weight: 700;
        text-align: center;
        border: 1px solid #10b981;
    }
    .status-attack {
        background-color: #7f1d1d;
        color: #fca5a5;
        padding: 0.45rem 1rem;
        border-radius: 8px;
        font-weight: 700;
        text-align: center;
        border: 1px solid #ef4444;
    }
</style>
""", unsafe_allow_html=True)

# Initialize Digital Twin in Session State
if "twin" not in st.session_state:
    st.session_state.twin = NetworkDigitalTwin()
    # Seed initial normal traffic so charts look populated on load
    for _ in range(8):
        pkt = st.session_state.twin.generate_packet_stream("Normal")
        st.session_state.twin.sync_and_detect(pkt)

twin = st.session_state.twin

# Header Banner
st.markdown("""
<div class="main-header">
    <h1>🛡️ Digital Twin-Based Cybersecurity Framework</h1>
    <p>Real-Time Network Traffic Mirroring, Hybrid AI Anomaly Detection & Autonomous Threat Mitigation</p>
</div>
""", unsafe_allow_html=True)

# Sidebar Control Center
with st.sidebar:
    st.header("⚙️ Digital Twin Controls")
    st.caption(f"Twin Instance ID: `{twin.twin_state['twin_id']}`")

    twin.auto_mitigation = st.toggle("Auto-Mitigation (Firewall Block)", value=twin.auto_mitigation)

    st.divider()
    st.subheader("🎯 Simulate Network Traffic")
    scenario = st.selectbox(
        "Select Traffic / Attack Scenario",
        ["Auto", "Normal", "DDoS Flood", "Brute-Force", "Port Scan", "Data Exfiltration"]
    )

    col_btn1, col_btn2 = st.columns(2)
    with col_btn1:
        if st.button("▶ Step Packet", use_container_width=True):
            pkt = twin.generate_packet_stream(scenario)
            twin.sync_and_detect(pkt)
    with col_btn2:
        if st.button("⚡ Burst (10x)", use_container_width=True):
            for _ in range(10):
                pkt = twin.generate_packet_stream(scenario)
                twin.sync_and_detect(pkt)

    live_stream = st.toggle("🔴 Live Real-Time Stream", value=False)

    st.divider()
    if st.button("🔄 Reset Digital Twin", use_container_width=True):
        twin.reset_twin()
        st.rerun()

# Top KPI Row
state = twin.twin_state
k1, k2, k3, k4, k5 = st.columns(5)

with k1:
    st.markdown("**Twin Security State**")
    if state["health_status"] == "SECURE":
        st.markdown('<div class="status-secure">● SECURE & SYNCED</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="status-attack">▲ UNDER ATTACK</div>', unsafe_allow_html=True)

with k2:
    st.metric("Current Risk Score", f"{state['risk_score']} / 100", delta="Critical" if state["risk_score"] > 75 else "Normal", delta_color="inverse")

with k3:
    st.metric("Packets Mirrored", f"{state['total_packets_analyzed']:,}")

with k4:
    st.metric("Attacks Detected", state["total_attacks_detected"])

with k5:
    st.metric("Auto-Blocked IPs", state["blocked_ips_count"])

st.divider()

# Tabs for Organized SOC Presentation
tab1, tab2, tab3 = st.tabs([
    "📡 Live Digital Twin Monitor",
    "🚨 Threat Alerts & Firewall",
    "📘 Framework Architecture"
])

logs_df = pd.DataFrame(twin.traffic_logs)
alerts_df = pd.DataFrame(twin.alert_logs)

with tab1:
    c_left, c_right = st.columns([2, 1])

    with c_left:
        st.subheader("Real-Time Packet Rate vs. Twin Baseline")
        if not logs_df.empty:
            chart_df = logs_df.tail(30)[["timestamp", "packet_rate", "risk_score"]].set_index("timestamp")
            st.line_chart(chart_df, height=300)

    with c_right:
        st.subheader("Twin Baseline Reference")
        st.info(f"""
        **Normal Operating Profile:**
        - **Avg Packet Rate:** ~{twin.baseline['normal_packet_rate']} pkt/s
        - **Allowed Ports:** `{twin.baseline['allowed_ports']}`
        - **Max Failed Logins:** `{twin.baseline['max_failed_logins']}`
        - **Normal Payload:** < {twin.baseline['normal_payload_kb']} KB
        - **Last Sync:** `{state['last_sync_time']}`
        """)

    st.subheader("Live Mirrored Network Traffic Stream")
    if not logs_df.empty:
        display_cols = ["timestamp", "source_ip", "dest_port", "protocol", "packet_rate", "failed_logins", "payload_kb", "attack_type", "action_taken"]
        st.dataframe(logs_df[display_cols].iloc[::-1], use_container_width=True, height=280)

with tab2:
    col_a1, col_a2 = st.columns([2, 1])

    with col_a1:
        st.subheader("Detected Security Incidents")
        if not alerts_df.empty:
            st.dataframe(
                alerts_df[["timestamp", "source_ip", "dest_port", "attack_type", "severity", "risk_score", "action_taken"]].iloc[::-1],
                use_container_width=True,
                height=320
            )
        else:
            st.success("No network attacks detected yet. System is operating within Digital Twin baseline.")

    with col_a2:
        st.subheader("Active Firewall Blocklist")
        if twin.blocked_ips:
            for ip in sorted(twin.blocked_ips):
                st.error(f"🚫 `{ip}` — Blocked")
        else:
            st.write("No IPs currently blocked.")

with tab3:
    st.subheader("How This Digital Twin Cybersecurity Framework Works")
    st.markdown("""
    1. **Physical-to-Virtual Synchronization:** Every packet arriving at the physical gateway is mirrored into the Digital Twin (`DT-NET-SEC-01`) with zero impact on production routing.
    2. **Baseline Deviation Analysis:** The Digital Twin maintains a mathematical profile of normal network behavior (packet rate, authorized ports, login thresholds, payload limits).
    3. **Hybrid AI + Signature Detection:**
       - **Isolation Forest (Machine Learning)** flags zero-day statistical anomalies.
       - **Deterministic Security Rules** classify known attack vectors (*DDoS Flood, Brute-Force, Port Scan, Data Exfiltration*).
    4. **Closed-Loop Autonomous Mitigation:** When a threat exceeds the risk threshold, the Digital Twin updates firewall policies to block the attacking IP in real time.
    """)

# Auto-refresh loop when Live Stream toggle is ON
if live_stream:
    time.sleep(1.5)
    pkt = twin.generate_packet_stream(scenario)
    twin.sync_and_detect(pkt)
    st.rerun()
