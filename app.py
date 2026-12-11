import ipaddress
import time
from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import psutil
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from network_analyzer import analyze_connections, detect_risky_listeners


# =========================================================
# 1. PAGE CONFIGURATION & COMPACT DASHBOARD STYLING
# =========================================================
st.set_page_config(
    page_title="NetWatch | Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root {
        --bg: #061426;
        --panel: #0b1b31;
        --panel-2: #10243e;
        --navy: #dcecff;
        --blue: #08a8ff;
        --cyan: #20d4f2;
        --teal: #16c6c0;
        --purple: #895cff;
        --green: #22d69a;
        --amber: #ffbd35;
        --red: #ff5964;
        --ink: #e8f2ff;
        --muted: #9bb3cf;
        --line: #1b3b60;
    }
    .stApp {
        background: radial-gradient(ellipse at 50% -15%, #12345a 0%, #08182d 42%, var(--bg) 78%);
        color: var(--ink);
    }
    [data-testid="stHeader"] { background: rgba(6,20,38,.92); }
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0b1d34 0%, #071529 100%);
        border-right: 1px solid #17466f;
    }
    [data-testid="stSidebar"] * { color: var(--ink); }
    .block-container { padding-top: 1.1rem; padding-bottom: 1.4rem; max-width: 1600px; }
    h1, h2, h3, h4 { color: #edf7ff; letter-spacing: -.02em; }
    p, label, span, small { color: inherit; }
    [data-testid="stMetric"] {
        background: linear-gradient(145deg, rgba(16,39,67,.98), rgba(7,23,42,.98));
        border: 1px solid #15517d;
        border-top: 3px solid var(--cyan);
        border-radius: 15px;
        padding: 13px 15px;
        box-shadow: 0 7px 22px rgba(0,0,0,.22), inset 0 1px 0 rgba(255,255,255,.035);
        min-height: 100px;
    }
    [data-testid="stMetricLabel"] { color: #a9c5e2; font-weight: 650; }
    [data-testid="stMetricValue"] { color: #f3f8ff; font-weight: 780; }
    [data-testid="stMetricDelta"] { color: var(--green); }
    div[data-testid="stTabs"] { border-bottom: 1px solid var(--line); }
    div[data-testid="stTabs"] button {
        color: #b9cce2; font-weight: 650; padding: .7rem .95rem;
    }
    div[data-testid="stTabs"] button[aria-selected="true"] {
        color: #ffffff; border-bottom-color: var(--blue);
        background: linear-gradient(180deg, rgba(0,157,255,.2), rgba(0,157,255,.035));
    }
    div[data-testid="stDataFrame"] {
        border: 1px solid var(--line); border-radius: 11px; overflow: hidden;
    }
    div[data-testid="stDownloadButton"] button, div.stButton > button {
        background: linear-gradient(90deg, #087fce, #08a9d8);
        color: white; border: 1px solid #159ed9; border-radius: 9px;
        font-weight: 700;
    }
    div[data-testid="stDownloadButton"] button:hover, div.stButton > button:hover {
        background: #12b8e8; color: #061426; border-color: #35d8f3;
    }
    [data-testid="stSelectbox"] div[data-baseweb="select"] > div,
    [data-testid="stTextInput"] input {
        background: #102640; color: #edf7ff; border-color: #28527a;
        border-radius: 9px;
    }
    [data-testid="stSlider"] [role="slider"] { background: var(--cyan); }
    [data-testid="stCheckbox"] label, [data-testid="stCaptionContainer"] {
        color: var(--muted);
    }
    .nw-subtitle { color: #9bb8d7; font-size: .86rem; letter-spacing: .08em; font-weight: 700; }
    .nw-live {
        display: inline-block; background: rgba(18,196,137,.13); color: #36e7ad;
        border: 1px solid rgba(34,214,154,.45); border-radius: 22px; padding: 6px 14px;
        font-size: .82rem; font-weight: 800; box-shadow: 0 0 16px rgba(34,214,154,.12);
    }
    [data-testid="stAlert"] { background: #10243b; border: 1px solid var(--line); }
    hr { border-color: var(--line); }
    </style>
    """,
    unsafe_allow_html=True,
)


# =========================================================
# 2. SESSION STATE
# =========================================================
defaults = {
    "previous": {},
    "history": [],
    "events": [],
    "security_event_history": [],
    "security_event_keys": set(),
    "last_alert": 0,
    "last_anomaly_alert": 0,
    "known_remote_endpoints": set(),
    "new_endpoint_events": [],
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value.copy() if isinstance(value, (dict, list, set)) else value


# =========================================================
# 3. AUTO REFRESH
# =========================================================
st_autorefresh(interval=3000, key="netwatch_refresh")


# =========================================================
# 4. HEADER & SIDEBAR CONTROLS
# =========================================================
header_col, status_col = st.columns([4, 1])
with header_col:
    st.title("🛡️ NetWatch")
    st.markdown('<div class="nw-subtitle">NETWORK INTELLIGENCE &amp; SECURITY MONITORING CENTER &nbsp;|&nbsp; v3.3</div>', unsafe_allow_html=True)
with status_col:
    st.markdown('<div class="nw-live">● SYSTEM LIVE</div>', unsafe_allow_html=True)
    st.caption(f"Updated: {datetime.now().strftime('%H:%M:%S')}")

interfaces = psutil.net_io_counters(pernic=True)
if not interfaces:
    st.error("No network interfaces detected.")
    st.stop()

st.sidebar.title("⚙️ CONTROL CENTER")
interface = st.sidebar.selectbox("Network Interface", list(interfaces.keys()))
threshold = st.sidebar.slider("Traffic Alert Threshold (MB/s)", 1, 100, 20)
show_all = st.sidebar.checkbox("Show all connection states", value=False)
protocol_filter = st.sidebar.selectbox("Filter by Protocol", ["All", "TCP", "UDP"])
status_filter = st.sidebar.selectbox(
    "Filter by Status", ["All", "ESTABLISHED", "LISTEN", "NONE"]
)
connection_search = st.sidebar.text_input(
    "Search IP / Port / Process",
    placeholder="Enter IP, port or process...",
)
st.sidebar.markdown("---")
st.sidebar.caption("NetWatch v3.3")
st.sidebar.caption("Python Network Security Project")
st.sidebar.caption("Refresh interval: 3 seconds")


# =========================================================
# 5. COLLECT NETWORK TRAFFIC
# =========================================================
current = psutil.net_io_counters(pernic=True)[interface]
now = time.time()
previous = st.session_state.previous.get(interface)

if previous is None:
    download = 0.0
    upload = 0.0
else:
    elapsed = max(now - previous["time"], 0.001)
    download = max(0, current.bytes_recv - previous["recv"]) / elapsed / (1024 * 1024)
    upload = max(0, current.bytes_sent - previous["sent"]) / elapsed / (1024 * 1024)

st.session_state.previous[interface] = {
    "time": now,
    "recv": current.bytes_recv,
    "sent": current.bytes_sent,
}

st.session_state.history.append(
    {
        "Time": datetime.now().strftime("%H:%M:%S"),
        "Download": round(download, 3),
        "Upload": round(upload, 3),
    }
)
st.session_state.history = st.session_state.history[-100:]
history_df = pd.DataFrame(st.session_state.history)
total_speed = download + upload


# =========================================================
# 6. TRAFFIC ALERTS & ANOMALY DETECTION
# =========================================================
previous_samples = [
    float(item["Download"]) + float(item["Upload"])
    for item in st.session_state.history[:-1]
]

if len(previous_samples) >= 10:
    recent_samples = previous_samples[-30:]
    average_speed = sum(recent_samples) / len(recent_samples)
    variance = sum((speed - average_speed) ** 2 for speed in recent_samples) / len(recent_samples)
    standard_deviation = variance ** 0.5
    anomaly_threshold = max(average_speed + (3 * standard_deviation), average_speed * 2)

    if total_speed > anomaly_threshold and total_speed > 0:
        if now - st.session_state.last_anomaly_alert >= 30:
            st.session_state.events.insert(
                0,
                {
                    "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "Severity": "WARNING",
                    "Event": "Unusual network traffic detected",
                    "Details": (
                        f"Current: {total_speed:.3f} MB/s | "
                        f"Baseline: {average_speed:.3f} MB/s"
                    ),
                },
            )
            st.session_state.last_anomaly_alert = now

if total_speed > threshold and now - st.session_state.last_alert >= 10:
    st.session_state.events.insert(
        0,
        {
            "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Severity": "WARNING",
            "Event": "High network traffic",
            "Details": f"{total_speed:.3f} MB/s on {interface}",
        },
    )
    st.session_state.last_alert = now

st.session_state.events = st.session_state.events[:200]


# =========================================================
# 7. CONNECTION COLLECTION & NEW EXTERNAL ENDPOINTS
# =========================================================
analysis = analyze_connections()
connection_error = analysis["error"]
all_connections = analysis["connections"]

current_endpoints = set()
for conn in all_connections:
    remote_ip = conn["Remote IP"]
    remote_port = conn["Remote Port"]

    if (
        conn["Protocol"] == "TCP"
        and conn["Status"] == "ESTABLISHED"
        and remote_ip != "-"
    ):
        try:
            ip = ipaddress.ip_address(remote_ip)
            if ip.is_global:
                endpoint = (remote_ip, remote_port)
                current_endpoints.add(endpoint)

                if endpoint not in st.session_state.known_remote_endpoints:
                    st.session_state.new_endpoint_events.insert(
                        0,
                        {
                            "Time": datetime.now().strftime("%H:%M:%S"),
                            "Severity": "INFO",
                            "Remote IP": remote_ip,
                            "Remote Port": remote_port,
                            "Event": "New external connection observed",
                        },
                    )
        except ValueError:
            continue

st.session_state.known_remote_endpoints.update(current_endpoints)
st.session_state.new_endpoint_events = st.session_state.new_endpoint_events[:50]


# =========================================================
# 8. SECURITY FINDINGS HISTORY
# =========================================================
security_findings = detect_risky_listeners(all_connections)

for finding in security_findings:
    event_key = (
        str(finding["Port"]),
        str(finding["Local IP"]),
        str(finding["Process"]),
    )
    if event_key not in st.session_state.security_event_keys:
        st.session_state.security_event_history.insert(
            0,
            {
                "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Severity": finding["Severity"],
                "Source": "Port Detection",
                "Event": "Potentially exposed service",
                "Details": (
                    f'{finding["Service"]} on port {finding["Port"]}, '
                    f'listening on {finding["Local IP"]}; '
                    f'Process: {finding["Process"]}'
                ),
            },
        )
        st.session_state.security_event_keys.add(event_key)

st.session_state.security_event_history = (
    st.session_state.security_event_history[:200]
)


# =========================================================
# 9. APPLY CONNECTION FILTERS
# =========================================================
if not show_all:
    connections = [
        conn for conn in all_connections
        if conn["Protocol"] == "UDP" or conn["Status"] == "ESTABLISHED"
    ]
else:
    connections = all_connections.copy()

if protocol_filter != "All":
    connections = [conn for conn in connections if conn["Protocol"] == protocol_filter]

if status_filter != "All":
    connections = [conn for conn in connections if conn["Status"] == status_filter]

if connection_search:
    query = connection_search.lower().strip()
    connections = [
        conn for conn in connections
        if query in " ".join(str(value) for value in conn.values()).lower()
    ]

connection_columns = [
    "Protocol", "Local IP", "Local Port", "Remote IP", "Remote Port",
    "Remote Service", "Status", "PID", "Process",
]
connection_df = pd.DataFrame(connections, columns=connection_columns)


# =========================================================
# 10. CONNECTION STATISTICS
# =========================================================
total_connections = len(connections)
established = sum(1 for c in connections if c["Status"] == "ESTABLISHED")
listening = sum(1 for c in connections if c["Status"] == "LISTEN")
tcp_count = sum(1 for c in connections if c["Protocol"] == "TCP")
udp_count = sum(1 for c in connections if c["Protocol"] == "UDP")
unique_remote_ips = len(
    {c["Remote IP"] for c in connections if c["Remote IP"] != "-"}
)


# =========================================================
# 11. CONNECTION RISK SCORING
# =========================================================
def calculate_connection_risk(conn):
    score = 0
    reasons = []

    remote_ip = str(conn.get("Remote IP", "-"))
    remote_port = conn.get("Remote Port")
    process = str(conn.get("Process", "Unknown"))

    if remote_ip not in ("-", "", "None"):
        try:
            ip = ipaddress.ip_address(remote_ip)
            if ip.is_global:
                score += 10
                reasons.append("Public remote IP")
        except ValueError:
            pass

    monitored_ports = {
        21: "FTP",
        23: "Telnet",
        445: "SMB",
        3389: "Remote Desktop",
        3306: "MySQL",
        5432: "PostgreSQL",
        5900: "VNC",
        6379: "Redis",
        27017: "MongoDB",
        9200: "Elasticsearch",
    }

    try:
        port = int(remote_port)
        if port in monitored_ports:
            score += 30
            reasons.append(f"Connection uses {monitored_ports[port]} port")
    except (ValueError, TypeError):
        pass

    if process in ("Unknown", "Unavailable"):
        score += 10
        reasons.append("Process identity unavailable")

    score = min(score, 100)
    level = "HIGH" if score >= 40 else "MEDIUM" if score >= 20 else "LOW"

    return {
        "Risk Score": score,
        "Risk Level": level,
        "Risk Reasons": ", ".join(reasons) if reasons else "No flagged indicators",
    }


if not connection_df.empty:
    risk_results = [calculate_connection_risk(conn) for conn in connections]
    risk_df = pd.DataFrame(risk_results)
    connection_df = pd.concat(
        [connection_df.reset_index(drop=True), risk_df.reset_index(drop=True)],
        axis=1,
    )

risk_counts = (
    connection_df["Risk Level"].value_counts()
    if not connection_df.empty and "Risk Level" in connection_df.columns
    else pd.Series(dtype=int)
)
high_risk = int(risk_counts.get("HIGH", 0))
medium_risk = int(risk_counts.get("MEDIUM", 0))
low_risk = int(risk_counts.get("LOW", 0))

if not connection_df.empty:
    process_summary = (
        connection_df.groupby(["Process", "PID", "Protocol"], dropna=False)
        .size()
        .reset_index(name="Connections")
        .sort_values(by="Connections", ascending=False)
    )
else:
    process_summary = pd.DataFrame(columns=["Process", "PID", "Protocol", "Connections"])


# =========================================================
# 12. DASHBOARD NAVIGATION
#    Tabs keep related sections together and reduce page length.
# =========================================================
overview_tab, connections_tab, processes_tab, security_tab, reports_tab = st.tabs(
    ["📊 Overview", "🌐 Connections", "💻 Processes", "🛡️ Security", "📑 Events & Reports"]
)


# =========================================================
# TAB 1: OVERVIEW
# =========================================================
with overview_tab:
    st.subheader("📡 Network Overview")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Download Speed", f"{download:.3f} MB/s")
    m2.metric("Upload Speed", f"{upload:.3f} MB/s")
    m3.metric("Active Connections", established)
    m4.metric("Unique Remote IPs", unique_remote_ips)

    st.markdown("---")
    chart_col, summary_col = st.columns([2.2, 1])

    with chart_col:
        st.markdown("### 📈 Live Traffic Analysis")
        traffic_fig = go.Figure()
        traffic_fig.add_trace(
            go.Scatter(
                x=history_df["Time"],
                y=history_df["Download"],
                name="Download",
                mode="lines",
                fill="tozeroy",
            )
        )
        traffic_fig.add_trace(
            go.Scatter(
                x=history_df["Time"],
                y=history_df["Upload"],
                name="Upload",
                mode="lines",
            )
        )
        traffic_fig.update_layout(
            template="plotly_dark",
            height=310,
            margin=dict(l=10, r=10, t=25, b=10),
            xaxis_title="Time",
            yaxis_title="Traffic (MB/s)",
            hovermode="x unified",
            legend=dict(orientation="h", y=1.12),
        )
        st.plotly_chart(traffic_fig, use_container_width=True)

    with summary_col:
        st.markdown("### 📌 Connection Summary")
        s1, s2 = st.columns(2)
        s1.metric("Visible", total_connections)
        s2.metric("Listening", listening)
        s3, s4 = st.columns(2)
        s3.metric("TCP", tcp_count)
        s4.metric("UDP", udp_count)
        st.metric("Total Traffic", f"{total_speed:.3f} MB/s")

    st.markdown("---")
    left, right = st.columns(2)

    with left:
        st.markdown("### 🚦 Risk Snapshot")
        q1, q2, q3 = st.columns(3)
        q1.metric("High", high_risk)
        q2.metric("Medium", medium_risk)
        q3.metric("Low", low_risk)

    with right:
        st.markdown("### 🕒 Recent Events")
        recent_events = st.session_state.events[:5]
        if recent_events:
            st.dataframe(pd.DataFrame(recent_events), use_container_width=True, hide_index=True, height=220)
        else:
            st.success("No traffic alerts recorded.")


# =========================================================
# TAB 2: CONNECTIONS
# =========================================================
with connections_tab:
    st.subheader("🌐 Network Connection Monitor")

    if connection_error:
        st.warning(connection_error)

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Visible", total_connections)
    k2.metric("Established", established)
    k3.metric("Listening", listening)
    k4.metric("TCP", tcp_count)
    k5.metric("UDP", udp_count)

    st.caption(
        "Filters are controlled from the left sidebar. UDP entries are socket observations, "
        "not necessarily active connected flows."
    )

    if not connection_df.empty:
        st.dataframe(
            connection_df,
            use_container_width=True,
            hide_index=True,
            height=440,
        )
    else:
        st.info("No connections found for the selected filters.")

    st.download_button(
        "📥 Download Connections CSV",
        data=connection_df.to_csv(index=False),
        file_name="netwatch_connections.csv",
        mime="text/csv",
        disabled=connection_df.empty,
    )


# =========================================================
# TAB 3: PROCESS MONITORING
# =========================================================
with processes_tab:
    st.subheader("💻 Process-Level Network Monitoring")
    st.metric("Applications Using Network", process_summary["Process"].nunique())

    if not process_summary.empty:
        st.dataframe(
            process_summary,
            use_container_width=True,
            hide_index=True,
            height=440,
        )
    else:
        st.info("No process-level connection information available.")


# =========================================================
# TAB 4: SECURITY
# =========================================================
with security_tab:
    st.subheader("🛡️ Security Monitoring & Risk Analysis")

    r1, r2, r3, r4 = st.columns(4)
    r1.metric("High Risk", high_risk)
    r2.metric("Medium Risk", medium_risk)
    r3.metric("Low Risk", low_risk)
    r4.metric("Suspicious Connections", high_risk + medium_risk)

    risk_col, port_col = st.columns(2)

    with risk_col:
        st.markdown("### 📊 Risk Distribution")
        if high_risk + medium_risk + low_risk:
            risk_fig = go.Figure(
                go.Pie(
                    labels=["HIGH", "MEDIUM", "LOW"],
                    values=[high_risk, medium_risk, low_risk],
                    hole=0.48,
                )
            )
            risk_fig.update_layout(
                template="plotly_dark",
                height=300,
                margin=dict(l=10, r=10, t=25, b=10),
            )
            st.plotly_chart(risk_fig, use_container_width=True)
        else:
            st.info("Risk distribution is not available yet.")

    with port_col:
        st.markdown("### 🔌 Top Remote Ports")
        if not connection_df.empty:
            port_values = pd.to_numeric(connection_df["Remote Port"], errors="coerce")
            port_counts = port_values.dropna().value_counts().head(10)
            if not port_counts.empty:
                port_fig = go.Figure(
                    go.Bar(
                        x=port_counts.index.astype(int).astype(str),
                        y=port_counts.values,
                        name="Connections",
                    )
                )
                port_fig.update_layout(
                    template="plotly_dark",
                    height=300,
                    margin=dict(l=10, r=10, t=25, b=10),
                    xaxis_title="Remote Port",
                    yaxis_title="Connection Count",
                )
                st.plotly_chart(port_fig, use_container_width=True)
            else:
                st.info("No remote ports available for analysis.")
        else:
            st.info("Connection data is not available.")

    st.markdown("---")
    st.markdown("### 🔍 Suspicious Connections")
    if not connection_df.empty:
        suspicious_df = connection_df[
            connection_df["Risk Level"].isin(["HIGH", "MEDIUM"])
        ]
        if not suspicious_df.empty:
            st.dataframe(
                suspicious_df[
                    [
                        "Process", "Remote IP", "Remote Port", "Status",
                        "Risk Score", "Risk Level", "Risk Reasons",
                    ]
                ],
                use_container_width=True,
                hide_index=True,
                height=260,
            )
        else:
            st.success("No medium-risk or high-risk connections detected.")
    else:
        st.info("No connection data available for risk analysis.")

    st.markdown("---")
    findings_col, findings_info_col = st.columns([1.6, 1])

    with findings_col:
        st.markdown("### 🚨 Security Findings")
        if security_findings:
            st.warning(
                f"{len(security_findings)} potentially exposed network service(s) detected."
            )
            st.dataframe(
                pd.DataFrame(security_findings),
                use_container_width=True,
                hide_index=True,
                height=260,
            )
        else:
            st.success(
                "No watched services listening on all network interfaces were detected."
            )

    with findings_info_col:
        st.markdown("### ℹ️ Risk Scoring Note")
        st.info(
            "Risk scores are heuristic indicators based on the checks in this project. "
            "A HIGH or MEDIUM label is not proof of malicious activity. Review the process, "
            "endpoint and context before drawing conclusions."
        )


# =========================================================
# TAB 5: EVENTS & REPORTS
# =========================================================
with reports_tab:
    st.subheader("📑 Security Event History")

    combined_events = []
    for event in st.session_state.events:
        combined_events.append({**event, "Source": "Traffic Monitor"})
    for event in st.session_state.new_endpoint_events:
        combined_events.append({**event, "Source": "Connection Monitor"})
    for event in st.session_state.security_event_history:
        combined_events.append(event)

    event_history_df = pd.DataFrame(combined_events)

    if not event_history_df.empty:
        st.metric("Total Recorded Events", len(event_history_df))
        st.dataframe(
            event_history_df,
            use_container_width=True,
            hide_index=True,
            height=350,
        )
        st.download_button(
            "📥 Download Security Event History",
            data=event_history_df.to_csv(index=False),
            file_name="netwatch_security_events.csv",
            mime="text/csv",
        )
    else:
        st.success("No security events have been recorded yet.")

    st.markdown("---")
    st.markdown("### 📄 Advanced Security Report")

    report = f"""
NETWATCH SECURITY REPORT
================================
Generated: {datetime.now()}

NETWORK SUMMARY
--------------------------------
Interface: {interface}
Total Visible Connections: {len(connection_df)}
Established Connections: {established}
Listening Connections: {listening}
TCP Connections: {tcp_count}
UDP Sockets: {udp_count}

SECURITY RISK SUMMARY
--------------------------------
High Risk: {high_risk}
Medium Risk: {medium_risk}
Low Risk: {low_risk}

HIGH RISK CONNECTIONS
--------------------------------
"""
    if not connection_df.empty and "Risk Level" in connection_df.columns:
        high_df = connection_df[connection_df["Risk Level"] == "HIGH"]
        report += (
            high_df.to_string(index=False)
            if not high_df.empty
            else "No high-risk connections detected."
        )
    else:
        report += "No connection data available."

    report += "\n\nSECURITY EVENT HISTORY\n--------------------------------\n"
    report += (
        event_history_df.to_string(index=False)
        if not event_history_df.empty
        else "No security events recorded."
    )

    st.download_button(
        "📥 Download Security Report",
        data=report,
        file_name="NetWatch_Security_Report.txt",
        mime="text/plain",
    )

    st.markdown("---")
    st.markdown("### 📁 Traffic History Export")
    st.download_button(
        "📥 Download Traffic CSV",
        data=history_df.to_csv(index=False),
        file_name="netwatch_traffic.csv",
        mime="text/csv",
    )


# =========================================================
# 13. FOOTER
# =========================================================
st.markdown("---")
st.caption(
    "NetWatch v3.3  |  Python-Based Network Monitoring and Security Analytics  |  "
    f"Selected interface: {interface}"
)