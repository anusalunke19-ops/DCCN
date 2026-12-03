"""
overview.py — Clean, Beginner-Friendly Home Page for NetForensics Analyzer.

Provides:
- Short project introduction and current session status
- Two primary actions: Upload a PCAP File / Start Live Capture
- Clear step-by-step workflow for PCAP analysis and Live capture
- Quick summary metrics when packets are loaded
"""

from __future__ import annotations

import streamlit as st

from core.pcap_manager import load_pcap, packets_to_dataframe
from core.protocol_analyzer import analyze_top_ips
from core.flow_analyzer import analyze_all_flows
from core.capture import is_live_capture_available
from utils.helpers import format_bytes


def _navigate(page: str):
    """Safely navigate to another workspace."""
    st.session_state["current_page"] = page
    st.rerun()


def render_overview_page():
    """Render the clean, beginner-friendly Home page."""
    st.markdown(
        """
        <div style="border-bottom: 1px solid #E2E8F0; padding-bottom: 12px; margin-bottom: 16px;">
            <div style="font-size: 1.5rem; font-weight: 700; color: #263238; letter-spacing: -0.02em;">
                Welcome to NetForensics Analyzer
            </div>
            <div style="font-size: 0.92rem; color: #64748B; margin-top: 4px;">
                An interactive packet analyzer for exploring real network traffic, protocol layers, and TCP/UDP connections.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    parsed_packets = st.session_state.get("parsed_packets", [])
    is_capturing = st.session_state.get("capture_running", False)
    loaded_source = st.session_state.get("loaded_file") or ("Live Network Interface" if is_capturing else "No file loaded")
    live_avail, _ = is_live_capture_available()

    # -----------------------------------------------------------------------
    # Current Status Bar
    # -----------------------------------------------------------------------
    status_tag = (
        '<span class="status-badge badge-active">● CAPTURING LIVE</span>'
        if is_capturing
        else ('<span class="status-badge badge-active">✓ PACKETS LOADED</span>' if parsed_packets else '<span class="status-badge badge-inactive">○ IDLE</span>')
    )
    live_note = "Available" if live_avail else "Requires Npcap (Offline PCAP analysis ready)"

    st.markdown(
        f"""
        <div style="background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 8px; padding: 12px 18px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; box-shadow: 0 1px 3px rgba(0,0,0,0.03);">
            <div style="font-size: 0.86rem; color: #263238;">
                <strong>Status:</strong> {status_tag} &nbsp;|&nbsp;
                <strong>Source:</strong> <span style="color: #159A91; font-weight: 600;">{loaded_source}</span> &nbsp;|&nbsp;
                <strong>Live Capture:</strong> <span style="color: #64748B;">{live_note}</span>
            </div>
            <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; color: #263238;">
                <strong>{len(parsed_packets):,}</strong> packets in memory
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # -----------------------------------------------------------------------
    # Active Summary Metrics (when packets are loaded)
    # -----------------------------------------------------------------------
    if parsed_packets:
        df = packets_to_dataframe(parsed_packets)
        ip_stats = analyze_top_ips(df, top_n=10)
        flows = analyze_all_flows(parsed_packets)
        total_bytes = int(df["length"].sum()) if "length" in df.columns else 0
        unique_ips = len(ip_stats.get("top_endpoints", {}))

        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.metric("Total Packets", f"{len(df):,}")
        with m2:
            st.metric("Total Data", format_bytes(total_bytes))
        with m3:
            st.metric("Unique IP Addresses", f"{unique_ips}")
        with m4:
            st.metric("Connections Found", f"{len(flows)}")

        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
        q1, q2, q3 = st.columns(3)
        with q1:
            if st.button("📂 Inspect Packets", key="home_goto_analyze_loaded", type="primary", use_container_width=True):
                _navigate("📂 Analyze PCAP")
        with q2:
            if st.button("🔗 Explore Connections", key="home_goto_conn_loaded", use_container_width=True):
                _navigate("🔗 Connections")
        with q3:
            if st.button("📊 View Analytics", key="home_goto_analytics_loaded", use_container_width=True):
                _navigate("📊 Analytics")

        st.divider()

    # -----------------------------------------------------------------------
    # Two Clear Primary Actions
    # -----------------------------------------------------------------------
    st.markdown("#### Quick Start")
    act1, act2 = st.columns(2)

    with act1:
        st.markdown(
            """
            <div style="background: #FFFFFF; border: 1px solid #E2E8F0; border-top: 3px solid #159A91; border-radius: 8px; padding: 18px; min-height: 135px; box-shadow: 0 1px 3px rgba(0,0,0,0.03);">
                <div style="font-size: 1.05rem; font-weight: 700; color: #263238; margin-bottom: 6px;">
                    1. Upload a PCAP File
                </div>
                <div style="font-size: 0.86rem; color: #64748B; line-height: 1.5;">
                    Open an existing <code>.pcap</code> or <code>.pcapng</code> capture file, or load a built-in sample capture to inspect packets offline without Npcap.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        b_col1, b_col2 = st.columns(2)
        with b_col1:
            if st.button("📂 Upload PCAP File", key="dash_goto_analyze_btn", type="primary", use_container_width=True):
                _navigate("📂 Analyze PCAP")
        with b_col2:
            if st.button("⚡ Load Sample PCAP", key="dash_load_base_btn", use_container_width=True):
                raw, parsed, err = load_pcap("sample_captures/synthetic_protocol_suite.pcap")
                if err:
                    st.error(f"Failed to load sample capture: {err}")
                else:
                    st.session_state["packets"] = raw
                    st.session_state["raw_packets"] = raw
                    st.session_state["parsed_packets"] = parsed
                    st.session_state["loaded_file"] = "synthetic_protocol_suite.pcap (Sample)"
                    st.session_state["selected_packet_idx"] = 0
                    st.session_state["is_synthetic"] = True
                    _navigate("📂 Analyze PCAP")

    with act2:
        st.markdown(
            """
            <div style="background: #FFFFFF; border: 1px solid #E2E8F0; border-top: 3px solid #0D9488; border-radius: 8px; padding: 18px; min-height: 135px; box-shadow: 0 1px 3px rgba(0,0,0,0.03);">
                <div style="font-size: 1.05rem; font-weight: 700; color: #263238; margin-bottom: 6px;">
                    2. Start Live Capture
                </div>
                <div style="font-size: 0.86rem; color: #64748B; line-height: 1.5;">
                    Select your Wi-Fi or Ethernet interface to capture real-time packets on the network (requires Npcap and administrator privileges on Windows).
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("📡 Start Live Capture", key="dash_goto_live_btn", use_container_width=True):
            _navigate("📡 Live Capture")

    st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)

    # -----------------------------------------------------------------------
    # Simple Step-by-Step Workflow
    # -----------------------------------------------------------------------
    st.markdown("#### How It Works")
    wf1, wf2 = st.columns(2)

    with wf1:
        st.markdown(
            """
            <div style="background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 8px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.02);">
                <div style="font-weight: 700; color: #159A91; font-size: 0.92rem; margin-bottom: 8px;">
                    For PCAP Analysis (Recommended for Demos)
                </div>
                <ol style="margin: 0; padding-left: 18px; color: #263238; font-size: 0.86rem; line-height: 1.7;">
                    <li>Open <strong>Analyze PCAP</strong> and upload a <code>.pcap</code> or <code>.pcapng</code> file.</li>
                    <li>Click <strong>Analyze</strong> (or load one of the built-in sample captures).</li>
                    <li>View and filter the packet list table.</li>
                    <li>Select any packet row to inspect its protocol layers and hex dump.</li>
                    <li>Open <strong>Connections</strong> and <strong>Analytics</strong> for flow and chart summaries.</li>
                </ol>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with wf2:
        st.markdown(
            """
            <div style="background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 8px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.02);">
                <div style="font-weight: 700; color: #159A91; font-size: 0.92rem; margin-bottom: 8px;">
                    For Live Packet Capture
                </div>
                <ol style="margin: 0; padding-left: 18px; color: #263238; font-size: 0.86rem; line-height: 1.7;">
                    <li>Open <strong>Live Capture</strong> and select an available network interface.</li>
                    <li>Click <strong>Start Capture</strong> to begin collecting traffic.</li>
                    <li>View incoming packets in real time.</li>
                    <li>Click <strong>Stop Capture</strong> when finished.</li>
                    <li>Inspect packets, explore <strong>Connections</strong>, or view <strong>Analytics</strong>.</li>
                </ol>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)
    _, tut_col, _ = st.columns([1.2, 1.6, 1.2])
    with tut_col:
        if st.button("🎓 New to Packet Analysis? Open Guided Tutorial", key="dash_goto_help_link", use_container_width=True):
            _navigate("🎓 Guided Tutorial")
