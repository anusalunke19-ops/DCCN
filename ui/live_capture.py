
"""
live_capture.py — Clean, Honest Live Packet Capture Workspace.

Follows the 5-step live capture workflow:
1. Select an available network interface.
2. Start capture (with optional BPF filter and packet limit).
3. View incoming packets in real time.
4. Stop capture cleanly.
5. Inspect packets, export to PCAP, or explore Connections and Analytics.
"""

from __future__ import annotations

import io
import time

import streamlit as st
from scapy.utils import PcapWriter

from core.capture import (
    LiveCaptureEngine,
    is_live_capture_available,
    get_available_interfaces,
)
from core.packet_parser import parse_packet
from core.pcap_manager import packets_to_dataframe
from config.settings import (
    DEFAULT_CAPTURE_LIMIT,
    MAX_TABLE_DISPLAY_ROWS,
    CAPTURE_POLL_INTERVAL,
)
from utils.helpers import format_bytes
from ui.packet_inspector import render_packet_detail_panel


def _get_capture_engine() -> LiveCaptureEngine:
    if "capture_engine" not in st.session_state:
        st.session_state["capture_engine"] = LiveCaptureEngine()
    return st.session_state["capture_engine"]


def _navigate(page: str):
    """Synchronize sidebar and main navigation."""
    st.session_state["current_page"] = page
    st.session_state["sidebar_workspace_radio"] = page
    st.rerun()


def render_live_capture_page():
    """Render the Live Capture workspace."""
    engine = _get_capture_engine()

    # Drain incoming packets if capture is active
    if engine.is_capturing:
        new_pkts = engine.get_new_packets()

        if new_pkts:
            raw_packets = st.session_state.get("packets", [])
            parsed_packets = st.session_state.get("parsed_packets", [])

            start_num = len(parsed_packets) + 1

            for i, pkt in enumerate(new_pkts):
                raw_packets.append(pkt)
                parsed_packets.append(
                    parse_packet(pkt, packet_num=start_num + i)
                )

            st.session_state["packets"] = raw_packets
            st.session_state["raw_packets"] = raw_packets
            st.session_state["parsed_packets"] = parsed_packets

        if engine.error_message:
            st.error(
                f"Live capture stopped with an error: {engine.error_message}"
            )
            engine.stop()
            st.session_state["capture_running"] = False

    st.markdown(
        """
        <div style="border-bottom: 1px solid #E2E8F0;
                    padding-bottom: 10px; margin-bottom: 16px;">
            <div style="font-size: 1.4rem; font-weight: 700;
                        color: #263238; letter-spacing: -0.02em;">
                Live Packet Capture
            </div>
            <div style="font-size: 0.88rem; color: #64748B;
                        margin-top: 2px;">
                Capture real-time traffic from a network interface on this
                machine. Requires Npcap and Administrator privileges on Windows.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    avail, avail_msg = is_live_capture_available()

    if not avail:
        st.warning(avail_msg)

        st.markdown(
            """
            <div style="background: #FFFFFF; border: 1px solid #E2E8F0;
                        border-radius: 8px; padding: 16px 20px;
                        margin: 12px 0;">
                <div style="font-weight: 700; color: #263238;
                            margin-bottom: 6px;">
                    How to enable Live Capture on Windows
                </div>
                <ol style="margin: 0; padding-left: 18px;
                           color: #64748B; font-size: 0.88rem;
                           line-height: 1.7;">
                    <li>
                        Download and install <strong>Npcap</strong> from
                        <a href="https://npcap.com" target="_blank">
                            https://npcap.com
                        </a>.
                    </li>
                    <li>
                        During installation, check
                        <strong>
                            "Install Npcap in WinPcap API-compatible Mode"
                        </strong>.
                    </li>
                    <li>
                        Run your terminal (PowerShell / Command Prompt)
                        <strong>as Administrator</strong> before launching
                        Streamlit.
                    </li>
                </ol>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button(
            "📂 Switch to Analyze PCAP (Offline Mode)",
            key="live_fallback_pcap_btn",
            type="primary",
        ):
            _navigate("📂 Analyze PCAP")

    else:
        interfaces = get_available_interfaces()

        lc1, lc2, lc3 = st.columns([2.4, 1.2, 1.4])

        with lc1:
            if interfaces:
                iface_map = {
                    iface["description"]: iface["id"]
                    for iface in interfaces
                }

                selected_desc = st.selectbox(
                    "1. Select Network Interface",
                    options=list(iface_map.keys()),
                    key="live_nic_selector",
                    help=(
                        "Choose the active Wi-Fi or Ethernet adapter "
                        "you want to monitor."
                    ),
                )

                selected_iface_id = iface_map[selected_desc]

            else:
                st.warning("No network interfaces were detected.")
                selected_iface_id = None

        with lc2:
            pkt_limit = st.number_input(
                "2. Packet Limit",
                min_value=50,
                max_value=50000,
                value=DEFAULT_CAPTURE_LIMIT,
                step=100,
                key="live_buffer_limit",
                help=(
                    "Capture stops automatically once this many "
                    "packets are collected."
                ),
            )

        with lc3:
            bpf_filter = st.text_input(
                "3. Capture Filter (Optional)",
                placeholder="e.g. tcp port 80",
                key="live_bpf_filter_input",
                help=(
                    "Optional BPF filter (e.g., 'tcp', 'udp port 53', "
                    "'icmp'). Leave blank to capture all traffic."
                ),
            ).strip()

        b1, b2, b3 = st.columns([1.2, 1.2, 2.6])

        with b1:
            if st.button(
                "▶ Start Capture",
                disabled=(
                    engine.is_capturing or selected_iface_id is None
                ),
                type="primary",
                use_container_width=True,
                key="live_start_btn",
            ):
                st.session_state["packets"] = []
                st.session_state["raw_packets"] = []
                st.session_state["parsed_packets"] = []
                st.session_state["loaded_file"] = (
                    f"Live: {selected_iface_id}"
                )
                st.session_state["selected_packet_idx"] = 0

                ok, err = engine.start(
                    interface=selected_iface_id,
                    packet_limit=int(pkt_limit),
                    bpf_filter=bpf_filter,
                )

                if ok:
                    st.session_state["capture_running"] = True
                    st.rerun()
                else:
                    st.session_state["capture_running"] = False
                    st.error(f"Could not start live capture: {err}")

        with b2:
            if st.button(
                "⏹ Stop Capture",
                disabled=not engine.is_capturing,
                use_container_width=True,
                key="live_stop_btn",
            ):
                engine.stop()
                st.session_state["capture_running"] = False
                st.rerun()

        with b3:
            curr_count = len(
                st.session_state.get("parsed_packets", [])
            )

            status_badge = (
                '<span class="status-badge badge-active">'
                '● CAPTURING LIVE</span>'
                if engine.is_capturing
                else '<span class="status-badge badge-inactive">'
                '○ IDLE</span>'
            )

            st.markdown(
                f"<div style='padding-top: 8px; "
                f"font-size: 0.86rem; color: #64748B;'>"
                f"Status: {status_badge} &nbsp;|&nbsp; "
                f"Collected: <b style='color: #263238;'>"
                f"{curr_count:,}</b> / {engine.packet_limit:,} packets"
                f"</div>",
                unsafe_allow_html=True,
            )

        if engine.is_capturing:
            time.sleep(CAPTURE_POLL_INTERVAL)
            st.rerun()

    # Show captured packets if any exist in session
    parsed_packets = st.session_state.get("parsed_packets", [])
    raw_packets = (
        st.session_state.get("raw_packets")
        or st.session_state.get("packets", [])
    )

    if not parsed_packets:
        return

    st.divider()
    st.markdown("##### Captured Packets")

    df = packets_to_dataframe(parsed_packets)

    c1, c2 = st.columns([3, 1.2])

    with c1:
        total_vol = (
            int(df["length"].sum())
            if "length" in df.columns
            else 0
        )

        st.caption(
            f"Showing **{len(df):,}** packets "
            f"({format_bytes(total_vol)}) from "
            f"**{st.session_state.get('loaded_file', 'Live Buffer')}**"
        )

    with c2:
        if raw_packets:
            buf = io.BytesIO()
            writer = PcapWriter(buf, sync=True)

            for packet in raw_packets:
                writer.write(packet)

            st.download_button(
                label=f"💾 Export PCAP ({len(raw_packets)})",
                data=buf.getvalue(),
                file_name="live_capture.pcap",
                mime="application/vnd.tcpdump.pcap",
                use_container_width=True,
                key="live_download_pcap_btn",
            )

    display_cols = [
        "num",
        "timestamp_str",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "length",
        "info",
    ]

    renames = {
        "num": "No.",
        "timestamp_str": "Timestamp",
        "src_ip": "Source IP",
        "dst_ip": "Destination IP",
        "src_port": "Src Port",
        "dst_port": "Dst Port",
        "protocol": "Protocol",
        "length": "Length (B)",
        "info": "Summary / Info",
    }

    table_df = (
        df[display_cols]
        .rename(columns=renames)
        .head(MAX_TABLE_DISPLAY_ROWS)
    )

    table_sel = st.dataframe(
        table_df,
        use_container_width=True,
        hide_index=True,
        selection_mode="single-row",
        on_select="rerun",
        key="live_packet_table_widget",
    )

    if table_sel and hasattr(table_sel, "selection"):
        rows = table_sel.selection.get("rows", [])

        if rows and rows[0] < len(table_df):
            st.session_state["selected_packet_idx"] = (
                int(table_df.iloc[rows[0]]["No."]) - 1
            )

    # Inline packet inspection
    curr_idx = st.session_state.get("selected_packet_idx", 0)

    if curr_idx < 0 or curr_idx >= len(parsed_packets):
        curr_idx = 0
        st.session_state["selected_packet_idx"] = 0

    st.markdown("##### Selected Packet Details")

    render_packet_detail_panel(
        raw_packets[curr_idx] if curr_idx < len(raw_packets) else None,
        parsed_packets[curr_idx],
    )