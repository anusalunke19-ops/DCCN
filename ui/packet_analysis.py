"""
packet_analysis.py — Streamlined "Analyze PCAP" Workspace.

Follows the simple 5-step PCAP analysis workflow:
1. Upload a PCAP or PCAPNG file (or choose a built-in sample capture).
2. Click Analyze.
3. View and filter packet information in the table.
4. Select any packet to inspect its decoded layers, summary, and hex dump right below.
5. Jump to Connections or Analytics for deeper flow and traffic insights.
"""

from __future__ import annotations

import io
import os
import gc
import tempfile
import streamlit as st
import pandas as pd
from scapy.utils import PcapWriter

from core.pcap_manager import load_pcap, packets_to_dataframe
from config.settings import MAX_TABLE_DISPLAY_ROWS
from utils.helpers import format_bytes
from ui.packet_inspector import render_packet_detail_panel


def _navigate(page: str):
    st.session_state["current_page"] = page
    st.rerun()


def render_packet_analysis_page():
    """Render the streamlined Analyze PCAP page."""
    st.markdown(
        """
        <div style="border-bottom: 1px solid #E2E8F0; padding-bottom: 10px; margin-bottom: 16px;">
            <div style="font-size: 1.4rem; font-weight: 700; color: #263238; letter-spacing: -0.02em;">
                Analyze PCAP File
            </div>
            <div style="font-size: 0.88rem; color: #64748B; margin-top: 2px;">
                Upload a <code>.pcap</code> or <code>.pcapng</code> capture file (or load a sample), filter packets, and inspect packet details.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # -----------------------------------------------------------------------
    # Step 1 & 2: Upload & Analyze (or Load Sample Capture)
    # -----------------------------------------------------------------------
    up_col, smp_col = st.columns([1.3, 1.0])

    with up_col:
        st.markdown("##### 1. Upload Capture File")
        uploaded_file = st.file_uploader(
            "Choose a .pcap, .pcapng, or .cap file",
            type=["pcap", "pcapng", "cap"],
            key="pcap_upload_input",
            help="Supports standard Wireshark PCAP and PCAPNG formats. Works offline without Npcap.",
        )
        if st.button("🔍 Analyze Uploaded File", key="analyze_upload_btn", type="primary", use_container_width=True):
            if uploaded_file is None:
                st.warning("Please choose a `.pcap` or `.pcapng` file first before clicking Analyze.")
            else:
                suffix = os.path.splitext(uploaded_file.name)[1] or ".pcap"
                tmp_path = None
                try:
                    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                        tmp.write(uploaded_file.getvalue())
                        tmp_path = tmp.name

                    raw_pkts, parsed_pkts, err = load_pcap(tmp_path)
                    gc.collect()
                    if err:
                        st.error(f"Could not analyze file: {err}")
                    else:
                        st.session_state["packets"] = raw_pkts
                        st.session_state["raw_packets"] = raw_pkts
                        st.session_state["parsed_packets"] = parsed_pkts
                        st.session_state["loaded_file"] = uploaded_file.name
                        st.session_state["selected_packet_idx"] = 0
                        st.session_state["is_synthetic"] = False
                        st.success(f"Analyzed {len(raw_pkts):,} packets from '{uploaded_file.name}'.")
                        st.rerun()
                except Exception as exc:
                    st.error(f"Unexpected error reading capture file: {exc}")
                finally:
                    if tmp_path and os.path.exists(tmp_path):
                        try:
                            os.remove(tmp_path)
                        except Exception:
                            pass

    with smp_col:
        st.markdown("##### Or Load a Sample Capture")
        sample_options = {
            "Multi-Protocol Suite (21 packets: DNS, HTTP, ICMP, IPv6)": "sample_captures/synthetic_protocol_suite.pcap",
            "Normal Baseline Traffic (21 packets: HTTP, DNS, NTP)": "sample_captures/sample_traffic.pcap",
            "Impaired Network (11 packets: Retransmissions & Resets)": "sample_captures/sample_impaired.pcap",
        }
        chosen_sample = st.selectbox(
            "Select a sample capture",
            options=list(sample_options.keys()),
            key="analyze_sample_select",
            help="Built-in capture files for instant demonstration without needing live capture.",
        )
        if st.button("⚡ Load & Analyze Sample", key="analyze_sample_btn", use_container_width=True):
            sample_path = sample_options[chosen_sample]
            raw_pkts, parsed_pkts, err = load_pcap(sample_path)
            if err:
                st.error(f"Could not load sample capture: {err}")
            else:
                st.session_state["packets"] = raw_pkts
                st.session_state["raw_packets"] = raw_pkts
                st.session_state["parsed_packets"] = parsed_pkts
                st.session_state["loaded_file"] = f"{os.path.basename(sample_path)} (Sample)"
                st.session_state["selected_packet_idx"] = 0
                st.session_state["is_synthetic"] = True
                st.success(f"Loaded {len(raw_pkts):,} packets from {os.path.basename(sample_path)}.")
                st.rerun()

    # -----------------------------------------------------------------------
    # Check if packets are available
    # -----------------------------------------------------------------------
    parsed_packets = st.session_state.get("parsed_packets", [])
    raw_packets = st.session_state.get("raw_packets") or st.session_state.get("packets", [])

    if not parsed_packets:
        st.divider()
        st.info("No packets loaded yet. Upload a PCAP/PCAPNG file above and click **Analyze Uploaded File**, or click **Load & Analyze Sample**.")
        return

    df = packets_to_dataframe(parsed_packets)

    # -----------------------------------------------------------------------
    # Step 3: Filter & View Packet Table
    # -----------------------------------------------------------------------
    st.divider()
    st.markdown("##### 2. Packet List & Filters")

    f1, f2, f3, f4 = st.columns([1.4, 2.0, 0.9, 1.3])
    all_protocols = sorted([p for p in df["protocol"].unique() if p != "—"])

    with f1:
        selected_protocols = st.multiselect(
            "Filter by Protocol",
            options=all_protocols,
            default=[],
            placeholder="All protocols",
            key="pcap_filter_proto",
        )
    with f2:
        search_query = st.text_input(
            "Search IP, Port, or Info",
            placeholder="e.g. 192.168.1.10, 80, SYN, DNS...",
            key="pcap_filter_search",
        ).strip()
    with f3:
        st.write("")
        st.write("")
        if st.button("Reset Filters", key="pcap_reset_filters_btn", use_container_width=True):
            st.session_state["pcap_filter_proto"] = []
            st.session_state["pcap_filter_search"] = ""
            st.rerun()

    # Apply filters
    filtered_df = df.copy()
    if selected_protocols:
        proto_mask = filtered_df["protocol"].isin(selected_protocols)
        if "TCP" in selected_protocols and "tcp_sport" in filtered_df.columns:
            proto_mask |= filtered_df["tcp_sport"].notna()
        if "UDP" in selected_protocols and "udp_sport" in filtered_df.columns:
            proto_mask |= filtered_df["udp_sport"].notna()
        filtered_df = filtered_df[proto_mask]

    if search_query:
        q = search_query
        filtered_df = filtered_df[
            filtered_df["src_ip"].astype(str).str.contains(q, case=False, na=False)
            | filtered_df["dst_ip"].astype(str).str.contains(q, case=False, na=False)
            | filtered_df["src_port"].astype(str).str.contains(q, case=False, na=False)
            | filtered_df["dst_port"].astype(str).str.contains(q, case=False, na=False)
            | filtered_df["protocol"].astype(str).str.contains(q, case=False, na=False)
            | filtered_df["info"].astype(str).str.contains(q, case=False, na=False)
        ]

    # Export button in f4
    with f4:
        st.write("")
        st.write("")
        matching_indices = [int(n) - 1 for n in filtered_df["num"].tolist()] if not filtered_df.empty else []
        pkts_to_export = [raw_packets[i] for i in matching_indices if 0 <= i < len(raw_packets)]
        if pkts_to_export:
            buf = io.BytesIO()
            writer = PcapWriter(buf, sync=True)
            for p in pkts_to_export:
                writer.write(p)
            st.download_button(
                label=f"💾 Export PCAP ({len(pkts_to_export)})",
                data=buf.getvalue(),
                file_name="filtered_capture.pcap",
                mime="application/vnd.tcpdump.pcap",
                use_container_width=True,
                key="pcap_export_btn",
            )
        else:
            st.button("💾 Export PCAP (0)", disabled=True, use_container_width=True, key="pcap_export_disabled")

    # Summary strip
    total_vol = int(filtered_df["length"].sum()) if not filtered_df.empty else 0
    st.caption(
        f"Showing **{len(filtered_df):,}** of **{len(df):,}** packets • "
        f"Filtered volume: **{format_bytes(total_vol)}** • "
        f"Source: **{st.session_state.get('loaded_file', 'Buffer')}**"
    )

    if filtered_df.empty:
        st.warning("No packets match your current filter. Click **Reset Filters** to see all packets.")
        return

    display_cols = ["num", "timestamp_str", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "length", "info"]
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
    table_df = filtered_df[display_cols].rename(columns=renames).head(MAX_TABLE_DISPLAY_ROWS)

    table_selection = st.dataframe(
        table_df,
        use_container_width=True,
        hide_index=True,
        selection_mode="single-row",
        on_select="rerun",
        key="pcap_packet_table",
        column_config={
            "No.": st.column_config.NumberColumn(width="small"),
            "Length (B)": st.column_config.NumberColumn(format="%d B", width="small"),
            "Summary / Info": st.column_config.TextColumn(width="large"),
        },
    )

    if table_selection and hasattr(table_selection, "selection"):
        selected_rows = table_selection.selection.get("rows", [])
        if selected_rows:
            clicked_row = selected_rows[0]
            if clicked_row < len(table_df):
                frame_num = int(table_df.iloc[clicked_row]["No."])
                st.session_state["selected_packet_idx"] = frame_num - 1

    # Sync dropdown selector so selection is always explicit and persistent
    available_nums = filtered_df["num"].tolist()
    curr_idx = st.session_state.get("selected_packet_idx", 0)
    if curr_idx < 0 or curr_idx >= len(parsed_packets):
        curr_idx = 0
        st.session_state["selected_packet_idx"] = 0

    curr_num = parsed_packets[curr_idx].get("num", available_nums[0])
    if curr_num not in available_nums:
        curr_num = available_nums[0]
        st.session_state["selected_packet_idx"] = curr_num - 1

    sel_idx_in_avail = available_nums.index(curr_num)
    chosen_num = st.selectbox(
        "Selected Packet for Inspection (click a table row or choose here)",
        options=available_nums,
        index=sel_idx_in_avail,
        format_func=lambda n: (
            f"Packet #{n} — {parsed_packets[n-1].get('protocol', '?')} "
            f"({parsed_packets[n-1].get('src_ip') or parsed_packets[n-1].get('eth_src') or '?'} → "
            f"{parsed_packets[n-1].get('dst_ip') or parsed_packets[n-1].get('eth_dst') or '?'})"
        ),
        key="pcap_inspector_selector",
    )
    if chosen_num - 1 != st.session_state.get("selected_packet_idx"):
        st.session_state["selected_packet_idx"] = chosen_num - 1
        st.rerun()

    # -----------------------------------------------------------------------
    # Step 4: Inline Packet Details & Hex Dump
    # -----------------------------------------------------------------------
    st.divider()
    st.markdown("##### 3. Packet Details & Protocol Layers")
    active_idx = st.session_state.get("selected_packet_idx", 0)
    active_parsed = parsed_packets[active_idx]
    active_raw = raw_packets[active_idx] if active_idx < len(raw_packets) else None
    render_packet_detail_panel(active_raw, active_parsed)

    # -----------------------------------------------------------------------
    # Step 5: Next Steps
    # -----------------------------------------------------------------------
    st.divider()
    n1, n2 = st.columns(2)
    with n1:
        if st.button("🔗 Explore TCP/UDP Connections →", key="pcap_goto_conn_btn", use_container_width=True):
            _navigate("🔗 Connections")
    with n2:
        if st.button("📊 View Network Analytics →", key="pcap_goto_analytics_btn", use_container_width=True):
            _navigate("📊 Analytics")
