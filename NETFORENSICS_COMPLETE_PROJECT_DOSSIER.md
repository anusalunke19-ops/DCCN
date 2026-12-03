# NETFORENSICS ANALYZER: TECHNICAL PROJECT DOSSIER
**Document Version:** 1.0.0  
**Project Title:** Interactive Packet Forensics and Network Behavior Analyzer (NetForensics Analyzer)  
**Academic Target:** BTech Computer Science & Engineering (CSE) — Data Communications & Computer Networks (DCCN) Mini Project  
**Repository Working Directory:** `c:\Users\ANANYA\OneDrive\Desktop\DCCN`  
**Generated Date:** November 2026  

---

## 1. EXECUTIVE SUMMARY & REPOSITORY CONTEXT

The **Interactive Packet Forensics and Network Behavior Analyzer (NetForensics Analyzer)** is a desktop-accessible, Python/Streamlit and Scapy-based network telemetry and protocol inspection workstation. Developed explicitly for undergraduate engineering pedagogy and cybersecurity forensics, the platform bridges the gap between abstract Data Communications and Computer Networks (DCCN) theory (such as the OSI 7-Layer reference model, RFC 793 TCP state transitions, and RFC 1035 DNS resolution) and physical bitstream analysis.

Unlike black-box commercial tools such as Wireshark or `tcpdump`, which can overwhelm undergraduate students with complex menus, high-density hex matrices, and opaque dissectors, NetForensics Analyzer provides:
1. **Interactive Protocol Decapsulation:** Visual unpackaging from Layer 2 (Ethernet frames) through Layer 3 (IPv4/IPv6 datagrams) and Layer 4 (TCP segments/UDP datagrams) down to Layer 7 application messages.
2. **Stateful Transport Stream Reconstruction:** Dynamic bidirectional flow grouping, 3-way handshake verification ($SYN \to SYN\text{-}ACK \to ACK$), initial round-trip time ($iRTT$) measurement, and teardown state classification.
3. **Forensic Explanations:** Real-time contextual explanations mapping field values (e.g., TTL hop exhaustion, sequence numbers, sliding window capacity, ICMP diagnostic types) directly to textbook principles.
4. **Structured Guided Labs:** Built-in interactive curriculum containing 8 pedagogical tutorials, 5 practical laboratory experiments, and a verified networking glossary.

---

## 2. PROJECT OVERVIEW & SCOPE

### 2.1 Problem Identification
In undergraduate computer science curricula, Data Communications & Computer Networks (DCCN) is traditionally taught through static textbook diagrams and theoretical protocol equations. When students encounter practical tools:
- Standard command-line utilities (`ping`, `traceroute`, `netstat`) show summary metrics without illustrating packet encapsulation.
- Industry-standard packet analyzers (Wireshark) are tailored for professional network engineers and lack pedagogical scaffolding, curriculum-aligned explanations, and guided laboratory sandboxes.
- Setting up live promiscuous capture often fails due to complex driver dependencies (WinPcap/Npcap) and administrative permission barriers on university lab machines.

### 2.2 Problem Statement
Design and implement an interactive, student-friendly packet forensics and network behavior analysis platform that parses real wire traffic, reconstructs transport flows, visually maps encapsulation layers, correlates metrics with networking concepts, and operates reliably across live capture and offline PCAP/PCAPNG forensic modes.

### 2.3 Objectives
- **Protocol Dissection:** Implement Scapy-based extraction for Ethernet II, ARP, IPv4, IPv6, TCP, UDP, ICMP, and DNS.
- **Transport Flow Tracking:** Group packets into 5-tuples (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) and reconstruct TCP connection state transitions.
- **Encapsulation Visualization:** Map each observed frame into its nested Protocol Data Units (PDUs: Frame $\to$ Packet $\to$ Segment/Datagram $\to$ Payload).
- **Network Behavior Analytics:** Compute real-time protocol shares, endpoint talker matrices, port activity charts, and timeline rate aggregations using Plotly.
- **Capture Comparison:** Provide differential analytics comparing two independent capture buffers across volume, protocol distribution, and flow counts.
- **Pedagogical Integration:** Embed guided tutorials, terminal-reproducible PowerShell experiments, and contextual viva preparation.

### 2.4 Scope and Boundaries
- **In Scope:** Offline loading of `.pcap` and `.pcapng` files; live packet capture via Scapy with BPF filters; bidirectional flow reconstruction; 16-byte aligned Hex/ASCII dump; single-row selection and deep protocol inspection; light-themed responsive interface.
- **Strictly Out of Scope:** HTTPS/TLS encrypted application payload decryption (payloads are analyzed as ciphertext/raw bytes); database backend persistence (session memory + local JSON progress are used); active intrusive network attacks or penetration testing exploits.

---

## 3. SYSTEM REQUIREMENTS & ENVIRONMENT SPECIFICATION

### 3.1 Hardware Requirements
- **Processor:** Modern x86-64 / AMD64 dual-core processor (Intel Core i3/i5/i7 2.0 GHz or AMD Ryzen equivalent).
- **System Memory (RAM):** 4 GB minimum (8 GB recommended for multi-megabyte PCAP captures). The in-memory buffer is bounded at 10,000 packets ($\approx 15\text{--}30\text{ MB}$ footprint).
- **Disk Storage:** At least 250 MB free disk space for Python runtime, dependencies, and sample capture PCAPs.
- **Network Interface Card (NIC):** Standard 10/100/1000 Mbps Ethernet adapter or 802.11a/b/g/n/ac/ax Wi-Fi adapter.

### 3.2 Software Requirements
- **Operating System:** Microsoft Windows 10 / Windows 11 (64-bit). Linux and macOS supported for core packet processing.
- **Python Runtime:** Python 3.10 to 3.14 (Verified active in production on Python 3.14.3).
- **Packet Capture Driver:** Npcap (optional, strictly required only for live promiscuous capture on Windows). Offline PCAP analysis functions with 100% independence from Npcap.

### 3.3 Dependency Analysis (`requirements.txt`)
| Package | Version Requirement | Active Runtime Role |
| :--- | :--- | :--- |
| `scapy` | `>=2.6.0` | Raw packet capture (`sniff`), PCAP reader/writer (`rdpcap`, `wrpcap`, `PcapNgReader`), protocol header dissectors. |
| `streamlit` | `>=1.42.0` | Reactive web workstation UI, state management (`st.session_state`), widget layouts, and execution flow. |
| `plotly` | `>=6.0.0` | High-fidelity interactive vector charts (donut protocol distributions, bandwidth timelines, bar charts). |
| `pandas` | `>=2.2.0` | High-performance tabular transformation, DataFrame indexing, column filtering, and temporal binning. |
| `pytest` | `>=8.0.0` | Automated test runner and verification harness (55 unit and end-to-end integration tests). |

---

## 4. SYSTEM ARCHITECTURE & DATA FLOW

The application follows a **Decoupled Modular Architecture** separating data acquisition, normalization, stateful flow tracking, visualization, and interactive pedagogy.

```mermaid
flowchart TD
    subgraph Data_Ingestion ["Data Ingestion Layer"]
        A1[Live NIC Promiscuous Sniffing<br/>Scapy sniff + Npcap] --> B1[Bounded Packet Queue<br/>queue.Queue maxsize=10000]
        A2[Offline Capture Files<br/>.pcap / .pcapng via rdpcap] --> B2[Batch Raw Packet List]
        A3[Synthetic DCCN Suite<br/>21 Validated Multi-Protocol Frames] --> B2
    end

    subgraph Core_Engine ["Core Processing Engine"]
        B1 --> C1[LiveCaptureEngine<br/>Thread-Safe Worker]
        C1 --> D1[core.packet_parser<br/>parse_packet]
        B2 --> D1
        
        D1 --> E1[Normalized Packet Dictionary<br/>45+ Consistent Keys]
        E1 --> F1[core.pcap_manager<br/>packets_to_dataframe]
        E1 --> F2[core.flow_analyzer<br/>group_into_flows & analyze_flow]
        E1 --> F3[core.protocol_analyzer<br/>Distribution & Endpoint Metrics]
        E1 --> F4[core.explain<br/>explain_packet]
        E1 --> F5[utils.hex_dump<br/>generate_hex_dump]
    end

    subgraph State_Management ["State & Orchestration Layer"]
        F1 --> G1[st.session_state<br/>packets, parsed_packets, current_page]
        F2 --> G1
        F3 --> G1
    end

    subgraph UI_Presentation ["Presentation Layer: Streamlit Multi-Workspace Workstation"]
        G1 --> H1[📊 Overview]
        G1 --> H2[📡 Live Capture]
        G1 --> H3[🔍 Packet Inspector]
        G1 --> H4[🔗 TCP Connections]
        G1 --> H5[📈 Network Analytics]
        G1 --> H6[⚖️ Capture Comparison]
        G1 --> H7[🎓 Guided Labs]
    end
```

### 4.1 Data Pipeline: Frame Lifecycle from Wire to UI
1. **Acquisition:** Packets enter either asynchronously via `LiveCaptureEngine._capture_worker` (sniffing daemon thread) or synchronously via `core.pcap_manager.load_pcap()`.
2. **Layer Decapsulation:** Each Scapy frame is processed by `core.packet_parser.parse_packet()`. It strips encapsulation layers sequentially:
   $$\text{Ethernet II (L2)} \to \text{IPv4/IPv6/ARP (L3)} \to \text{TCP/UDP/ICMP (L4)} \to \text{DNS/Raw Payload (L7)}$$
3. **Normalization:** Extracted fields populate an invariant dictionary schema (`_make_empty_record`), guaranteeing uniform column types for Pandas DataFrames.
4. **Flow Aggregation:** `core.flow_analyzer.group_into_flows()` computes symmetric bidirectional 5-tuple keys:
   $$\text{Key} = \min(\text{IP}_A:\text{Port}_A, \text{IP}_B:\text{Port}_B) \leftrightarrow \max(\text{IP}_A:\text{Port}_A, \text{IP}_B:\text{Port}_B)\ [\text{Protocol}]$$
5. **State Tracking:** TCP sequence numbers, flags, and timestamps are parsed to track connection state:
   $$\text{SYN} \to \text{SYN-ACK} \to \text{ACK} \to \text{PSH-ACK} \to \text{FIN} \to \text{ACK}$$
6. **Presentation:** Streamlit components render tabular views (`st.dataframe`), reactive charts (`st.plotly_chart`), interactive protocol trees (`st.expander`), and synchronized hex matrices (`st.code`).

---

## 5. COMPLETE WORKSPACE IMPLEMENTATION ANALYSIS

NetForensics Analyzer organizes its functionality into **7 Dedicated Workspaces**:

```mermaid
graph LR
    WS[NetForensics Analyzer Workspaces]
    WS --> W1[1. Overview]
    WS --> W2[2. Live Capture & PCAP Ingestion]
    WS --> W3[3. Deep Packet Inspector]
    WS --> W4[4. TCP Connection Explorer]
    WS --> W5[5. Network Analytics & Metrics]
    WS --> W6[6. Capture Comparison]
    WS --> W7[7. Guided Labs & Learning]
```

### 5.1 Workspace 1: Overview Dashboard (`ui/overview.py`)
- **Purpose:** Central executive landing page displaying real-time session telemetry, capture state, quick-launch actions, and system health.
- **Implemented Features:**
  - Metric ribbon displaying Total Packets, Active Flows, Primary Protocol, and Capture Source.
  - Interactive distribution preview donut chart.
  - Quick action routing buttons to Live Capture, Packet Inspector, and Guided Labs.
  - Comprehensive DCCN Curriculum Mapping table.

### 5.2 Workspace 2: Live Capture & Ingestion (`ui/live_capture.py`)
- **Purpose:** Universal ingestion hub handling live adapter sniffing, offline PCAP/PCAPNG uploading, and preloaded forensic benchmarks.
- **Implemented Features:**
  - **Live Capture Tab:** Real-time interface listing, BPF filter input (e.g., `tcp port 80`), capture limit configuration, Start/Stop threaded controls, and live packet drain worker.
  - **Load PCAP Tab:** Streamlit file uploader accepting `.pcap` and `.pcapng` files. Validates file header and extracts packet records.
  - **Sample Benchmarks Tab:** One-click loading of verified laboratory captures:
    1. `synthetic_protocol_suite.pcap` (21 packets: DNS, HTTP, ICMP, NTP, IPv6).
    2. `sample_traffic.pcap` (21 packets: standard baseline traffic).
    3. `sample_impaired.pcap` (11 packets: packet drops, retransmissions, resets).
  - **Live Packet Grid:** Filterable data table with protocol badges, search box, and single-row selection that locks across application reruns.
  - **Export Control:** In-memory PCAP download button (`st.download_button`).

### 5.3 Workspace 3: Deep Packet Inspector (`ui/packet_inspector.py`)
- **Purpose:** Microscopic dissection of individual packets.
- **Implemented Features:**
  - **Encapsulation Stack:** Vertical cards representing physical framing:
    $$\text{Layer 2 (Ethernet)} \to \text{Layer 3 (IP)} \to \text{Layer 4 (TCP/UDP)} \to \text{Layer 7 (Application)}$$
  - **OSI Theory vs TCP/IP Reality Matrix:** Comparative table explaining textbook 7-layer architecture versus implemented 4-layer architecture.
  - **Technical Explanation Engine:** Automated plain-English breakdown of sequence numbers, TTL hop counters, flags, and DNS transaction codes.
  - **16-Byte Hex & ASCII Dump:** Aligned, monospaced memory dump displaying offsets, hex pairs, and printable ASCII characters.

### 5.4 Workspace 4: TCP Connection Explorer (`ui/connection_explorer.py`)
- **Purpose:** Stateful flow reconstruction and TCP state machine analysis.
- **Implemented Features:**
  - **5-Tuple Bidirectional Grouping:** Normalizes client and server sockets.
  - **Handshake Sequence Tracker:** Visualizes 3-way handshake stages:
    - Step 1: $Client \to Server$ `[SYN]` with Client ISN.
    - Step 2: $Server \to Client$ `[SYN, ACK]` with Server ISN & $Ack = ISN_{client} + 1$.
    - Step 3: $Client \to Server$ `[ACK]` with $Ack = ISN_{server} + 1$.
  - **Connection State Deduction:** Identifies `Complete`, `Established`, `Incomplete (SYN-Only)`, `Connection Refused (SYN-RST)`, `Reset Abort`, and `UDP Connectionless`.
  - **Initial RTT ($iRTT$):** Accurate calculation of handshake round-trip latency:
    $$\Delta t = t_{SYN\text{-}ACK} - t_{SYN}$$
  - **Retransmission & Anomaly Tracking:** Detects duplicate sequence numbers and triple duplicate ACKs.

### 5.5 Workspace 5: Network Analytics & Metrics (`ui/network_monitor.py` & `ui/analytics.py`)
- **Purpose:** Macro-level statistical aggregation and behavioral telemetry.
- **Implemented Features:**
  - **Protocol Distribution:** Plotly donut chart showing exact percentages and packet counts.
  - **Top Talkers & Listeners:** Ranked horizontal bar charts of source and destination IPv4/IPv6 addresses.
  - **Service Port Activity:** Bar chart of well-known and ephemeral destination ports.
  - **Traffic Timeline:** Binned packet rate and byte volume histogram over capture duration.
  - **DNS Query Matrix:** Breakdown of queried domain names, record types (A, AAAA, MX), and response codes.

### 5.6 Workspace 6: Capture Comparison (`ui/capture_comparison.py`)
- **Purpose:** Differential forensics comparing two independent captures (e.g., normal baseline vs congested/impaired traffic).
- **Implemented Features:**
  - Side-by-side buffer metrics: Total Packets, Total Bytes, Duration, and Flow Counts.
  - Comparative protocol composition charts.
  - TCP state comparison highlighting retransmission rates and anomalous RST counts.

### 5.7 Workspace 7: Guided Labs & Learning Mode (`ui/guided_lab.py` & `core/lab_manager.py`)
- **Purpose:** Educational laboratory workstation designed for student practicals and viva voce preparation.
- **Implemented Features:**
  - **8 Curriculum Tutorials:**
    1. Getting Started with Packet Forensics
    2. Anatomy of an Ethernet Frame & Layer 2
    3. IPv4 vs IPv6 & Routing Fundamentals
    4. The TCP Protocol & Connection Lifecycle
    5. The TCP Three-Way Handshake
    6. UDP & DNS Resolution
    7. Diagnosing Network Problems
    8. Packet Capture Best Practices
  - **5 Terminal-Reproducible Experiments:**
    - Experiment A: Generating & Inspecting Live Ping Traffic
    - Experiment B: Capturing DNS Queries via `nslookup`
    - Experiment C: TCP Connection Lifecycle via HTTP
    - Experiment D: Simulating Connection Refusal via Closed Port
    - Experiment E: MTU Fragmentation & Packet Size
  - **Interactive Glossary:** Searchable database of 25+ essential networking terms with definitions and real packet examples.
  - **Persistent Progress Tracker:** Saves quiz scores and completed experiments to `config/user_progress.json`.

---

## 6. DCCN CURRICULUM CONCEPT MAPPING

The following matrix maps formal networking syllabus concepts directly to the concrete implementation in NetForensics Analyzer:

| DCCN Syllabus Topic | Implemented Feature in Project | Source Code Reference | Concrete Observation Example |
| :--- | :--- | :--- | :--- |
| **OSI 7-Layer Reference Model** | Packet Inspector Layer Breakdown | `core/packet_parser.py:get_packet_layers` | Displays L2 (Ethernet), L3 (IP), L4 (TCP), and L7 (DNS) separately. |
| **TCP/IP Protocol Architecture** | OSI vs TCP/IP Comparison Card | `ui/packet_inspector.py` | Shows how OSI Session/Presentation/Application layers collapse into TCP/IP Application layer. |
| **Protocol Encapsulation & Decapsulation** | Visual Nested Framing Stack | `core/packet_parser.py:parse_packet` | Outer frame length = 74 bytes (14B Ethernet + 20B IP + 20B TCP + 20B Options). |
| **Ethernet II Framing & MAC Addressing** | Layer 2 Header Dissection | `core/packet_parser.py:_parse_ethernet` | Resolves Source MAC (`00:0c:29:...`) and EtherType `0x0800` (IPv4) or `0x86DD` (IPv6). |
| **ARP (Address Resolution Protocol)** | ARP Request/Reply Parsing | `core/packet_parser.py:get_packet_layers` | Decodes opcode 1 (who-has) probing IP-to-MAC resolution on local broadcast domain. |
| **IPv4 Header & Routing Fields** | Layer 3 Header Dissection | `core/packet_parser.py:_parse_network_layer` | Extracts 32-bit IPs, IHL (20B), Identification, Total Length, and Flags (DF/MF). |
| **Time-to-Live (TTL) & Hop Limiting** | Forensic Explanation Engine | `core/explain.py:explain_packet` | Explains TTL = 56 indicates an initial TTL of 64 that traversed 8 intermediate router hops. |
| **IPv6 Next-Header Architecture** | IPv6 Protocol Dissector | `core/packet_parser.py:_parse_network_layer` | Parses 128-bit addresses (`2001:db8:acad::10`), Hop Limit, Flow Label, and Next Header. |
| **TCP 3-Way Handshake** | Handshake Sequence Tracker | `core/flow_analyzer.py:analyze_flow` | Validates Step 1: `SYN` (ISN=1000) $\to$ Step 2: `SYN-ACK` (ISN=5000, Ack=1001) $\to$ Step 3: `ACK` (Ack=5001). |
| **TCP Reliable Byte Stream & Flow Control** | Seq/Ack Number Tracking | `core/flow_analyzer.py:analyze_flow` | Tracks sequence number progression and advertised receive window buffer capacity. |
| **TCP Connection Teardown & Reset** | Teardown Classification | `core/flow_analyzer.py:analyze_flow` | Distinguishes graceful 4-way FIN closing from abrupt RST connection resets. |
| **TCP Retransmission & Packet Loss** | Retransmission Heuristic | `core/flow_analyzer.py:analyze_flow` | Flags duplicate sequence numbers with payload as potential retransmissions. |
| **UDP Connectionless Transport** | UDP Datagram Dissector | `core/packet_parser.py:get_packet_layers` | Contrasts minimal 8-byte UDP header (no sequence numbers, no handshake) with TCP. |
| **Domain Name System (DNS)** | DNS Query/Response Parser | `core/packet_parser.py:_parse_application_layer` | Decodes Transaction ID, Query Name (`synthetic.dccn.internal`), Type A, and RDATA IP address. |
| **ICMP & Network Diagnostics** | ICMP Echo Dissector | `core/packet_parser.py:get_packet_layers` | Inspects Type 8 (Echo Request) and Type 0 (Echo Reply) with identifier/sequence correlation. |
| **Physical Bitstream Representation** | 16-Byte Aligned Hex Dump | `utils/hex_dump.py:generate_hex_dump` | Displays exact on-the-wire memory offsets and byte values in dual-column hex and ASCII format. |

---

## 7. CORE ALGORITHMS & IMPLEMENTATION LOGIC

### 7.1 Algorithm 1: Bidirectional Flow Key Normalization
- **Purpose:** Ensure packets traveling in both directions ($Client \to Server$ and $Server \to Client$) map to a single unified flow record.
- **Source File:** `core/flow_analyzer.py:make_flow_key`
- **Pseudocode:**
```text
FUNCTION make_flow_key(parsed_packet):
    src_ip = parsed_packet["src_ip"]
    dst_ip = parsed_packet["dst_ip"]
    src_port = parsed_packet["src_port"] or 0
    dst_port = parsed_packet["dst_port"] or 0
    protocol = parsed_packet["protocol"]
    
    IF src_ip IS NULL OR dst_ip IS NULL:
        RETURN NULL
        
    endpoint_a = (str(src_ip), int(src_port))
    endpoint_b = (str(dst_ip), int(dst_port))
    
    IF endpoint_a > endpoint_b:
        SWAP(endpoint_a, endpoint_b)
        
    socket_a = format_socket(endpoint_a)
    socket_b = format_socket(endpoint_b)
    
    RETURN socket_a + " <-> " + socket_b + " [" + protocol + "]"
END FUNCTION
```

### 7.2 Algorithm 2: TCP Handshake & State Machine Deduction
- **Purpose:** Reconstruct TCP connection lifecycle state from chronologically ordered packet flags.
- **Source File:** `core/flow_analyzer.py:analyze_flow`
- **Pseudocode:**
```text
FUNCTION analyze_flow(flow_key, packets):
    Sort packets by timestamp ASC
    
    has_syn = FALSE, has_syn_ack = FALSE, has_final_ack = FALSE
    has_rst = FALSE, client_fin = FALSE, server_fin = FALSE
    total_payload = 0
    
    FOR packet IN packets:
        flags = packet["tcp_flags"]
        total_payload += packet["payload_len"]
        
        IF flags CONTAINS "SYN" AND flags NOT CONTAINS "ACK":
            has_syn = TRUE
            syn_time = packet["timestamp"]
            client_isn = packet["tcp_seq"]
        ELSE IF flags CONTAINS "SYN" AND flags CONTAINS "ACK":
            has_syn_ack = TRUE
            syn_ack_time = packet["timestamp"]
            server_isn = packet["tcp_seq"]
        ELSE IF has_syn AND has_syn_ack AND NOT has_final_ack AND flags CONTAINS "ACK":
            has_final_ack = TRUE
        ELSE IF flags CONTAINS "FIN":
            Mark client_fin OR server_fin based on sender
        ELSE IF flags CONTAINS "RST":
            has_rst = TRUE
            
    // State Deduction
    IF has_syn AND has_syn_ack AND has_final_ack:
        IF client_fin AND server_fin:
            state = "Complete (Established -> Full 4-Way Close)"
        ELSE IF client_fin OR server_fin:
            state = "Closing (Established -> Half-Closed FIN)"
        ELSE IF has_rst:
            state = "Reset (Established -> RST Abort)"
        ELSE IF total_payload > 0:
            state = "Established (Data Exchanged)"
        ELSE:
            state = "Established (3-Way Handshake Complete, No Data)"
    ELSE IF has_syn AND has_rst AND NOT has_syn_ack:
        state = "Connection Refused (SYN -> RST)"
    ELSE IF has_syn AND NOT has_syn_ack:
        state = "Incomplete (SYN Only, No Server Response)"
    ELSE IF total_payload > 0:
        state = "Data Only (Mid-Stream Traffic, No Handshake)"
        
    RETURN FlowAnalysisRecord(state, iRTT=(syn_ack_time - syn_time)*1000)
END FUNCTION
```

---

## 8. TESTING AND VERIFICATION AUDIT

The project incorporates an automated test suite executed via `pytest`.

### 8.1 Test Execution Summary
- **Test Command:** `pytest tests/ -v`
- **Platform:** Windows 11 / Python 3.14.3
- **Total Test Cases:** 55
- **Passed:** 55
- **Failed:** 0
- **Execution Time:** $\approx 5.51\text{ seconds}$

### 8.2 Detailed Test Case Matrix
| Test Module | Test Name | Target Function | Result |
| :--- | :--- | :--- | :--- |
| `test_explain.py` | `test_explain_tcp_syn` | `core.explain.explain_packet` | **PASSED** |
| `test_explain.py` | `test_explain_dns` | `core.explain.explain_packet` | **PASSED** |
| `test_flow_analyzer.py` | `test_flow_grouping_bidirectional` | `core.flow_analyzer.group_into_flows` | **PASSED** |
| `test_flow_analyzer.py` | `test_flow_grouping_ipv6_bidirectional` | `core.flow_analyzer.group_into_flows` | **PASSED** |
| `test_flow_analyzer.py` | `test_synthetic_normal_handshake` | `core.flow_analyzer.analyze_flow` | **PASSED** |
| `test_flow_analyzer.py` | `test_synthetic_connection_refused` | `core.flow_analyzer.analyze_flow` | **PASSED** |
| `test_guided_lab.py` | `test_tutorials_curriculum_integrity`| `core.lab_manager.TUTORIALS` | **PASSED** |
| `test_guided_lab.py` | `test_experiments_integrity` | `core.lab_manager.EXPERIMENTS` | **PASSED** |
| `test_packet_parser.py` | `test_parse_ipv4_tcp_syn` | `core.packet_parser.parse_packet` | **PASSED** |
| `test_packet_parser.py` | `test_parse_udp_dns_query` | `core.packet_parser.parse_packet` | **PASSED** |
| `test_pcap_manager.py` | `test_load_and_export_pcap` | `core.pcap_manager.load_pcap` | **PASSED** |
| `test_qa_full_e2e.py` | `test_01_app_startup_and_dependencies`| Runtime environment imports | **PASSED** |
| `test_qa_full_e2e.py` | `test_02_offline_pcap_loading` | Offline capture validation | **PASSED** |
| `test_qa_full_e2e.py` | `test_08_packet_filtering` | DataFrame multi-criteria filter | **PASSED** |
| `test_qa_full_e2e.py` | `test_14_network_analytics` | Protocol and traffic metrics | **PASSED** |
| `test_qa_full_e2e.py` | `test_20_export_functionality` | PCAP binary writing | **PASSED** |

---

## 9. USER INTERFACE & VISUAL DESIGN AUDIT

### 9.1 Light Theme Design System
The interface utilizes a light theme tailored for academic defense and laboratory projection:
- **Main Canvas:** `#F7F8FA` (Warm off-white background).
- **Cards & Content Panels:** `#FFFFFF` (Pure white with `#E5E9EF` borders).
- **Primary Brand Accent:** `#159A91` (Muted teal for active buttons and badges).
- **Secondary Accents:** `#8B83C8` (Soft lavender) & `#DDF3ED` (Subtle mint highlights).
- **Typography:** `#263238` (Dark charcoal primary text) and `#718096` (Muted grey secondary labels).
- **Code & Hex Dump:** `JetBrains Mono`, `Consolas`, monospace with `#159A91` offset indicators.

### 9.2 Key UI Components
1. **Persistent Top Navigation Bar:** Instant one-click switching across all 7 workspaces with live backend engine status (`○ ENGINE: IDLE`, `● CAPTURING LIVE`, `✓ BUFFER READY`).
2. **Interactive Streamlit Data Table:** High-contrast dataframe with single-row selection that preserves state during page reruns.
3. **Stacked Protocol Dissection View:** Visual cards representing protocol layers from Ethernet to Application Payload.
4. **Interactive Handshake Cards:** Visual arrows illustrating directionality ($Client \to Server$ vs $Server \to Client$), relative timestamps, and flag combinations.

---

## 10. KNOWN LIMITATIONS & ACADEMIC BOUNDARIES

To ensure strict academic honesty, the following constraints must be noted:
1. **No HTTPS Payload Decryption:** The platform does not perform SSL/TLS interception or man-in-the-middle decryption. TLS application records are presented as raw encrypted bytes.
2. **Live Capture Dependency:** Live packet sniffing requires Npcap on Windows installed with WinPcap API-compatible mode and administrative privileges. If Npcap is missing, the application displays a clear informational banner and continues in offline PCAP analysis mode.
3. **In-Memory Storage:** Captured frames are held in system RAM bounded by `MAX_CAPTURE_PACKETS = 10,000`. Long-term capture requires periodic export to `.pcap`.
4. **Heuristic Retransmission Detection:** Retransmissions are detected based on identical sequence numbers within the same 5-tuple stream rather than complete TCP sliding window emulation.

---

## 11. VERIFIED REFERENCES & OFFICIAL SOURCES
- **Python Documentation:** Python 3.14 Standard Library (`socket`, `threading`, `queue`, `struct`) — https://docs.python.org/3/
- **Scapy Networking Library:** Scapy 2.6.0 Documentation — https://scapy.readthedocs.io/en/latest/
- **Streamlit Framework:** Streamlit 1.42.0 Component and Session State API — https://docs.streamlit.io/
- **RFC 791:** Internet Protocol (IPv4 Specification) — IETF (September 1981).
- **RFC 793:** Transmission Control Protocol (TCP Specification) — IETF (September 1981).
- **RFC 826:** An Ethernet Address Resolution Protocol (ARP) — IETF (November 1982).
- **RFC 1035:** Domain Names - Implementation and Specification (DNS) — IETF (November 1987).
- **RFC 8200:** Internet Protocol, Version 6 (IPv6 Specification) — IETF (July 2017).
