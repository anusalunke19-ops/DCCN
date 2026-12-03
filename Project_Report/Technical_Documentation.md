# TECHNICAL DOCUMENTATION: NETFORENSICS ANALYZER
**Interactive Packet Forensics and Network Behavior Analyzer**  
**Course:** Data Communications and Computer Networks (DCCN)  
**Academic Target:** BTech Computer Science & Engineering (CSE)  
**Documentation Version:** 2.0.0  
**Generated Date:** November 2026  

---

## 1. System Overview
NetForensics Analyzer is an interactive network packet inspection and transport behavior workstation developed in Python using Streamlit, Scapy, Pandas, and Plotly. It addresses the lack of educational scaffolding in industry-standard tools like Wireshark by combining raw bitstream decapsulation, stateful TCP flow reconstruction, pedagogical plain-English explanations, and interactive guided lab experiments into a single cohesive, light-themed desktop application.

---

## 2. Directory Architecture & File Structure
```text
C:\Users\ANANYA\OneDrive\Desktop\DCCN\
├── app.py                           # Workstation orchestrator & navigation router
├── generate_sample_capture.py       # Benchmark PCAP generator
├── requirements.txt                 # Dependency specifications (scapy, streamlit, plotly, pandas, pytest)
├── test_ng.pcapng                   # Sample single-frame PCAPNG fixture
├── config/
│   ├── settings.py                  # Global thresholds, ports, and light theme palette
│   └── user_progress.json           # Student laboratory progress persistence
├── core/
│   ├── capture.py                   # Thread-safe live sniffing engine with bounded queue
│   ├── packet_parser.py             # L2–L7 Scapy decapsulator returning invariant 45-field dictionary
│   ├── flow_analyzer.py             # 5-tuple flow grouping & TCP state machine reconstruction
│   ├── protocol_analyzer.py         # Macro-level statistical and temporal analytics
│   ├── pcap_manager.py              # Binary PCAP/PCAPNG I/O & DataFrame conversion
│   ├── explain.py                   # Plain-English technical explanation generator
│   └── lab_manager.py               # 8 tutorials & 5 practical experiments engine
├── sample_captures/
│   ├── synthetic_protocol_suite.pcap# 21 multi-protocol packets (DNS, HTTP, ICMP, IPv6)
│   ├── sample_traffic.pcap          # 21 standard baseline packets
│   └── sample_impaired.pcap         # 11 packets with drops, retransmissions, and resets
├── tests/                           # 55 automated unit and end-to-end integration tests (100% passing)
├── ui/                              # 7 dedicated workspace renderers
└── utils/                           # Wireshark-equivalent 16-byte hex dump and formatting helpers
```

---

## 3. Data Flow & Processing Pipeline
1. **Acquisition:** Raw frames are ingested asynchronously via `core.capture.LiveCaptureEngine` (using a daemon worker thread with a bounded queue of 10,000 packets) or synchronously via `core.pcap_manager.load_pcap()`.
2. **Layer Decapsulation:** `core.packet_parser.parse_packet()` decapsulates the packet sequentially:
   $$\text{Ethernet II (L2)} \to \text{IPv4/IPv6/ARP (L3)} \to \text{TCP/UDP/ICMP (L4)} \to \text{DNS/Raw Payload (L7)}$$
3. **Normalization:** The extracted fields populate an invariant dictionary schema (`_make_empty_record`), ensuring uniform column datatypes for Pandas DataFrames without missing-key exceptions.
4. **Symmetric Flow Keying:** Bidirectional transport conversations are grouped using normalized 5-tuples:
   $$\text{Flow Key} = \min(\text{IP}_A:\text{Port}_A, \text{IP}_B:\text{Port}_B) \leftrightarrow \max(\text{IP}_A:\text{Port}_A, \text{IP}_B:\text{Port}_B)\ [\text{Protocol}]$$
5. **State Machine Deduction:** TCP flags, sequence numbers, and timestamps are analyzed to classify connection states:
   - Full 3-Way Handshake ($SYN \to SYN\text{-}ACK \to ACK$)
   - Connection Refused ($SYN \to RST$)
   - Graceful Teardown ($FIN \to ACK$) vs Abrupt Reset ($RST$)
   - Initial Round-Trip Time ($iRTT = t_{SYN\text{-}ACK} - t_{SYN}$)
6. **Presentation:** Visualized in Streamlit via single-row interactive tables, stacked protocol cards, 16-byte aligned Hex/ASCII dumps, and Plotly vector charts.

---

## 4. DCCN Concept Implementation Mapping
- **OSI vs TCP/IP:** Layer-by-layer visual card stack contrasting textbook 7 layers with physical 4-layer architecture.
- **Physical Bitstream Representation:** 16-byte aligned Hex and printable ASCII dump with 4-digit hex offset indices.
- **Ethernet II Framing:** MAC address resolution and EtherType decoding (`0x0800` IPv4, `0x86DD` IPv6, `0x0806` ARP).
- **Network Layer Routing:** IPv4 Time-to-Live (TTL) hop count tracking, identification fragmentation flags (DF/MF), and IPv6 128-bit next-header architecture.
- **Transport Reliability:** TCP Sequence and Acknowledgement tracking, advertised sliding window buffer capacity, and heuristic retransmission detection.
- **Application Services:** Unencrypted DNS query name resolution, record type extraction (A, AAAA, MX), and response code mapping (NOERROR, NXDOMAIN).

---

## 5. Automated Quality Assurance & Testing Audit
- **Test Runner:** `pytest 9.2.0` on Python 3.14.3.
- **Results:** 55 passed in 5.51 seconds (0 failures).
- **Coverage Areas:** Unit tests for Scapy parsing, flow grouping, state machine deduction, PCAP I/O, error handling on malformed files, and end-to-end user navigation flows.
