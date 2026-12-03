# PROJECT FILE AND MODULE INVENTORY
**Project:** NetForensics Analyzer  
**Location:** `c:\Users\ANANYA\OneDrive\Desktop\DCCN`  

---

## 1. Directory Tree
```text
C:\Users\ANANYA\OneDrive\Desktop\DCCN\
│   .gitignore
│   app.py                           # Main application entry point & workstation router
│   generate_sample_capture.py       # Script generating synthetic benchmark PCAPs
│   README.md                        # Quick project overview
│   requirements.txt                 # Python library dependencies
│   test_ng.pcapng                   # Sample single-packet PCAPNG test fixture
│
├───.streamlit/
│       config.toml                  # Streamlit server and light theme styling configuration
│
├───config/
│       settings.py                  # Global application constants, thresholds, and palette
│       user_progress.json           # Persistent student progress data for Guided Labs
│       __init__.py
│
├───core/
│       capture.py                   # Threaded live capture engine with bounded queue
│       explain.py                   # Technical plain-English packet explanation engine
│       flow_analyzer.py             # 5-tuple flow grouping and TCP state reconstruction
│       lab_manager.py               # Curriculum engine for 8 tutorials & 5 experiments
│       packet_parser.py             # Deep Scapy layer decapsulator (L2 -> L7)
│       pcap_manager.py              # PCAP/PCAPNG file loader, validator, and exporter
│       protocol_analyzer.py         # Statistical calculations and behavioral metrics
│       __init__.py
│
├───sample_captures/
│       sample_impaired.pcap         # Benchmark with packet loss and retransmissions (11 pkts)
│       sample_traffic.pcap          # Normal mixed traffic baseline capture (21 pkts)
│       synthetic_protocol_suite.pcap# Comprehensive DCCN multi-protocol validation suite (21 pkts)
│
├───tests/
│       test_explain.py              # Unit tests for explanation engine
│       test_flow_analyzer.py        # Tests for bidirectional flows and handshake states
│       test_guided_lab.py           # Integrity tests for tutorials and lab progress
│       test_packet_analysis_workspace.py # Router alias and UI helper tests
│       test_packet_parser.py        # Layer dissection unit tests (Ethernet to DNS)
│       test_pcap_manager.py         # PCAP/PCAPNG I/O and validation tests
│       test_protocol_analyzer.py    # Analytics aggregation tests
│       test_qa_full_e2e.py          # End-to-end 20-point quality assurance suite
│       __init__.py
│
├───ui/
│       analytics.py                 # Network analytics visualizations (Plotly charts)
│       capture_comparison.py        # Differential capture comparison workspace
│       connection_explorer.py       # TCP connection explorer and handshake visualization
│       guided_lab.py                # Interactive tutorials, practicals, and glossary
│       live_capture.py              # Live capture, PCAP upload, and packet table grid
│       network_monitor.py           # Network monitoring workspace
│       overview.py                  # Dashboard overview and curriculum mapping
│       packet_analysis.py           # Consolidated packet analysis view
│       packet_inspector.py          # Deep packet inspector with framing stack & hex dump
│       __init__.py
│
└───utils/
        helpers.py                   # Formatting utilities (timestamps, ports, flags)
        hex_dump.py                  # 16-byte aligned Hex + ASCII dump generator
        __init__.py
```

---

## 2. File-by-File Technical Specification

### Root Application
| File | Role | Key Functions / Classes | Inputs & Outputs | Status |
| :--- | :--- | :--- | :--- | :--- |
| `app.py` | Primary Application Entrypoint & Workspace Router | `main()`, `init_session_state()`, `apply_custom_css()`, `render_top_navigation()`, `render_sidebar()`, `render_page()`, `navigate_to()` | Input: Session state and navigation clicks. Output: Rendered Streamlit multi-page UI. | Implemented & Verified |
| `generate_sample_capture.py` | Benchmark Generator | `generate_synthetic_suite()` | Output: `synthetic_protocol_suite.pcap` containing 21 standard-compliant packets. | Implemented & Verified |
| `requirements.txt` | Package Specification | `scapy`, `streamlit`, `plotly`, `pandas`, `pytest` | N/A | Implemented & Verified |

### Core Backend Modules (`core/`)
| Module | Role | Key Functions / Classes | Implementation Details | Status |
| :--- | :--- | :--- | :--- | :--- |
| `core/capture.py` | Live Packet Capture Engine | `LiveCaptureEngine`, `is_live_capture_available()`, `get_available_interfaces()` | Multi-threaded Scapy sniffing with `threading.Event` stop flag and `queue.Queue(maxsize=10000)`. | Implemented & Verified |
| `core/packet_parser.py` | Deep Protocol Decapsulator | `parse_packet()`, `get_packet_layers()`, `_parse_ethernet()`, `_parse_network_layer()`, `_parse_transport_layer()`, `_parse_application_layer()` | Converts Scapy packets into a flat 45-field dictionary with safe fallbacks and layer separation. | Implemented & Verified |
| `core/flow_analyzer.py` | TCP Stream Reconstruction | `group_into_flows()`, `analyze_flow()`, `analyze_all_flows()`, `make_flow_key()` | Groups packets by 5-tuple, validates 3-way handshakes, calculates $iRTT$, tracks FIN/RST states. | Implemented & Verified |
| `core/pcap_manager.py` | PCAP & PCAPNG File Management | `load_pcap()`, `export_pcap()`, `validate_pcap_path()`, `packets_to_dataframe()` | Handles binary PCAP I/O and formats parsed data into structured Pandas DataFrames. | Implemented & Verified |
| `core/protocol_analyzer.py` | Behavioral Analytics Engine | `analyze_protocols()`, `analyze_top_ips()`, `analyze_top_ports()`, `analyze_tcp_flags()`, `analyze_traffic_timeline()` | Aggregates volume metrics, protocol percentages, IP talkers/listeners, and temporal bins. | Implemented & Verified |
| `core/explain.py` | Plain-English Explanations | `explain_packet()` | Generates pedagogical explanations linking field values (TTL, sequence numbers) to DCCN theory. | Implemented & Verified |
| `core/lab_manager.py` | Guided Learning Engine | `load_progress()`, `save_progress()`, `calculate_progress_stats()`, `TUTORIALS`, `EXPERIMENTS` | Manages 8 educational tutorials, 5 lab experiments, quizzes, and JSON persistence. | Implemented & Verified |

### UI Workspaces (`ui/`)
| Module | Workspace | Responsibilities | Status |
| :--- | :--- | :--- | :--- |
| `ui/overview.py` | 📊 Overview | Session telemetry ribbon, capture status, quick launch buttons, curriculum mapping table. | Implemented & Verified |
| `ui/live_capture.py` | 📡 Live Capture | Live sniffing controls, PCAP/PCAPNG upload, benchmark loader, filterable packet grid. | Implemented & Verified |
| `ui/packet_inspector.py` | 🔍 Packet Inspector | Encapsulation stack cards, OSI theory comparison, technical explanation, 16-byte hex dump. | Implemented & Verified |
| `ui/connection_explorer.py`| 🔗 TCP Connections | 5-tuple flow list, 3-way handshake visualization cards, $iRTT$ metrics, teardown analysis. | Implemented & Verified |
| `ui/network_monitor.py` | 📈 Network Analytics | Protocol donut chart, IP talkers/listeners, port breakdown, timeline rate histogram. | Implemented & Verified |
| `ui/capture_comparison.py` | ⚖️ Capture Comparison | Comparative analysis between two capture buffers (volume, protocols, TCP state deltas). | Implemented & Verified |
| `ui/guided_lab.py` | 🎓 Guided Labs | Interactive student learning hub with tutorials, PowerShell experiments, and networking glossary. | Implemented & Verified |

### Utility Modules (`utils/`)
| Module | Responsibilities | Key Functions | Status |
| :--- | :--- | :--- | :--- |
| `utils/hex_dump.py` | Generates Wireshark-standard 16-byte hex dump with offset and ASCII columns. | `generate_hex_dump()`, `get_raw_bytes()` | Implemented & Verified |
| `utils/helpers.py` | Formatting helpers for timestamps, TCP flag strings, port mapping, and data sizes. | `format_timestamp()`, `tcp_flags_to_str()`, `format_bytes()` | Implemented & Verified |
