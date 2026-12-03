# DEMONSTRATION & REPORT SCREENSHOT CHECKLIST
**Project:** NetForensics Analyzer  
**Purpose:** Guide for capturing figures and illustrative evidence for the formal BTech DCCN Project Report.  

---

## 1. Master Screenshot Inventory

| Figure ID | Workspace / Page | Element / View to Capture | Features & Concepts Demonstrated | Technical Discussion for Report |
| :--- | :--- | :--- | :--- | :--- |
| **FIG-01** | 📊 Overview | Dashboard Overview with Telemetry Ribbon | Session status, packet counts, active flow counts, engine status badge (`✓ BUFFER READY`), quick-launch buttons. | Demonstrates central workstation orchestration and macro-level telemetry extraction. |
| **FIG-02** | 📊 Overview | DCCN Curriculum Mapping Table | Textbook networking syllabus concepts aligned with software implementation modules. | Bridges theoretical learning objectives with software validation modules. |
| **FIG-03** | 📡 Live Capture | Live Capture Tab (Adapter Selection & BPF) | Network adapter list, BPF filter input (`tcp port 80`), capture limit configuration, Start/Stop buttons. | Demonstrates promiscuous sniffing controls, driver detection status, and bounded memory buffers. |
| **FIG-04** | 📡 Live Capture | Sample Benchmarks Tab | One-click loading interface for `synthetic_protocol_suite.pcap`, `sample_traffic.pcap`, and `sample_impaired.pcap`. | Highlights test fixture integration enabling reliable offline laboratory demonstrations. |
| **FIG-05** | 📡 Live Capture | Filterable Packet Grid | Tabular display showing packet numbers, timestamps, source/destination IPs, protocol badges, length, and info strings. | Demonstrates Wireshark-like wire visibility, search capabilities, and persistent single-row selection. |
| **FIG-06** | 🔍 Packet Inspector | Vertical Encapsulation Stack | Stacked cards representing Layer 2 Ethernet, Layer 3 IPv4/IPv6, Layer 4 TCP/UDP, and Layer 7 Application. | Illustrates the concept of protocol encapsulation and decapsulation as data traverses the network stack. |
| **FIG-07** | 🔍 Packet Inspector | OSI Theory vs TCP/IP Reality Matrix | Comparative side-by-side card contrasting textbook 7-layer model with real-world 4-layer TCP/IP stack. | Clarifies theoretical vs pragmatic networking architecture for viva evaluation. |
| **FIG-08** | 🔍 Packet Inspector | Technical Explanation Card | Plain-English forensic breakdown of observed sequence numbers, TTL hop counters, and TCP flags. | Demonstrates pedagogical AI-assisted forensic explanations. |
| **FIG-09** | 🔍 Packet Inspector | 16-Byte Aligned Hex + ASCII Dump | Monospaced view with 4-digit hex offsets, 16 hex octets grouped in pairs, and printable ASCII representation. | Shows exact byte-level representation of frame headers and payloads in memory. |
| **FIG-10** | 🔗 TCP Connections | Bidirectional Flow Explorer Table | 5-tuple flow list with packet counts, wire byte volume, payload sizes, and connection duration. | Illustrates transport-layer flow grouping and conversation tracking. |
| **FIG-11** | 🔗 TCP Connections | TCP 3-Way Handshake Sequence Cards | Step-by-step visual cards showing $SYN \to SYN\text{-}ACK \to ACK$ progression with client/server ISNs and $Ack$ values. | Validates RFC 793 connection establishment mechanics and Initial Sequence Number synchronization. |
| **FIG-12** | 🔗 TCP Connections | Connection State & $iRTT$ Telemetry | Badge displaying connection state (`Complete`, `Established`, `Reset`) and calculated Initial Round-Trip Time ($iRTT$). | Demonstrates state machine deduction and network latency measurement. |
| **FIG-13** | 📈 Network Analytics | Protocol Composition Donut Chart | Plotly interactive chart showing percentage and count distribution (TCP, UDP, DNS, HTTP, ICMP, ARP). | Illustrates macro-level traffic distribution across protocol types. |
| **FIG-14** | 📈 Network Analytics | Top Endpoints & Port Activity | Horizontal bar charts ranking top source/destination IP addresses and active destination service ports. | Demonstrates network behavioral profiling and service utilization analysis. |
| **FIG-15** | 📈 Network Analytics | Traffic Timeline Histogram | Binned histogram displaying packet arrival rates and byte volume over time. | Illustrates bandwidth utilization patterns and traffic burst detection. |
| **FIG-16** | ⚖️ Capture Comparison | Comparative Capture Dashboard | Side-by-side comparison of two independent capture buffers across volume, protocol share, and anomalies. | Highlights differential forensics between baseline normal traffic and degraded/impaired traffic. |
| **FIG-17** | 🎓 Guided Labs | Interactive Tutorials Tab | Modular curriculum cards (Modules 1 through 8) displaying concepts, objectives, diagrams, and quizzes. | Demonstrates educational integration for self-paced student learning. |
| **FIG-18** | 🎓 Guided Labs | Practical Laboratory Experiments | Structured lab exercises with copyable PowerShell commands (`ping`, `nslookup`, HTTP socket tests). | Validates practical laboratory integration and terminal reproducibility. |
| **FIG-19** | 🎓 Guided Labs | Searchable Networking Glossary | Searchable reference containing 25+ networking terms, formal definitions, and packet examples. | Demonstrates built-in reference tools for exam and viva preparation. |
| **FIG-20** | Terminal / CLI | Pytest Automated Test Execution | PowerShell window displaying `55 passed in 5.51s` across unit and end-to-end test cases. | Provides empirical proof of software reliability, code coverage, and test validation. |

---

## 2. Practical Tips for Capturing Report Figures
1. **Window Size:** Maximize the browser window at 1920x1080 resolution for clean, sharp typography.
2. **Theme Consistency:** Ensure the light theme (`#F7F8FA` background, `#FFFFFF` panels) is active across all screenshots.
3. **High-Value Data:** Preload `synthetic_protocol_suite.pcap` before capturing figures to ensure diverse protocols (DNS, HTTP, ICMP, IPv6) are visible.
4. **Cropping:** Crop screenshots tightly to remove irrelevant browser tabs or operating system taskbars.
