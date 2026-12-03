# 🔬 NetForensics Analyzer

**Interactive Packet Forensics and Network Behavior Analyzer**

A beginner-friendly, Python-based network packet analyzer built for **DCCN (Data Communications & Computer Networks)** coursework. It lets you analyze `.pcap`/`.pcapng` capture files offline or capture live network traffic, inspect decoded protocol layers, explore TCP/UDP connections, and view traffic analytics.

---

## Navigation & Features

The application is organized into **6 simple sections**:

1. **🏠 Home** — Project overview, current capture status, and quick-start buttons.
2. **📂 Analyze PCAP** — Upload `.pcap`/`.pcapng` files (or load built-in sample captures), filter packets, export filtered PCAPs, and inspect any selected packet's **Plain-English Summary**, **Decoded Protocol Layers**, **Encapsulation View**, and **Hex & ASCII Dump**.
3. **📡 Live Capture** — Select a network interface, set a packet limit or optional BPF filter, and start/stop live capture (honestly reports Npcap/permission requirements on Windows).
4. **🔗 Connections** — View reconstructed TCP/UDP 5-tuple flows, 3-way handshake details, Initial RTT (`iRTT`), and connection states.
5. **📊 Analytics** — View protocol distribution, traffic volume over time, top source/destination IPs, and active service ports.
6. **🎓 Guided Tutorial** — Short, interactive beginner's guide covering packets, PCAPs, IP addresses, TCP vs UDP, and hands-on experiments.

---

## Windows Setup & Execution

### 1. Prerequisites
- **Python 3.10+** (tested on Python 3.14.3)
- **Npcap** *(optional — only needed for Live Capture; offline PCAP analysis works without it)*:
  - Download from [https://npcap.com](https://npcap.com)
  - During installation, check **"Install Npcap in WinPcap API-compatible Mode"**
  - Run PowerShell **as Administrator** when using Live Capture

### 2. Install Dependencies
Open PowerShell in the project folder (`DCCN`) and run:
```powershell
pip install -r requirements.txt
```

### 3. Run the Application
```powershell
python -m streamlit run app.py --server.port 8501 --server.headless true
```
Then open **[http://localhost:8501](http://localhost:8501)** in your browser.

### 4. Run Automated Tests
```powershell
pytest tests/ -v
```

---

## Project Structure

```text
DCCN/
├── app.py                     # Main Streamlit entry point & 6-page router
├── requirements.txt           # Python dependencies
├── config/                    # Settings and tutorial progress persistence
├── core/                      # Backend: capture, parser, flow_analyzer, protocol_analyzer, pcap_manager, explain, lab_manager
├── ui/                        # Frontend pages (overview, packet_analysis, live_capture, connection_explorer, network_monitor, guided_lab)
├── utils/                     # Formatting helpers and 16-byte hex dump generator
├── sample_captures/           # Built-in .pcap sample files for offline demos
└── tests/                     # 55 automated unit and end-to-end tests
```
