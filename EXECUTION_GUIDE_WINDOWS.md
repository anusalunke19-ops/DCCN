# WINDOWS EXECUTION & DEMONSTRATION GUIDE
**Platform:** Microsoft Windows 10 / Windows 11 (64-bit)  
**Shell Environment:** Windows PowerShell or Command Prompt (`cmd.exe`)  
**Verified Python Runtime:** Python 3.10 – 3.14 (Active on Python 3.14.3)  
**Project Path:** `c:\Users\ANANYA\OneDrive\Desktop\DCCN`  

---

## 1. Prerequisites and Setup

### Step 1: Open PowerShell
Open Windows PowerShell and navigate to the project directory:
```powershell
cd C:\Users\ANANYA\OneDrive\Desktop\DCCN
```

### Step 2: Verify Python Installation
Verify that Python and `pip` are accessible:
```powershell
python --version
pip --version
```
*(Ensure Python 3.10+ is displayed. Recommended: Python 3.11 or higher).*

### Step 3: Install Required Dependencies
Install the required packages using the project `requirements.txt`:
```powershell
pip install -r requirements.txt
```
The exact installed dependencies are:
- `scapy>=2.6.0`
- `streamlit>=1.42.0`
- `plotly>=6.0.0`
- `pandas>=2.2.0`
- `pytest>=8.0.0`

---

## 2. Running Automated Tests

Before launching the web workstation, execute the test suite to verify module integrity:
```powershell
pytest tests/ -v
```
**Expected Output:**
```text
======================== 55 passed, 1 warning in ~5.5s ========================
```

---

## 3. Starting the Streamlit Workstation

### Application Entry Point
The application entry point is strictly **`app.py`**.

To launch the workstation server:
```powershell
python -m streamlit run app.py --server.port 8501 --server.headless true
```

### Accessing the Web Interface
Once started, open any web browser (Google Chrome, Microsoft Edge, Mozilla Firefox) and navigate to:
👉 **`http://localhost:8501`**

---

## 4. Demonstrating the 7 Workspaces (Faculty Walkthrough)

### Workspace 1: 📊 Overview Dashboard
1. Click **`📊 Overview`** on the top navigation bar.
2. Note the **Telemetry Ribbon** showing Total Packets, Active Flows, and Engine State.
3. Observe the **DCCN Curriculum Mapping Table** explaining the relationship between course theory and software modules.

### Workspace 2: 📡 Live Capture & Ingestion
1. Click **`📡 Live Capture`**.
2. Click the **Sample Benchmarks** tab:
   - Select **`synthetic_protocol_suite.pcap (21 pkts)`**.
   - Click **`Load Sample Benchmark`**.
   - Observe the success banner: `Loaded 21 packets from synthetic_protocol_suite.pcap`.
3. Test the **Interactive Packet Table**:
   - Use the protocol filter to isolate `DNS` or `HTTP`.
   - Click a packet row in the table to select it.
   - Click **`🔬 Open in Packet Inspector`** to jump directly to deep inspection.
4. Test the **Load PCAP Tab**:
   - Drag and drop any `.pcap` or `.pcapng` file to test offline file parsing.
5. Review **Live Packet Capture Tab**:
   - If Npcap is not installed, note the clean informational banner explaining driver requirements while keeping offline analysis functional.
   - If Npcap is installed, select your network adapter (e.g., Wi-Fi), enter a BPF filter (e.g., `tcp port 80`), set the packet limit (e.g., `100`), and click **`Start Capture`**.

### Workspace 3: 🔍 Packet Inspector
1. Click **`🔍 Packet Inspector`**.
2. Inspect the **Protocol Encapsulation Stack**:
   - Note the vertical card structure: Layer 2 Ethernet $\to$ Layer 3 IP $\to$ Layer 4 TCP/UDP $\to$ Layer 7 Application.
3. Review the **OSI Theory vs TCP/IP Reality Matrix**.
4. Read the **Plain-English Explanation Card** explaining sequence numbers and TTL hop counts.
5. Examine the **16-Byte Aligned Hex + ASCII Dump** at the bottom, illustrating raw on-the-wire byte offsets.

### Workspace 4: 🔗 TCP Connections
1. Click **`🔗 TCP Connections`**.
2. Select a TCP flow from the dropdown (e.g., `192.168.1.10:45000 <-> 93.184.216.34:80 [TCP]`).
3. Observe the **Connection State Badge**: `Complete (Established → Full 4-Way Close)`.
4. Review the **Handshake Sequence Cards**:
   - Step 1: Client `SYN` ($ISN=1000$).
   - Step 2: Server `SYN, ACK` ($ISN=5000, Ack=1001$).
   - Step 3: Client `ACK` ($Ack=5001$).
5. Check the **Initial Round-Trip Time ($iRTT$)**: `25.0 ms`.

### Workspace 5: 📈 Network Analytics
1. Click **`📈 Network Analytics`**.
2. Review the **Protocol Composition Donut Chart**.
3. Inspect the **Top Endpoints (Talkers & Listeners)** horizontal bar charts.
4. Examine the **Most Active Ports** bar chart.
5. View the **Traffic Over Time** timeline graph.

### Workspace 6: ⚖️ Capture Comparison
1. Click **`⚖️ Capture Comparison`**.
2. Set Buffer A to `synthetic_protocol_suite.pcap` and Buffer B to `sample_impaired.pcap`.
3. Compare the side-by-side metric cards:
   - Packet counts, byte volume, and duration.
   - Protocol breakdowns.
   - State anomalies (e.g., retransmission counts and reset spikes).

### Workspace 7: 🎓 Guided Labs & Learning
1. Click **`🎓 Guided Labs`**.
2. Explore the **Interactive Tutorials** tab (Modules 1 through 8). Click a tutorial to read key concepts and answer the quiz.
3. Explore the **Practical Experiments** tab:
   - Review copyable PowerShell commands for generating ping, DNS, and HTTP traffic.
4. Explore the **Networking Glossary** tab:
   - Search for terms like `SYN`, `TTL`, `MAC`, or `DNS` to view formal definitions.

---

## 5. Troubleshooting & FAQ

| Problem | Root Cause | Solution |
| :--- | :--- | :--- |
| `ERR_CONNECTION_REFUSED` on `http://localhost:8501` | Streamlit server process is not running. | Run `python -m streamlit run app.py --server.port 8501 --server.headless true` in PowerShell. |
| `Npcap driver not detected` warning on Live Capture page | Npcap packet capture driver is not installed on Windows. | This is expected behavior for offline analysis. To enable live adapter sniffing, download and install Npcap from https://npcap.com in "WinPcap API-compatible mode". |
| Packet selection resets when clicking tabs | State reset on navigation. | Fixed in current version. Workspaces use `st.session_state["selected_packet_idx"]` to preserve packet focus across reruns. |
| Streamlit widget instantiation error | Direct modification of radio widget key. | Fixed in current version. Sidebar uses calculated `index=target_idx` based on `st.session_state["current_page"]`. |
