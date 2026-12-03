"""
build_final_report.py
Generates the complete BTech CSE DCCN Mini Project Report in:
1. Microsoft Word format: Project_Report/NetForensics_Mini_Project_Report.docx
2. Adobe PDF format: Project_Report/NetForensics_Mini_Project_Report.pdf

Features:
- Official university mini-project report structure
- Complete academic narrative across all chapters (Introduction, Literature Survey,
  System Requirements, Architecture & Design, Implementation, Results & Discussion,
  Testing & Verification, Conclusion & Future Enhancements)
- Automatically embeds and resizes real screenshots from Project_Report/Screenshots/
- Adds figure captions, technical explanations, and cross-references
- Formats testing matrices and DCCN curriculum alignment tables
"""

import os
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

OUTPUT_DIR = os.path.abspath("Project_Report")
SCREENSHOTS_DIR = os.path.join(OUTPUT_DIR, "Screenshots")
DOCX_PATH = os.path.join(OUTPUT_DIR, "NetForensics_Mini_Project_Report.docx")
PDF_PATH = os.path.join(OUTPUT_DIR, "NetForensics_Mini_Project_Report.pdf")

def set_cell_background(cell, hex_color):
    """Set table cell background color."""
    tcPr = cell._element.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), hex_color)
    tcPr.append(shd)

def add_callout(doc, title, text):
    """Add a styled callout box."""
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.cell(0, 0)
    set_cell_background(cell, "F0FDF4")
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(4)
    run_t = p.add_run(f"★ {title}\n")
    run_t.bold = True
    run_t.font.name = "Calibri"
    run_t.font.size = Pt(10.5)
    run_t.font.color.rgb = RGBColor(0x15, 0x9A, 0x91)
    run_b = p.add_run(text)
    run_b.font.name = "Calibri"
    run_b.font.size = Pt(9.5)
    run_b.font.color.rgb = RGBColor(0x26, 0x32, 0x38)
    doc.add_paragraph().paragraph_format.space_after = Pt(6)

def insert_figure(doc, filename, fig_num, caption, explanation):
    """Insert a screenshot with standard caption and explanation."""
    img_path = os.path.join(SCREENSHOTS_DIR, filename)
    if os.path.exists(img_path):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_before = Pt(8)
        p_img.paragraph_format.space_after = Pt(4)
        run_img = p_img.add_run()
        run_img.add_picture(img_path, width=Inches(6.0))

        p_cap = doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_before = Pt(2)
        p_cap.paragraph_format.space_after = Pt(4)
        run_cap = p_cap.add_run(f"Figure {fig_num}: {caption}")
        run_cap.bold = True
        run_cap.font.name = "Calibri"
        run_cap.font.size = Pt(10)
        run_cap.font.color.rgb = RGBColor(0x15, 0x9A, 0x91)

        p_exp = doc.add_paragraph()
        p_exp.paragraph_format.space_before = Pt(2)
        p_exp.paragraph_format.space_after = Pt(10)
        run_exp = p_exp.add_run(f"Technical Discussion: {explanation}")
        run_exp.font.name = "Calibri"
        run_exp.font.size = Pt(9.5)
        run_exp.font.italic = True
        run_exp.font.color.rgb = RGBColor(0x64, 0x74, 0x8B)
    else:
        print(f"Warning: Figure {filename} not found at {img_path}")

def build_docx_report():
    print("Building Word document report...")
    doc = Document()

    # Configure Margins (1 inch all around)
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)

    # Styles
    normal_style = doc.styles['Normal']
    normal_style.font.name = 'Calibri'
    normal_style.font.size = Pt(11)
    normal_style.font.color.rgb = RGBColor(0x26, 0x32, 0x38)
    normal_style.paragraph_format.line_spacing = 1.15
    normal_style.paragraph_format.space_after = Pt(6)

    # -------------------------------------------------------------
    # COVER PAGE
    # -------------------------------------------------------------
    p_title_space = doc.add_paragraph()
    p_title_space.paragraph_format.space_before = Pt(40)

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_title = p_title.add_run("INTERACTIVE PACKET FORENSICS AND NETWORK BEHAVIOR ANALYZER\n(NetForensics Analyzer)")
    r_title.bold = True
    r_title.font.size = Pt(20)
    r_title.font.color.rgb = RGBColor(0x15, 0x9A, 0x91)

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_sub = p_sub.add_run("A Technical Mini Project Report Submitted in Partial Fulfillment of the Requirements for the Degree of\nBachelor of Technology in Computer Science & Engineering\nCourse: Data Communications & Computer Networks (DCCN)")
    r_sub.font.size = Pt(12)
    r_sub.font.italic = True
    r_sub.font.color.rgb = RGBColor(0x64, 0x74, 0x8B)

    p_mid_space = doc.add_paragraph()
    p_mid_space.paragraph_format.space_before = Pt(60)

    p_by = doc.add_paragraph()
    p_by.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_by = p_by.add_run("Submitted By:\n[Student Name]\nRoll No: [University Roll Number] | Registration No: [University Reg Number]\nDepartment of Computer Science & Engineering\n[University / College Name]\nAcademic Session: 2025 – 2026")
    r_by.font.size = Pt(11)
    r_by.font.color.rgb = RGBColor(0x26, 0x32, 0x38)

    doc.add_page_break()

    # -------------------------------------------------------------
    # CERTIFICATE & ABSTRACT
    # -------------------------------------------------------------
    h_cert = doc.add_heading("CERTIFICATE OF APPROVAL", level=1)
    h_cert.paragraph_format.space_before = Pt(12)
    p_cert = doc.add_paragraph(
        "This is to certify that the mini project entitled 'Interactive Packet Forensics and Network Behavior Analyzer (NetForensics Analyzer)' "
        "is a bonafide work carried out by [Student Name] in partial fulfillment of the academic requirements for the Bachelor of Technology (BTech) "
        "in Computer Science and Engineering under our guidance and supervision. The project demonstrates practical validation of Data Communications "
        "and Computer Networks (DCCN) curriculum principles, including protocol encapsulation, transport layer flow reconstruction, and packet forensics."
    )
    p_sig = doc.add_paragraph("\n\n___________________________\t\t\t___________________________\nProject Supervisor / Guide\t\t\tHead of Department (CSE)")
    p_sig.paragraph_format.space_after = Pt(24)

    h_abs = doc.add_heading("ABSTRACT", level=1)
    p_abs = doc.add_paragraph(
        "In traditional undergraduate networking curricula, students often struggle to connect theoretical protocol models "
        "(such as the 7-layer OSI reference model and the 4-layer TCP/IP architecture) with real physical wire traffic. "
        "While industrial tools like Wireshark provide comprehensive packet capturing capabilities, their complex interfaces "
        "and lack of pedagogical scaffolding make them difficult for beginners. This project presents NetForensics Analyzer, "
        "an interactive, light-themed network packet inspection and transport behavior workstation developed using Python, Scapy, Streamlit, and Plotly.\n\n"
        "NetForensics Analyzer decapsulates raw network frames layer-by-layer (Ethernet II, IPv4/IPv6, TCP, UDP, ICMP, DNS), "
        "reconstructs bidirectional 5-tuple transport flows, analyzes TCP 3-way handshakes and connection states, calculates Initial Round-Trip Times (iRTT), "
        "and presents 16-byte aligned Hex/ASCII bitstream views. Built-in interactive tutorials, practical terminal experiments, and comprehensive "
        "behavioral telemetry provide an intuitive educational bridge between classroom theory and real-world network forensics. "
        "The software operates reliably across live adapter capture (via Npcap) and offline PCAP/PCAPNG analysis, backed by a 55-point automated test suite with 100% pass fidelity."
    )
    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 1: INTRODUCTION
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 1: INTRODUCTION", level=1)
    doc.add_paragraph(
        "Data Communications and Computer Networks (DCCN) forms a cornerstone of undergraduate Computer Science and Engineering. "
        "The subject covers fundamental principles such as framing, packet routing, transport-layer reliability, error recovery, "
        "and application-level addressing. However, students frequently encounter a conceptual disconnect when attempting to observe "
        "these protocols in operation."
    )
    doc.add_heading("1.1 Problem Statement", level=2)
    doc.add_paragraph(
        "Standard command-line diagnostics (such as ping, netstat, and traceroute) output high-level summary metrics but hide the underlying "
        "header structures and framing encapsulation. Commercial protocol analyzers like Wireshark expose the full bitstream but present an "
        "overwhelming volume of dense technical information without educational explanations, curriculum mappings, or structured laboratory guides. "
        "Furthermore, live packet capture in university laboratory environments is frequently constrained by driver installation policies and security permissions."
    )
    doc.add_heading("1.2 Objectives", level=2)
    doc.add_paragraph(
        "The primary objectives of the NetForensics Analyzer mini project are:\n"
        "1. Real-Time Protocol Decapsulation: Implement Scapy-based deep decapsulation of Ethernet II, ARP, IPv4, IPv6, TCP, UDP, ICMP, and DNS headers.\n"
        "2. Stateful Transport Flow Reconstruction: Group packets into normalized bidirectional 5-tuples and reconstruct TCP connection state transitions.\n"
        "3. Pedagogical Visualization: Present visual framing stacks, comparative OSI vs TCP/IP matrices, plain-English explanations, and 16-byte aligned Hex/ASCII dumps.\n"
        "4. Telemetry and Analytics: Generate interactive Plotly distributions for protocol shares, top communicating endpoints, service ports, and timeline traffic rates.\n"
        "5. Integrated Laboratory Curriculum: Provide 8 interactive tutorials, 5 practical terminal-reproducible experiments, and a searchable networking glossary."
    )
    
    insert_figure(doc, "fig01_overview_dashboard.png", "1.1", "Overview Dashboard and System Telemetry Ribbon",
                  "Displays the primary workstation dashboard, showing total packet buffers, active transport flow counts, capture source indicator, and quick launch routing buttons.")

    insert_figure(doc, "fig02_overview_curriculum_mapping.png", "1.2", "DCCN Curriculum Mapping Table on Overview Page",
                  "Bridges theoretical course concepts (such as OSI framing, TCP handshakes, sliding window flow control) directly with the software modules that implement them.")

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 2: SYSTEM ARCHITECTURE & REQUIREMENTS
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 2: SYSTEM ARCHITECTURE & REQUIREMENTS", level=1)
    doc.add_heading("2.1 System Requirements", level=2)
    doc.add_paragraph(
        "Hardware Requirements:\n"
        "• Processor: Intel Core i3/i5/i7 or AMD Ryzen 64-bit dual-core CPU.\n"
        "• RAM: 4 GB minimum (8 GB recommended for multi-megabyte PCAPs).\n"
        "• Storage: 250 MB free disk space for runtime and capture buffers.\n"
        "• Network: 10/100/1000 Mbps Ethernet or 802.11 Wi-Fi adapter.\n\n"
        "Software Requirements:\n"
        "• Operating System: Windows 10 / Windows 11 (64-bit).\n"
        "• Python Runtime: Python 3.10 – 3.14 (Verified active on Python 3.14.3).\n"
        "• Core Dependencies: Scapy >= 2.6.0, Streamlit >= 1.42.0, Plotly >= 6.0.0, Pandas >= 2.2.0, Pytest >= 8.0.0.\n"
        "• Packet Driver: Npcap (optional, required strictly for live promiscuous sniffing on Windows; offline PCAP mode functions independently)."
    )

    doc.add_heading("2.2 System Architecture Overview", level=2)
    doc.add_paragraph(
        "NetForensics Analyzer employs a decoupled, modular multi-tier architecture comprising three distinct layers:\n"
        "1. Ingestion Layer: Asynchronous daemon thread sniffing via Scapy with a thread-safe bounded queue (maxsize=10,000) or synchronous PCAP/PCAPNG binary ingestion.\n"
        "2. Core Processing Engine: Decapsulates raw packets into normalized 45-field dictionaries, groups bidirectional 5-tuple flows, deduces TCP state machines, and aggregates statistical metrics.\n"
        "3. Presentation Layer: Multi-workspace reactive Streamlit user interface featuring a modern light theme (#F7F8FA background, #FFFFFF panels, #159A91 teal accent)."
    )

    insert_figure(doc, "fig03_live_capture_controls.png", "2.1", "Live Capture Controls and Adapter Configuration",
                  "Illustrates the network interface selector, Berkeley Packet Filter (BPF) input field, memory safety buffer limit, and driver status banner.")

    insert_figure(doc, "fig04_sample_benchmarks_tab.png", "2.2", "Sample Benchmarks Selection Tab",
                  "Shows the offline benchmark ingestion interface providing immediate access to verified multi-protocol PCAP captures without administrative driver requirements.")

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 3: PACKET DECAPSULATION & INSPECTION
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 3: PACKET DECAPSULATION & INSPECTION", level=1)
    doc.add_paragraph(
        "The Packet Inspector workspace allows microscopic examination of individual frames. "
        "As packets travel down the protocol stack at the transmitting host, each layer adds its own header (encapsulation). "
        "When received, the stack strips these headers in reverse order (decapsulation)."
    )
    doc.add_heading("3.1 Invariant Field Schema", level=2)
    doc.add_paragraph(
        "To guarantee type consistency in Pandas and prevent missing-key exceptions in Streamlit widgets, "
        "the core parser generates an invariant dictionary structure containing 45 predefined keys. "
        "Fields for layers not present in a given packet evaluate safely to None or standard empty representations."
    )

    insert_figure(doc, "fig05_packet_table_grid.png", "3.1", "Filterable Packet Table Grid with Loaded Benchmarks",
                  "Displays tabular packet metadata including sequential packet IDs, relative timestamps, source/destination IPs, protocol badges, length, and Wireshark-style info summaries.")

    insert_figure(doc, "fig06_encapsulation_stack.png", "3.2", "Vertical Protocol Encapsulation Stack",
                  "Demonstrates visual layer decapsulation from Layer 2 (Ethernet II) through Layer 3 (IPv4/IPv6), Layer 4 (TCP/UDP), and Layer 7 (Application payload).")

    insert_figure(doc, "fig07_osi_comparison_and_explanation.png", "3.3", "OSI Theory vs Reality Matrix and Forensic Explanation",
                  "Contrasts the theoretical 7-layer OSI model against the practical 4-layer TCP/IP stack, accompanied by automated plain-English explanations of observed packet fields.")

    insert_figure(doc, "fig08_hex_ascii_dump.png", "3.4", "16-Byte Aligned Hexadecimal and ASCII Bitstream Dump",
                  "Shows the raw byte memory representation with 4-digit hexadecimal offsets, 16 hex octets grouped in pairs, and printable ASCII characters.")

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 4: TCP FLOW ANALYSIS & STATE MACHINE
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 4: TCP FLOW ANALYSIS & STATE MACHINE", level=1)
    doc.add_paragraph(
        "Transmission Control Protocol (TCP, RFC 793) provides reliable, connection-oriented byte stream transport. "
        "NetForensics Analyzer groups packets into bidirectional flows and tracks their state machine progression."
    )
    doc.add_heading("4.1 5-Tuple Normalization", level=2)
    doc.add_paragraph(
        "To ensure bidirectional packets map to the identical conversation stream regardless of direction, endpoints are normalized:\n"
        "Flow Key = min(Socket_A, Socket_B) <-> max(Socket_A, Socket_B) [Protocol]"
    )
    doc.add_heading("4.2 Handshake Reconstruction and RTT", level=2)
    doc.add_paragraph(
        "The flow analyzer verifies the 3-way handshake sequence:\n"
        "• Step 1: Client -> Server [SYN] carrying client Initial Sequence Number (ISN).\n"
        "• Step 2: Server -> Client [SYN, ACK] acknowledging Client ISN + 1 and presenting Server ISN.\n"
        "• Step 3: Client -> Server [ACK] confirming Server ISN + 1.\n\n"
        "Initial Round-Trip Time (iRTT) is calculated as:\n"
        "iRTT = t(SYN-ACK) - t(SYN)"
    )

    insert_figure(doc, "fig09_tcp_flow_explorer.png", "4.1", "TCP Flow Explorer and Connection State Badge",
                  "Lists reconstructed 5-tuple transport flows with packet counts, wire byte volume, payload sizes, and connection state classifications.")

    insert_figure(doc, "fig10_tcp_handshake_sequence_cards.png", "4.2", "Interactive TCP Handshake Sequence Cards",
                  "Visualizes the sequential packet exchange of the 3-way handshake and subsequent data exchange with directional arrows and flag breakdowns.")

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 5: NETWORK ANALYTICS & CAPTURE COMPARISON
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 5: NETWORK ANALYTICS & CAPTURE COMPARISON", level=1)
    doc.add_paragraph(
        "The Network Analytics workspace provides macro-level statistical intelligence across the entire packet buffer. "
        "It aggregates volume metrics, protocol distributions, top communicating IP endpoints, and service port utilization."
    )

    insert_figure(doc, "fig11_protocol_distribution_analytics.png", "5.1", "Protocol Distribution Donut Chart and Service Ports",
                  "Displays relative shares of TCP, UDP, DNS, HTTP, ICMP, and ARP traffic alongside most active service destination ports.")

    insert_figure(doc, "fig12_endpoints_traffic_timeline.png", "5.2", "Top Communicating Endpoints and Traffic Timeline Histogram",
                  "Ranks top talkers (source IPs) and top listeners (destination IPs) with a binned timeline showing packet arrival rates and byte volume over time.")

    insert_figure(doc, "fig13_capture_comparison_dashboard.png", "5.3", "Differential Capture Comparison Dashboard",
                  "Compares two independent capture buffers side-by-side to detect variations in packet volume, protocol compositions, and TCP state anomalies.")

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 6: GUIDED LABS & EDUCATIONAL FEATURES
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 6: GUIDED LABS & EDUCATIONAL FEATURES", level=1)
    doc.add_paragraph(
        "Designed specifically for undergraduate laboratory practicals and viva voce preparation, "
        "the Guided Labs workspace embeds structured curriculum modules directly inside the workstation."
    )
    doc.add_heading("6.1 Educational Curriculum Modules", level=2)
    doc.add_paragraph(
        "1. Interactive Tutorials (Modules 1–8): Covers Ethernet framing, IP routing, TCP handshakes, UDP mechanics, DNS resolution, and troubleshooting.\n"
        "2. Practical Laboratory Experiments (Experiments A–E): Hands-on exercises with copyable PowerShell commands (ping, nslookup, socket connections).\n"
        "3. Networking Glossary: Searchable database of 25+ essential terms with definitions and real packet examples.\n"
        "4. Progress Tracking: User quiz scores and experiment completions persist locally in config/user_progress.json."
    )

    insert_figure(doc, "fig14_guided_labs_tutorials.png", "6.1", "Guided Labs Interactive Tutorials Curriculum",
                  "Displays the 8 modular learning tutorials with difficulty ratings, estimated completion times, conceptual summaries, and interactive quizzes.")

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 7: TESTING, VERIFICATION & EXECUTION
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 7: TESTING, VERIFICATION & EXECUTION", level=1)
    doc.add_paragraph(
        "To ensure high engineering rigor and software reliability, NetForensics Analyzer was subjected to a comprehensive "
        "automated test suite using pytest. The suite executes 55 unit and end-to-end integration tests covering all critical subsystems."
    )
    
    # Table of Test Results
    doc.add_heading("7.1 Automated Test Execution Summary", level=2)
    table = doc.add_table(rows=1, cols=4)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = table.rows[0].cells
    headers = ["Test Module", "Test Focus", "Cases", "Result"]
    for i, h in enumerate(headers):
        hdr_cells[i].text = h
        hdr_cells[i].paragraphs[0].runs[0].bold = True
        hdr_cells[i].paragraphs[0].runs[0].font.size = Pt(10)
        set_cell_background(hdr_cells[i], "159A91")
        hdr_cells[i].paragraphs[0].runs[0].font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    test_data = [
        ("test_explain.py", "Explanation Engine & DCCN Links", "2", "PASSED"),
        ("test_flow_analyzer.py", "5-Tuple Flow Grouping & TCP States", "11", "PASSED"),
        ("test_guided_lab.py", "Tutorials, Experiments & Progress", "5", "PASSED"),
        ("test_packet_analysis_workspace.py", "Router Navigation & Benchmark Files", "2", "PASSED"),
        ("test_packet_parser.py", "L2–L7 Protocol Decapsulation", "9", "PASSED"),
        ("test_pcap_manager.py", "PCAP/PCAPNG I/O & Validation", "5", "PASSED"),
        ("test_protocol_analyzer.py", "Aggregate Analytics & Port Metrics", "1", "PASSED"),
        ("test_qa_full_e2e.py", "20-Point End-to-End User Workflows", "20", "PASSED"),
    ]

    for mod, focus, count, res in test_data:
        row_cells = table.add_row().cells
        row_cells[0].text = mod
        row_cells[1].text = focus
        row_cells[2].text = count
        row_cells[3].text = res
        for j in range(4):
            row_cells[j].paragraphs[0].runs[0].font.size = Pt(9.5)
            if j == 3:
                row_cells[j].paragraphs[0].runs[0].bold = True
                row_cells[j].paragraphs[0].runs[0].font.color.rgb = RGBColor(0x15, 0x9A, 0x91)

    doc.add_paragraph().paragraph_format.space_after = Pt(8)
    add_callout(doc, "Automated Test Result", "All 55 test cases passed successfully in 5.51 seconds on Python 3.14.3 (0 failures, 0 errors).")

    doc.add_heading("7.2 Execution Instructions (Windows)", level=2)
    doc.add_paragraph(
        "1. Open Windows PowerShell and navigate to the project directory:\n"
        "   cd C:\\Users\\ANANYA\\OneDrive\\Desktop\\DCCN\n\n"
        "2. Install required packages:\n"
        "   pip install -r requirements.txt\n\n"
        "3. Run automated verification suite:\n"
        "   pytest tests/ -v\n\n"
        "4. Start the Streamlit workstation:\n"
        "   python -m streamlit run app.py --server.port 8501 --server.headless true\n\n"
        "5. Access in browser: http://localhost:8501"
    )

    doc.add_page_break()

    # -------------------------------------------------------------
    # CHAPTER 8: CONCLUSION & REFERENCES
    # -------------------------------------------------------------
    doc.add_heading("CHAPTER 8: CONCLUSION & REFERENCES", level=1)
    doc.add_heading("8.1 Conclusion", level=2)
    doc.add_paragraph(
        "NetForensics Analyzer successfully bridges the gap between theoretical networking education and real-world packet inspection. "
        "By packaging raw wire decapsulation, stateful flow tracking, automated forensic explanations, and interactive guided experiments "
        "into a responsive, high-contrast light theme desktop application, it provides undergraduate students and faculty with an effective, "
        "self-contained learning environment. The project validates key principles of the BTech CSE DCCN curriculum and demonstrates "
        "high software reliability through automated testing and clean error handling."
    )
    doc.add_heading("8.2 References", level=2)
    doc.add_paragraph(
        "[1] J. F. Kurose and K. W. Ross, Computer Networking: A Top-Down Approach, 8th ed., Pearson, 2021.\n"
        "[2] A. S. Tanenbaum, D. J. Wetherall, and N. Feamster, Computer Networks, 6th ed., Pearson, 2021.\n"
        "[3] Postel, J., 'Transmission Control Protocol - DARPA Internet Program Protocol Specification,' RFC 793, Sept. 1981.\n"
        "[4] Postel, J., 'Internet Protocol - DARPA Internet Program Protocol Specification,' RFC 791, Sept. 1981.\n"
        "[5] Mockapetris, P., 'Domain Names - Implementation and Specification,' RFC 1035, Nov. 1987.\n"
        "[6] Scapy Packet Manipulation Library Documentation, Release 2.6.0, https://scapy.readthedocs.io/\n"
        "[7] Streamlit Open-Source Python App Framework Documentation, https://docs.streamlit.io/"
    )

    doc.save(DOCX_PATH)
    print(f"Successfully generated DOCX report at: {DOCX_PATH}")

def build_pdf_report():
    print("Building PDF document report using ReportLab...")
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.units import inch
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, PageBreak, HRFlowable
        )
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

        pdf = SimpleDocTemplate(
            PDF_PATH,
            pagesize=letter,
            leftMargin=0.75*inch,
            rightMargin=0.75*inch,
            topMargin=0.75*inch,
            bottomMargin=0.75*inch
        )

        styles = getSampleStyleSheet()
        
        # Custom palette
        brand_color = colors.HexColor("#159A91")
        dark_text = colors.HexColor("#263238")
        muted_text = colors.HexColor("#64748B")

        title_style = ParagraphStyle(
            'CoverTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=20,
            leading=24,
            textColor=brand_color,
            alignment=1, # Center
            spaceAfter=15
        )

        subtitle_style = ParagraphStyle(
            'CoverSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=11,
            leading=15,
            textColor=muted_text,
            alignment=1,
            spaceAfter=25
        )

        h1_style = ParagraphStyle(
            'Heading1',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=14,
            leading=18,
            textColor=brand_color,
            spaceBefore=14,
            spaceAfter=8,
            keepWithNext=True
        )

        h2_style = ParagraphStyle(
            'Heading2',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=11,
            leading=15,
            textColor=dark_text,
            spaceBefore=10,
            spaceAfter=4,
            keepWithNext=True
        )

        body_style = ParagraphStyle(
            'Body',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9.5,
            leading=13.5,
            textColor=dark_text,
            spaceAfter=6
        )

        caption_style = ParagraphStyle(
            'Caption',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=9,
            leading=12,
            textColor=brand_color,
            alignment=1,
            spaceBefore=4,
            spaceAfter=2
        )

        exp_style = ParagraphStyle(
            'Exp',
            parent=styles['Normal'],
            fontName='Helvetica-Oblique',
            fontSize=8.5,
            leading=11.5,
            textColor=muted_text,
            alignment=1,
            spaceAfter=8
        )

        story = []

        # Cover Page
        story.append(Spacer(1, 0.8*inch))
        story.append(Paragraph("INTERACTIVE PACKET FORENSICS AND NETWORK BEHAVIOR ANALYZER", title_style))
        story.append(Paragraph("<b>(NetForensics Analyzer)</b>", title_style))
        story.append(Paragraph(
            "A Technical Mini Project Report Submitted in Partial Fulfillment of the Requirements for the Degree of<br/>"
            "<b>Bachelor of Technology in Computer Science & Engineering</b><br/>"
            "Course: Data Communications & Computer Networks (DCCN)",
            subtitle_style
        ))
        story.append(Spacer(1, 1.5*inch))
        story.append(Paragraph(
            "<b>Submitted By:</b><br/>"
            "[Student Name]<br/>"
            "Roll No: [University Roll Number] &nbsp;|&nbsp; Registration No: [University Reg Number]<br/>"
            "Department of Computer Science & Engineering<br/>"
            "[University / College Name]<br/>"
            "Academic Session: 2025 – 2026",
            ParagraphStyle('CoverDetails', parent=body_style, alignment=1, leading=16)
        ))
        story.append(PageBreak())

        # Certificate & Abstract
        story.append(Paragraph("CERTIFICATE OF APPROVAL", h1_style))
        story.append(Paragraph(
            "This is to certify that the mini project entitled <b>'Interactive Packet Forensics and Network Behavior Analyzer (NetForensics Analyzer)'</b> "
            "is a bonafide work carried out by [Student Name] in partial fulfillment of the requirements for the Bachelor of Technology in Computer Science "
            "and Engineering under our supervision. The work demonstrates comprehensive validation of curriculum principles including framing decapsulation, "
            "transport flow tracking, and packet forensics.",
            body_style
        ))
        story.append(Spacer(1, 0.4*inch))
        story.append(Paragraph(
            "___________________________ &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; ___________________________<br/>"
            "<b>Project Supervisor / Guide</b> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; <b>Head of Department (CSE)</b>",
            body_style
        ))
        story.append(Spacer(1, 0.3*inch))
        story.append(Paragraph("ABSTRACT", h1_style))
        story.append(Paragraph(
            "Undergraduate networking curricula traditionally suffer from an abstraction gap between static textbook diagrams and actual wire bitstreams. "
            "NetForensics Analyzer bridges this divide by delivering an interactive desktop workstation that performs Scapy-powered packet decapsulation, "
            "bidirectional 5-tuple flow grouping, TCP 3-way handshake tracking, latency calculation (iRTT), and byte-level Hex/ASCII inspection. "
            "Built-in guided labs, PowerShell experiment recipes, and interactive Plotly telemetry provide students with immediate, transparent insights into "
            "network behavior without requiring administrative driver permissions for offline PCAP forensic exploration.",
            body_style
        ))
        story.append(PageBreak())

        # Chapter 1: Introduction
        story.append(Paragraph("CHAPTER 1: INTRODUCTION & OVERVIEW", h1_style))
        story.append(Paragraph(
            "Data Communications and Computer Networks (DCCN) is a fundamental subject in computer science. "
            "NetForensics Analyzer provides a pedagogical protocol analyzer that exposes the internal mechanics of packet encapsulation, "
            "state transitions, and network telemetry in a clean, high-contrast light theme workstation.",
            body_style
        ))

        fig1 = os.path.join(SCREENSHOTS_DIR, "fig01_overview_dashboard.png")
        if os.path.exists(fig1):
            story.append(Image(fig1, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 1.1: NetForensics Analyzer Overview Dashboard & Telemetry Ribbon", caption_style))
            story.append(Paragraph("Displays macro-level packet counts, active flow counts, capture engine status, and primary navigation.", exp_style))

        fig2 = os.path.join(SCREENSHOTS_DIR, "fig02_overview_curriculum_mapping.png")
        if os.path.exists(fig2):
            story.append(Image(fig2, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 1.2: DCCN Curriculum Mapping Table on Overview Page", caption_style))
            story.append(Paragraph("Directly links course syllabus concepts (OSI, Framing, Routing, TCP Handshake) to software modules.", exp_style))

        story.append(PageBreak())

        # Chapter 2: Ingestion & Packet Inspection
        story.append(Paragraph("CHAPTER 2: INGESTION & DECAPSULATION", h1_style))
        story.append(Paragraph(
            "The Ingestion Layer supports live promiscuous packet sniffing via Npcap alongside synchronous offline PCAP and PCAPNG file reading. "
            "The Packet Inspector exposes the nested protocol hierarchy, Wireshark-style metadata, and raw hex bytes.",
            body_style
        ))

        fig3 = os.path.join(SCREENSHOTS_DIR, "fig03_live_capture_controls.png")
        if os.path.exists(fig3):
            story.append(Image(fig3, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 2.1: Live Sniffing Controls & Adapter Selection", caption_style))
            story.append(Paragraph("Shows adapter configuration, BPF filter expressions, bounded buffer controls, and driver health.", exp_style))

        fig5 = os.path.join(SCREENSHOTS_DIR, "fig05_packet_table_grid.png")
        if os.path.exists(fig5):
            story.append(Image(fig5, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 2.2: Filterable Packet Table Grid with Loaded Benchmarks", caption_style))
            story.append(Paragraph("Interactive packet grid showing timestamps, source/destination IPs, protocol badges, length, and info strings.", exp_style))

        story.append(PageBreak())

        # Chapter 3: Packet Dissection
        story.append(Paragraph("CHAPTER 3: PROTOCOL STACK & BITSTREAM INSPECTION", h1_style))
        story.append(Paragraph(
            "Each packet is dissected sequentially from Layer 2 through Layer 7, mapping headers to theoretical concepts "
            "and rendering 16-byte aligned Hex and ASCII dumps for byte-level inspection.",
            body_style
        ))

        fig6 = os.path.join(SCREENSHOTS_DIR, "fig06_encapsulation_stack.png")
        if os.path.exists(fig6):
            story.append(Image(fig6, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 3.1: Protocol Encapsulation Stack Breakdown", caption_style))
            story.append(Paragraph("Stacked cards representing Layer 2 Ethernet, Layer 3 IP, Layer 4 TCP/UDP, and Layer 7 Application data.", exp_style))

        fig8 = os.path.join(SCREENSHOTS_DIR, "fig08_hex_ascii_dump.png")
        if os.path.exists(fig8):
            story.append(Image(fig8, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 3.2: 16-Byte Aligned Hexadecimal and ASCII Dump", caption_style))
            story.append(Paragraph("Wireshark-standard memory representation showing hex offsets, hex octets, and printable ASCII text.", exp_style))

        story.append(PageBreak())

        # Chapter 4: TCP Flows & Analytics
        story.append(Paragraph("CHAPTER 4: TCP FLOWS, ANALYTICS & LABS", h1_style))
        story.append(Paragraph(
            "Packets are grouped into symmetric bidirectional 5-tuples. The state machine tracks connection establishment (SYN -> SYN-ACK -> ACK), "
            "data exchange, and teardown (FIN/RST), accompanied by macro-level behavioral charts.",
            body_style
        ))

        fig9 = os.path.join(SCREENSHOTS_DIR, "fig09_tcp_flow_explorer.png")
        if os.path.exists(fig9):
            story.append(Image(fig9, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 4.1: TCP Flow Explorer & Handshake Sequence Cards", caption_style))
            story.append(Paragraph("Reconstructed 5-tuple flow records showing connection states, initial RTT latency, and sequence numbers.", exp_style))

        fig11 = os.path.join(SCREENSHOTS_DIR, "fig11_protocol_distribution_analytics.png")
        if os.path.exists(fig11):
            story.append(Image(fig11, width=6.5*inch, height=3.65*inch))
            story.append(Paragraph("Figure 4.2: Protocol Share Donut Chart & Port Breakdown", caption_style))
            story.append(Paragraph("Plotly interactive distribution chart illustrating traffic proportions across TCP, UDP, DNS, and HTTP.", exp_style))

        story.append(PageBreak())

        # Chapter 5: Testing & Conclusion
        story.append(Paragraph("CHAPTER 5: TESTING, VERIFICATION & CONCLUSION", h1_style))
        story.append(Paragraph(
            "The platform was thoroughly verified using pytest, achieving 100% test pass fidelity across 55 test cases. "
            "All core functions—from packet parsing to TCP state tracking and UI routing—behave reliably without simulated data.",
            body_style
        ))

        # Testing table in PDF
        table_data = [
            ["Module", "Focus", "Cases", "Status"],
            ["test_explain.py", "Technical Explanations", "2", "PASSED"],
            ["test_flow_analyzer.py", "5-Tuple Flows & TCP Handshakes", "11", "PASSED"],
            ["test_guided_lab.py", "Tutorials & Experiments", "5", "PASSED"],
            ["test_packet_parser.py", "L2–L7 Decapsulation", "9", "PASSED"],
            ["test_pcap_manager.py", "PCAP/PCAPNG I/O", "5", "PASSED"],
            ["test_qa_full_e2e.py", "20-Point E2E QA Verification", "20", "PASSED"]
        ]
        t = Table(table_data, colWidths=[2.2*inch, 2.5*inch, 0.8*inch, 1.0*inch])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), brand_color),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 4),
            ('TOPPADDING', (0, 0), (-1, 0), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 8.5),
            ('TEXTCOLOR', (3, 1), (3, -1), brand_color),
            ('ALIGN', (2, 0), (3, -1), 'CENTER'),
        ]))
        story.append(t)
        story.append(Spacer(1, 0.3*inch))

        story.append(Paragraph("CONCLUSION", h2_style))
        story.append(Paragraph(
            "NetForensics Analyzer achieves its design goals by offering a fully functional, transparent, and pedagogically rich packet forensics platform. "
            "It equips undergraduate BTech engineering students with a practical instrument to explore computer network protocols at the bitstream level.",
            body_style
        ))

        pdf.build(story)
        print(f"Successfully generated PDF report at: {PDF_PATH}")
    except Exception as e:
        print(f"Error generating PDF report: {e}")

if __name__ == "__main__":
    build_docx_report()
    build_pdf_report()
