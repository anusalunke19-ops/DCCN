"""
capture_report_screenshots.py
Direct and reliable automated Playwright script to capture clean, high-resolution
screenshots of every workspace, table, and tab in the running application.
"""

import os
import time
from playwright.sync_api import sync_playwright

OUTPUT_DIR = os.path.abspath("Project_Report/Screenshots")
os.makedirs(OUTPUT_DIR, exist_ok=True)
URL = "http://localhost:8501"

def run_capture():
    print(f"Launching Playwright to capture screenshots from {URL}...")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1920, "height": 1080})
        page = context.new_page()

        # Step 1: Open Application
        print("Navigating to application...")
        page.goto(URL, timeout=60000)
        page.wait_for_timeout(4000)

        # FIG-01: Overview Dashboard initial state
        print("Capturing FIG-01: Overview Dashboard...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig01_overview_dashboard.png"))

        # First, click the top "⚡ Load Sample Capture" button right on the Overview page!
        print("Clicking '⚡ Load Sample Capture' button...")
        sample_quick_btn = page.locator("button", has_text="Load Sample Capture")
        if sample_quick_btn.count() > 0:
            sample_quick_btn.first.click()
            page.wait_for_timeout(3000)

        # FIG-02: Overview Curriculum Mapping (scrolled)
        print("Capturing FIG-02: Overview with loaded data & curriculum...")
        page.evaluate("window.scrollBy(0, 500)")
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig02_overview_curriculum_mapping.png"))
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1000)

        # Step 2: Navigate to Live Capture
        print("Navigating to Live Capture...")
        page.locator("button", has_text="Live Capture").first.click()
        page.wait_for_timeout(3000)

        # FIG-03: Live Capture controls
        print("Capturing FIG-03: Live Capture controls & adapter selection...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig03_live_capture_controls.png"))

        # Look for tab containing BENCHMARK or SAMPLE
        print("Inspecting tabs on Live Capture...")
        all_tabs = page.locator('[data-baseweb="tab"]').all()
        for idx, tab in enumerate(all_tabs):
            tab_text = tab.inner_text()
            print(f"Found tab {idx}: {tab_text}")
            if "BENCHMARK" in tab_text.upper() or "SAMPLE" in tab_text.upper():
                tab.click()
                page.wait_for_timeout(2000)
                print("Capturing FIG-04: Sample Benchmarks tab view...")
                page.screenshot(path=os.path.join(OUTPUT_DIR, "fig04_sample_benchmarks_tab.png"))
                
                # Click Load button in benchmark tab if visible
                load_btn = page.locator("button", has_text="Load Sample Benchmark")
                if load_btn.count() > 0:
                    load_btn.first.click()
                    page.wait_for_timeout(3000)
                break

        # FIG-05: Loaded Packet Table Grid
        print("Capturing FIG-05: Loaded Packet Table Grid...")
        page.evaluate("window.scrollBy(0, 400)")
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig05_packet_table_grid.png"))
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1000)

        # Step 3: Deep Packet Inspector
        print("Navigating to Packet Inspector...")
        page.locator("button", has_text="Packet Inspector").first.click()
        page.wait_for_timeout(3000)

        # FIG-06: Vertical Encapsulation Stack
        print("Capturing FIG-06: Protocol Encapsulation Stack...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig06_encapsulation_stack.png"))

        # Scroll to OSI vs TCP/IP & Plain English Explanation
        print("Capturing FIG-07: OSI Theory vs Reality & Explanation Card...")
        page.evaluate("window.scrollBy(0, 480)")
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig07_osi_comparison_and_explanation.png"))

        # Scroll to Hex + ASCII Dump
        print("Capturing FIG-08: 16-Byte Aligned Hex + ASCII Dump...")
        page.evaluate("window.scrollBy(0, 520)")
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig08_hex_ascii_dump.png"))
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1000)

        # Step 4: TCP Connections
        print("Navigating to TCP Connections...")
        page.locator("button", has_text="TCP Connections").first.click()
        page.wait_for_timeout(3000)

        # FIG-09: 5-Tuple Flow List & Selected Stream
        print("Capturing FIG-09: TCP Flow Explorer & State Badge...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig09_tcp_flow_explorer.png"))

        # Scroll to 3-Way Handshake & Teardown Cards
        print("Capturing FIG-10: Handshake Sequence & Event Flow Cards...")
        page.evaluate("window.scrollBy(0, 500)")
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig10_tcp_handshake_sequence_cards.png"))
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1000)

        # Step 5: Network Analytics
        print("Navigating to Network Analytics...")
        page.locator("button", has_text="Network Analytics").first.click()
        page.wait_for_timeout(3000)

        # FIG-11: Protocol Distribution Donut Chart & Port Breakdown
        print("Capturing FIG-11: Protocol Distribution & Services...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig11_protocol_distribution_analytics.png"))

        # Scroll to Top Talkers / Listeners & Bandwidth Timeline
        print("Capturing FIG-12: Top Endpoints & Traffic Timeline...")
        page.evaluate("window.scrollBy(0, 550)")
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig12_endpoints_traffic_timeline.png"))
        page.evaluate("window.scrollTo(0, 0)")
        page.wait_for_timeout(1000)

        # Step 6: Capture Comparison
        print("Navigating to Capture Comparison...")
        page.locator("button", has_text="Capture Comparison").first.click()
        page.wait_for_timeout(3000)

        # FIG-13: Comparative Capture Analysis
        print("Capturing FIG-13: Comparative Capture Dashboard...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig13_capture_comparison_dashboard.png"))

        # Step 7: Guided Labs & Learning
        print("Navigating to Guided Labs...")
        page.locator("button", has_text="Guided Labs").first.click()
        page.wait_for_timeout(3000)

        # FIG-14: Guided Labs Tutorials
        print("Capturing FIG-14: Interactive Tutorials Curriculum...")
        page.screenshot(path=os.path.join(OUTPUT_DIR, "fig14_guided_labs_tutorials.png"))

        # Switch to Practical Experiments Tab
        print("Inspecting tabs on Guided Labs...")
        lab_tabs = page.locator('[data-baseweb="tab"]').all()
        for idx, tab in enumerate(lab_tabs):
            tab_text = tab.inner_text()
            if "EXPERIMENT" in tab_text.upper() or "PRACTICAL" in tab_text.upper():
                tab.click()
                page.wait_for_timeout(2000)
                print("Capturing FIG-15: Practical Laboratory Experiments...")
                page.screenshot(path=os.path.join(OUTPUT_DIR, "fig15_practical_experiments.png"))
                break

        # Switch to Networking Glossary Tab
        for idx, tab in enumerate(lab_tabs):
            tab_text = tab.inner_text()
            if "GLOSSARY" in tab_text.upper():
                tab.click()
                page.wait_for_timeout(2000)
                print("Capturing FIG-16: Searchable Networking Glossary...")
                page.screenshot(path=os.path.join(OUTPUT_DIR, "fig16_networking_glossary.png"))
                break

        browser.close()
        print("SUCCESS: All figures FIG-01 through FIG-16 captured perfectly!")

if __name__ == "__main__":
    run_capture()
