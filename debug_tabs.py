from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={'width': 1920, 'height': 1080})
    pg.goto('http://localhost:8501')
    pg.wait_for_timeout(3000)
    
    # Click radio 2 (Live Capture)
    radios = pg.locator('div[data-testid="stRadio"] label').all()
    radios[2].click()
    pg.wait_for_timeout(3000)
    
    # Get all elements with 'tab' in class or role
    tab_roles = pg.locator('[role="tab"]').all()
    print('role=tab count:', len(tab_roles))
    
    # Print page text to see if 'LIVE PACKET CAPTURE' is rendered
    txt = pg.locator('body').inner_text()
    print('Contains LIVE PACKET CAPTURE:', 'LIVE PACKET CAPTURE' in txt)
    print('Contains LOAD PCAP:', 'LOAD PCAP' in txt)
    print('Contains SAMPLE BENCHMARKS:', 'SAMPLE BENCHMARKS' in txt)
    
    b.close()
