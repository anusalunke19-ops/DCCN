import os
from playwright.sync_api import sync_playwright

output_dir = os.path.abspath('Project_Report/Screenshots')
os.makedirs(output_dir, exist_ok=True)

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={'width': 1920, 'height': 1080})
    pg.goto('http://localhost:8501')
    pg.wait_for_timeout(3000)
    
    # 1. Switch to Live Capture via sidebar radio
    radios = pg.locator('div[data-testid="stRadio"] label').all()
    radios[2].click() # '📡 Live Capture'
    pg.wait_for_timeout(3000)
    
    # Look for tabs on Live Capture page
    tabs = pg.locator('button[data-baseweb="tab"]').all()
    print('Live capture tabs:', len(tabs))
    for i, t in enumerate(tabs):
        print(f'Tab {i}: {repr(t.inner_text().strip())}')
    if len(tabs) >= 3:
        tabs[2].click() # Sample Benchmarks
        pg.wait_for_timeout(2000)
        p4 = os.path.join(output_dir, 'fig04_sample_benchmarks_tab.png')
        pg.screenshot(path=p4)
        print('Saved fig04:', p4)
        
    # 2. Switch to Guided Labs via sidebar radio
    radios = pg.locator('div[data-testid="stRadio"] label').all()
    radios[7].click() # '🎓 Guided Labs'
    pg.wait_for_timeout(3000)
    
    g_tabs = pg.locator('button[data-baseweb="tab"]').all()
    print('Guided labs tabs:', len(g_tabs))
    for i, t in enumerate(g_tabs):
        print(f'G-Tab {i}: {repr(t.inner_text().strip())}')
    if len(g_tabs) >= 2:
        g_tabs[1].click() # Practical Experiments
        pg.wait_for_timeout(2000)
        p15 = os.path.join(output_dir, 'fig15_practical_experiments.png')
        pg.screenshot(path=p15)
        print('Saved fig15:', p15)
    if len(g_tabs) >= 3:
        g_tabs[2].click() # Networking Glossary
        pg.wait_for_timeout(2000)
        p16 = os.path.join(output_dir, 'fig16_networking_glossary.png')
        pg.screenshot(path=p16)
        print('Saved fig16:', p16)
        
    b.close()
    print('All captures via sidebar complete!')
