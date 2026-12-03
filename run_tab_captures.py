import os, time
from playwright.sync_api import sync_playwright

output_dir = os.path.abspath('Project_Report/Screenshots')
os.makedirs(output_dir, exist_ok=True)

with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    page = b.new_page(viewport={'width': 1920, 'height': 1080})
    page.goto('http://localhost:8501', timeout=60000)
    page.wait_for_timeout(4000)

    # 1. Live Capture -> Tab 3 (Sample Benchmarks)
    page.locator('button', has_text='Live Capture').first.click()
    page.wait_for_timeout(3000)
    tabs = page.locator('button[data-baseweb="tab"]').all()
    print('Live capture tabs found:', len(tabs))
    for i, t in enumerate(tabs):
        print(f'Tab {i}: {t.inner_text()}')
    if len(tabs) >= 3:
        tabs[2].click()
        page.wait_for_timeout(2000)
        p4 = os.path.join(output_dir, 'fig04_sample_benchmarks_tab.png')
        page.screenshot(path=p4)
        print('Saved:', p4)

    # 2. Guided Labs -> Tab 2 (Experiments), Tab 3 (Glossary)
    page.locator('button', has_text='Guided Labs').first.click()
    page.wait_for_timeout(3000)
    g_tabs = page.locator('button[data-baseweb="tab"]').all()
    print('Guided labs tabs found:', len(g_tabs))
    for i, t in enumerate(g_tabs):
        print(f'G-Tab {i}: {t.inner_text()}')
    if len(g_tabs) >= 2:
        g_tabs[1].click()
        page.wait_for_timeout(2000)
        p15 = os.path.join(output_dir, 'fig15_practical_experiments.png')
        page.screenshot(path=p15)
        print('Saved:', p15)
    if len(g_tabs) >= 3:
        g_tabs[2].click()
        page.wait_for_timeout(2000)
        p16 = os.path.join(output_dir, 'fig16_networking_glossary.png')
        page.screenshot(path=p16)
        print('Saved:', p16)

    b.close()
    print('All tab captures complete!')
