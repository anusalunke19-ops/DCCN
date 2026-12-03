import os, time
from playwright.sync_api import sync_playwright

output_dir = os.path.abspath('Project_Report/Screenshots')
os.makedirs(output_dir, exist_ok=True)

with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    page = b.new_page(viewport={'width': 1920, 'height': 1080})
    page.goto('http://localhost:8501', timeout=60000)
    page.wait_for_timeout(4000)

    # 1. Live Capture -> Sample Benchmarks tab
    page.locator('button', has_text='Live Capture').first.click()
    page.wait_for_timeout(3000)
    tabs = page.locator('[data-baseweb="tab"]').all()
    for t in tabs:
        text = t.inner_text().upper()
        if 'BENCHMARK' in text or 'SAMPLE' in text:
            t.click()
            page.wait_for_timeout(2000)
            p_out = os.path.join(output_dir, 'fig04_sample_benchmarks_tab.png')
            page.screenshot(path=p_out)
            print(f'Captured {p_out}')
            break

    # 2. Guided Labs -> Practical Experiments and Glossary tabs
    page.locator('button', has_text='Guided Labs').first.click()
    page.wait_for_timeout(3000)
    tabs = page.locator('[data-baseweb="tab"]').all()
    for t in tabs:
        text = t.inner_text().upper()
        if 'EXPERIMENT' in text or 'PRACTICAL' in text:
            t.click()
            page.wait_for_timeout(2000)
            p_out = os.path.join(output_dir, 'fig15_practical_experiments.png')
            page.screenshot(path=p_out)
            print(f'Captured {p_out}')
            break

    for t in tabs:
        text = t.inner_text().upper()
        if 'GLOSSARY' in text:
            t.click()
            page.wait_for_timeout(2000)
            p_out = os.path.join(output_dir, 'fig16_networking_glossary.png')
            page.screenshot(path=p_out)
            print(f'Captured {p_out}')
            break

    b.close()
    print('Tab captures complete!')
