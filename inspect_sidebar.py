from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={'width': 1920, 'height': 1080})
    pg.goto('http://localhost:8501')
    pg.wait_for_timeout(3000)
    
    # Check sidebar radio options
    radios = pg.locator('div[data-testid="stRadio"] label').all()
    print('Radio options found:', len(radios))
    for i, r in enumerate(radios):
        print(f'Radio {i}: {repr(r.inner_text().strip())}')
        
    b.close()
