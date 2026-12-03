from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={'width': 1920, 'height': 1080})
    pg.goto('http://localhost:8501')
    pg.wait_for_timeout(3000)
    
    # Click button 6 directly: '📡 Live Capture'
    all_buttons = pg.locator('button').all()
    all_buttons[6].click()
    pg.wait_for_timeout(4000)
    
    # Now check buttons on page
    cur_buttons = pg.locator('button').all()
    print('Buttons after clicking Live Capture:', len(cur_buttons))
    for i, ab in enumerate(cur_buttons):
        txt = ab.inner_text().strip().replace('\n', ' ')
        print(f'Button {i}: {repr(txt)}')
        
    b.close()
