from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page()
    pg.goto('http://localhost:8501')
    pg.wait_for_timeout(3000)
    print('Navigating to Live Capture...')
    # Top nav buttons
    top_btns = pg.locator('.top-nav-bar button').all()
    print('Top nav buttons:', len(top_btns))
    for i, b_elem in enumerate(top_btns):
        print(f'Top nav {i}: {b_elem.inner_text()}')
        if 'Live Capture' in b_elem.inner_text():
            b_elem.click()
            break
    pg.wait_for_timeout(3000)
    all_buttons = pg.locator('button').all()
    print('All buttons on page:', len(all_buttons))
    for i, ab in enumerate(all_buttons[:25]):
        txt = ab.inner_text().strip().replace('\n', ' ')
        print(f'Button {i}: {repr(txt)}')
    b.close()
