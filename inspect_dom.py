from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page()
    pg.goto('http://localhost:8501')
    pg.wait_for_timeout(3000)
    pg.locator('button', has_text='Live Capture').first.click()
    pg.wait_for_timeout(3000)
    tabs = pg.locator('.stTabs button').all()
    print('Tabs found:', len(tabs))
    for t in tabs:
        print('Tab text:', repr(t.inner_text()))
    b.close()
