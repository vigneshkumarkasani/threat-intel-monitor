"""Browser smoke checks. Use a generated local feed, or --live for read-only Pages verification."""
import json
from pathlib import Path
import sys
from tempfile import gettempdir
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parent
BASE="https://vigneshkumarkasani.github.io/threat-intel-monitor/"
FEED="https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/feed.json"


def check(source):
    tmp=Path(gettempdir())/"tim-dashboard-tests"
    tmp.mkdir(exist_ok=True)
    with sync_playwright() as p:
        b=p.chromium.launch(channel="chrome",headless=True)
        page=b.new_page(viewport=dict(width=1390,height=900),accept_downloads=True)
        page.set_default_timeout(9000)
        errors=[]
        page.on("pageerror",lambda e:errors.append(str(e)))
        if source!="--live":
            data=json.loads(Path(source).read_text(encoding="utf-8"))
            example=data['review'][0]['cve']
            data['packages'][example]=[dict(ecosystem='npm',name='demo-pkg',affected='>= 1.0.0, < 2.0',fixed='2.0')]
            def serve(route):
                rel=urlparse(route.request.url).path.split("/threat-intel-monitor/")[-1] or 'index.html'
                if rel not in ('index.html','app.js','style.css','land.js','workbench.js','workbench.css'):
                    return route.abort()
                route.fulfill(path=ROOT/'docs'/rel)
            page.route(BASE+'**',serve)
            # Simulate two CDN edges during a release. Only the second has the new format.
            stale={"generated":"2024-01-01T00:00:00Z","items":[]}
            page.route(FEED+'*',lambda route:route.fulfill(json=stale,headers={"Access-Control-Allow-Origin":"*"}))
            alternate=FEED.replace('/dashboard-data/','/refs/heads/dashboard-data/')
            page.route(alternate+'*',lambda route:route.fulfill(json=data,headers={"Access-Control-Allow-Origin":"*"}))
        page.goto(BASE,wait_until="domcontentloaded")
        q=page.locator
        q('#live.on').wait_for(timeout=20000)
        def goto(name):
            q(f'#desk-nav a[href="#{name}"]').click()
            q(f'#desk-nav a[href="#{name}"][aria-current]').wait_for()
        def viewport():
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"),page.url
        for name in ['changes','warnings','sources','campaigns','inventory','weekly','live']:
            goto(name)
            viewport()
            if name in ('campaigns','sources','live'):
                page.screenshot(path=tmp/(name+'.png'))
            if name=='changes':
                q('#desk .primary').click()
                assert q('#desk .metric strong').first.inner_text()=='0'
                q('#desk select').select_option('168')
                assert q('#desk .reportRow').count()>0
            if name=='warnings':
                q('.reportRow .identifier').first.click()
                assert q('#case').is_visible()
                page.keyboard.press('Escape')
                q('#desk input').fill('no_such_report')
                assert q('#desk .noData').is_visible()
            if name=='sources':
                assert q('.rankEntry').count()>=1
                q('.rankEntry summary').first.click()
                q('.rankEntry[open] .expand').wait_for()
                q('#desk select').select_option('availability')
            if name=='campaigns':
                q('.geo svg .pin').first.click()
                q('.dossier').first.wait_for()
                page.get_by_role('button',name='Reset',exact=True).click()
                q('select[aria-label="Actor"]').select_option('APT41')
                assert 'DUST' in q('.profileName').inner_text()
                page.get_by_role('button',name='Follow actor',exact=True).click()
                assert 'T1119' in q('.tech').first.inner_text()
            if name=='inventory':
                q('#desk textarea').fill('npm:demo-pkg | 1.4.1\nChrome | 124')
                q('#desk .primary').click()
                if source!="--live":
                    assert 'In reported range' in q('.assetResult').first.inner_text()
                    for v,target in [('2.0','Outside reported range'),('1.0-rc2','Verify version')]:
                        q('#desk textarea').fill('npm:demo-pkg | '+v)
                        q('#desk .primary').click()
                        assert target in q('.assetResult').first.inner_text()
            if name=='weekly':
                with page.expect_download() as down:
                    page.get_by_role('button',name='Download report').click()
                assert 'Weekly briefing' in Path(down.value.path()).read_text(encoding="utf-8")
        page.set_viewport_size(dict(width=375,height=790))
        for name in ['sources','inventory','changes','campaigns','warnings','weekly','live']:
            goto(name)
            viewport()
            if name=='campaigns':
                page.screenshot(path=tmp/'mobile.png')
        assert not errors,errors
        b.close()
        print('Desktop and mobile dashboard, filters, inventory, timelines, downloads and atlas passed.')


if __name__=='__main__':
    check(sys.argv[1] if len(sys.argv)>1 else 'feed.json')
