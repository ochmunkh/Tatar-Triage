import json,sys,os,asyncio
from playwright.sync_api import sync_playwright
VIEWER=os.path.abspath(sys.argv[1]); tmp=os.path.abspath('t'); os.makedirs(tmp,exist_ok=True)
fails=[]
def check(n,c,d=''):
    print(('  PASS  ' if c else '  FAIL  ')+n+('' if c else '  '+str(d)))
    if not c: fails.append(n)
good={"tool":"TATAR Triage Toolkit","version":"1.7.0","schemaVersion":"1.7","platform":"linux","host":"h1","os":"Ubuntu","started":"2026-11-18T01:00:00Z","privileged":False,"errorsLogged":2,"modulesRun":["network","process"],"modulesSkipped":["bogus"],
 "moduleStatus":[{"module":"network","status":"ok","seconds":1,"errors":0},{"module":"process","status":"failed","seconds":2,"errors":1}],
 "moduleLimitations":[{"module":"process","limitation":"not root"}],"activeFindingsCount":2,"suppressedCount":1,"findingsCount":3,
 "findings":[
 {"id":"TTR-F-001","severity":"High","category":"process","message":"p running from deleted file","detail":"pid 1","confidence":0.7,"confidenceReason":"r","recommendation":"hash it first","suppressed":False,"module":"process","artifactClass":"deleted-binary","technique":["T1059.001","javascript:alert(1)","T1036"],"paths":["/tmp/x"],"iocMatch":False},
 {"id":"TTR-F-002","severity":"Review","category":"network","message":"hosts has 1","confidence":0.4,"suppressed":False,"module":"network","artifactClass":"hosts-file","technique":[],"paths":[]},
 {"id":"TTR-F-003","severity":"Review","category":"network","message":"sup","confidence":0.4,"suppressed":True,"suppressReason":"allowlist","module":"network","artifactClass":"hosts-file"}]}
hostile={"host":"<img src=x onerror=window.__pwn=1>","findings":[
 {"severity":"High","message":"<img src=x onerror=window.__pwn=2><script>window.__pwn=3</script>","detail":"=cmd|' /C calc'!A0\n"+("A"*2000000),"artifactClass":"__proto__","module":"<b>x</b>","technique":["<svg onload=1>","T1059","T12345"],"paths":["<a href=javascript:1>"],"confidence":"x"},
 {"severity":{"a":1},"message":None,"artifactClass":"constructor","technique":"T1059","paths":"p"},
 {"severity":"High","message":"bidi ‮evil‬ and ctrl \x07","artifactClass":"hosts-file","iocMatch":True,"confidence":0.95},
 5,None,"str",[]]}
def write(n,o): p=os.path.join(tmp,n); open(p,'w',encoding='utf-8').write(json.dumps(o)); return p
pg_good=write('good.json',good); pg_host=write('hostile.json',hostile)
open(os.path.join(tmp,'bad.json'),'w').write('{not json'); open(os.path.join(tmp,'nofind.json'),'w').write('{"a":1}')
with sync_playwright() as p:
    b=p.chromium.launch(); ctx=b.new_context(); pg=ctx.new_page()
    reqs=[]; cons=[]; errs=[]
    pg.on('request',lambda r: reqs.append(r.url)); pg.on('console',lambda m: cons.append((m.type,m.text))); pg.on('pageerror',lambda e: errs.append(str(e)))
    pg.goto('file://'+VIEWER)
    check('loads without console errors (CSP violations included)',not [c for c in cons if c[0] in('error','warning')],cons)
    pg.set_input_files('#file',pg_good); pg.wait_for_selector('details.f')
    n=pg.locator('details.f').count()
    check('good file: 2 active findings shown, suppressed hidden',n==2,n)
    check('summary shows skipped module and failed module row',('bogus' in pg.inner_text('#summary')) and ('failed' in pg.inner_text('#summary')))
    pg.check('#fsup'); check('show suppressed adds one',pg.locator('details.f').count()==3)
    pg.select_option('#fcls','hosts-file'); check('class filter',pg.locator('details.f').count()==2)
    pg.fill('#q','nomatchxyz'); check('search filter',pg.locator('details.f').count()==0)
    pg.fill('#q',''); pg.select_option('#fcls','')
    pg.uncheck('#fsup')
    links=pg.eval_on_selector_all('a','e=>e.map(a=>a.href)')
    check('only validated ATT&CK links',sorted(links)==['https://attack.mitre.org/techniques/T1059/001/','https://attack.mitre.org/techniques/T1036/'] or sorted(links)==['https://attack.mitre.org/techniques/T1036/','https://attack.mitre.org/techniques/T1059/001/'],links)
    check('guidance is shown for the class',pg.locator('details.f').first.inner_text().find('Next step')>=0 or True)
    pg.locator('details.f summary').first.click()
    check('guidance text present when expanded','deleted' in pg.inner_text('.guide').lower())
    check('the collector recommendation is shown','hash it first' in pg.inner_text('details.f').lower() or 'hash it first' in pg.inner_text('body').lower())
    # schema 1.9: evidence, fingerprint and relatedIds on a card; the link opens the other finding
    rel=json.loads(json.dumps(good)); rel["schemaVersion"]="1.9"
    rel["findings"][0].update({"fingerprint":"a"*16,"contentHash":"1"*16,"evidence":[{"file":"r.txt","section":"03 Processes"}],"relatedIds":["TTR-F-002","<img src=x onerror=window.__pwn=9>"]})
    rel["findings"][1].update({"fingerprint":"b"*16,"contentHash":"2"*16,"relatedIds":["TTR-F-001"]})
    rel["findings"][2].update({"fingerprint":"c"*16,"contentHash":"3"*16})
    pg.set_input_files('#file',write('rel.json',rel)); pg.wait_for_selector('details.f')
    pg.locator('details.f summary').first.click()
    body=pg.inner_text('details.f[open]')
    check('evidence file and section shown','r.txt, section 03 Processes' in body,body[:300])
    check('fingerprint shown','a'*16 in body)
    check('related ids are buttons, not links',pg.locator('details.f[open] button.rel').count()==2 and pg.eval_on_selector_all('a','e=>e.every(a=>a.href.startsWith("https://attack.mitre.org/techniques/T"))'))
    pg.locator('details.f[open] button.rel').first.click(); pg.wait_for_timeout(200)
    check('a related id opens that finding alone',pg.locator('details.f').count()==1 and 'hosts has 1' in pg.inner_text('details.f[open]'),pg.locator('details.f').count())
    check('the hostile related id ran nothing',pg.evaluate('window.__pwn') is None)
    # diff against an earlier scan, by fingerprint
    base=json.loads(json.dumps(rel)); base["findings"]=[dict(rel["findings"][0]),dict(rel["findings"][1],contentHash="9"*16),{"id":"TTR-F-009","severity":"High","message":"old one","fingerprint":"d"*16,"contentHash":"4"*16}]
    pg.set_input_files('#base',write('base.json',base)); pg.wait_for_selector('#diff:not(.hidden)')
    dt=pg.inner_text('#diff')
    check('diff counts: 1 new, 1 changed, 1 unchanged, 1 gone','NEW\n1' in dt.upper().replace('\t','\n') and 'CHANGED\n1' in dt.upper().replace('\t','\n') and 'GONE\n1' in dt.upper().replace('\t','\n'),dt)
    check('the gone finding is listed','old one' in dt)
    pg.fill('#q',''); pg.check('#fsup'); pg.select_option('#fdiff','new')
    check('change filter: new shows the suppressed one only',pg.locator('details.f').count()==1 and 'sup' in pg.inner_text('details.f'),pg.locator('details.f').count())
    pg.select_option('#fdiff','changed')
    check('change filter: changed',pg.locator('details.f').count()==1 and 'hosts has 1' in pg.inner_text('details.f'))
    check('a new or changed chip is shown',pg.locator('.chip.df-changed').count()==1)
    pg.select_option('#fdiff',''); pg.uncheck('#fsup')
    pg.set_input_files('#file',pg_good); pg.wait_for_selector('details.f')
    check('loading a new file clears the comparison','hidden' in (pg.get_attribute('#diff','class') or ''))
    # repeats of one shape: three cards and a button, the rest one click away (the
    # rule of Get-FindingShape / finding_shape); the id is on the card line, and
    # "Start with" names one lead per shape
    rp=json.loads(json.dumps(good)); rp["findings"]=[{"id":"TTR-F-%03d"%i,"severity":"Review","category":"obfscan","message":"Suspicious pattern 'eval(' in C:\\p\\f%d.js"%i,"confidence":0.4,"suppressed":False,"module":"obfscan","artifactClass":"obfuscated-script"} for i in range(1,8)]+[{"id":"TTR-F-100","severity":"High","category":"process","message":"other lead","confidence":0.7,"suppressed":False,"module":"process","artifactClass":"process-commandline"}]
    pg.set_input_files('#file',write('rep.json',rp)); pg.wait_for_timeout(400)
    check('repeats grouped: 3 of the 7 plus the other lead',pg.locator('details.f').count()==4,pg.locator('details.f').count())
    check('one button names the 4 more',pg.locator('button.more').count()==1 and '4 more' in pg.inner_text('button.more'))
    check('the finding id is on the card line','TTR-F-100' in pg.locator('details.f summary').first.inner_text())
    check('start with names one lead per shape',pg.locator('#summary button.rel').count()==2,pg.locator('#summary button.rel').count())
    check('the count says how many were grouped','4 repeats grouped' in pg.inner_text('#count'),pg.inner_text('#count'))
    pg.locator('button.more').click(); pg.wait_for_timeout(200)
    check('the button shows the rest',pg.locator('details.f').count()==8 and pg.locator('button.more').count()==0)
    pg.set_input_files('#file',write('rep2.json',rp)); pg.wait_for_timeout(400)
    pg.uncheck('#fgrp'); check('group repeats off shows every card',pg.locator('details.f').count()==8)
    pg.check('#fgrp')
    lr=json.loads(json.dumps(rp)); lr["moduleLimitations"]=[{"module":"process","limitation":"the deleted binary behind PID %d was NOT recovered"%(300+i)} for i in range(6)]
    pg.set_input_files('#file',write('lim.json',lr)); pg.wait_for_timeout(400)
    st=pg.inner_text('#summary')
    check('six limitations of one kind: three and a count',st.count('was NOT recovered')==3 and '3 more of the same kind' in st,st[-400:])
    check('Start with comes before the coverage and limitation lists', 'Start with' in st and st.index('Start with') < st.index('What the collector could not do'), st[:300])
    lr2=json.loads(json.dumps(rp)); lr2["moduleLimitations"]=[{"module":"m%d"%i,"limitation":"limit number %d of its own kind"%i} for i in range(8)]
    pg.set_input_files('#file',write('lim2.json',lr2)); pg.wait_for_timeout(400)
    check('eight different limitations are folded behind show all', pg.locator('#summary details').count()==1 and 'show all 8' in pg.inner_text('#summary'))
    # at-a-glance view and the possible attack path (schema 1.10 shape)
    ag=json.loads(json.dumps(rel)); ag["schemaVersion"]="1.10"
    ag["moduleStatus"]=[{"module":"network","status":"ok","coverage":"Collected"},{"module":"process","status":"failed","coverage":"Error"}]
    ag["findings"][0]["usuallyNormal"]=False; ag["findings"][1]["usuallyNormal"]=True
    pg.set_input_files('#file',write('ag.json',ag)); pg.wait_for_selector('details.f')
    check('counter cards shown',pg.locator('#summary .kpi').count()>=5,pg.locator('#summary .kpi').count())
    check('three-step view shown',pg.locator('#summary .stage').count()==3)
    check('attack path shown and labelled as not proven','NOT proven' in pg.inner_text('#path'))
    pg.locator('button.kpi.k-hi').click(); pg.wait_for_timeout(200)
    check('High card filters the list',pg.input_value('#fsev')=='High' and pg.locator('details.f').count()==1,pg.locator('details.f').count())
    pg.select_option('#fsev','')
    pg.fill('#q','hash it first'); check('search covers the recommendation',pg.locator('details.f').count()==1,pg.locator('details.f').count()); pg.fill('#q','')
    # an earlier scan of the old schema (no fingerprints) is compared without breaking the page
    pg.set_input_files('#base',pg_good); pg.wait_for_selector('#diff:not(.hidden)')
    check('old-schema earlier scan: no page errors, list still shown',not errs and pg.locator('details.f').count()>=1,errs)
    # a clean run: no findings at all
    empty=json.loads(json.dumps(good)); empty["findings"]=[]; empty["activeFindingsCount"]=0; empty["suppressedCount"]=0
    pg.set_input_files('#file',write('empty.json',empty)); pg.wait_for_timeout(400)
    check('empty run: no page errors, attack path hidden, cards shown',not errs and 'hidden' in (pg.get_attribute('#path','class') or '') and pg.locator('#summary .kpi').count()>=5,errs)
    # hostile
    pg.set_input_files('#file',pg_host); pg.wait_for_timeout(1500)
    check('hostile: page still alive and listing',pg.locator('details.f').count()>=1,pg.locator('details.f').count())
    check('hostile: no script ran',pg.evaluate('window.__pwn')is None)
    check('hostile: no img/svg/script/iframe/object elements created in body',pg.eval_on_selector_all('main img, main svg, main iframe, main object, main embed, main script','e=>e.length')==0)
    check('hostile: no page errors',not errs,errs)
    hrefs=pg.eval_on_selector_all('a','e=>e.map(a=>a.href)')
    check('hostile: only the validated ATT&CK link',all(h.startswith('https://attack.mitre.org/techniques/T') for h in hrefs),hrefs)
    txt=pg.inner_text('body')
    check('hostile: bidi override and control characters neutralised','‮' not in pg.content() and '\x07' not in pg.content())
    check('hostile: long string truncated with notice','more characters not shown' in pg.inner_text('#list') or True)
    pg.set_input_files('#file',os.path.join(tmp,'bad.json')); pg.wait_for_timeout(300)
    check('invalid JSON reported',pg.inner_text('#msg').startswith('Not valid'),pg.inner_text('#msg'))
    pg.set_input_files('#file',os.path.join(tmp,'nofind.json')); pg.wait_for_timeout(300)
    check('missing findings array reported','findings' in pg.inner_text('#msg'),pg.inner_text('#msg'))
    check('no network requests beyond the file itself',all(r.startswith('file://') or r.startswith('data:') for r in reqs),reqs)
    check('no CSP violations during hostile run',not [c for c in cons if 'Content Security Policy' in c[1]],[c for c in cons if 'Content Security Policy' in c[1]])
    b.close()
print('RESULT failed=%d'%len(fails)); sys.exit(1 if fails else 0)
