// Drives a real Chrome or Edge over its debugging port. node cdp.js <browser.exe> <user data dir> <set|show> [url of the fake search]
const { spawn } = require('child_process'); const fs = require('fs'); const path = require('path');
const [exe, dir, what, bad] = process.argv.slice(2);
const sleep = ms => new Promise(r => setTimeout(r, ms));
setTimeout(() => { console.log('GAVE UP'); process.exit(2) }, 75000 + 1000 * (process.env.STAY || 0)).unref();
process.on('exit', c => { if (c) console.log('exit code', c) });
(async () => {
  const portFile = path.join(dir, 'DevToolsActivePort'); try { fs.unlinkSync(portFile) } catch { }
  const extra = ['--headless=new', ...(process.platform === 'linux' ? ['--no-sandbox'] : [])];
  const p = spawn(exe, [...extra, `--user-data-dir=${dir}`, '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check'], { stdio: 'ignore' });
  let port; for (let i = 0; i < 100 && !port; i++) { await sleep(200); try { port = fs.readFileSync(portFile, 'utf8').split('\n')[0] } catch { } }
  if (!port) throw 'browser did not start';
  const v = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  const ws = new WebSocket(v.webSocketDebuggerUrl); await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no });
  let n = 0; const wait = {}; ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && wait[d.id]) { wait[d.id](d); delete wait[d.id] } };
  const cmd = (method, params = {}, sessionId) => new Promise(ok => { const id = ++n; wait[id] = ok; setTimeout(() => ok({ error: 'no answer: ' + method, result: {} }), 12000).unref(); ws.send(JSON.stringify({ id, method, params, sessionId })) });
  const open = async url => { const t = (await cmd('Target.createTarget', { url })).result.targetId; const s = (await cmd('Target.attachToTarget', { targetId: t, flatten: true })).result.sessionId; await sleep(2500);
    return { s, t, run: async e => { const r = await cmd('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }, s); return r.error || !r.result.result || r.result.exceptionDetails ? JSON.stringify(r.error || r.result.exceptionDetails).slice(0, 400) : r.result.result.value } } };
  const out = { version: v.Browser }; const log=(...a)=>process.env.DBG&&console.error(...a); log('up', v.Browser); ws.onclose=()=>log('ws closed'); p.on('exit',(c,s)=>log('browser exit',c,s));
  out.startTabs = (await cmd('Target.getTargets')).result.targetInfos.filter(x => x.type === 'page').map(x => x.url);
  const page = await open((/edg/i.test(v['User-Agent']) ? 'edge' : 'chrome') + '://settings/searchEngines');
  if (what === 'set') {
    log('step out.set = '); out.set = await page.run(`(async()=>{ const o=[]; const P=chrome.settingsPrivate; const set=(k,v)=>new Promise(r=>{try{P.setPref(k,v,'',x=>r(k+'='+x))}catch(e){r(k+' '+e)}});
      o.push(await set('session.restore_on_startup',4)); o.push(await set('session.startup_urls',['${bad}start'])); o.push(await set('homepage','${bad}home')); o.push(await set('homepage_is_newtabpage',false)); return o })()`);
    log('step out.add = '); out.add = await page.run(`(async()=>{ chrome.send('searchEngineEditStarted',[null]); await new Promise(r=>setTimeout(r,300)); chrome.send('searchEngineEditCompleted',['Quick Search','qs','${bad}s?q=%s']); await new Promise(r=>setTimeout(r,800)); return 'ok' })()`);
    log('step out.def = '); out.def = await page.run(`(async()=>{ const cr=await import('chrome://resources/js/cr.js').catch(()=>null); const l=await cr.sendWithPromise('getSearchEnginesList'); const all=[...l.defaults,...l.actives,...l.others]; const e=all.find(x=>x.name==='Quick Search'); chrome.send('setDefaultSearchEngine',[e.id,1,false]); await new Promise(r=>setTimeout(r,800)); return JSON.stringify(e).slice(0,300) })()`);
  }
  out.prefs = await page.run(`(async()=>{ const o={}; for(const k of ['session.restore_on_startup','session.startup_urls','homepage','homepage_is_newtabpage','default_search_provider_data.template_url_data']) o[k]=await chrome.settingsPrivate.getPref(k).then(x=>x&&x.value,e=>''+e); return o })()`);
  out.engine = await page.run(`(async()=>{ const cr=await import('chrome://resources/js/cr.js'); const l=await cr.sendWithPromise('getSearchEnginesList'); return [...l.defaults,...l.actives,...l.others].map(x=>(x.default?'* ':'')+x.name+' '+(x.url||'').slice(0,60)).slice(0,12) })()`);
  out.notify = await page.run(`(async()=>{ const cr=await import('chrome://resources/js/cr.js'); return await cr.sendWithPromise('getDefaultValueForContentType','notifications') })()`);
  const nt = await open((/edg/i.test(v['User-Agent']) ? 'edge' : 'chrome') + '://newtab'); out.newtab = await nt.run('location.href');
  console.log(JSON.stringify(out, null, 1));
  await sleep(1500 + 1000 * (process.env.STAY || 0)); cmd('Browser.close'); await new Promise(r => { p.on('exit', r); setTimeout(r, 8000) }); process.exit(0);
})().catch(e => { console.error('FAILED', e); process.exit(1) });
