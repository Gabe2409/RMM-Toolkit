// Drives a real Chrome or Edge over its debugging port. node browser.js <browser.exe> <user data dir> <set|show> [address of the fake search] [extension ids, with commas]
const { spawn } = require('child_process'); const fs = require('fs'); const path = require('path');
const [exe, dir, what, bad, ext] = process.argv.slice(2); const stay = 1000 * (process.env.STAY || 0);
const sleep = ms => new Promise(r => setTimeout(r, ms));
setTimeout(() => { console.log('GAVE UP'); process.exit(2) }, 90000 + stay).unref();
(async () => {
  const portFile = path.join(dir, 'DevToolsActivePort'); try { fs.unlinkSync(portFile) } catch { }
  const p = spawn(exe, ['--headless=new', ...(process.platform === 'linux' ? ['--no-sandbox'] : []), `--user-data-dir=${dir}`, '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check'], { stdio: 'ignore' });
  let port; for (let i = 0; i < 100 && !port; i++) { await sleep(200); try { port = fs.readFileSync(portFile, 'utf8').split('\n')[0] } catch { } }
  if (!port) throw 'browser did not start';
  const v = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); const edge = /edg/i.test(v['User-Agent']); const own = edge ? 'edge' : 'chrome';
  const ws = new WebSocket(v.webSocketDebuggerUrl); await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no });
  let n = 0; const wait = {}; ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && wait[d.id]) { wait[d.id](d); delete wait[d.id] } };
  const cmd = (method, params = {}, sessionId) => new Promise(ok => { const id = ++n; wait[id] = ok; setTimeout(() => ok({ error: 'no answer: ' + method, result: {} }), 12000).unref(); ws.send(JSON.stringify({ id, method, params, sessionId })) });
  const open = async url => { const t = (await cmd('Target.createTarget', { url })).result.targetId; const s = (await cmd('Target.attachToTarget', { targetId: t, flatten: true })).result.sessionId; await sleep(2500);
    return async e => { const r = await cmd('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }, s); return r.error || !r.result.result || r.result.exceptionDetails ? 'ERROR ' + JSON.stringify(r.error || r.result.exceptionDetails).slice(0, 300) : r.result.result.value } };
  const out = { version: v.Browser };
  out.startTabs = (await cmd('Target.getTargets')).result.targetInfos.filter(x => x.type === 'page').map(x => x.url);
  const page = await open(own + '://settings/searchEngines');
  if (what === 'set') {
    out.set = await page(`(async()=>{ const o=[]; const set=(k,v)=>new Promise(r=>{try{chrome.settingsPrivate.setPref(k,v,'',x=>r(k+'='+x))}catch(e){r(k+' '+e)}});
      o.push(await set('session.restore_on_startup',4)); o.push(await set('session.startup_urls',['${bad}start'])); o.push(await set('homepage','${bad}home')); o.push(await set('homepage_is_newtabpage',false)); return o })()`);
    if (!edge) out.engineSet = await page(`(async()=>{ const wait=ms=>new Promise(r=>setTimeout(r,ms)); chrome.send('searchEngineEditStarted',[null]); await wait(300); chrome.send('searchEngineEditCompleted',['Quick Search','qs','${bad}s?q=%s']); await wait(800);
      const cr=await import('chrome://resources/js/cr.js'); const l=await cr.sendWithPromise('getSearchEnginesList'); const e=[...l.defaults,...l.actives,...l.others].find(x=>x.name==='Quick Search'); chrome.send('setDefaultSearchEngine',[e.id,1,false]); await wait(800); return e.name })()`);
  }
  const pass = edge ? null : await open('chrome://password-manager/passwords');
  if (pass && what === 'set') out.passwordSet = await pass(`chrome.passwordsPrivate.addPassword({url:'https://bank.example.test',username:'pat',password:'kept-Secret-1',note:'',useAccountStore:false}).then(()=>'ok',e=>''+e)`);
  // Time for the browser to do what it does by itself: fetch or remove extensions
  await sleep(1500 + stay);
  out.prefs = await page(`(async()=>{ const o={}; for(const k of ['session.restore_on_startup','session.startup_urls','homepage','homepage_is_newtabpage']) o[k]=await chrome.settingsPrivate.getPref(k).then(x=>x&&x.value,e=>''+e); return o })()`);
  if (!edge) {
    out.engine = await page(`(async()=>{ const cr=await import('chrome://resources/js/cr.js'); const l=await cr.sendWithPromise('getSearchEnginesList'); return ([...l.defaults,...l.actives,...l.others].find(x=>x.default)||{}).name })()`);
    out.notify = await page(`(async()=>{ const cr=await import('chrome://resources/js/cr.js'); return (await cr.sendWithPromise('getDefaultValueForContentType','notifications')).setting })()`);
    out.passwords = await pass(`chrome.passwordsPrivate.getSavedPasswordList().then(l=>l.map(x=>x.username).join())`);
  }
  if (ext) { const e = await open(own + '://extensions/'); out.extensions = await e(`chrome.developerPrivate.getExtensionsInfo({includeDisabled:true,includeTerminated:true}).then(l=>l.filter(x=>'${ext}'.includes(x.id)&&x.state==='ENABLED').map(x=>x.id).join())`) }
  out.newtab = await (await open(own + '://newtab'))('location.href');
  console.log(JSON.stringify(out));
  cmd('Browser.close'); await new Promise(r => { p.on('exit', r); setTimeout(r, 15000) }); process.exit(0);
})().catch(e => { console.log('FAILED', e); process.exit(1) });
