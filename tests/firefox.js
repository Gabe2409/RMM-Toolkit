// Drives a real Firefox through geckodriver. node firefox.js <firefox.exe> <profile> <set|show>
const { spawn } = require('child_process'); const path = require('path');
const [exe, profile, what] = process.argv.slice(2); const port = 4455, base = `http://127.0.0.1:${port}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
setTimeout(() => { console.log('GAVE UP'); process.exit(2) }, 90000).unref();
const call = async (method, p, body) => { const r = await (await fetch(base + p, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) })).json(); if (r.value && r.value.error) throw JSON.stringify(r.value).slice(0, 600); return r.value };
(async () => {
  const drv = spawn(process.env.GECKOWEBDRIVER ? path.join(process.env.GECKOWEBDRIVER, 'geckodriver') : 'geckodriver', ['--port', port, '--allow-system-access'], { stdio: 'ignore' });
  for (let i = 0; i < 50; i++) { try { await call('GET', '/status'); break } catch { await sleep(200) } }
  const s = await call('POST', '/session', { capabilities: { alwaysMatch: { 'moz:firefoxOptions': { binary: exe, args: ['-headless', '-profile', profile] } } } });
  const id = s.sessionId; await call('POST', `/session/${id}/timeouts`, { script: 40000 }); await call('POST', `/session/${id}/moz/context`, { context: 'chrome' });
  // Runs inside the browser itself, with its own functions: that is how a person's click would change these settings
  const inside = body => call('POST', `/session/${id}/execute/async`, { args: [], script: `const done = arguments[arguments.length - 1];
    let search = Services.search; try { search = ChromeUtils.importESModule('moz-src:///toolkit/components/search/SearchService.sys.mjs').SearchService || search } catch (e) { }
    const { PlacesUtils } = ChromeUtils.importESModule('resource://gre/modules/PlacesUtils.sys.mjs');
    const site = u => Services.scriptSecurityManager.createContentPrincipalFromOrigin(u);
    (async () => { ${body} })().then(done, e => done('ERROR ' + e + ' ' + e.stack))` });
  if (what === 'set') console.log(JSON.stringify(await inside(`
    await search.init(); const reason = (search.CHANGE_REASON || Ci.nsISearchService || {}).USER ?? (Ci.nsISearchService || {}).CHANGE_REASON_USER ?? 1;
    const url = 'http://quick-search.example.test/s?q={searchTerms}'; let added;
    try { added = await search.addUserEngine({ name: 'Quick Search', url }) } catch (e) { added = await search.addUserEngine('Quick Search', url) }
    const engine = added && added.name ? added : search.getEngineByName('Quick Search'); await search.setDefault(engine, reason);
    Services.prefs.setStringPref('browser.startup.homepage', 'http://quick-search.example.test/home');
    for (const u of ['https://pop1.example.test', 'https://pop2.example.test', 'https://mail.google.com']) Services.perms.addFromPrincipal(site(u), 'desktop-notification', 1);
    Services.perms.addFromPrincipal(site('https://meet.example.test'), 'camera', 1);
    // A new profile gets its own bookmarks first, which throws away others
    await new Promise(r => ChromeUtils.importESModule('resource://gre/modules/Timer.sys.mjs').setTimeout(r, 6000));
    await PlacesUtils.bookmarks.insert({ parentGuid: PlacesUtils.bookmarks.toolbarGuid, title: 'Kept', url: 'https://kept.example.test/' });
    for (const [url, title] of [['https://werrx01.web.core.windows.net/index.html?ph0n=1-888-555-0100', 'Microsoft Virus Alert'], ['https://private.example.test/diary', 'My diary']]) await PlacesUtils.history.insert({ url, title, visits: [{ date: new Date() }] });
    await new Promise(r => ChromeUtils.importESModule('resource://gre/modules/Timer.sys.mjs').setTimeout(r, 4000)); return (await search.getDefault()).name`)));
  else console.log(JSON.stringify(await inside(`
    await search.init(); const allow = u => Services.perms.testPermissionFromPrincipal(site(u), 'desktop-notification');
    const o = { version: Services.appinfo.version, engine: (await search.getDefault()).name, engines: (await search.getEngines()).length, home: Services.prefs.getStringPref('browser.startup.homepage', ''),
      pop1: allow('https://pop1.example.test'), mail: allow('https://mail.google.com'), camera: Services.perms.testPermissionFromPrincipal(site('https://meet.example.test'), 'camera'),
      quiet: Services.prefs.getIntPref('permissions.default.desktop-notification', 0), kept: !!(await PlacesUtils.bookmarks.fetch({ url: 'https://kept.example.test/' })) }; return o`)));
  await call('DELETE', `/session/${id}`); await sleep(1500); drv.kill(); process.exit(0);
})().catch(e => { console.log('FAILED ' + e); process.exit(1) });
