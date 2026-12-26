  /* straylogon viewer: Opening files, the keyboard, the theme, and starting up.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ files
  const openFiles = (files) => loadFiles(Array.from(files));   // the browser empties a drop as soon as this waits, so copy it now
  $('#open').addEventListener('click', () => $('#file').click());
  $('#file').addEventListener('change', (e) => { openFiles(e.target.files).finally(() => { e.target.value = ''; }); });
  $('#basefile').addEventListener('change', (e) => { loadBaseline(e.target.files).finally(() => { e.target.value = ''; }); });

  // ------------------------------------------------------------ settings
  const setOv = $('#setOv');
  function readSettings() {
    const { names, unknown } = StraylogonFields.parseNames($('#setNames').value);
    $('#setRoles').textContent = unknown.length ? 'Not a role: ' + unknown.join(', ') : '';
    const alias = {};
    for (const l of $('#setAlias').value.split('\n')) { const at = /^\s*(@[^\s=]+)\s*=\s*@?(\S+)\s*$/.exec(l); if (at) alias[at[1].toLowerCase()] = at[2]; const m = !at && /^\s*([^\s=]+\/[^\s=]+)\s*=\s*(\S+)\s*$/.exec(l); if (m) { const k = m[1].indexOf('/'); alias[m[1].slice(0, k).toLowerCase() + '/' + m[1].slice(k + 1).split(/[.:/@]/)[0].toUpperCase()] = m[2]; } }
    return { alias, aliasText: $('#setAlias').value, names, namesText: $('#setNames').value, expectedText: $('#setExpected').value, expected: new Set($('#setExpected').value.split(/[\s,]+/).filter(Boolean).map((x) => x.toLowerCase().replace(/@.*$/, ''))) };
  }
  function openSettings() {
    $('#setNames').value = SET.namesText; $('#setExpected').value = SET.expectedText; $('#setAlias').value = SET.aliasText; $('#setRoles').textContent = '';
    setOv.classList.add('on'); $('#setNames').focus();
  }
  function closeSettings(save) {
    setOv.classList.remove('on');
    if (!save) return;
    const was = Array.from(SET.expected).sort().join(), wasNames = SET.namesText, wasAlias = JSON.stringify(SET.alias);
    Object.assign(SET, readSettings());
    try { localStorage.setItem('straylogon-names', SET.namesText); } catch (e) { /* storage unavailable */ }   // field names only: account names aren't kept
    if (D && wasAlias !== JSON.stringify(SET.alias)) changeFiles('zones', { zones: [] }, { zone: 'Services with two names paired' });
    else if (D && was !== Array.from(SET.expected).sort().join()) rejudge();
    if (wasNames !== SET.namesText) toast('Your field names apply to the next file you open');
  }
  try { SET.namesText = localStorage.getItem('straylogon-names') || ''; SET.names = StraylogonFields.parseNames(SET.namesText).names; } catch (e) { /* storage unavailable */ }
  $('#setRoleList').textContent = Object.keys(StraylogonFields.ROLES).join(', ');
  $('#settings').addEventListener('click', openSettings);
  $('#setNames').addEventListener('input', readSettings);
  setOv.addEventListener('click', (e) => { const b = e.target.closest('[data-s]'); if (e.target === setOv) closeSettings(true); else if (b) closeSettings(b.dataset.s === 'save'); });
  setOv.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); closeSettings(false); } });

  const dropOv = $('#dropOv');
  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => { if (e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files')) { dragDepth++; dropOv.classList.add('on'); } });
  window.addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) dropOv.classList.remove('on'); });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => { e.preventDefault(); dragDepth = 0; dropOv.classList.remove('on'); openFiles(e.dataTransfer.files); });

  document.addEventListener('keydown', (e) => {
    if (e.target === qEl || setOv.classList.contains('on')) return;
    if (e.key === '/') { e.preventDefault(); qEl.focus(); }
    if (e.key === 'Escape' && picking != null) { picking = null; qEl.value = S.query; gNodes.selectAll('g.nd').classed('picked', false); return; }
    if (e.key === 'Backspace' && HG.on && HG.trail.length > 1 && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) { e.preventDefault(); hgStepBack(); return; }
    if (e.key === 'Escape' && HG.on) { if (S.sel && S.sel.key !== HG.center) { S.sel = { type: 'hnode', key: HG.center }; refreshDetail(); applyFocus(); } else closeHostGraph(); return; }
    if (e.key === 'Escape') {
      const band = S.sel && ['path', 'conv', 'finding', 'story', 'pair', 'help', 'rules'].includes(S.sel.type);   // Esc clears a selected band first
      S.sel = null; applyFocus(); detail.classList.remove('open');
      const lc = band ? null : S.lastClick;
      if (!band) S.lastClick = null;
      if (lc && FE.has(qEl.value, lc.field, lc.value).shown) applyQuery(FE.remove(qEl.value.trim(), lc.field, lc.value)); else refreshDetail();
    }
    if (e.key === 'ArrowLeft' && e.altKey && !nav.own && !e.ctrlKey && !e.metaKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) { e.preventDefault(); filterBack(); return; }   // in a frame; elsewhere it's the browser's Back, which ↶ also uses
    if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && !HG.on && !e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) {
      if (VIEW && VIEW.pages && VIEW.pages.length > 1) { e.preventDefault(); turnPage(e.key === 'ArrowRight' ? 1 : -1); }
    }
    if (e.key === ' ' && e.target === document.body) { e.preventDefault(); S.playing ? stopPlay() : startPlay(); }
  });
  // a button clicked with the mouse doesn't keep the focus, so Space still plays (Tab and Enter work as always; dialogs
  // and menus keep theirs, for Esc)
  document.addEventListener('click', (e) => { const b = e.target.closest && e.target.closest('button'); if (b && e.detail > 0 && b === document.activeElement && !b.closest('.ov, .pop')) b.blur(); });
  chartEl.addEventListener('click', () => { if (S.sel) { S.sel = null; applyFocus(); refreshDetail(); } });
  // working the diagram takes the keyboard back from the filter box, so Esc and the arrow keys reach it
  document.addEventListener('click', (e) => { if (e.target.closest && e.target.closest('[data-show=all]')) $('#odd').click(); else if (e.target.closest && e.target.closest('[data-show=hidden]')) { S.machine = S.tgt = true; S.odd = false; resetPages(); render({ timeline: true }); syncURL(true); } });
  chartEl.addEventListener('pointerdown', () => { if (document.activeElement === qEl) qEl.blur(); });
  detail.addEventListener('click', (e) => { if (window.innerWidth <= 860 && e.target === detail) detail.classList.toggle('open'); });

  let roT = 0;
  const ro = new ResizeObserver(() => { clearTimeout(roT); roT = setTimeout(() => { if (!HG.on) render({ anim: 0, timeline: true, keepDetail: true }); }, 60); });
  ro.observe(chartEl);

  // ------------------------------------------------------------ theme (light by default, remembered)
  const SUN = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.3 5.3l1.6 1.6M17.1 17.1l1.6 1.6M5.3 18.7l1.6-1.6M17.1 6.9l1.6-1.6"/></svg>';
  const MOON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/></svg>';
  function setTheme(t, save) {
    document.documentElement.dataset.theme = t;
    $('#theme').innerHTML = t === 'dark' ? SUN : MOON;
    $('#theme').title = t === 'dark' ? 'Switch to light' : 'Switch to dark';
    if (save) { try { localStorage.setItem('straylogon-theme', t); } catch (e) { /* storage unavailable */ } }
  }
  let savedTheme = null;
  try { savedTheme = localStorage.getItem('straylogon-theme'); } catch (e) { /* storage unavailable */ }
  setTheme(savedTheme === 'dark' ? 'dark' : 'light', false);
  $('#theme').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark', true));

  // ------------------------------------------------------------ embedded data
  async function unpack(id) {   // base64 gzip -> Response, or null if this build has none
    const b64 = document.getElementById(id).textContent.trim();
    if (!b64 || b64.startsWith('<!--')) return null;
    const bin = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
    return new Response(new Blob([bin]).stream().pipeThrough(new DecompressionStream('gzip')));
  }
  async function loadDemo() {
    try {
      const r = await unpack('demo-data');
      if (!r) { showEmptyStart(); return; }
      const f = new File([await r.arrayBuffer()], DEMO_NAME);
      await loadFiles([f], DEMO_NAME, { fresh: true });
    } catch (e) { showEmptyStart(); }
  }
  function showEmptyStart() {
    $('#sub').innerHTML = '<span>Open or drop Windows Security logs to begin. Everything stays in this browser.</span>';
    D ? 0 : detail.innerHTML = '<h2>Open some logs</h2><p>Security.evtx files from domain controllers and servers, one or many at once. Also event XML, JSON lines, CSV from Splunk or Sentinel, Zeek\'s kerberos.log and ntlm.log, and Entra ID\'s sign-in logs.</p>';
    if (pending) showLinkBar(WAIT_HTML);
  }
  loadDemo();
