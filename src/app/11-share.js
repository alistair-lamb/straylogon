  /* straylogon viewer: What leaves the page, only when asked: the picture, the view as JSON, and links.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ export
  const iso = (t) => new Date(t * 1000).toISOString();
  function convJSON(c) {
    const f = factsOf(c.i), J = D.J;
    return {
      source: c.src, account: c.user, service: c.svc, sign_ins: c.n, failures: c.fail, first_seen: iso(c.first), last_seen: iso(c.last), addresses: f.addresses,
      events: Object.fromEntries(f.events), encryption: Object.fromEntries(f.enc.map(([e, n]) => [encName(e), n])), failure_reasons: Object.fromEntries(f.why.map(([s, n]) => [statusText(s), n])),
      tickets: f.tickets ? { asked_for: f.tickets, seen_used: f.used, use_visible: f.visible } : null,
      score: J.score[c.i], level: StraylogonRules.level(J.score[c.i]), reasons: J.tags[c.i].map((g) => ({ tag: g.id, points: g.points, says: tagText(g, c.i), limits: RULES[g.id].limit })),
    };
  }
  function viewJSON() {
    const g = VIEW.graph, L = D.log;
    return {
      tool: 'straylogon', tool_version: VERSION, version: 1, log: { name: D.name, synthetic: D.demo || undefined, events: L.counts, zeek_events: L.zeekCounts, start: iso(L.t0), end: iso(L.t1), logged_by: L.logs.filter((x) => x.n).map((x) => ({ host: x.host, domain_controller: x.dc, from: iso(x.from), to: iso(x.to) })) },
      view: { query: S.query, metric: S.metric, scale: S.scale, window: S.win ? S.win.map(iso) : null, page: VIEW.pages ? { number: S.page + 1, of: VIEW.pages.length } : null, machinery_hidden: !S.machine, ticket_granting_hidden: !S.tgt },
      sankey: {
        nodes: g.nodes.map((n) => ({ id: n.id, column: { s: 'source', u: 'account', v: 'service' }[n.col], label: n.other ? 'Other' : n.key, value: n.raw })),
        links: g.links.map((l) => ({ source: l.source.id, target: l.target.id, value: l.path.v, score: l.path.score })),
      },
      paths: VIEW.convs.map(convJSON),
    };
  }
  async function copyText(txt, okMsg, ms) {
    try { await navigator.clipboard.writeText(txt); toast(okMsg, ms); } catch (e) { toast('Copy was blocked by the browser'); }
  }
  function download(name, type, data) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([data], { type }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function svgString() {
    if (!HG.on) render({ anim: 0, keepDetail: true });   // settle first: halfway through an animation the picture is a jumble
    else drawHostGraph(false);
    const src = HG.on ? $('#hg') : $('#sk');
    const clone = src.cloneNode(true);
    const a = src.querySelectorAll('*'), b = clone.querySelectorAll('*');
    for (let i = 0; i < a.length; i++) {
      const cs = getComputedStyle(a[i]);
      const st = ['fill', 'stroke', 'stroke-width', 'stroke-opacity', 'fill-opacity', 'opacity', 'font-family', 'font-size', 'font-weight', 'text-anchor', 'paint-order', 'stroke-linejoin', 'stroke-dasharray', 'display', 'visibility'];
      b[i].setAttribute('style', st.map((p) => p + ':' + cs.getPropertyValue(p)).join(';'));
    }
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bg.setAttribute('width', '100%'); bg.setAttribute('height', '100%'); bg.setAttribute('fill', getComputedStyle(document.body).backgroundColor);
    clone.insertBefore(bg, clone.firstChild);
    const what = HG.on ? '' : pageCaption();
    if (what) {   // a page on its own should say it is one
      const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      t.setAttribute('x', src.getAttribute('width') - PAD_X); t.setAttribute('y', src.getAttribute('height') - 3); t.setAttribute('text-anchor', 'end');
      t.setAttribute('style', 'font-size:11px;font-family:' + getComputedStyle(document.documentElement).getPropertyValue('--sans') + ';fill:' + getComputedStyle(document.documentElement).getPropertyValue('--muted'));
      t.textContent = what;
      clone.appendChild(t);
    }
    return new XMLSerializer().serializeToString(clone);
  }
  function pageCaption() {
    const bits = [];
    if (VIEW && VIEW.pages && VIEW.pages.length > 1) bits.push('Page ' + (S.page + 1) + ' of ' + VIEW.pages.length);
    return bits.join(' · ');
  }
  async function pngBlob() {   // twice the size on screen, so it stays sharp in a report
    const box = (HG.on ? $('#hg') : $('#sk')).getBoundingClientRect();
    const img = new Image();
    img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svgString());
    await img.decode();
    const k = Math.min(2, 16000 / Math.max(box.width, box.height));
    const cv = document.createElement('canvas');
    cv.width = Math.round(box.width * k); cv.height = Math.round(box.height * k);
    cv.getContext('2d').drawImage(img, 0, 0, cv.width, cv.height);
    return new Promise((res, rej) => cv.toBlob((b) => (b ? res(b) : rej(new Error('empty image'))), 'image/png'));
  }
  const pop = $('#exportPop');
  pop.innerHTML = '<button data-x="link" title="The filter, time window, page and settings, after the # in the address. No names, unless you typed them.">Copy link to this view</button>' +
    (IN_FRAME ? '' : '<button data-x="png">Download diagram as PNG</button><button data-x="svg">Download diagram as SVG</button><button data-x="json">Download view as JSON</button>') +
    '<button data-x="copypng">Copy diagram as PNG</button><button data-x="copysvg">Copy diagram as SVG</button><button data-x="copy">Copy view as JSON</button>';
  $('#exportBtn').addEventListener('click', (e) => { e.stopPropagation(); pop.classList.toggle('on'); });
  document.addEventListener('click', () => pop.classList.remove('on'));
  pop.addEventListener('click', async (e) => {
    const x = e.target.dataset.x;
    if (!x || !D) return;
    let base = D.name.replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_');
    if (HG.on && !['png', 'svg', 'copypng', 'copysvg'].includes(x)) { toast('In the graph, export the picture: PNG or SVG'); return; }
    if (HG.on) base += '-' + HG.center.slice(2).replace(/[^\w.-]+/g, '_');
    if (x === 'json') download(base + '.straylogon.json', 'application/json', JSON.stringify(viewJSON(), null, 2));
    if (x === 'svg') download(base + '.svg', 'image/svg+xml', svgString());
    if (x === 'link') copyLink();
    if (x === 'png' || x === 'copypng') {
      try {
        if (x === 'png') download(base + '.png', 'image/png', await pngBlob());
        else { await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngBlob() })]); toast('Diagram copied as PNG'); }
      } catch (err) { toast('Could not make the image in this browser; try SVG'); }
    }
    if (x === 'copy') copyText(JSON.stringify(viewJSON(), null, 2), 'View copied as JSON');
    if (x === 'copysvg') copyText(svgString(), 'Diagram copied as SVG');
  });

