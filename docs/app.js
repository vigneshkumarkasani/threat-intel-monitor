'use strict';
/* Reads the monitor's public feed.json. Feed text is untrusted: it is only added as text, and links must be https. */
const FEED = 'https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/feed.json';
const $ = id => document.getElementById(id);
const KIND = {exploited: 'Says it is exploited', kev: 'Added to CISA KEV', malware: 'Names malware', poc: 'Public exploit', cve: 'Mentions the CVE', malware_news: 'Malware story'};
const TYPE = {hot: 'Exploited', warm: 'Reported', mal: 'Malware', men: 'Mention'};
const COLOR = {hot: '#ff4d5e', warm: '#ffb43b', mal: '#b795ff', men: '#6f8dbd'};
const VIEWS = [['all', 'Everything', ''], ['hot', 'Exploited', 'Confirmed by CISA'], ['warm', 'Reported', 'Claimed, not confirmed'],
  ['mal', 'Malware', 'Named with malware'], ['men', 'Mention', 'No attacks claimed']];
let feed, entries = [], view = 'all', picked = null, failed = false;

function el(tag, cls, ...kids) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.append(...kids.filter(k => k != null && k !== ''));
  return n;
}
function button(cls, fn, ...kids) { const b = el('button', cls, ...kids); b.type = 'button'; b.onclick = fn; return b; }
function link(url, text) {
  if (!/^https:\/\//i.test(url || '')) return el('span', '', text);
  const a = el('a', '', text);
  a.href = url; a.target = '_blank'; a.rel = 'noopener noreferrer';
  return a;
}
const ms = t => Date.parse(t);
const pct = v => v < 1 && v > .994 ? '>99%' : (v * 100).toFixed(v < .1 ? 1 : 0) + '%';
function ago(t) {
  const m = Math.max(0, Math.round((Date.now() - ms(t)) / 6e4));
  return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : m < 2880 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' days ago';
}
const stamp = t => new Date(t).toLocaleString(undefined, {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false}).replace(',', '');
/* Social posts carry emoji, hashtags and cut-off links. The full text stays in the report list. */
const tidy = s => (s || '').replace(/https?:\/\/\S*/g, '').replace(/[\p{Extended_Pictographic}\uFE0F\u200D`~]/gu, '').replace(/(\s#\w+)+\s*…?$/u, '')
  .replace(/^\s*CVE-\d+-\d+\s*[:–—-]\s*/, '').replace(/\s+/g, ' ').trim() || 'Untitled report';
const outlet = s => s.startsWith('Bluesky') ? 'Bluesky' : s.startsWith('Mastodon') ? 'Mastodon' : s;

function build(items) {
  const byCve = new Map(), merged = new Map();
  for (const i of items) {
    if (!i || isNaN(ms(i.time))) continue;
    const id = i.cve || i.link;
    byCve.has(id) ? byCve.get(id).push(i) : byCve.set(id, [i]);
  }
  for (const [id, list] of byCve) {
    list.sort((a, b) => ms(b.time) - ms(a.time));
    const main = list.find(i => i.kind === 'kev') || list.find(i => i.source_type !== 'social') || list[0];
    const kev = list.some(i => i.in_kev === true || i.kind === 'kev'), malware = list.some(i => i.kind === 'malware' || i.kind === 'malware_news');
    const row = {id, cve: list[0].cve, items: list, main, kev, malware, cvss: list.find(i => i.cvss != null)?.cvss, epss: list.find(i => i.epss != null)?.epss,
      state: kev ? 'hot' : list.some(i => i.kind === 'exploited') ? 'warm' : malware ? 'mal' : 'men'};
    /* One article often names many CVEs. Show it once. */
    const key = main.kind === 'kev' || !row.cve ? id : main.link + row.state;
    merged.has(key) ? merged.get(key).push(row) : merged.set(key, [row]);
  }
  return [...merged.values()].map(rows => {
    rows.sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1));
    const seen = new Set(), all = rows.flatMap(r => r.items).sort((a, b) => ms(b.time) - ms(a.time))
      .filter(i => { const k = i.link + i.kind; return !seen.has(k) && seen.add(k); });
    const e = {key: rows.map(r => r.id).sort()[0], rows, items: all, main: rows[0].main, state: rows[0].state, story: !rows[0].cve, time: all[0].time,
      names: [...new Set(all.flatMap(i => i.malware || []))], cvss: rows[0].cvss, mal: rows.some(r => r.malware)};
    e.title = tidy(e.main.title);
    e.label = !e.story ? rows[0].id : ((e.main.mtypes || [])[0] || 'malware story').replace(/^./, c => c.toUpperCase());
    e.text = [...rows.map(r => r.id), ...e.names, ...all.flatMap(i => [i.title, i.source, ...(i.mtypes || [])])].join(' ').toLowerCase();
    return e;
  }).sort((a, b) => ms(b.time) - ms(a.time));
}
const fits = (e, v) => v === 'all' || e.state === v || (v === 'mal' && e.mal);
const found = e => { const q = $('q').value.trim().toLowerCase(); return !q || e.text.includes(q); };
const shown = e => fits(e, view) && found(e);

/* ---------- The map ---------- */
const cv = $('map'), cx = cv.getContext('2d'), calm = matchMedia('(prefers-reduced-motion: reduce)');
let W = 0, H = 0, R = 0, X = 0, Y = 0, rim = [], nodes = [], shots = [], queue = [], turn = 0, nextAt = 0, playing = !calm.matches, hover = null, frame = 0;
const RING = {hot: [.05, .34], warm: [.43, .55], mal: [.65, .88], men: [.65, .88]};
function layout() {
  if ($('radar').hidden) return;
  const box = cv.getBoundingClientRect(), dpr = Math.min(2, devicePixelRatio || 1);
  W = box.width; H = box.height;
  cv.width = W * dpr; cv.height = H * dpr; cx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const label = W < 560 ? 84 : 158;
  X = W / 2; Y = H / 2;
  R = Math.max(60, Math.min(W / 2 - label, H / 2 - 12));
  place();
}
function place() {
  if (!feed) return;
  const count = new Map();
  for (const n of Object.keys(feed.source_health || {})) count.set(outlet(n), 0);
  for (const e of entries) for (const i of e.items) count.set(outlet(i.source), (count.get(outlet(i.source)) || 0) + 1);
  /* Half the sources on each side, busiest near the middle, so every name reads level. */
  const names = [...count].sort((a, b) => b[1] - a[1]), sides = [[], []];
  names.forEach((n, k) => { const side = sides[k % 2]; (k >> 1) % 2 ? side.push(n) : side.unshift(n); });
  rim = sides.flatMap((list, right) => list.map(([name, total], n) => {
    const y = list.length > 1 ? (n / (list.length - 1) * 2 - 1) * .93 : 0, dir = right ? 1 : -1;
    return {name, total, dir, x: X + dir * Math.sqrt(1 - y * y) * R, y: Y + y * R};
  }));
  const by = new Map(rim.map(s => [s.name, s])), bands = {hot: [], warm: [], out: []};
  for (const e of entries) (bands[e.state] || bands.out).push(e);
  nodes = [];
  for (const [band, list] of Object.entries(bands)) {
    const [lo, hi] = RING[band] || RING.men;
    list.forEach((e, n) => {
      const f = band === 'hot' ? Math.sqrt((n + .5) / list.length) : ((n * 7) % 5) / 4, r = R * (lo + (hi - lo) * f);
      /* Leave a gap at the top of each ring for its name. */
      const gap = band === 'hot' ? 0 : Math.asin(Math.min(.7, 74 / r)), turnBy = (n * .618034 + (band === 'warm' ? .3 : .1)) % 1;
      const a = -Math.PI / 2 + gap + turnBy * (Math.PI * 2 - gap * 2);
      nodes.push({e, x: X + Math.cos(a) * r, y: Y + Math.sin(a) * r, r: Math.max(2.4, Math.min(R / 45, 7) * ((e.cvss ?? 5) / 10 + .15)), ping: 0,
        from: [...new Set(e.items.map(i => outlet(i.source)))].map(s => by.get(s)).filter(Boolean)});
    });
  }
  const at = new Map(nodes.map(n => [n.e.key, n]));
  queue = entries.flatMap(e => e.items.map(i => ({t: ms(i.time), i, node: at.get(e.key), from: by.get(outlet(i.source))}))).filter(q => q.from).sort((a, b) => a.t - b.t);
  turn = Math.min(turn, queue.length); shots = [];
  draw(performance.now());
}
const bend = (s, n) => [(s.x + n.x) / 2 + (Y - (s.y + n.y) / 2) * .28, (s.y + n.y) / 2 + ((s.x + n.x) / 2 - X) * .28];
const on = (s, c, n, t) => { const u = 1 - t; return [u * u * s.x + 2 * u * t * c[0] + t * t * n.x, u * u * s.y + 2 * u * t * c[1] + t * t * n.y]; };
function curve(s, n, color, width) {
  const c = bend(s, n);
  cx.beginPath(); cx.moveTo(s.x, s.y); cx.quadraticCurveTo(c[0], c[1], n.x, n.y); cx.strokeStyle = color; cx.lineWidth = width; cx.stroke();
}
function draw(now) {
  if (!W || !feed) return;
  cx.clearRect(0, 0, W, H);
  const small = W < 560, focus = hover || nodes.find(n => n.e.key === picked);
  cx.lineWidth = 1; cx.beginPath(); cx.arc(X, Y, R, 0, 7); cx.strokeStyle = '#2b4474'; cx.stroke();
  for (const [f, name] of [[.385, 'Confirmed exploited'], [.595, 'Reported exploited'], [.93, 'Mentioned or malware']]) {
    cx.beginPath(); cx.arc(X, Y, R * f, 0, 7); cx.strokeStyle = '#223559'; cx.stroke();
    if (R > 150) {
      cx.font = '500 13px Barlow, Arial'; cx.textAlign = 'center'; const w = cx.measureText(name).width + 12;
      cx.fillStyle = '#0c172c'; cx.fillRect(X - w / 2, Y - R * f - 9, w, 18); cx.fillStyle = '#8fa3c7'; cx.fillText(name, X, Y - R * f + 4.5);
    }
  }
  for (const n of nodes) if (shown(n.e)) for (const s of n.from) curve(s, n, COLOR[n.e.state] + (focus ? '0c' : '20'), 1);
  if (focus) for (const s of focus.from) curve(s, focus, COLOR[focus.e.state], 1.6);
  for (const s of rim) {
    const lit = focus?.from.includes(s) || shots.some(b => b.from === s);
    cx.beginPath(); cx.arc(s.x, s.y, s.total ? 3.4 : 2, 0, 7); cx.fillStyle = lit ? '#fff' : s.total ? '#5aa9ff' : '#2c4269'; cx.fill();
    if (small && !s.total && !lit) continue;
    cx.textAlign = s.dir < 0 ? 'right' : 'left'; cx.font = (lit ? '700 ' : '500 ') + (small ? 12 : 14) + 'px Barlow, Arial'; cx.fillStyle = lit ? '#fff' : s.total ? '#b6c6e4' : '#5d7199';
    const max = small ? 12 : 24; cx.fillText(s.name.length > max ? s.name.slice(0, max - 1).trim() + '…' : s.name, s.x + s.dir * 9, s.y + 4.5);
  }
  for (const n of nodes) {
    const yes = shown(n.e), c = COLOR[n.e.state];
    cx.globalAlpha = yes ? 1 : .12;
    if (yes && n.e.state === 'hot') { cx.beginPath(); cx.arc(n.x, n.y, n.r * 2.1, 0, 7); cx.fillStyle = c + '2e'; cx.fill(); }
    cx.beginPath(); cx.arc(n.x, n.y, n.r, 0, 7); cx.fillStyle = c; cx.fill();
    if (n.e.mal && n.e.state !== 'mal') { cx.beginPath(); cx.arc(n.x, n.y, n.r + 3, 0, 7); cx.strokeStyle = COLOR.mal; cx.lineWidth = 1.5; cx.stroke(); }
    const age = (now - n.ping) / 1500;
    if (n.ping && age < 1) { cx.beginPath(); cx.arc(n.x, n.y, n.r + age * 30, 0, 7); cx.strokeStyle = c + Math.round((1 - age) * 200).toString(16).padStart(2, '0'); cx.lineWidth = 2; cx.stroke(); }
    if (n === focus) { cx.beginPath(); cx.arc(n.x, n.y, n.r + 6, 0, 7); cx.strokeStyle = '#fff'; cx.lineWidth = 1.5; cx.stroke(); }
    cx.globalAlpha = 1;
  }
  for (const b of shots) {
    const t = Math.min(1, (now - b.start) / 1100), c = bend(b.from, b.node), tail = Math.max(0, t - .35);
    for (let k = 0; k < 16; k++) {
      const p = on(b.from, c, b.node, tail + (t - tail) * k / 16), q = on(b.from, c, b.node, tail + (t - tail) * (k + 1) / 16);
      cx.beginPath(); cx.moveTo(...p); cx.lineTo(...q); cx.strokeStyle = COLOR[b.node.e.state] + Math.round(255 * (k + 1) / 16).toString(16).padStart(2, '0'); cx.lineWidth = 1 + 1.8 * k / 16; cx.stroke();
    }
    const h = on(b.from, c, b.node, t); cx.beginPath(); cx.arc(h[0], h[1], 3, 0, 7); cx.fillStyle = '#fff'; cx.fill();
  }
}
function tick(now) {
  frame = 0;
  if (document.getElementById("radar").hidden) return;
  if (playing && queue.length && now > nextAt) {
    for (let guard = 0; guard < queue.length; guard++) {
      if (turn >= queue.length) turn = 0;
      const q = queue[turn++];
      if (shown(q.node.e)) { shots.push({...q, start: now}); say(q); break; }
    }
    nextAt = now + 850;
  }
  shots = shots.filter(b => { if (now - b.start < 1100) return true; b.node.ping = now; return false; });
  draw(now);
  if (playing || shots.length || nodes.some(n => n.ping && now - n.ping < 1500)) wake();
}
function wake() { if (!frame) frame = requestAnimationFrame(tick); }
function say(q) {
  $('now').textContent = 'Replaying ' + stamp(q.i.time) + ': ' + outlet(q.i.source) + (q.node.e.story ? ' reports malware, no CVE' : ' names ' + q.node.e.label);
  document.querySelector('tr.ping')?.classList.remove('ping');
  document.querySelector('tr[data-key="' + CSS.escape(q.node.e.key) + '"]')?.classList.add('ping');
}
function near(ev) {
  const b = cv.getBoundingClientRect(), x = ev.clientX - b.left, y = ev.clientY - b.top; let best = null, d = 16;
  for (const n of nodes) if (shown(n.e)) { const k = Math.hypot(n.x - x, n.y - y); if (k < d) { d = k; best = n; } }
  return best;
}
cv.onpointermove = ev => {
  const n = near(ev), t = $('tip');
  cv.style.cursor = n ? 'pointer' : '';
  if (n === hover) return;
  hover = n; t.hidden = !n;
  if (n) {
    t.replaceChildren(el('b', '', n.e.label + (n.e.rows.length > 1 ? ' and ' + (n.e.rows.length - 1) + ' more' : '')), n.e.title, el('br'), el('span', '', TYPE[n.e.state] + (n.e.cvss != null ? ', CVSS ' + Number(n.e.cvss).toFixed(1) : '')));
    t.style.left = Math.max(8, Math.min(W - 300, n.x + 14)) + 'px'; t.style.top = Math.max(8, Math.min(H - 120, n.y + 14)) + cv.offsetTop + 'px';
  }
  wake();
};
cv.onpointerleave = () => { hover = null; $('tip').hidden = true; wake(); };
cv.onclick = ev => { const n = near(ev); if (n) open(n.e); };
function setPlay(v) { playing = v; $('play').textContent = v ? 'Pause' : 'Play'; if (!v) $('now').textContent = 'Paused'; wake(); }
$('play').onclick = () => setPlay(!playing);

/* ---------- Panels ---------- */
function why(e) {
  const top = kind => e.items.filter(i => i.kind === kind && i.confidence).sort((a, b) => b.confidence.score - a.confidence.score)[0];
  const grade = i => i.confidence.level.toLowerCase() + ' confidence (' + i.confidence.reason + ')';
  const claim = top('exploited'), mal = top('malware'), many = e.rows.length > 1, out = [];
  if (e.state === 'hot') out.push('CISA lists ' + (many ? 'these CVEs' : 'this CVE') + ' as exploited in real attacks.');
  else if (e.state === 'warm') out.push('Reported as exploited, but not in the CISA list at the last check.' + (claim ? ' The claim is rated ' + grade(claim) + '.' : ''));
  else if (e.story) out.push('A malware story that names no CVE.');
  else out.push('Nothing in this feed says ' + (many ? 'they are' : 'it is') + ' being exploited.');
  if (!e.story && e.names.length) out.push(e.names.join(', ') + (e.names.length > 1 ? ' are' : ' is') + ' named with it' + (mal ? ', at ' + grade(mal) : '') + '.');
  return out.join(' ');
}
function open(e) {
  picked = e.key;
  const box = $('detail'), kids = [button('close', shut, 'Close'), el('span', 'tag ' + e.state, TYPE[e.state]), el('h1', '', e.title), el('p', '', why(e))];
  if (!e.story) {
    const body = el('tbody');
    for (const r of e.rows) {
      const id = encodeURIComponent(r.id), links = el('td', 'n', link('https://nvd.nist.gov/vuln/detail/' + id, 'NVD'));
      if (r.kev) links.append(link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + id, 'KEV'));
      body.append(el('tr', '', el('td', '', r.id), el('td', '', r.cvss == null ? 'not given' : Number(r.cvss).toFixed(1)), el('td', '', r.epss == null ? 'not given' : pct(r.epss)), links));
    }
    kids.push(el('h2', '', e.rows.length > 1 ? e.rows.length + ' CVEs' : 'Scores'), el('table', 'facts', el('thead', '', el('tr', '', el('th', '', 'CVE'), el('th', '', 'CVSS'), el('th', '', 'EPSS'), el('th', 'n', 'Records'))), body));
  }
  kids.push(el('h2', '', e.items.length === 1 ? '1 report' : e.items.length + ' reports'), el('ol', 'log', ...e.items.map(i => {
    const c = i.confidence;
    return el('li', '', link(i.link, i.title || 'Open the report'), el('small', '', stamp(i.time) + ', ' + i.source),
      el('small', '', (KIND[i.kind] || 'Report') + (c && c.level !== 'Confirmed' ? ', ' + c.level.toLowerCase() + ' confidence, ' + c.score + '/100' : '')));
  })), el('p', 'sub', 'Ratings are automatic and can be wrong. Check the vendor advisory before acting.'));
  box.replaceChildren(...kids); box.hidden = false; box.scrollTop = 0; box.focus({preventScroll: true});
  mark(); wake();
}
function shut() { const key = picked; picked = null; $('detail').hidden = true; mark(); wake(); document.querySelector('tr[data-key="' + CSS.escape(key) + '"] button')?.focus({preventScroll: true}); }
function mark() { for (const r of $('rows').children) r.classList.toggle('sel', r.dataset.key === picked); }
function bars(id, list, fn) {
  const max = Math.max(...list.map(x => x.v), 1e-9);
  $(id).replaceChildren(...list.map(x => {
    const i = el('i'), kids = [el('em', '', x.name), x.note ? el('small', '', x.note) : null, el('b', '', x.show)];
    i.style.width = 100 * x.v / max + '%';
    return el('li', x.bad ? 'bad' : '', i, fn ? button('', () => fn(x), ...kids) : el('span', '', ...kids));
  }));
}
function render() {
  if (!feed) return;
  $('views').replaceChildren(...VIEWS.map(([id, name, note]) => {
    const b = button(id, () => { view = id; render(); }, el('i'), el('span', '', name, note ? el('small', '', note) : null), el('b', '', entries.filter(e => fits(e, id) && found(e)).length));
    b.setAttribute('aria-pressed', id === view); return b;
  }));
  const list = entries.filter(shown);
  $('count').textContent = list.length + (list.length === entries.length ? '' : ' of ' + entries.length) + ', back to ' + stamp(Math.min(...feed.items.map(i => ms(i.time)).filter(Boolean)));
  $('none').hidden = !!list.length;
  $('rows').replaceChildren(...list.map(e => {
    const tr = el('tr', '', el('td', '', stamp(e.time)), el('td', '', el('span', 'tag ' + e.state, TYPE[e.state])),
      el('td', '', button('', ev => { ev.stopPropagation(); open(e); }, e.label), e.rows.length > 1 ? el('span', 'x', '×' + e.rows.length) : null),
      el('td', '', e.title), el('td', '', e.main.source), el('td', 'n', e.cvss == null ? '' : Number(e.cvss).toFixed(1)));
    tr.dataset.key = e.key; tr.onclick = () => open(e); return tr;
  }));
  mark(); shots = []; wake();
}
function side() {
  const t = feed.totals || {}, n = v => (v || 0).toLocaleString();
  $('stats').replaceChildren(...[['CVEs in 7 days', t.new_cves], ['Reported exploited', t.exploited], ['Added to CISA KEV', t.kev_added], ['Linked to malware', t.malware_linked]]
    .map(([k, v]) => el('div', '', el('dt', '', k), el('dd', '', n(v)))));
  const seen = entries.flatMap(e => e.rows.filter(r => r.cve && r.epss != null).map(r => ({name: r.id, v: r.epss, show: pct(r.epss), e}))).sort((a, b) => b.v - a.v).slice(0, 8);
  bars('epss', seen, x => open(x.e)); $('epss').classList.add('threat');
  const plain = l => (l || []).map(x => ({name: x.name, v: x.count, show: n(x.count)}));
  sourceList(); bars('malware', plain(feed.top_malware)); $('malBox').hidden = !(feed.top_malware || []).length;
  const days = feed.per_day || [], max = Math.max(1, ...days.map(d => d.count));
  $('days').replaceChildren(...days.map(d => { const i = el('i'); i.style.height = Math.max(2, Math.round(52 * d.count / max)) + 'px'; return el('div', '', el('b', '', d.count), i, new Date(d.day + 'T12:00').toLocaleDateString(undefined, {weekday: 'short'})); }));
}
/* Failed means the source could not be read. Quiet means it was read, but nothing in it was a finding. */
function sourceList() {
  const counts = feed.source_findings;
  const list = Object.entries(feed.source_health || {}).map(([name, s]) => {
    const n = counts?.[name];
    return {name, v: n || 0, show: n == null ? '' : n.toLocaleString(), bad: s.failures > 0, note: s.failures > 0 ? 'failed ' + s.failures + '×' : n === 0 ? 'quiet' : ''};
  }).sort((a, b) => b.bad - a.bad || b.v - a.v || a.name.localeCompare(b.name));
  const bad = list.filter(s => s.bad).length, quiet = list.filter(s => s.note === 'quiet').length;
  bars('sources', list);
  $('health').textContent = (bad ? list.length - bad + ' of ' + list.length + ' working' : 'All ' + list.length + ' working') + (quiet ? ', ' + quiet + ' quiet' : '') + (counts ? '. Findings in 7 days' : '');
}
function status() {
  $('clock').textContent = new Date().toLocaleString(undefined, {weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false, timeZoneName: 'short'});
  if (!feed) return;
  const late = Date.now() - ms(feed.generated) > 54e5, bad = failed || late;
  $('live').className = 'live ' + (bad ? 'late' : 'on');
  $('live').textContent = failed ? 'Offline, data from ' + ago(feed.generated) : late ? 'Running late, data from ' + ago(feed.generated) : 'Live, updated ' + ago(feed.generated);
}
function show(data) {
  const before = feed ? ms(feed.items[0]?.time) : 0;
  feed = data; entries = build(data.items || []);
  side(); render(); layout(); status();
  window.dispatchEvent(new Event("monitorupdate"));
  if (before) turn = Math.max(0, queue.findIndex(q => q.t > before)); /* New reports play first. */
}
async function load() {
  try {
    // The short and fully qualified branch paths can have different CDN cache ages.
    const read = async url => {
      const res = await fetch(url + '?t=' + Math.floor(Date.now() / 3e5), {credentials:'omit',signal:AbortSignal.timeout(15000)});
      if (!res.ok) throw Error(res.status);
      const data = await res.json();
      if (!Number.isFinite(ms(data.generated)) || !Array.isArray(data.items)) throw Error('format');
      return data;
    };
    let data = await read(FEED).catch(()=>null);
    if (!data?.review || Date.now()-ms(data.generated)>420000) {
      const other=await read(FEED.replace('/dashboard-data/','/refs/heads/dashboard-data/')).catch(()=>null);
      if (other && (!data || ms(other.generated)>ms(data.generated))) data=other;
    }
    if (!data) throw Error('No published snapshot');
    failed = false;
    !feed || data.generated > feed.generated ? show(data) : status();
  } catch {
    failed = true; status();
    if (!feed) { $('live').className = 'live late'; $('live').textContent = 'Reports did not load. Check your connection and reload.'; }
  }
}
$('q').oninput = render;
addEventListener('keydown', ev => { if (ev.key === 'Escape' && picked) shut(); });
new ResizeObserver(layout).observe(cv);
document.fonts?.ready.then(wake);
if (calm.matches) setPlay(false);
status(); setInterval(status, 3e4);
if (window.PREVIEW) show(window.PREVIEW); else { load(); setInterval(load, 3e5); }
