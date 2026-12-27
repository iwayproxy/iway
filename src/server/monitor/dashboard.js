(() => { const VALID_RANGES = new Set(['5m', '15m', '1h', '6h', '24h', '7d']); let history = []; let activeRange = '1h'; try {
const savedRange = localStorage.getItem('iway-monitor-range'); if (savedRange && VALID_RANGES.has(savedRange)) activeRange = savedRange; } catch (_) {}
let activeWindowSecs = 3600; let activeBucketSecs = 10; let historyReqSeq = 0; let latestSnap = null; let activeTab = 'outgoing'; let paused = false; let failuresOnly = false;
let selectingInTable = false; let deferredRender = false; let selectedRowKey = null; let lastRenderedHead = null; let lastRenderedBody = null; let lastServersHtml = null;
let lastCertsHtml = null; let lastVisibleRows = []; const sortState = { outgoing: { col: 'id', dir: 'desc' }, incoming: { col: 'id', dir: 'desc' },
closed: { col: 'id', dir: 'desc' }, clients: { col: 'last_seen_secs', dir: 'desc' }, users: { col: 'bytes', dir: 'desc' }, events: { col: 'timestamp_secs', dir: 'desc' }, };
const $ = (id) => document.getElementById(id);
const ICON_COPY = '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M3 11H2.5A1.5 1.5 0 0 1 1 9.5v-7A1.5 1.5 0 0 1 2.5 1h7A1.5 1.5 0 0 1 11 2.5V3"/></svg>';
const ICON_CHECK = '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8.5l3.5 3.5L13 4.5"/></svg>';
const fmtBytes = (b) => { const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; let v = Number(b) || 0, i = 0; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
return i === 0 ? `${v} B` : `${v.toFixed(2)} ${u[i]}`;
}; const fmtUptime = (s) => { const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600); const m = Math.floor((s % 3600) / 60), r = s % 60;
const p = (n) => String(n).padStart(2, '0');
return d > 0 ? `${d}d ${p(h)}h ${p(m)}m ${p(r)}s` : `${p(h)}h ${p(m)}m ${p(r)}s`;
}; const fmtDurationMs = (ms) => {
if (ms < 1000) return `${ms}ms`;
if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
return fmtUptime(Math.floor(ms / 1000)); }; const fmtBanLeft = (exp) => { if (!exp) return ''; const left = Math.max(0, Math.round(exp - Math.floor(Date.now() / 1000)));
if (left <= 0) return 'expiring'; if (left < 60) return `${left}s left`; if (left < 3600) return `${Math.ceil(left / 60)}m left`;
if (left < 86400) return `${Math.floor(left / 3600)}h ${Math.floor((left % 3600) / 60)}m left`;
return `${Math.floor(left / 86400)}d ${Math.floor((left % 86400) / 3600)}h left`; }; const fmtTimestamp = (secs) => { if (!secs) return '—'; const d = new Date(secs * 1000); const now = new Date();
const p = (n) => String(n).padStart(2, '0');
const t = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate()) { return t; }
return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${t}`;
}; const esc = (str) => String(str).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); const copyCell = (val, cls = '') =>
`<div class="copy-wrap"><span class="copy-text ${cls}">${esc(val)}</span><button class="copy-btn" type="button" data-copy="${esc(val)}" title="Copy" aria-label="Copy">${ICON_COPY}</button></div>`;
const copyText = (text) => { if (navigator.clipboard && navigator.clipboard.writeText) { return navigator.clipboard.writeText(text).catch(() => fallbackCopy(text)); }
return fallbackCopy(text); }; const fallbackCopy = (text) => { const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', '');
ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (_) {}
document.body.removeChild(ta); return Promise.resolve(); }; const hasTableSelection = () => { const sel = window.getSelection ? window.getSelection() : null;
if (!sel || sel.isCollapsed || !sel.rangeCount) return false; const table = $('conn-table'); if (!table) return false;
const inTable = (n) => n && (n === table || table.contains(n.nodeType === 1 ? n : n.parentNode)); return inTable(sel.anchorNode) || inTable(sel.focusNode); };
const updateHoldIndicator = () => { const held = !paused && hasTableSelection(); $('hold-pill').classList.toggle('visible', held); }; const statePill = (st) => {
const low = String(st || '').toLowerCase(); let cls = 'pill-info'; if (low === 'active' || low === 'relaying' || low === 'closed' || low === 'authenticated') cls = 'pill-ok';
else if (low.includes('fail') || low.includes('timeout') || low.includes('ban')) cls = 'pill-err';
else if (low.includes('probe') || low.includes('fallback') || low.includes('block') || low.includes('connect') || low.includes('handshak') || low.includes('auth')) cls = 'pill-warn';
return `<span class="pill ${cls}">${esc(st)}</span>`;
}; const updateTabCounts = (s) => { if (!s) return; $('cnt-incoming').textContent = (s.incoming_connections || []).length;
$('cnt-outgoing').textContent = (s.outgoing_connections || []).length; $('cnt-closed').textContent = (s.recent_closed || []).length;
$('cnt-clients').textContent = (s.clients || []).length; if ($('cnt-users')) $('cnt-users').textContent = (s.users || []).length; $('cnt-events').textContent = (s.recent_client_events || []).length; }; const extractIp = (addr) => {
const s = String(addr || '').trim(); let ip = s; if (s.startsWith('[')) { const end = s.indexOf(']'); ip = end > 1 ? s.slice(1, end) : s; } else { const lastColon = s.lastIndexOf(':');
if (lastColon > 0 && s.indexOf(':') === lastColon) ip = s.slice(0, lastColon); } return ip.toLowerCase().startsWith('::ffff:') && ip.includes('.') ? ip.slice(7) : ip; }; const cmpVal = (a, b) => {
if (typeof a === 'number' && typeof b === 'number') return a - b; return String(a ?? '').localeCompare(String(b ?? ''), undefined, { numeric: true, sensitivity: 'base' }); };
const sortRows = (rows, tab, getters) => { const st = sortState[tab]; if (!st || !getters[st.col]) return rows; const getter = getters[st.col];
const mult = st.dir === 'asc' ? 1 : -1; return [...rows].sort((a, b) => cmpVal(getter(a), getter(b)) * mult); }; const renderHead = (cols, tab) => {
const st = sortState[tab] || {}; return '<tr>' + cols.map((c) => {
const cls = [c.num ? 'num' : '', c.col ? 'sortable' : '', st.col === c.col ? 'sorted' : ''].filter(Boolean).join(' ');
const arrow = st.col === c.col ? `<span class="sort-arrow">${st.dir === 'asc' ? '&#9650;' : '&#9660;'}</span>` : '';
return `<th${cls ? ` class="${cls}"` : ''}${c.col ? ` data-sort="${c.col}"` : ''}>${c.label}${arrow}</th>`;
}).join('') + '</tr>'; }; const switchTab = (tab, filterText) => { activeTab = tab;
document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab)); if (filterText !== undefined) { $('conn-filter').value = filterText; }
renderConnections(true); }; const renderConnections = (force = false) => { if (!latestSnap) return; updateTabCounts(latestSnap);
$('ban-ip-btn').style.display = activeTab === 'clients' ? '' : 'none'; $('failures-only-btn').style.display = activeTab === 'clients' ? '' : 'none'; if (!force && (selectingInTable || hasTableSelection())) { deferredRender = true;
updateHoldIndicator(); return; } deferredRender = false; updateHoldIndicator(); const incoming = latestSnap.incoming_connections || [];
const outgoing = latestSnap.outgoing_connections || []; const closed = latestSnap.recent_closed || []; const clients = latestSnap.clients || []; const users = latestSnap.users || [];
const events = latestSnap.recent_client_events || []; const q = ($('conn-filter').value || '').trim().toLowerCase(); const thead = $('conn-thead'); const tbody = $('conn-tbody');
let headHtml = ''; let bodyHtml = ''; if (activeTab === 'incoming') { headHtml = renderHead([
{ col: 'id', label: 'ID' }, { col: 'protocol', label: 'Protocol' }, { col: 'peer_addr', label: 'Client Address' }, { col: 'state', label: 'State' },
{ col: 'active_streams', label: 'Streams', num: true }, { col: 'bytes_tx', label: '↑ TX', num: true }, { col: 'bytes_rx', label: '↓ RX', num: true },
{ col: 'duration_secs', label: 'Duration', num: true }, ], 'incoming');
const filtered = incoming.filter((c) => !q || `${c.id} ${c.protocol} ${c.peer_addr} ${c.state}`.toLowerCase().includes(q));
const rows = sortRows(filtered, 'incoming', { id: (c) => c.id, protocol: (c) => c.protocol, peer_addr: (c) => c.peer_addr,
state: (c) => c.state, active_streams: (c) => c.active_streams, bytes_tx: (c) => c.bytes_tx, bytes_rx: (c) => c.bytes_rx, duration_secs: (c) => c.duration_secs, });
lastVisibleRows = rows; bodyHtml = rows.length ? rows.map((c) => {
const key = `in:${c.id}`;
const ip = extractIp(c.peer_addr);
return `<tr data-row-key="${esc(key)}">` +
`<td class="mono muted">#${c.id}</td>` +
`<td><span class="tag">${esc(c.protocol)}</span></td>` +
`<td class="mono"><div class="copy-wrap">${copyCell(c.peer_addr)}<button class="act-btn" type="button" data-drill-tab="clients" data-drill-ip="${esc(ip)}" title="Inspect client IP">Client</button></div></td>` +
`<td>${statePill(c.state)}</td>` +
`<td class="num">${c.active_streams}</td>` +
`<td class="num c-cyan">${fmtBytes(c.bytes_tx)}</td>` +
`<td class="num c-green">${fmtBytes(c.bytes_rx)}</td>` +
`<td class="num muted">${fmtUptime(c.duration_secs)}</td>` +
`</tr>`;
}).join('') : '<tr><td class="empty" colspan="8">No matching active incoming connections</td></tr>'; } else if (activeTab === 'outgoing') { headHtml = renderHead([
{ col: 'id', label: 'ID' }, { col: 'protocol', label: 'Type' }, { col: 'client_addr', label: 'Client' }, { col: 'target', label: 'Target' },
{ col: 'resolved_addr', label: 'Resolved Upstream' }, { col: 'state', label: 'State' }, { col: 'bytes', label: '↑ TX / ↓ RX', num: true },
{ col: 'duration_secs', label: 'Duration', num: true }, ], 'outgoing');
const filtered = outgoing.filter((c) => !q || `${c.id} ${c.incoming_id || ''} ${c.protocol} ${c.client_addr} ${c.target} ${c.resolved_addr || ''} ${c.state}`.toLowerCase().includes(q));
const rows = sortRows(filtered, 'outgoing', { id: (c) => c.id, protocol: (c) => c.protocol, client_addr: (c) => c.client_addr,
target: (c) => c.target, resolved_addr: (c) => c.resolved_addr || '', state: (c) => c.state, bytes: (c) => c.bytes_tx + c.bytes_rx, duration_secs: (c) => c.duration_secs, });
lastVisibleRows = rows; bodyHtml = rows.length ? rows.map((c) => {
const key = `out:${c.id}`;
return `<tr data-row-key="${esc(key)}">` +
`<td class="mono muted">#${c.id}${c.incoming_id ? ` <span title="Incoming #${c.incoming_id}">(&larr;#${c.incoming_id})</span>` : ''}</td>` +
`<td><span class="tag">${esc(c.protocol)}</span></td>` +
`<td class="mono">${copyCell(c.client_addr)}</td>` +
`<td class="mono">${copyCell(c.target)}</td>` +
`<td class="mono muted">${c.resolved_addr ? copyCell(c.resolved_addr) : '—'}</td>` +
`<td>${statePill(c.state)}</td>` +
`<td class="num"><span class="c-cyan">${fmtBytes(c.bytes_tx)}</span> / <span class="c-green">${fmtBytes(c.bytes_rx)}</span></td>` +
`<td class="num muted">${fmtUptime(c.duration_secs)}</td>` +
`</tr>`;
}).join('') : '<tr><td class="empty" colspan="8">No matching active outgoing connections</td></tr>'; } else if (activeTab === 'closed') { headHtml = renderHead([
{ col: 'id', label: 'ID' }, { col: 'protocol', label: 'Type' }, { col: 'client_addr', label: 'Client' }, { col: 'target', label: 'Target' },
{ col: 'resolved_addr', label: 'Resolved Upstream' }, { col: 'outcome', label: 'Outcome' }, { col: 'bytes', label: '↑ TX / ↓ RX', num: true },
{ col: 'duration_ms', label: 'Duration', num: true }, ], 'closed');
const filtered = closed.filter((c) => !q || `${c.id} ${c.protocol} ${c.client_addr} ${c.target} ${c.resolved_addr || ''} ${c.outcome}`.toLowerCase().includes(q));
const rows = sortRows(filtered, 'closed', { id: (c) => c.id, protocol: (c) => c.protocol, client_addr: (c) => c.client_addr,
target: (c) => c.target, resolved_addr: (c) => c.resolved_addr || '', outcome: (c) => c.outcome, bytes: (c) => c.bytes_tx + c.bytes_rx, duration_ms: (c) => c.duration_ms, });
lastVisibleRows = rows; bodyHtml = rows.length ? rows.map((c) => {
const key = `cl:${c.id}`;
return `<tr data-row-key="${esc(key)}">` +
`<td class="mono muted">#${c.id}</td>` +
`<td><span class="tag">${esc(c.protocol)}</span></td>` +
`<td class="mono">${copyCell(c.client_addr)}</td>` +
`<td class="mono">${copyCell(c.target)}</td>` +
`<td class="mono muted">${c.resolved_addr ? copyCell(c.resolved_addr) : '—'}</td>` +
`<td>${statePill(c.outcome)}</td>` +
`<td class="num"><span class="c-cyan">${fmtBytes(c.bytes_tx)}</span> / <span class="c-green">${fmtBytes(c.bytes_rx)}</span></td>` +
`<td class="num muted">${fmtDurationMs(c.duration_ms)}</td>` +
`</tr>`;
}).join('') : '<tr><td class="empty" colspan="8">No matching recent closed connections</td></tr>'; } else if (activeTab === 'clients') { headHtml = renderHead([
{ col: 'ip', label: 'Client IP' }, { col: 'protocols', label: 'Protocols' }, { col: 'total_connections', label: 'Conns', num: true },
{ col: 'bytes', label: '↑ TX / ↓ RX', num: true }, { col: 'auth_successes', label: 'Auth OK', num: true }, { col: 'auth_failures', label: 'Auth Fail', num: true },
{ col: 'handshake_failures', label: 'HS Fail', num: true }, { col: 'fallbacks', label: 'Fallbacks', num: true }, { col: 'last_event', label: 'Status / Last Event' },
{ col: 'last_seen_secs', label: 'Last Seen', num: true }, { col: null, label: 'Actions' }, ], 'clients'); const filtered = clients.filter((c) => {
if (failuresOnly && !(c.is_banned || c.auth_failures > 0 || c.handshake_failures > 0 || c.fallbacks > 0)) return false; if (!q) return true;
if (q === 'banned') return Boolean(c.is_banned);
return `${c.ip} ${(c.protocols || []).join(' ')} ${c.last_event} ${c.is_banned ? 'banned' : ''}`.toLowerCase().includes(q);
}); const rows = sortRows(filtered, 'clients', { ip: (c) => c.ip, protocols: (c) => (c.protocols || []).join(','),
total_connections: (c) => c.total_connections, bytes: (c) => (c.bytes_tx || 0) + (c.bytes_rx || 0), auth_successes: (c) => c.auth_successes, auth_failures: (c) => c.auth_failures,
handshake_failures: (c) => c.handshake_failures, fallbacks: (c) => c.fallbacks, last_event: (c) => c.last_event, last_seen_secs: (c) => c.last_seen_secs, });
lastVisibleRows = rows; bodyHtml = rows.length ? rows.map((c) => {
const key = `cli:${c.ip}`;
const protos = (c.protocols || []).map((p) => `<span class="tag">${esc(p)}</span>`).join('');
const banLeft = c.is_banned && c.ban_expires_secs ? fmtBanLeft(c.ban_expires_secs) : '';
const banTitle = c.ban_expires_secs ? ` title="Expires at ${esc(fmtTimestamp(c.ban_expires_secs))}"` : '';
const statusCell = (c.is_banned ? `<span class="pill pill-err" style="margin-right:5px"${banTitle}>Banned${banLeft ? ` · ${esc(banLeft)}` : ''}</span>` : '') + statePill(c.last_event); const banBtn = c.is_banned
? `<button class="act-btn ok" type="button" data-unban-ip="${esc(c.ip)}" title="Unban this IP">Unban</button>`
: `<button class="act-btn danger" type="button" data-ban-ip="${esc(c.ip)}" title="Ban this IP for 15 minutes">Ban</button>`;
return `<tr data-row-key="${esc(key)}">` +
`<td class="mono">${copyCell(c.ip)}</td>` +
`<td><div class="tag-list">${protos || '<span class="muted">—</span>'}</div></td>` +
`<td class="num">${c.total_connections}</td>` +
`<td class="num"><span class="c-cyan">${fmtBytes(c.bytes_tx || 0)}</span> / <span class="c-green">${fmtBytes(c.bytes_rx || 0)}</span></td>` +
`<td class="num ${c.auth_successes > 0 ? 'c-green' : 'muted'}">${c.auth_successes}</td>` +
`<td class="num ${c.auth_failures > 0 ? 'c-rose' : 'muted'}">${c.auth_failures}</td>` +
`<td class="num ${c.handshake_failures > 0 ? 'c-rose' : 'muted'}">${c.handshake_failures}</td>` +
`<td class="num ${c.fallbacks > 0 ? 'c-amber' : 'muted'}">${c.fallbacks}</td>` +
`<td>${statusCell}</td>` +
`<td class="num muted" title="First seen: ${esc(fmtTimestamp(c.first_seen_secs))}">${esc(fmtTimestamp(c.last_seen_secs))}</td>` +
`<td><div class="row-actions">` +
`<button class="act-btn" type="button" data-drill-tab="outgoing" data-drill-ip="${esc(c.ip)}" title="View outgoing connections for this IP">Conns</button>` +
`<button class="act-btn" type="button" data-drill-tab="events" data-drill-ip="${esc(c.ip)}" title="View security events for this IP">Events</button>` +
`${banBtn}` +
`</div></td>` +
`</tr>`;
}).join('') : '<tr><td class="empty" colspan="11">No matching client records</td></tr>'; } else if (activeTab === 'users') { headHtml = renderHead([
{ col: 'uuid', label: 'User UUID' }, { col: 'protocols', label: 'Protocols' }, { col: 'active_connections', label: 'Active Conns', num: true },
{ col: 'total_connections', label: 'Total Conns', num: true }, { col: 'bytes', label: '↑ TX / ↓ RX', num: true },
{ col: 'max_bytes_per_sec', label: 'Limits' }, { col: 'last_seen_secs', label: 'Last Seen', num: true }, ], 'users');
const filtered = users.filter((u) => !q || `${u.uuid} ${(u.protocols || []).join(' ')}`.toLowerCase().includes(q));
const rows = sortRows(filtered, 'users', { uuid: (u) => u.uuid, protocols: (u) => (u.protocols || []).join(','),
active_connections: (u) => u.active_connections, total_connections: (u) => u.total_connections,
bytes: (u) => (u.bytes_tx || 0) + (u.bytes_rx || 0), max_bytes_per_sec: (u) => u.max_bytes_per_sec || 0, last_seen_secs: (u) => u.last_seen_secs || 0, });
lastVisibleRows = rows; bodyHtml = rows.length ? rows.map((u) => {
const key = `usr:${u.uuid}`;
const protos = (u.protocols || []).map((p) => `<span class="tag">${esc(p)}</span>`).join('');
const limParts = [];
if (u.max_connections) limParts.push(`max ${u.max_connections} conns`);
if (u.max_bytes_per_sec) limParts.push(`${fmtBytes(u.max_bytes_per_sec)}/s`);
const limText = limParts.length ? limParts.join(' · ') : 'Unlimited';
return `<tr data-row-key="${esc(key)}">` +
`<td class="mono">${copyCell(u.uuid)}</td>` +
`<td><div class="tag-list">${protos || '<span class="muted">—</span>'}</div></td>` +
`<td class="num">${u.active_connections}${u.max_connections ? ` <span class="muted">/ ${u.max_connections}</span>` : ''}</td>` +
`<td class="num">${u.total_connections}</td>` +
`<td class="num"><span class="c-cyan">${fmtBytes(u.bytes_tx || 0)}</span> / <span class="c-green">${fmtBytes(u.bytes_rx || 0)}</span></td>` +
`<td class="mono muted">${esc(limText)}</td>` +
`<td class="num muted">${u.last_seen_secs ? esc(fmtTimestamp(u.last_seen_secs)) : '—'}</td>` +
`</tr>`;
}).join('') : '<tr><td class="empty" colspan="7">No configured or active user records</td></tr>'; } else { headHtml = renderHead([
{ col: 'timestamp_secs', label: 'Time' }, { col: 'protocol', label: 'Protocol' }, { col: 'event_type', label: 'Event' }, { col: 'client_addr', label: 'Client Address' },
{ col: 'detail', label: 'Detail' }, { col: null, label: 'Actions' }, ], 'events');
const filtered = events.filter((e) => !q || `${e.protocol} ${e.event_type} ${e.client_ip} ${e.client_addr} ${e.detail}`.toLowerCase().includes(q));
const rows = sortRows(filtered, 'events', { timestamp_secs: (e) => e.timestamp_secs, protocol: (e) => e.protocol,
event_type: (e) => e.event_type, client_addr: (e) => e.client_addr, detail: (e) => e.detail, }); const bannedSet = new Set((latestSnap.banned_ips || []).map((b) => b.ip));
lastVisibleRows = rows; bodyHtml = rows.length ? rows.map((e) => {
const key = `ev:${e.id}`;
const isBanned = bannedSet.has(e.client_ip); const banAction = isBanned
? `<button class="act-btn ok" type="button" data-unban-ip="${esc(e.client_ip)}" title="Unban this IP">Unban</button>`
: `<button class="act-btn danger" type="button" data-ban-ip="${esc(e.client_ip)}" title="Ban this IP for 15 minutes">Ban</button>`;
return `<tr data-row-key="${esc(key)}">` +
`<td class="mono muted">${esc(fmtTimestamp(e.timestamp_secs))}</td>` +
`<td><span class="tag">${esc(e.protocol)}</span></td>` +
`<td>${statePill(e.event_type)}</td>` +
`<td class="mono">${copyCell(e.client_addr)}</td>` +
`<td class="detail-cell" title="${esc(e.detail)}">${copyCell(e.detail)}</td>` +
`<td><div class="row-actions">` +
`<button class="act-btn" type="button" data-drill-tab="clients" data-drill-ip="${esc(e.client_ip)}" title="Inspect client profile">Client</button>` +
`${banAction}` +
`</div></td>` +
`</tr>`;
}).join('') : '<tr><td class="empty" colspan="6">No matching security or failure events</td></tr>'; }
const totalForTab = activeTab === 'incoming' ? incoming.length
  : activeTab === 'outgoing' ? outgoing.length
  : activeTab === 'closed' ? closed.length
  : activeTab === 'clients' ? clients.length
  : activeTab === 'users' ? users.length
  : events.length;
const rowsMeta = $('rows-meta');
if (rowsMeta) {
  rowsMeta.textContent = lastVisibleRows.length === totalForTab
    ? `${totalForTab} ${totalForTab === 1 ? 'row' : 'rows'}`
    : `${lastVisibleRows.length} / ${totalForTab} shown`;
}
if (lastRenderedHead !== headHtml) { thead.innerHTML = headHtml;
lastRenderedHead = headHtml; } if (lastRenderedBody !== bodyHtml) { tbody.innerHTML = bodyHtml; lastRenderedBody = bodyHtml; applySelectedRow(); } };
const applySelectedRow = () => { const rows = $('conn-tbody').querySelectorAll('tr[data-row-key]');
rows.forEach((tr) => tr.classList.toggle('selected', Boolean(selectedRowKey && tr.dataset.rowKey === selectedRowKey))); }; const downloadFile = (filename, content, mime) => {
const blob = new Blob([content], { type: mime }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = filename;
document.body.appendChild(a); a.click(); document.body.removeChild(a); setTimeout(() => URL.revokeObjectURL(url), 1000); }; const exportVisible = (fmt) => {
const rows = lastVisibleRows || []; const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19); if (fmt === 'json') {
downloadFile(`iway-${activeTab}-${stamp}.json`, JSON.stringify(rows, null, 2), 'application/json');
return; } if (!rows.length) return; const keys = Object.keys(rows[0]); const csvCell = (v) => {
let s = Array.isArray(v) ? v.join(';') : (v === null || v === undefined ? '' : String(v));
if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}; const lines = [keys.join(','), ...rows.map((r) => keys.map((k) => csvCell(r[k])).join(','))];
downloadFile(`iway-${activeTab}-${stamp}.csv`, lines.join('\n'), 'text/csv;charset=utf-8');
}; $('export-csv-btn').addEventListener('click', () => exportVisible('csv')); $('export-json-btn').addEventListener('click', () => exportVisible('json'));
$('conn-thead').addEventListener('click', (ev) => { const th = ev.target.closest('th[data-sort]'); if (!th) return; const col = th.dataset.sort;
const st = sortState[activeTab] || { col, dir: 'desc' }; if (st.col === col) { st.dir = st.dir === 'asc' ? 'desc' : 'asc'; } else { st.col = col; st.dir = 'desc'; }
sortState[activeTab] = st; renderConnections(true); }); let toastTimer = null; const showToast = (msg, kind = 'ok') => { const el = $('toast'); if (!el) return;
el.textContent = msg;
el.className = `toast visible ${kind}`;
clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove('visible'), 2600); }; $('sec-pill').addEventListener('click', () => { failuresOnly = false;
$('failures-only-btn').classList.remove('active'); switchTab('clients', 'banned'); }); const postSecurityAction = (endpoint, body, btn) => { if (btn) btn.disabled = true;
fetch(endpoint, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), })
.then(async (res) => { const data = await res.json().catch(() => null); if (!res.ok) {
showToast((data && data.message) || `Request failed (HTTP ${res.status})`, 'err');
return null; } if (data && data.message) showToast(data.message, 'ok'); const statusRes = await fetch('/api/status', { cache: 'no-store', credentials: 'same-origin' });
return statusRes.ok ? statusRes.json() : null; })
.then((payload) => { if (payload && payload.snapshot) { applySnapshot(payload.snapshot); renderConnections(true); } })
.catch((err) => showToast(`Network error: ${err && err.message ? err.message : 'failed'}`, 'err'))
.finally(() => { if (btn) btn.disabled = false; }); }; const tableWrap = $('conn-table-wrap'); tableWrap.addEventListener('pointerdown', () => { selectingInTable = true; });
const finishPointerSelection = () => { if (!selectingInTable) return; selectingInTable = false; setTimeout(() => { updateHoldIndicator();
if (!paused && deferredRender && !hasTableSelection()) renderConnections(true); }, 120); }; window.addEventListener('pointerup', finishPointerSelection);
window.addEventListener('pointercancel', finishPointerSelection); document.addEventListener('selectionchange', () => { updateHoldIndicator();
if (!paused && deferredRender && !selectingInTable && !hasTableSelection()) { renderConnections(true); } }); document.addEventListener('keydown', (ev) => {
if (ev.key === 'Escape' && selectedRowKey) { selectedRowKey = null; $('conn-tbody').querySelectorAll('tr.selected').forEach((tr) => tr.classList.remove('selected')); } });
$('conn-tbody').addEventListener('click', (ev) => { const drillBtn = ev.target.closest('button[data-drill-tab]'); if (drillBtn) { ev.stopPropagation();
switchTab(drillBtn.dataset.drillTab, drillBtn.dataset.drillIp || ''); return; } const banBtn = ev.target.closest('button[data-ban-ip]'); if (banBtn) { ev.stopPropagation();
postSecurityAction('/api/security/ban', { ip: banBtn.dataset.banIp, duration_secs: 900 }, banBtn); return; } const unbanBtn = ev.target.closest('button[data-unban-ip]');
if (unbanBtn) { ev.stopPropagation(); postSecurityAction('/api/security/unban', { ip: unbanBtn.dataset.unbanIp }, unbanBtn); return; }
const copyBtn = ev.target.closest('.copy-btn'); if (copyBtn) { ev.stopPropagation(); const val = copyBtn.dataset.copy || ''; copyText(val).then(() => {
copyBtn.classList.add('copied'); copyBtn.innerHTML = ICON_CHECK; copyBtn.title = 'Copied!'; clearTimeout(copyBtn._t); copyBtn._t = setTimeout(() => {
copyBtn.classList.remove('copied'); copyBtn.innerHTML = ICON_COPY; copyBtn.title = 'Copy'; }, 1200); }); return; } if (hasTableSelection()) return;
const tr = ev.target.closest('tr[data-row-key]'); if (!tr) return; const key = tr.dataset.rowKey; selectedRowKey = selectedRowKey === key ? null : key;
$('conn-tbody').querySelectorAll('tr.selected').forEach((el) => el.classList.remove('selected')); if (selectedRowKey) tr.classList.add('selected'); });
document.querySelectorAll('.tab-btn').forEach((btn) => { btn.addEventListener('click', () => switchTab(btn.dataset.tab)); });
$('conn-filter').addEventListener('input', () => renderConnections(true)); $('ban-ip-btn').addEventListener('click', () => { const rawIp = window.prompt('Enter IPv4 or IPv6 address to ban:');
if (!rawIp || !rawIp.trim()) return; const rawMins = window.prompt('Ban duration in minutes (default 15, max 10080 / 7d):', '15'); if (rawMins === null) return;
const mins = Math.max(1, Math.min(10080, Math.round(Number(rawMins) || 15)));
postSecurityAction('/api/security/ban', { ip: rawIp.trim(), duration_secs: mins * 60, reason: 'Manual ban from dashboard' }, $('ban-ip-btn')); }); $('failures-only-btn').addEventListener('click', () => { failuresOnly = !failuresOnly;
$('failures-only-btn').classList.toggle('active', failuresOnly); renderConnections(true); }); $('pause-btn').addEventListener('click', () => { paused = !paused;
$('pause-btn').textContent = paused ? 'Resume' : 'Pause'; $('pause-btn').classList.toggle('paused', paused); updateHoldIndicator(); if (!paused) renderConnections(true); });
const cssVar = (name, fallback) =>
getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback; const chartState = {}; let hoverChartKey = null; let hoverRatio = null;
const fmtAgo = (deltaSecs) => { const s = Math.max(0, Math.round(deltaSecs || 0)); if (s === 0) return 'Now';
if (s < 60) return `-${s}s`;
if (s < 3600) { const m = Math.floor(s / 60), r = s % 60;
return r ? `-${m}m ${String(r).padStart(2, '0')}s` : `-${m}m`;
} if (s < 86400) { const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
return m ? `-${h}h ${String(m).padStart(2, '0')}m` : `-${h}h`;
} const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
return h ? `-${d}d ${h}h` : `-${d}d`;
}; const fmtClock = (tsSecs, windowSecs) => { if (!tsSecs) return ''; const d = new Date(tsSecs * 1000); const p = (n) => String(n).padStart(2, '0'); if (windowSecs >= 86400) {
return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
} if (windowSecs >= 21600) {
return `${p(d.getHours())}:${p(d.getMinutes())}`;
}
return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}; const fmtBucketLabel = (secs) => { if (secs <= 1) return '1s live';
if (secs < 60) return `${secs}s bucket`;
if (secs < 3600) return `${Math.round(secs / 60)}m bucket`;
return `${Math.round(secs / 3600)}h bucket`;
}; const syncRangeControls = () => { document.querySelectorAll('.range-btn').forEach((btn) => { btn.classList.toggle('active', btn.dataset.range === activeRange); });
$('bw-range-lbl').textContent = activeRange; $('conn-range-lbl').textContent = activeRange; $('chart-res').textContent = fmtBucketLabel(activeBucketSecs); }; syncRangeControls();
const loadHistory = (range) => { const seq = ++historyReqSeq; activeRange = range; syncRangeControls();
fetch(`/api/history?range=${encodeURIComponent(range)}`, { cache: 'no-store', credentials: 'same-origin' })
.then((res) => (res.ok ? res.json() : null))
.then((payload) => { if (!payload || seq !== historyReqSeq) return; activeRange = payload.range || range; activeWindowSecs = payload.window_secs || 3600;
activeBucketSecs = payload.bucket_secs || 1; history = Array.isArray(payload.points) ? payload.points : []; syncRangeControls(); redrawCharts(); })
.catch(() => {}); }; document.querySelectorAll('.range-btn').forEach((btn) => { btn.addEventListener('click', () => { const next = btn.dataset.range;
if (!VALID_RANGES.has(next)) return; try { localStorage.setItem('iway-monitor-range', next); } catch (_) {} loadHistory(next); }); }); const renderChart = (cfg) => {
const { key, svgId, seriesA, seriesB, colorA, colorB, peakId, curAId, curBId, fmtVal, integerScale } = cfg; const svg = $(svgId); const len = seriesA.length;
let rawMax = 0; for (let i = 0; i < len; i++) { if (seriesA[i] > rawMax) rawMax = seriesA[i]; if (seriesB[i] > rawMax) rawMax = seriesB[i]; } let maxVal = Math.max(1, rawMax); if (integerScale && maxVal > 1 && maxVal % 2 === 1) maxVal += 1;
$(peakId).textContent = `Peak: ${fmtVal(rawMax)}`;
$(`${key}-y-max`).textContent = fmtVal(maxVal);
$(`${key}-y-mid`).textContent = fmtVal(integerScale ? Math.round(maxVal / 2) : maxVal / 2);
if (len > 0) { $(curAId).textContent = fmtVal(seriesA[len - 1]); $(curBId).textContent = fmtVal(seriesB[len - 1]); const latest = history[len - 1] || {};
const first = history[0] || latest; const mid = history[Math.floor((len - 1) / 2)] || latest; const latestUp = latest.uptime_secs || 0; const axisLbl = (pt) => {
const clock = fmtClock(pt.timestamp_secs, activeWindowSecs); const ago = fmtAgo(latestUp - (pt.uptime_secs || 0));
return clock && activeWindowSecs >= 3600 ? `${clock} (${ago})` : ago;
};
$(`${key}-x-start`).textContent = len > 1 ? axisLbl(first) : 'Now';
$(`${key}-x-mid`).textContent = len > 2 ? axisLbl(mid) : '';
} else {
$(`${key}-x-start`).textContent = '—';
$(`${key}-x-mid`).textContent = '—';
} const xOf = (i) => (len <= 1 ? 600 : (i / (len - 1)) * 600); const yOf = (v) => 130 - (v / maxVal) * 120;
const toPath = (arr) => arr.map((v, i) => `${i === 0 ? 'M' : 'L'}${xOf(i).toFixed(1)},${yOf(v).toFixed(1)}`).join(' ');
const toArea = (arr) => arr.length >= 2
? `${toPath(arr)} L${xOf(arr.length - 1).toFixed(1)},130 L${xOf(0).toFixed(1)},130 Z`
: ''; const pA = len >= 2 ? toPath(seriesA) : ''; const pB = len >= 2 ? toPath(seriesB) : ''; const aA = toArea(seriesA); const aB = toArea(seriesB);
const gridColor = cssVar('--chart-grid', '#182542');
const areaOpacity = Number(cssVar('--chart-area-opacity', '1'));
const areaMarkup = areaOpacity > 0
? `<defs>` +
`<linearGradient id="grad-${key}-a" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${colorA}" stop-opacity="${(0.24 * areaOpacity).toFixed(2)}"/><stop offset="100%" stop-color="${colorA}" stop-opacity="0"/></linearGradient>` +
`<linearGradient id="grad-${key}-b" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${colorB}" stop-opacity="${(0.2 * areaOpacity).toFixed(2)}"/><stop offset="100%" stop-color="${colorB}" stop-opacity="0"/></linearGradient>` +
`</defs>` +
(aB ? `<path d="${aB}" fill="url(#grad-${key}-b)"/>` : '') +
(aA ? `<path d="${aA}" fill="url(#grad-${key}-a)"/>` : '')
: '';
svg.innerHTML =
`<line x1="0" y1="10" x2="600" y2="10" stroke="${gridColor}" stroke-dasharray="3 4" opacity="0.7"/>` +
`<line x1="0" y1="70" x2="600" y2="70" stroke="${gridColor}" stroke-dasharray="4 4"/>` +
`<line x1="0" y1="130" x2="600" y2="130" stroke="${gridColor}" opacity="0.7"/>` +
areaMarkup +
(pB ? `<path d="${pB}" fill="none" stroke="${colorB}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>` : '') +
(pA ? `<path d="${pA}" fill="none" stroke="${colorA}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>` : '');
chartState[key] = { ...cfg, maxVal, len, xOf, yOf }; }; const updateChartIndicators = () => { ['bw', 'conn'].forEach((key) => { const st = chartState[key]; if (!st) return;
const cross = $(`${key}-crosshair`);
const dotA = $(`${key}-dot-a`);
const dotB = $(`${key}-dot-b`);
const tip = $(`${key}-tip`);
if (!st.len) { cross.classList.remove('visible'); dotA.classList.remove('visible', 'active'); dotB.classList.remove('visible', 'active'); tip.classList.remove('visible'); return;
} const hovering = hoverRatio !== null; const idx = hovering
? Math.min(st.len - 1, Math.max(0, Math.round(hoverRatio * (st.len - 1))))
: st.len - 1; const xPct = (st.xOf(idx) / 600) * 100; const yAPct = (st.yOf(st.seriesA[idx]) / 140) * 100; const yBPct = (st.yOf(st.seriesB[idx]) / 140) * 100;
dotA.style.left = `${xPct}%`;
dotA.style.top = `${yAPct}%`;
dotA.style.background = st.colorA; dotA.classList.add('visible'); dotA.classList.toggle('active', hovering);
dotB.style.left = `${xPct}%`;
dotB.style.top = `${yBPct}%`;
dotB.style.background = st.colorB; dotB.classList.add('visible'); dotB.classList.toggle('active', hovering);
cross.style.left = `${xPct}%`;
cross.classList.toggle('visible', hovering); if (hovering && hoverChartKey === key) { const pt = history[idx] || {};
const latestUptime = history[history.length - 1]?.uptime_secs || pt.uptime_secs || 0; const ago = fmtAgo(latestUptime - (pt.uptime_secs || 0));
const clock = fmtClock(pt.timestamp_secs, activeWindowSecs);
const timeText = clock ? `${clock} · ${ago}` : `${ago} · up ${fmtUptime(pt.uptime_secs || 0)}`;
let rowsHtml =
`<div class="chart-tip-row"><span class="chart-tip-lbl"><i class="dot" style="background:${st.colorA}"></i>${esc(st.labelA)}</span><span class="chart-tip-val">${esc(st.fmtVal(st.seriesA[idx]))}</span></div>` +
`<div class="chart-tip-row"><span class="chart-tip-lbl"><i class="dot" style="background:${st.colorB}"></i>${esc(st.labelB)}</span><span class="chart-tip-val">${esc(st.fmtVal(st.seriesB[idx]))}</span></div>`;
if (key === 'conn' && pt.active_udp_sessions !== undefined) {
rowsHtml += `<div class="chart-tip-row"><span class="chart-tip-lbl"><i class="dot" style="background:var(--green)"></i>UDP</span><span class="chart-tip-val">${pt.active_udp_sessions}</span></div>`;
}
tip.innerHTML = `<div class="chart-tip-time">${esc(timeText)}</div>${rowsHtml}`;
tip.classList.add('visible'); if (xPct > 62) { tip.style.left = 'auto';
tip.style.right = `${Math.max(2, 100 - xPct + 2)}%`;
} else { tip.style.right = 'auto';
tip.style.left = `${Math.min(70, xPct + 2)}%`;
} } else { tip.classList.remove('visible'); } }); }; document.querySelectorAll('.chart-plot').forEach((plot) => { const key = plot.dataset.chart; const onMove = (ev) => {
const rect = plot.getBoundingClientRect(); if (!rect.width) return; hoverChartKey = key; hoverRatio = Math.min(1, Math.max(0, (ev.clientX - rect.left) / rect.width));
updateChartIndicators(); }; plot.addEventListener('pointermove', onMove); plot.addEventListener('pointerdown', onMove); plot.addEventListener('pointerleave', () => {
hoverChartKey = null; hoverRatio = null; updateChartIndicators(); }); }); const applySnapshot = (s) => { latestSnap = s;
$('version').textContent = `v${s.version}`;
$('commit').textContent = s.git_commit; $('commit').title = s.git_commit_full || s.git_commit; $('uptime').textContent = fmtUptime(s.uptime_secs);
$('workers').textContent = s.worker_threads;
const servers = s.servers || [];
const runningCount = servers.filter((srv) => srv.status === 'Running').length;
if ($('servers-count')) $('servers-count').textContent = `${runningCount}/${servers.length} running`;
const serversHtml = servers.length ? servers.map((srv) => {
const dot = srv.status === 'Running' ? 'dot-ok' : (srv.status === 'Stopped' ? 'dot-err' : 'dot-warn');
return `<div class="srv-pill"><div class="srv-main"><span class="dot ${dot}"></span><strong>${esc(srv.name)}</strong></div><span class="srv-addr mono muted">${esc(srv.listen_addr)}</span><span class="tag">${esc(srv.status)}</span></div>`;
}).join('') : '<div class="sys-empty muted">No active listeners</div>';
if (serversHtml !== lastServersHtml) { $('servers').innerHTML = serversHtml; lastServersHtml = serversHtml; }
const syncProtoCard = (cardId, badgeId, key, totalConns) => {
  const card = $(cardId);
  const badge = $(badgeId);
  if (!card || !badge) return;
  const match = servers.find((srv) => String(srv.name || '').toLowerCase().includes(key));
  badge.classList.remove('running', 'stopped', 'disabled');
  if (match) {
    badge.textContent = match.status;
    badge.classList.add(match.status === 'Running' ? 'running' : 'stopped');
    card.classList.remove('is-inactive');
  } else {
    badge.textContent = 'Disabled';
    badge.classList.add('disabled');
    card.classList.toggle('is-inactive', !totalConns);
  }
};
syncProtoCard('proto-tuic', 'tuic-state-badge', 'tuic', s.tuic.total_connections);
syncProtoCard('proto-trojan', 'trojan-state-badge', 'trojan', s.trojan.total_connections);
if (s.process) {
$('proc-rss').textContent = s.process.rss_bytes != null ? fmtBytes(s.process.rss_bytes) : 'N/A'; $('proc-fds').textContent = s.process.open_fds != null
? (s.process.fd_limit != null ? `${s.process.open_fds} / ${s.process.fd_limit}` : String(s.process.open_fds))
: 'N/A'; const fdHigh = s.process.open_fds != null && s.process.fd_limit && (s.process.open_fds / s.process.fd_limit) > 0.8;
$('proc-fds-pill').classList.toggle('warn', Boolean(fdHigh)); } if (s.dns) { const hits = (s.dns.hits || 0) + (s.dns.stale_hits || 0);
const lookups = hits + (s.dns.misses || 0); const rate = lookups > 0 ? `${Math.round((hits / lookups) * 100)}% hit` : 'idle';
$('dns-summary').textContent = `${rate} · ${s.dns.entries || 0} entries`;
$('dns-pill').title = `Hits: ${s.dns.hits || 0} · Stale: ${s.dns.stale_hits || 0} · Misses: ${s.dns.misses || 0} · Neg: ${s.dns.negative_hits || 0} (${s.dns.negative_entries || 0} cached)`; } if (s.security) { const secState = s.security.auto_ban_enabled ? 'On' : 'Off';
const aclPart = s.security.acl_blocks ? ` · ${s.security.acl_blocks} ACL` : '';
$('sec-summary').textContent = `${secState} · ${s.security.active_bans} banned · ${s.security.banned_rejections} blocked${aclPart}`;
$('sec-pill').classList.toggle('warn', s.security.active_bans > 0 || s.security.acl_blocks > 0); } const certs = s.certificates || [];
const certsHtml = certs.length ? certs.map((cert) => { let cls = '';
let txt = 'Loaded'; if (cert.days_remaining != null) { if (cert.days_remaining < 0) { cls = ' err'; txt = 'Expired'; }
else if (cert.days_remaining === 0) { cls = ' err'; txt = '<1d left'; }
else if (cert.days_remaining < 3) { cls = ' err'; txt = `${cert.days_remaining}d left`; }
else if (cert.days_remaining < 14) { cls = ' warn'; txt = `${cert.days_remaining}d left`; }
else { txt = `${cert.days_remaining}d left`; }
}
return `<div class="health-pill${cls}" title="${esc(cert.path)}"><span class="hp-k">${esc(cert.protocol)} Cert</span><strong>${esc(txt)}</strong></div>`;
}).join('') : '<div class="sys-empty muted">No TLS certificates loaded</div>';
if (certsHtml !== lastCertsHtml) { $('cert-pills').innerHTML = certsHtml; lastCertsHtml = certsHtml; } $('total-conns').textContent = s.total_active_connections;
$('kpi-tuic-conns').textContent = s.tuic.active_connections; $('kpi-trojan-conns').textContent = s.trojan.active_connections;
$('tx-bps').textContent = `${fmtBytes(s.tx_bps)}/s`;
$('rx-bps').textContent = `${fmtBytes(s.rx_bps)}/s`;
$('total-bytes').textContent = fmtBytes(s.total_bytes_tx + s.total_bytes_rx); $('total-tx').textContent = fmtBytes(s.total_bytes_tx);
$('total-rx').textContent = fmtBytes(s.total_bytes_rx); $('total-relays').textContent = s.total_active_relays; $('total-udp').textContent = s.total_active_udp_sessions;
const tuicPct = s.tuic.max_connections ? Math.min(100, (s.tuic.active_connections / s.tuic.max_connections) * 100) : 0;
$('tuic-slot-label').textContent = `${s.tuic.active_connections} / ${s.tuic.max_connections}`;
$('tuic-slot-bar').style.width = `${tuicPct.toFixed(1)}%`;
$('tuic-total-conns').textContent = s.tuic.total_connections; $('tuic-hs-fail').textContent = s.tuic.handshake_failures;
$('tuic-auth').textContent = `${s.tuic.auth_successes} / ${s.tuic.auth_failures}`;
$('tuic-tcp').textContent = `${s.tuic.active_tcp_relays} / ${s.tuic.total_tcp_relays} / ${s.tuic.tcp_dial_failures}`;
$('tuic-udp-sess').textContent = `${s.tuic.active_udp_sessions} / ${s.tuic.total_udp_sessions}`;
$('tuic-udp-pkt').textContent = `${s.tuic.udp_packets_tx} / ${s.tuic.udp_packets_rx}`;
$('tuic-traffic').textContent = `${fmtBytes(s.tuic.bytes_tx)} / ${fmtBytes(s.tuic.bytes_rx)}`;
const trojanPct = s.trojan.max_connections ? Math.min(100, (s.trojan.active_connections / s.trojan.max_connections) * 100) : 0;
$('trojan-slot-label').textContent = `${s.trojan.active_connections} / ${s.trojan.max_connections}`;
$('trojan-slot-bar').style.width = `${trojanPct.toFixed(1)}%`;
$('trojan-total-conns').textContent = s.trojan.total_connections; $('trojan-hs-fail').textContent = s.trojan.tls_handshake_failures;
$('trojan-auth-ok').textContent = s.trojan.auth_successes;
$('trojan-fallbacks').textContent = `${s.trojan.plaintext_fallbacks} / ${s.trojan.tls_fallbacks}`;
$('trojan-tcp').textContent = `${s.trojan.active_tcp_relays} / ${s.trojan.total_tcp_relays} / ${s.trojan.tcp_dial_failures}`;
$('trojan-udp-sess').textContent = `${s.trojan.active_udp_sessions} / ${s.trojan.total_udp_sessions}`;
$('trojan-udp-pkt').textContent = `${s.trojan.udp_packets_tx || 0} / ${s.trojan.udp_packets_rx || 0}`;
$('trojan-traffic').textContent = `${fmtBytes(s.trojan.bytes_tx)} / ${fmtBytes(s.trojan.bytes_rx)}`;
updateTabCounts(s); updateMicroViz(s); if (!paused) renderConnections(); };
const renderSegBar = (elId, a, b, total) => {
const el = $(elId); if (!el) return;
const sum = Math.max(0, Number(a) || 0) + Math.max(0, Number(b) || 0);
const cap = Math.max(sum, Number(total) || 0);
if (cap <= 0 || sum <= 0) { el.innerHTML = '<span class="seg-part seg-empty" style="flex:1"></span>'; return; }
const aPct = Math.min(100, (a / cap) * 100);
const bPct = Math.min(100 - aPct, (b / cap) * 100);
const ePct = Math.max(0, 100 - aPct - bPct);
el.innerHTML =
(aPct > 0 ? `<span class="seg-part seg-a" style="flex:${aPct.toFixed(2)}"></span>` : '') +
(bPct > 0 ? `<span class="seg-part seg-b" style="flex:${bPct.toFixed(2)}"></span>` : '') +
(ePct > 0.5 ? `<span class="seg-part seg-empty" style="flex:${ePct.toFixed(2)}"></span>` : '');
};
const renderDotMatrix = (elId, used, max) => {
const el = $(elId); if (!el) return;
const cells = 32;
const ratio = max > 0 ? Math.min(1, Math.max(0, used / max)) : 0;
const lit = ratio > 0 ? Math.max(1, Math.round(ratio * cells)) : 0;
if (el.childElementCount !== cells) {
el.innerHTML = Array.from({ length: cells }, () => '<span class="dm-cell"></span>').join('');
}
for (let i = 0; i < cells; i++) {
const c = el.children[i];
c.classList.toggle('on', i < lit);
c.classList.toggle('mid', i === lit && ratio > 0 && ratio < 1 && (ratio * cells - Math.floor(ratio * cells)) > 0.25);
}
};
const renderNetDots = (elId, txBps, rxBps) => {
const el = $(elId); if (!el) return;
const cols = 22;
if (el.childElementCount !== cols * 2) {
el.innerHTML = Array.from({ length: cols * 2 }, () => '<span class="nd"></span>').join('');
}
let peak = Math.max(txBps || 0, rxBps || 0, 1024 * 1024);
for (let i = 0; i < history.length; i++) {
const p = history[i];
if (p.tx_bps > peak) peak = p.tx_bps;
if (p.rx_bps > peak) peak = p.rx_bps;
}
const logLevel = (v) => (v > 0 ? Math.min(cols, Math.max(1, Math.round((Math.log10(v + 1) / Math.log10(peak + 1)) * cols))) : 0);
const txLit = logLevel(txBps);
const rxLit = logLevel(rxBps);
for (let i = 0; i < cols; i++) {
el.children[i].className = i < txLit ? 'nd on-a' : 'nd';
el.children[cols + i].className = i < rxLit ? 'nd on-b' : 'nd';
}
};
const renderBlockMeter = (elId, currentVal) => {
const el = $(elId); if (!el) return;
const cols = 8;
if (el.childElementCount !== cols) {
el.innerHTML = Array.from({ length: cols }, () => '<span class="bm-cell"><span class="bm-fill" style="height:0%"></span></span>').join('');
}
const recent = [];
const start = Math.max(0, history.length - cols);
for (let i = start; i < history.length; i++) {
const pt = history[i];
recent.push((pt.active_relays || 0) + (pt.active_udp_sessions || 0));
}
while (recent.length < cols) recent.unshift(0);
if (currentVal > 0 && recent[cols - 1] === 0) recent[cols - 1] = currentVal;
const maxV = Math.max(1, ...recent);
for (let i = 0; i < cols; i++) {
const pct = recent[i] > 0 ? Math.max(16, Math.round((recent[i] / maxV) * 100)) : 0;
el.children[i].firstElementChild.style.height = `${pct}%`;
}
};
const updateMicroViz = (s) => {
if (!s) return;
renderSegBar('kpi-conn-seg', s.tuic.active_connections, s.trojan.active_connections, s.total_active_connections);
renderNetDots('kpi-net-dots', s.tx_bps, s.rx_bps);
renderSegBar('kpi-bytes-seg', s.total_bytes_tx, s.total_bytes_rx, s.total_bytes_tx + s.total_bytes_rx);
renderBlockMeter('kpi-relay-bars', (s.total_active_relays || 0) + (s.total_active_udp_sessions || 0));
renderDotMatrix('tuic-slot-matrix', s.tuic.active_connections, s.tuic.max_connections);
renderDotMatrix('trojan-slot-matrix', s.trojan.active_connections, s.trojan.max_connections);
};
renderSegBar('kpi-conn-seg', 0, 0, 0); renderNetDots('kpi-net-dots', 0, 0); renderSegBar('kpi-bytes-seg', 0, 0, 0);
renderBlockMeter('kpi-relay-bars', 0); renderDotMatrix('tuic-slot-matrix', 0, 1); renderDotMatrix('trojan-slot-matrix', 0, 1);
const redrawCharts = () => { const txColor = cssVar('--chart-tx', '#38bdf8');
const rxColor = cssVar('--chart-rx', '#34d399'); const relayColor = cssVar('--chart-relay', '#fbbf24'); renderChart({ key: 'bw', svgId: 'chart-bw',
seriesA: history.map(p => p.tx_bps), seriesB: history.map(p => p.rx_bps), labelA: 'TX', labelB: 'RX', colorA: txColor, colorB: rxColor, peakId: 'chart-bw-peak',
curAId: 'chart-bw-cur-a', curBId: 'chart-bw-cur-b',
fmtVal: (v) => `${fmtBytes(v)}/s`,
integerScale: false, }); renderChart({ key: 'conn', svgId: 'chart-conn', seriesA: history.map(p => p.active_connections), seriesB: history.map(p => p.active_relays),
labelA: 'Conns', labelB: 'Relays', colorA: txColor, colorB: relayColor, peakId: 'chart-conn-peak', curAId: 'chart-conn-cur-a', curBId: 'chart-conn-cur-b', fmtVal: (v) => String(v),
integerScale: true, }); updateChartIndicators(); if (latestSnap) updateMicroViz(latestSnap); }; const pushLiveHistoryPoint = (snap) => { const pt = { timestamp_secs: Math.floor(Date.now() / 1000),
uptime_secs: snap.uptime_secs, active_connections: snap.total_active_connections, active_relays: snap.total_active_relays, active_udp_sessions: snap.total_active_udp_sessions,
tx_bps: snap.tx_bps, rx_bps: snap.rx_bps, samples: 1, _n: 1, _txSum: snap.tx_bps, _rxSum: snap.rx_bps, }; const bucket = Math.max(1, activeBucketSecs);
if (bucket > 1 && history.length > 0) { const last = history[history.length - 1]; if (Math.floor(last.uptime_secs / bucket) === Math.floor(pt.uptime_secs / bucket)) {
const baseN = last._n ?? Math.max(1, Number(last.samples) || 1); const n = baseN + 1; const txSum = (last._txSum ?? (last.tx_bps * baseN)) + pt.tx_bps; const rxSum = (last._rxSum ?? (last.rx_bps * baseN)) + pt.rx_bps;
last.timestamp_secs = pt.timestamp_secs; last.uptime_secs = pt.uptime_secs; last.active_connections = Math.max(last.active_connections, pt.active_connections);
last.active_relays = Math.max(last.active_relays, pt.active_relays); last.active_udp_sessions = Math.max(last.active_udp_sessions, pt.active_udp_sessions);
last.tx_bps = Math.round(txSum / n); last.rx_bps = Math.round(rxSum / n); last.samples = n; last._n = n; last._txSum = txSum; last._rxSum = rxSum; } else { history.push(pt); } } else {
history.push(pt); } const cutoff = pt.uptime_secs - activeWindowSecs; while (history.length > 1 && history[0].uptime_secs < cutoff) { history.shift(); }
if (history.length > 1000 && activeWindowSecs > 900) { loadHistory(activeRange); }
if (history.length > 1200) { history.splice(0, history.length - 1200); } };
const themeSelect = $('theme-select'); const densityBtn = $('density-btn'); const updateBtn = $('update-btn');
let updateInfo = null; let updatePollTimer = null; let loadedVersion = ($('version')?.textContent || '').replace(/^v/, '');
const syncUpdateBtn = (st) => {
  if (!updateBtn || !st) return;
  updateInfo = st;
  const phase = st.phase || 'idle';
  updateBtn.classList.remove('update-ready', 'paused');
  if (phase === 'checking') { updateBtn.disabled = true; updateBtn.textContent = 'Checking…'; }
  else if (phase === 'downloading') { updateBtn.disabled = true; updateBtn.textContent = 'Downloading…'; updateBtn.classList.add('paused'); }
  else if (phase === 'verifying') { updateBtn.disabled = true; updateBtn.textContent = 'Verifying…'; updateBtn.classList.add('paused'); }
  else if (phase === 'applying') { updateBtn.disabled = true; updateBtn.textContent = 'Installing…'; updateBtn.classList.add('paused'); }
  else if (phase === 'restarting') { updateBtn.disabled = true; updateBtn.textContent = 'Restarting…'; updateBtn.classList.add('paused'); }
  else if (st.update_available && st.latest_version) {
    updateBtn.disabled = false;
    updateBtn.textContent = `Update to v${st.latest_version}`;
    updateBtn.classList.add('update-ready');
    updateBtn.title = st.can_self_update
      ? `Install v${st.latest_version} (${st.asset_name || st.build_target})`
      : `${st.message || 'Self-update unavailable in this mode'}`;
  } else {
    updateBtn.disabled = false;
    updateBtn.textContent = 'Check Update';
    updateBtn.title = st.message || 'Check GitHub Releases for updates';
  }
};
const stopUpdatePoll = () => { if (updatePollTimer) { clearInterval(updatePollTimer); updatePollTimer = null; } };
const startUpdatePoll = () => {
  stopUpdatePoll();
  updatePollTimer = setInterval(async () => {
    try {
      const res = await fetch('/api/update/status', { cache: 'no-store', credentials: 'same-origin' });
      if (!res.ok) return;
      const st = await res.json();
      syncUpdateBtn(st);
      if (st.phase === 'failed') {
        stopUpdatePoll();
        showToast(st.message || 'Update failed', 'err');
      } else if (st.phase === 'idle') {
        stopUpdatePoll();
      }
    } catch (_) {}
  }, 1000);
};
fetch('/api/update/status', { cache: 'no-store', credentials: 'same-origin' })
  .then((r) => (r.ok ? r.json() : null))
  .then((st) => { if (st) { syncUpdateBtn(st); if (['downloading','verifying','applying','restarting'].includes(st.phase)) startUpdatePoll(); } })
  .catch(() => {});
if (updateBtn) {
  updateBtn.addEventListener('click', async () => {
    if (updateInfo && updateInfo.update_available && updateInfo.latest_version) {
      if (!updateInfo.can_self_update) {
        showToast('Self-update unavailable (check executable permissions or supervisor mode)', 'err');
        return;
      }
      const ok = window.confirm(
        `Update iWay from v${updateInfo.current_version} to v${updateInfo.latest_version}?\n\n` +
        `Active Trojan TCP connections (and established Linux cBPF TUIC QUIC sessions) will drain cleanly without dropping; non-cBPF TUIC clients will reconnect automatically.`
      );
      if (!ok) return;
      updateBtn.disabled = true;
      updateBtn.textContent = 'Starting…';
      try {
        const res = await fetch('/api/update/apply', { method: 'POST', credentials: 'same-origin' });
        const data = await res.json().catch(() => null);
        if (data && data.status) syncUpdateBtn(data.status);
        if (!res.ok) {
          showToast((data && data.message) || `Update failed (HTTP ${res.status})`, 'err');
          return;
        }
        showToast((data && data.message) || 'Update started…', 'ok');
        startUpdatePoll();
      } catch (err) {
        updateBtn.disabled = false;
        showToast(`Update request failed: ${err && err.message ? err.message : 'network error'}`, 'err');
      }
      return;
    }
    updateBtn.disabled = true;
    updateBtn.textContent = 'Checking…';
    try {
      const res = await fetch('/api/update/check', { method: 'POST', credentials: 'same-origin' });
      const data = await res.json().catch(() => null);
      if (data && data.status) syncUpdateBtn(data.status);
      if (!res.ok) {
        showToast((data && data.message) || `Check failed (HTTP ${res.status})`, 'err');
        if (!data || !data.status) { updateBtn.disabled = false; updateBtn.textContent = 'Check Update'; }
        return;
      }
      showToast((data && data.message) || 'Check complete', 'ok');
    } catch (err) {
      updateBtn.disabled = false;
      updateBtn.textContent = 'Check Update';
      showToast(`Check failed: ${err && err.message ? err.message : 'network error'}`, 'err');
    }
  });
}
const syncThemeControls = () => {
const currentTheme = document.documentElement.getAttribute('data-theme') || 'midnight'; themeSelect.value = currentTheme;
const isCompact = document.documentElement.getAttribute('data-density') === 'compact'; densityBtn.textContent = isCompact ? 'Comfortable' : 'Compact'; }; syncThemeControls();
themeSelect.addEventListener('change', () => { const next = themeSelect.value; document.documentElement.setAttribute('data-theme', next);
try { localStorage.setItem('iway-monitor-theme', next); } catch (_) {} redrawCharts(); }); densityBtn.addEventListener('click', () => {
const isCompact = document.documentElement.getAttribute('data-density') === 'compact'; const next = isCompact ? 'comfortable' : 'compact';
document.documentElement.setAttribute('data-density', next); try { localStorage.setItem('iway-monitor-density', next); } catch (_) {} syncThemeControls(); });
const es = new EventSource('/api/events'); es.addEventListener('init', (ev) => { const payload = JSON.parse(ev.data); if (!history.length && Array.isArray(payload.history)) {
history = payload.history; } applySnapshot(payload.snapshot); redrawCharts(); loadHistory(activeRange);
if (payload.snapshot && payload.snapshot.version && loadedVersion && payload.snapshot.version !== loadedVersion) {
  loadedVersion = payload.snapshot.version;
  stopUpdatePoll();
  if ($('version')) $('version').textContent = `v${payload.snapshot.version}`;
  if ($('commit') && payload.snapshot.git_commit) {
    $('commit').textContent = payload.snapshot.git_commit;
    if (payload.snapshot.git_commit_full) $('commit').title = payload.snapshot.git_commit_full;
  }
  showToast(`Updated to v${payload.snapshot.version}`, 'ok');
  fetch('/api/update/status', { cache: 'no-store', credentials: 'same-origin' }).then((r) => (r.ok ? r.json() : null)).then((st) => { if (st) syncUpdateBtn(st); }).catch(() => {});
}
}); es.addEventListener('tick', (ev) => {
const snap = JSON.parse(ev.data); pushLiveHistoryPoint(snap); applySnapshot(snap); redrawCharts(); }); es.onopen = () => { $('sse-state').classList.remove('reconnecting');
$('sse-dot').className = 'dot dot-ok'; $('sse-text').textContent = 'Live'; }; es.onerror = () => { $('sse-state').classList.add('reconnecting');
$('sse-dot').className = 'dot dot-warn'; $('sse-text').textContent = 'Reconnecting…'; }; })();
