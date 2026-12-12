/* honeypot dashboard
 *
 * Reads the capture log through the sensor's own control API (src/control.cpp).
 * The feed is a live SSE stream of the JSONL lines the sensor writes; the
 * history and the counters come from /api/events and /api/stats. No part of
 * this page invents traffic.
 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const DEFAULT_API = 'http://127.0.0.1:8081';
  const SERVICE_COLORS = { ssh: '#9ad8ff', http: '#8fe3c8', mysql: '#ffcf8a', redis: '#ff9aa5' };

  const state = {
    api: '',
    token: localStorage.getItem('hp.token') || '',
    online: false,
    paused: false,
    events: [],       // newest first, capped
    seen: new Set(),
    stream: null,
    filters: { service: '', category: '', text: '' },
    openRow: null,
  };

  function resolveApi() {
    const q = new URLSearchParams(location.search);
    if (q.get('api')) return q.get('api').replace(/\/$/, '');
    const saved = localStorage.getItem('hp.api');
    if (saved) return saved;
    if (location.protocol.startsWith('http') && !location.hostname.endsWith('github.io')) return location.origin;
    return DEFAULT_API;
  }

  function withToken(url) {
    if (!state.token) return url;
    return url + (url.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
  }

  async function api(path) {
    const res = await fetch(withToken(state.api + path), {
      cache: 'no-store',
      headers: state.token ? { 'X-Control-Token': state.token } : {},
    });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
    if (res.status === 401) { const err = new Error('token required'); err.code = 401; throw err; }
    if (!res.ok) throw new Error((data && data.error) || text || res.statusText);
    return data;
  }

  function setConnection(online) {
    state.online = online;
    $('connPill').className = 'pill ' + (online ? 'live' : 'down');
    $('connLabel').textContent = online ? 'connected' : 'offline';
    $('connHost').textContent = state.api.replace(/^https?:\/\//, '');
    $('offline').hidden = online;
    $('offlineHost').textContent = state.api;
  }

  /* ------------------------------------------------------------------ stats */

  function renderBars(el, pairs, opts) {
    const box = $(el);
    box.innerHTML = '';
    const max = pairs.reduce((m, p) => Math.max(m, p.count), 0) || 1;
    if (!pairs.length) {
      box.innerHTML = '<div class="hint">nothing captured yet</div>';
      return;
    }
    pairs.forEach((p) => {
      const row = document.createElement('div');
      row.className = 'bar-row';
      const key = document.createElement('div');
      key.className = 'k';
      key.textContent = p.key;
      key.title = p.key;
      const track = document.createElement('div');
      track.className = 'track';
      const fill = document.createElement('i');
      fill.style.width = Math.max(2, (p.count / max) * 100) + '%';
      if (opts && opts.color) fill.style.background = opts.color(p.key);
      track.appendChild(fill);
      const value = document.createElement('div');
      value.className = 'v';
      value.textContent = p.count;
      row.append(key, track, value);
      box.appendChild(row);
    });
  }

  function renderStats(stats) {
    $('st-total').textContent = stats.total;
    $('st-ips').textContent = stats.unique_ips;
    $('st-rl').textContent = stats.rate_limited;
    $('st-hour').textContent = stats.last_hour;
    $('st-cred').textContent = stats.with_credentials;
    $('rangeNote').textContent = stats.first_ts
      ? `${stats.first_ts} → ${stats.last_ts}`
      : 'no captures yet';

    const spark = $('spark');
    spark.innerHTML = '';
    const series = stats.timeline || [];
    const max = series.reduce((m, b) => Math.max(m, b.count), 0) || 1;
    series.forEach((b) => {
      const bar = document.createElement('i');
      bar.style.height = Math.max(2, (b.count / max) * 100) + '%';
      bar.title = `${b.hour}:00 · ${b.count} events`;
      spark.appendChild(bar);
    });

    renderBars('byService', stats.by_service, { color: (k) => SERVICE_COLORS[k] || '#2b7fb8' });
    renderBars('byCategory', stats.by_category);
    renderBars('topIps', stats.top_ips);
    renderBars('topPaths', stats.top_paths);

    const svc = $('fService');
    if (svc.options.length <= 1) {
      (stats.by_service || []).forEach((s) => {
        const opt = document.createElement('option');
        opt.value = s.key;
        opt.textContent = `${s.key} (${s.count})`;
        svc.appendChild(opt);
      });
    }
    const cat = $('fCategory');
    if (cat.options.length <= 1) {
      (stats.by_category || []).forEach((s) => {
        const opt = document.createElement('option');
        opt.value = s.key;
        opt.textContent = `${s.key} (${s.count})`;
        cat.appendChild(opt);
      });
    }
  }

  function renderConfig(cfg) {
    const box = $('cfgBox');
    box.innerHTML = '';
    const listeners = (cfg.listeners || []).map((l) => `${l.service}:${l.port}`).join(' · ') || 'none';
    const rows = [
      ['listeners', listeners],
      ['slow mode', cfg.general.slow_mode ? `${cfg.general.slow_min_ms}-${cfg.general.slow_max_ms} ms` : 'off'],
      ['per ip budget', `${cfg.limits.max_conn_per_ip_per_min}/min, ${cfg.limits.max_concurrent_per_ip} at once`],
      ['max handlers', String(cfg.limits.max_handlers)],
      ['geo lookup', cfg.enrichment.enabled ? 'on' : 'off'],
      ['ingest uploader', cfg.uploader.enabled ? cfg.uploader.url || 'on' : 'off'],
      ['kev feed', cfg.feed.enabled ? (cfg.feed.last_date ? `last post ${cfg.feed.last_date}` : 'on') : 'off'],
      ['data dir', cfg.general.data_dir],
    ];
    rows.forEach(([k, v]) => {
      const line = document.createElement('div');
      line.className = 'hint';
      line.style.display = 'flex';
      line.style.justifyContent = 'space-between';
      line.style.gap = '10px';
      line.style.padding = '2px 0';
      const key = document.createElement('span');
      key.textContent = k;
      const val = document.createElement('b');
      val.style.color = 'var(--txt)';
      val.style.fontWeight = '500';
      val.textContent = v;
      line.append(key, val);
      box.appendChild(line);
    });
  }

  /* ------------------------------------------------------------------- feed */

  function passesFilters(ev) {
    if (state.filters.service && ev.service !== state.filters.service) return false;
    if (state.filters.category && ev.category !== state.filters.category) return false;
    const text = state.filters.text;
    if (text) {
      const hay = [ev.ip, ev.path, ev.text, ev.user_agent, ev.command, ev.username, ev.category, ev.country]
        .join(' ').toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  }

  function timeOf(ev) {
    return (ev.ts || '').replace('T', ' ').replace('Z', '');
  }

  function rowFor(ev) {
    const tr = document.createElement('tr');
    tr.className = 'event';
    tr.dataset.id = ev.id;
    const color = SERVICE_COLORS[ev.service] || '#8fa3b6';

    const tdTime = document.createElement('td');
    tdTime.className = 'ts';
    tdTime.textContent = timeOf(ev).slice(11);

    const tdIp = document.createElement('td');
    tdIp.className = 'mono';
    tdIp.textContent = ev.ip;

    const tdSvc = document.createElement('td');
    const wrap = document.createElement('span');
    wrap.className = 'svc';
    const dot = document.createElement('span');
    dot.className = 'dot-s';
    dot.style.background = color;
    const label = document.createElement('span');
    label.textContent = `${ev.service}:${ev.port}`;
    wrap.append(dot, label);
    tdSvc.appendChild(wrap);

    const tdCat = document.createElement('td');
    const tag = document.createElement('span');
    tag.className = 'tag';
    tag.textContent = ev.category || '—';
    tdCat.appendChild(tag);

    const tdReq = document.createElement('td');
    tdReq.className = 'url';
    const request = ev.command || ev.path || (ev.text || '').slice(0, 90);
    tdReq.textContent = request;
    if (ev.username || ev.password) {
      const cred = document.createElement('span');
      cred.className = 'cred';
      cred.textContent = ` · ${ev.username || ''}:${ev.password || ''}`;
      tdReq.appendChild(cred);
    }

    const tdGeo = document.createElement('td');
    tdGeo.className = 'hint';
    tdGeo.textContent = [ev.country, ev.asn].filter(Boolean).join(' ');

    tr.append(tdTime, tdIp, tdSvc, tdCat, tdReq, tdGeo);
    tr.addEventListener('click', () => toggleDetail(tr, ev));
    return tr;
  }

  function toggleDetail(tr, ev) {
    const next = tr.nextElementSibling;
    if (next && next.classList.contains('detail')) {
      next.remove();
      return;
    }
    const detail = document.createElement('tr');
    detail.className = 'detail';
    const cell = document.createElement('td');
    cell.colSpan = 6;
    const kv = document.createElement('div');
    kv.className = 'kv';
    const pairs = [
      ['event', ev.id], ['bytes', ev.bytes], ['user agent', ev.user_agent || '—'],
      ['command', ev.command || '—'], ['rate limited', ev.rate_limited ? 'yes' : 'no'],
    ];
    pairs.forEach(([k, v]) => {
      const span = document.createElement('span');
      span.innerHTML = '';
      const label = document.createElement('span');
      label.textContent = k + ': ';
      const val = document.createElement('b');
      val.textContent = String(v);
      span.append(label, val);
      kv.appendChild(span);
    });
    const pre = document.createElement('pre');
    pre.textContent = ev.text || '(no printable content)';
    cell.append(kv, pre);
    detail.appendChild(cell);
    tr.after(detail);
  }

  function renderFeed() {
    const body = $('feed');
    const visible = state.events.filter(passesFilters);
    body.innerHTML = '';
    if (!visible.length) {
      body.innerHTML = '<tr><td colspan="6"><div class="empty">Nothing matches this filter yet.</div></td></tr>';
      return;
    }
    const frag = document.createDocumentFragment();
    visible.slice(0, 300).forEach((ev) => frag.appendChild(rowFor(ev)));
    body.appendChild(frag);
  }

  function addEvent(ev) {
    if (!ev || !ev.id || state.seen.has(ev.id)) return;
    state.seen.add(ev.id);
    state.events.unshift(ev);
    if (state.events.length > 1200) {
      const dropped = state.events.pop();
      if (dropped) state.seen.delete(dropped.id);
    }
    if (state.paused) return;
    const body = $('feed');
    if (body.querySelector('.empty')) body.innerHTML = '';
    if (passesFilters(ev)) {
      body.insertBefore(rowFor(ev), body.firstChild);
      while (body.children.length > 300) body.removeChild(body.lastChild);
    }
    $('feedNote').textContent = state.paused ? 'paused' : `${state.events.length} captured in view`;
  }

  function connectStream() {
    if (state.stream) state.stream.close();
    if (!state.online) return;
    const source = new EventSource(withToken(state.api + '/api/stream'));
    source.onmessage = (msg) => {
      try { addEvent(JSON.parse(msg.data)); } catch (e) { /* ignore a partial line */ }
    };
    source.onerror = () => {
      source.close();
      setTimeout(connectStream, 3000);
    };
    state.stream = source;
  }

  /* ------------------------------------------------------------------- init */

  async function loadHistory() {
    const data = await api('/api/events?limit=200');
    state.events = [];
    state.seen.clear();
    (data.events || []).forEach((ev) => {
      if (state.seen.has(ev.id)) return;
      state.seen.add(ev.id);
      state.events.push(ev);
    });
    renderFeed();
    $('feedNote').textContent = state.events.length ? `${state.events.length} recent events` : 'waiting';
  }

  async function refresh() {
    const [stats, cfg] = await Promise.all([api('/api/stats'), api('/api/config')]);
    renderStats(stats);
    renderConfig(cfg);
  }

  async function connect() {
    state.api = resolveApi();
    $('apiInput').value = state.api;
    $('tokenInput').value = state.token;
    try {
      await api('/api/health');
      setConnection(true);
      $('authBox').hidden = true;
      await refresh();
      await loadHistory();
      connectStream();
    } catch (err) {
      if (err.code === 401) {
        $('authBox').hidden = false;
        setConnection(false);
        $('offline').hidden = true;
        return;
      }
      setConnection(false);
    }
  }

  $('pause').addEventListener('click', () => {
    state.paused = !state.paused;
    $('pause').textContent = state.paused ? 'resume' : 'pause';
    $('pause').classList.toggle('primary', state.paused);
    if (!state.paused) renderFeed();
  });
  $('clear').addEventListener('click', () => {
    state.events = [];
    state.seen.clear();
    renderFeed();
    $('feedNote').textContent = 'view cleared';
  });
  $('export').addEventListener('click', async () => {
    try {
      const res = await api('/api/export', { method: 'POST' });
      $('feedNote').textContent = `exported ${res.rows} rows to ${res.file}`;
    } catch (err) {
      $('feedNote').textContent = err.message;
    }
  });
  $('fService').addEventListener('change', (e) => { state.filters.service = e.target.value; renderFeed(); });
  $('fCategory').addEventListener('change', (e) => { state.filters.category = e.target.value; renderFeed(); });
  $('fText').addEventListener('input', (e) => { state.filters.text = e.target.value.trim().toLowerCase(); renderFeed(); });
  $('apiSave').addEventListener('click', () => {
    const value = $('apiInput').value.trim().replace(/\/$/, '');
    if (!value) return;
    localStorage.setItem('hp.api', value);
    connect();
  });
  $('tokenSave').addEventListener('click', () => {
    state.token = $('tokenInput').value.trim();
    localStorage.setItem('hp.token', state.token);
    connect();
  });

  connect();
  setInterval(() => {
    if (!state.online) { connect(); return; }
    refresh().catch(() => setConnection(false));
  }, 10000);
})();
