(function () {
  'use strict';

  const CFG_KEY = 'diplus_dashboard_cfg.v1';
  const COLORS = ['#007aff', '#34c759', '#ff9500', '#af52de', '#ff3b30', '#5ac8fa'];

  const METRICS = [
    { name: '电量百分比', unit: '%', color: '#34c759' },
    { name: '电续航里程', unit: 'km', color: '#007aff' },
    { name: '里程值', unit: 'km', color: '#af52de' },
    { name: '车速', unit: 'km/h', color: '#ff9500' },
    { name: '百公里电耗', unit: 'kWh', color: '#ff3b30' },
    { name: '充电功率', unit: 'kW', color: '#5ac8fa' },
    { name: '电池健康度SOH', unit: '', color: '#007aff' },
    { name: '车内温度', unit: '°C', color: '#ff9500' },
    { name: '油量百分比', unit: '%', color: '#af52de' },
    { name: '油续航里程', unit: 'km', color: '#ff9500' },
    // 迪加接口参数名为「左前轮气压」等，原始值 ×100 = kPa，除以 100 显示为 bar
    { name: '左前胎压', api: '左前轮气压', scale: 0.01, unit: 'bar', color: '#5ac8fa' },
    { name: '右前胎压', api: '右前轮气压', scale: 0.01, unit: 'bar', color: '#5ac8fa' },
    { name: '左后胎压', api: '左后轮气压', scale: 0.01, unit: 'bar', color: '#5ac8fa' },
    { name: '右后胎压', api: '右后轮气压', scale: 0.01, unit: 'bar', color: '#5ac8fa' }
  ];

  const STATE_PARAMS = [
    '档位', '电源状态', '整车工作模式', '充电状态',
    '充电枪插枪状态', '电池管理状态', '空调状态',
    '远程锁车状态', '主驾车门', '后备箱门'
  ];

  const VIDEO_TYPES = { 0: '哨兵', 1: '全景', 2: '缩时' };
  const STORAGE_NAMES = { 0: '内部存储', 1: 'TF/SD 卡', 2: 'USB 硬盘' };

  let cfg = loadCfg();
  let tripKind = 'trips';
  let videoType = 0;
  let videoDay = '';
  let videoItems = [];
  let currentVideo = null;
  let activeVideoQuality = 'origin';
  let localVideoObjectUrl = null;
  let videoLoadVersion = 0;
  const coverCache = {};
  let timer = null;
  let busy = false;
  let proxyPort = 0;

  const $ = (id) => document.getElementById(id);

  async function initProxy() {
    try {
      const plugin = window.Capacitor && window.Capacitor.Plugins && window.Capacitor.Plugins.FrpCertTrust;
      if (plugin && typeof plugin.getProxyPort === 'function') {
        const r = await plugin.getProxyPort();
        proxyPort = Number(r && r.port) || 0;
      }
    } catch (e) {
      proxyPort = 0;
    }
  }

  function loadCfg() {
    try {
      const c = JSON.parse(localStorage.getItem(CFG_KEY) || '{}');
      if (!c.ip || c.ip === 'frp-act.com') {
        Object.assign(c, { protocol: 'https', ip: 'www.u3548949.nyat.app', port: 26222 });
        localStorage.setItem(CFG_KEY, JSON.stringify(c));
      }
      return {
        protocol: c.protocol || 'http',
        ip: c.ip || '',
        port: c.port || 8988,
        auth: c.auth || '',
        autoRefresh: c.autoRefresh === undefined ? 15 : Number(c.autoRefresh)
      };
    } catch (e) {
      return { protocol: 'https', ip: 'www.u3548949.nyat.app', port: 26222, auth: '', autoRefresh: 15 };
    }
  }

  function parseAddress(raw, fallbackProto, fallbackPort) {
    let protocol = fallbackProto || 'http';
    let host = String(raw || '').trim();
    let port = fallbackPort || 8988;
    const urlMatch = host.match(/^(https?):\/\/([^/?#]+)/i);
    if (urlMatch) {
      protocol = urlMatch[1].toLowerCase();
      host = urlMatch[2];
    }
    host = host.replace(/\/.*$/, '');
    const colon = host.lastIndexOf(':');
    if (colon > 0 && /^\d+$/.test(host.slice(colon + 1))) {
      port = Number(host.slice(colon + 1)) || port;
      host = host.slice(0, colon);
    } else if (colon > 0 && host.startsWith('[') && host.endsWith(']')) {
      host = host.slice(1, -1);
    }
    return { protocol, host: host.trim(), port };
  }

  function saveCfg() {
    const parsed = parseAddress($('carIp').value, $('accessProtocol').value, Number($('carPort').value));
    cfg.protocol = parsed.protocol;
    cfg.ip = parsed.host;
    cfg.port = parsed.port;
    cfg.auth = $('authCode').value.trim();
    cfg.autoRefresh = Number($('autoRefresh').value) || 0;
    $('accessProtocol').value = cfg.protocol;
    $('carIp').value = cfg.ip;
    $('carPort').value = cfg.port;
    localStorage.setItem(CFG_KEY, JSON.stringify(cfg));
    resetTimer();
    updateConnText();
  }

  function baseUrl() {
    if (!cfg.ip) return '';
    return `${cfg.protocol}://${cfg.ip}:${cfg.port}`;
  }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function fmt(n, digits) {
    if (n === null || n === undefined || isNaN(n)) return '—';
    const d = digits === undefined ? 1 : digits;
    return Number(n).toLocaleString('zh-CN', { maximumFractionDigits: d });
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, 2800);
  }

  // 仅保存读数和历史 JSON，不保存视频文件；按服务器地址隔离。
  const SNAPSHOT_KEY = 'diplus_local_cache.v1';
  function cacheScope() { return baseUrl(); }
  function readCacheStore() {
    try {
      const store = JSON.parse(localStorage.getItem(SNAPSHOT_KEY) || '{}');
      return store && typeof store === 'object' && !Array.isArray(store) ? store : {};
    } catch (_) { return {}; }
  }
  function saveLocalSnapshot(key, data) {
    try {
      const store = readCacheStore();
      const id = cacheScope() + '|' + key;
      store[id] = { at: Date.now(), data };
      let entries = Object.entries(store).sort((a, b) => b[1].at - a[1].at).slice(0, 40);
      let text = JSON.stringify(Object.fromEntries(entries));
      while (text.length > 1200000 && entries.length > 1) {
        entries.pop(); text = JSON.stringify(Object.fromEntries(entries));
      }
      localStorage.setItem(SNAPSHOT_KEY, text);
    } catch (_) { /* 存储不可用不影响在线读取 */ }
  }
  function getLocalSnapshot(key) { return readCacheStore()[cacheScope() + '|' + key]; }
  function historyCacheKey(path, params) {
    const p = { ...(params || {}) };
    // 无结束日期的 before 随当前时间变化，按“不限结束”归为同一缓存。
    if ((path === '/api/tripStatistics' || path === '/api/chargingSessions') && p.before && !$('tripEnd').value) delete p.before;
    return path + JSON.stringify(p);
  }
  function showCacheNote(cached, at) {
    const note = $('localCacheNote');
    note.hidden = false;
    note.textContent = cached
      ? '上次数据 · ' + new Date(at).toLocaleString('zh-CN') + ' · 非实时，连接成功后更新'
      : '实时读取成功 · ' + new Date().toLocaleString('zh-CN');
  }
  function restoreStatusSnapshot() {
    const snapshot = getLocalSnapshot('status');
    if (!snapshot || !Array.isArray(snapshot.data?.mvals) || !Array.isArray(snapshot.data?.svals)) return;
    renderStatusData(snapshot.data.mvals, snapshot.data.svals, snapshot.data.chargeSessions || []);
    // 历史状态不能冒充正在充电或实时剩余时间。
    $('overviewChargingPower').hidden = true;
    $('overviewChargeEta').hidden = true;
    showCacheNote(true, snapshot.at);
  }

  function buildUrl(path, params) {
    const base = baseUrl();
    if (!base) return '';
    const q = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
    });
    if (cfg.auth) q.set('auth', cfg.auth);
    const qs = q.toString();
    return base + path + (qs ? '?' + qs : '');
  }

  // 保留本地代理修正视频 Range；上游 TLS 使用系统 CA 和域名验证，不再绕过证书校验。
  function requestUrl(path, params) {
    const direct = buildUrl(path, params);
    if (!direct || !proxyPort) return direct;
    const sep = direct.includes('?') ? '&' : '?';
    return `http://127.0.0.1:${proxyPort}${direct.slice(baseUrl().length)}` + sep + '__dst=' + encodeURIComponent(baseUrl());
  }

  async function api(path, params, freshOnly = false) {
    const url = requestUrl(path, params);
    if (!url) throw new Error('请先在「设置」填写访问地址');
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), 15000);
    try {
      const res = await fetch(url, { signal: ctrl.signal, cache: 'no-store', headers: { 'Accept': 'application/json' } });
      if (!res.ok) {
        let detail = '';
        try { detail = (await res.text()).trim(); } catch (e) {}
        throw new Error('HTTP ' + res.status + (detail ? ' · ' + detail.slice(0, 180) : ''));
      }
      const text = await res.text();
      let data;
      try { data = JSON.parse(text); } catch (e) { throw new Error('返回非 JSON'); }
      if (['/api/tripStatistics', '/api/chargingSessions', '/api/videoDirs', '/api/videoFiles'].includes(path)) {
        if (Array.isArray(data)) saveLocalSnapshot(historyCacheKey(path, params), data);
      }
      return data;
    } catch (e) {
      const snapshot = getLocalSnapshot(historyCacheKey(path, params));
      if (!freshOnly && snapshot && path !== '/api/getVal') {
        showCacheNote(true, snapshot.at);
        return snapshot.data;
      }
      throw e;
    } finally {
      clearTimeout(tid);
    }
  }

  async function getVal(name, status) {
    const data = await api('/api/getVal', { name, status: status ? 'true' : 'false' });
    if (!data || data.success === false) return null;
    return data.val;
  }

  function setConn(ok, text) {
    const pill = $('connPill');
    pill.classList.toggle('ok', ok === true);
    pill.classList.toggle('err', ok === false);
    $('connLabel').textContent = text;
  }

  function updateConnText() {
    $('connectionText').textContent = cfg.ip ? `${baseUrl()}` : '未配置访问地址，请前往「设置」';
  }

  // ---------- 车况 ----------
  async function loadStatus() {
    if (busy || !$('playerMask').hidden) return;
    busy = true;
    $('refreshBtn').classList.add('spin');
    try {
      const results = await Promise.allSettled([
        ...METRICS.map((m) => getVal(m.api || m.name, false)),
        ...STATE_PARAMS.map((n) => getVal(n, true)),
        getVal('动力电池总电压', false),
        getVal('动力电池总电流', false),
        api('/api/chargingSessions', { limit: 1 }).catch(() => null)
      ]);
      const sessionResult = results.pop();
      const chargeSessions = sessionResult && sessionResult.status === 'fulfilled' && Array.isArray(sessionResult.value) ? sessionResult.value : [];
      const vals = results.map((r) => r.status === 'fulfilled' ? r.value : null);
      const okCount = vals.filter((v) => v !== null && v !== undefined).length;
      const meta = await api('/api/getExpiry', {}).catch(() => null);

      const mvals = vals.slice(0, METRICS.length);
      const svals = vals.slice(METRICS.length, METRICS.length + STATE_PARAMS.length);
      const powerOffset = METRICS.length + STATE_PARAMS.length;
      const voltageRaw = vals[powerOffset], currentRaw = vals[powerOffset + 1];
      const validNumber = (v) => v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v));
      // 本车实测负电流为充入，正电流为放电；统一为电池侧充电功率，不以放电绝对值冒充充电。
      mvals[5] = validNumber(voltageRaw) && Number(voltageRaw) > 0 && validNumber(currentRaw)
        ? Math.max(0, -Number(voltageRaw) * Number(currentRaw) / 1000) : null;

      if (okCount === 0) {
        setConn(false, '未连接 FRP · 保留上次数据');
        restoreStatusSnapshot();
        return;
      } else {
        setConn(true, `已连接 · ${okCount}/${METRICS.length + STATE_PARAMS.length + 2} 项可读` +
          (meta && meta.versionName ? ' · 迪加 ' + meta.versionName : ''));
      }

      renderStatusData(mvals, svals, chargeSessions);
      saveLocalSnapshot('status', { mvals, svals, chargeSessions });
      showCacheNote(false);
    } catch (e) {
      setConn(false, e.message);
      restoreStatusSnapshot();
      toast(e.message);
    } finally {
      busy = false;
      $('refreshBtn').classList.remove('spin');
    }
  }

  function renderStatusData(mvals, svals, chargeSessions) {
      const validNumber = (v) => v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v));
      renderHero(mvals);
      renderMetrics(mvals);
      renderStates(svals);
      const display = (v, digits = 0) => v === null || v === undefined || v === '' || !Number.isFinite(Number(v)) ? '--' : fmt(Number(v), digits);
      $('overviewSoc').textContent = display(mvals[0]) + ' %';
      const chargePower = Number(mvals[5]);
      const chargeState = String(svals[3] ?? '').trim().toLowerCase();
      const chargingNow = ['charging', '充电中', '正在充电', '充电'].includes(chargeState) || (Number.isFinite(chargePower) && chargePower > 0);
      $('overviewChargingPower').hidden = !chargingNow;
      $('overviewChargingPower').textContent = chargingNow ? `充电中 · ${display(mvals[5], 2)} kW` : '';
      const eta = $('overviewChargeEta');
      eta.hidden = !chargingNow;
      eta.textContent = '';
      if (chargingNow) {
        const session = chargeSessions[0];
        const capacity = Number(session && session.estimatedUsableCapacityKwh);
        const soc = Number(mvals[0]);
        const recent = session && Number(session.lastChargeWallMs) > Date.now() - 10 * 60 * 1000;
        const confidence = session && ['MEDIUM', 'HIGH'].includes(session.capacityConfidence);
        if (recent && confidence && capacity > 0 && validNumber(mvals[0]) && soc >= 0 && soc <= 100 && chargePower > 0.1) {
          const minutes = Math.ceil(capacity * (100 - soc) / 100 / chargePower * 60);
          eta.textContent = soc >= 100 ? '电量已达100%' : `充至100%约需 ${Math.floor(minutes / 60) ? Math.floor(minutes / 60) + '小时' : ''}${minutes % 60}分钟`;
        } else {
          eta.textContent = '剩余时间暂无法估算';
        }
        eta.title = '按本次充电容量估计、电量及瞬时电池侧功率推算；未计入末段降功率、均衡及功率波动，不是车端承诺时间。目标暂按100%。';
      }
      $('overviewRange').textContent = '电续航 ' + display(mvals[1]) + ' km';
      $('overviewFuel').textContent = display(mvals[8]) + ' %';
      $('overviewFuelRange').textContent = '油续航 ' + display(mvals[9]) + ' km';
      $('overviewGear').textContent = svals[0] ?? '--';
      $('overviewPower').textContent = svals[1] ?? '--';
      ['左前', '右前', '左后', '右后'].forEach((name, i) => {
        const raw = mvals[10 + i];
        $('tire' + i).textContent = name + ' ' + display(raw === null || raw === undefined ? null : Number(raw) * 0.01, 2) + ' bar';
      });
  }

  function renderHero(mvals) {
    const soc = mvals[0];
    const range = mvals[1];
    const pct = soc !== null && soc !== undefined ? Math.max(0, Math.min(100, Number(soc) || 0)) : 0;
    $('heroSoc').textContent = soc !== null && soc !== undefined ? fmt(soc, 1) : '--';
    $('socFill').style.width = pct + '%';
    $('heroRange').textContent = `电续航 ${range !== null && range !== undefined ? fmt(range, 0) : '--'} km`;
    const mileage = mvals[2];
    const speed = mvals[3];
    $('heroMeta').textContent = `总里程 ${mileage !== null && mileage !== undefined ? fmt(mileage, 1) : '--'} km · 当前车速 ${speed !== null && speed !== undefined ? fmt(speed, 0) : '--'} km/h`;
  }

  function renderMetrics(mvals) {
    $('metricGrid').innerHTML = METRICS.map((m, i) => {
      // 胎压仅在顶部车辆图四角展示，保留采集及原数组索引。
      if (['左前胎压', '右前胎压', '左后胎压', '右后胎压'].includes(m.name)) return '';
      const raw = mvals[i];
      const v = raw !== null && raw !== undefined && m.scale ? Number(raw) * m.scale : raw;
      const show = v !== null && v !== undefined && !isNaN(v) ? fmt(v, m.scale ? 2 : (Number(v) >= 100 ? 0 : 1)) : '--';
      return `<div class="card metric-card">
        <div class="metric-label"><span class="metric-dot" style="background:${m.color}"></span>${esc(m.name === '充电功率' ? '电池侧充电功率' : m.name)}</div>
        <div class="metric-value">${show}${m.unit ? `<span class="metric-unit">${esc(m.unit)}</span>` : ''}</div>
      </div>`;
    }).join('');
  }

  function renderStates(svals) {
    $('stateList').innerHTML = STATE_PARAMS.map((name, i) => {
      const v = svals[i];
      const text = v !== null && v !== undefined ? String(v) : '不可用';
      return `<div class="row">
        <div class="row-left"><div class="row-title">${esc(name)}</div></div>
        <div class="row-right"><span class="row-value" style="font-size:13.5px;color:${v === null ? 'var(--text-3)' : 'var(--text)'}">${esc(text)}</span></div>
      </div>`;
    }).join('');
  }

  // ---------- 行程 / 充电 ----------
  function fmtTime(ms) {
    if (!ms) return '—';
    const d = new Date(ms);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ` +
      `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  function fmtDur(ms) {
    if (!ms) return '—';
    const min = Math.round(ms / 60000);
    return min >= 60 ? `${Math.floor(min / 60)}小时${min % 60}分` : `${min}分钟`;
  }

  function costText(amount, key) {
    const raw = localStorage.getItem('diplus_price_' + key);
    if (raw === null || raw === '' || !Number.isFinite(Number(raw)) || Number(raw) < 0) return '未设置单价';
    const value = Number(amount) * Number(raw);
    return Number.isFinite(value) ?  value.toLocaleString('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' 元' : '费用暂无数据';
  }
  function summaryBoxes(items) {
    return items.map((b) => `<div class="summary-box"><div class="k">${esc(b.k)}</div><div class="v">${esc(b.v)}<span class="u">${esc(b.u || '')}</span></div>${b.detail ? `<div style="font-size:11px;color:var(--text-2);margin-top:8px;line-height:1.7;overflow-wrap:anywhere">${esc(b.detail)}</div>` : ''}${b.cost ? `<div style="font-size:12px;color:var(--text-2);margin-top:8px">${esc(b.cost)}</div>` : ''}</div>`).join('');
  }

  function recordTime(r, kind) {
    if (kind === 'trips') return r.startWallMs || r.endWallMs || 0;
    if (kind === 'charging') return r.plugInWallMs || r.firstChargeWallMs || r.startWallMs || 0;
    return 0;
  }

  function renderTripList(rows, kind) {
    if (!rows.length) { $('tripList').innerHTML = '<div class="empty">暂无记录</div>'; return; }
    // 接口按时间降序返回（最新在前），这里显式按时间再排一次，确保最新记录始终排在最上方
    const sorted = rows.slice().sort((a, b) => recordTime(b, kind) - recordTime(a, kind));
    const html = sorted.map((r) => {
      if (kind === 'trips') {
        return `<div class="row trip-detail-card">
          <div class="row-left">
            <div class="row-title trip-record-title"><span>${fmtTime(r.startWallMs)} → ${r.endWallMs ? (new Date(Number(r.startWallMs)).toDateString() === new Date(Number(r.endWallMs)).toDateString() ? fmtTime(r.endWallMs).slice(-5) : fmtTime(r.endWallMs)) : '未结束'}</span><strong class="trip-record-distance">${fmt(r.distanceKm, 1)} km</strong></div>
            <div class="row-sub trip-record-sub">平均 ${fmt(r.averageSpeedKph, 0)} km/h · ${fmtDur(r.totalDurationMs)} · SOC ${fmt(r.socStart, 0)}%→${fmt(r.socEnd, 0)}% · 油量 ${fmt(r.fuelPercentStart, 0)}%→${fmt(r.fuelPercentEnd, 0)}%</div>
          </div>
          <div class="row-right trip-record-energy"><div class="trip-record-cost">${esc((() => {
            const ep = localStorage.getItem('diplus_price_electric'), fp = localStorage.getItem('diplus_price_fuel');
            const valid = (v) => v !== null && v !== '' && Number.isFinite(Number(v)) && Number(v) >= 0;
            if (!valid(ep) || !valid(fp)) return '费用：未设置单价';
            const total = (Number(r.electricNetKwh) || 0) * Number(ep) + (Number(r.fuelDelta) || 0) * Number(fp);
            return  total.toLocaleString('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' 元';
          })())}</div><div class="row-sub trip-energy-detail">${fmt(r.electricNetKwh, 1)} kWh</div><div class="row-sub trip-energy-detail">${fmt(r.fuelDelta, 2)} L</div></div>
        </div>`;
      }
      if (kind === 'charging') {
        return `<div class="row">
          <div class="row-left">
            <div class="row-title">${fmtTime(r.plugInWallMs || r.firstChargeWallMs)}</div>
            <div class="row-sub">${fmtDur(r.chargingDurationMs)} · 电池侧峰值 ${r.maxBatteryPower !== null && r.maxBatteryPower !== undefined && r.maxBatteryPower !== '' && Number.isFinite(Number(r.maxBatteryPower)) ? fmt(Number(r.maxBatteryPower), 2) : '—'} kW</div>
          </div>
          <div class="row-right"><div class="row-value">${fmt(r.chargedEnergy, 1)} kWh</div><div class="row-sub">${fmt(r.chargeStartSoc, 0)}%→${fmt(r.chargeEndSoc, 0)}%</div></div>
        </div>`;
      }
      return Object.entries(r || {}).slice(0, 24).map(([k, v]) =>
        `<div class="row"><div class="row-left"><div class="row-title" style="font-size:13px">${esc(k)}</div></div><div class="row-right"><span class="row-value" style="font-size:13px">${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</span></div></div>`
      ).join('');
    }).join('');
    $('tripList').innerHTML = html;
  }

  function renderTripChart(rows, kind) {
    $('tripChartCard').hidden = false;
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() - 29);
    const localDay = (date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
    const minDay = localDay(cutoff);
    const maxDay = localDay(new Date());
    const byDay = {};
    rows.forEach((r) => {
      const ms = kind === 'trips' ? r.startWallMs : (r.plugInWallMs || r.firstChargeWallMs);
      if (!ms) return;
      const d = localDay(new Date(Number(ms)));
      if (d < minDay || d > maxDay) return;
      const v = Number(kind === 'trips' ? r.distanceKm : r.chargedEnergy);
      byDay[d] = (byDay[d] || 0) + (Number.isFinite(v) ? v : 0);
    });
    const series = Array.from({ length: 30 }, (_, i) => {
      const day = new Date(cutoff);
      day.setDate(cutoff.getDate() + i);
      const date = localDay(day);
      const dailyRows = rows.filter((r) => {
        const ms = recordTime(r, kind);
        return ms && localDay(new Date(Number(ms))) === date;
      });
      const ep = localStorage.getItem('diplus_price_electric'), fp = localStorage.getItem('diplus_price_fuel');
      const valid = (v) => v !== null && v !== '' && Number.isFinite(Number(v)) && Number(v) >= 0;
      const cost = valid(ep) && (kind !== 'trips' || valid(fp)) ? dailyRows.reduce((sum, r) => sum + (Number(kind === 'trips' ? r.electricNetKwh : r.chargedEnergy) || 0) * Number(ep) + (kind === 'trips' ? (Number(r.fuelDelta) || 0) * Number(fp) : 0), 0) : null;
      return { date, value: byDay[date] || 0, recorded: Object.prototype.hasOwnProperty.call(byDay, date), cost };
    });
    const unit = kind === 'trips' ? 'km' : 'kWh';
    const total = series.reduce((s, x) => s + x.value, 0);
    $('tripChartTitle').textContent = kind === 'trips' ? '近 30 天里程' : '近 30 天充电量';
    $('tripChartSub').textContent = `${minDay.slice(5)} 至 ${maxDay.slice(5)} · ${Object.keys(byDay).length} 天有记录 · 左右滑动查看每天`;
    const chartRows = rows.filter((r) => {
      const time = recordTime(r, kind);
      if (!time) return false;
      const day = localDay(new Date(Number(time)));
      return day >= minDay && day <= maxDay;
    });
    const price = (key) => {
      const raw = localStorage.getItem('diplus_price_' + key);
      return raw !== null && raw !== '' && Number.isFinite(Number(raw)) && Number(raw) >= 0 ? Number(raw) : null;
    };
    const electricPrice = price('electric'), fuelPrice = price('fuel');
    let totalCost = null;
    if (kind === 'trips' && electricPrice !== null && fuelPrice !== null) {
      totalCost = chartRows.reduce((sum, r) => sum + (Number(r.electricNetKwh) || 0) * electricPrice + (Number(r.fuelDelta) || 0) * fuelPrice, 0);
    } else if (kind !== 'trips' && electricPrice !== null) {
      totalCost = total * electricPrice;
    }
    const money = totalCost === null ? '请先设置单价' : `${totalCost.toLocaleString('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} 元`;
    $('tripChartTotal').innerHTML = `<span>${fmt(total, 1)} ${unit}</span><span class="chart-cost" title="与本图日期范围一致，按当前单价估算">总费用 <b>${esc(money)}</b></span>`;
    const color = kind === 'trips' ? '#007aff' : '#34c759';
    const dayWidth = 68;
    const W = 30 * dayWidth + 52, H = 240, left = 44, bottom = 186;
    const peak = Math.max(1, ...series.map((r) => r.value));
    const topValue = Math.ceil(peak * 1.18 * 10) / 10;
    const x = (i) => left + dayWidth / 2 + i * dayWidth;
    const y = (v) => bottom - v / topValue * 146;
    const grid = Array.from({ length: 5 }, (_, i) => {
      const value = topValue * i / 4, yy = y(value);
      return `<line x1="${left}" y1="${yy}" x2="${W}" y2="${yy}" stroke="currentColor" stroke-opacity="0.1"/><text x="${left - 6}" y="${yy + 4}" text-anchor="end" font-size="10" fill="currentColor">${fmt(value, 1)}</text>`;
    }).join('');
    const line = series.map((r, i) => `${i ? 'L' : 'M'}${x(i)},${y(r.value)}`).join(' ');
    const marks = series.map((r, i) => `<g><title>${r.date}: ${r.recorded ? fmt(r.value, 1) + ' ' + unit : '无记录'}</title><rect x="${x(i) - 13}" y="${y(r.value)}" width="26" height="${Math.max(0, bottom - y(r.value))}" rx="4" fill="${color}" opacity="0.14"/><circle cx="${x(i)}" cy="${y(r.value)}" r="3.5" fill="${color}"/><text x="${x(i)}" y="${y(r.value) - 10}" text-anchor="middle" font-size="11" font-weight="600" fill="currentColor">${r.recorded ? fmt(r.value, 1) + ' ' + unit : '—'}</text><text x="${x(i)}" y="${y(r.value) - 27}" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.7">${r.recorded ? (r.cost === null ? '未设单价' : r.cost.toFixed(2) + ' 元') : ''}</text><text x="${x(i)}" y="210" text-anchor="middle" font-size="11" fill="currentColor">${r.date.slice(5).replace('-', '/')}</text><text x="${x(i)}" y="228" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.55">${r.recorded ? '' : '无记录'}</text></g>`).join('');
    $('tripChartWrap').innerHTML = `<div style="overflow-x:auto;-webkit-overflow-scrolling:touch" tabindex="0" aria-label="近30天每日数据，可左右滚动"><svg class="daily-data-chart" style="display:block;width:${W}px;max-width:none;height:${H}px" viewBox="0 0 ${W} ${H}" role="img" aria-label="每日${kind === 'trips' ? '里程' : '充电量'}，单位${unit}">${grid}<path d="${line}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>${marks}</svg></div><div style="font-size:12px;color:var(--text-3);padding-top:8px">每天合计 · — 表示当前返回记录中无该日数据（不等同实际为零）</div>`;
    const scroll = $('tripChartWrap').firstElementChild;
    scroll.scrollLeft = scroll.scrollWidth;
  }

  function sparkSvg(rows, color) {
    const W = 320, H = 150, L = 8, R = 8, T = 14, B = 24;
    if (!rows.length) return '<div class="empty">该区间暂无数据</div>';
    const vals = rows.map((r) => r.value);
    let min = Math.min(...vals), max = Math.max(...vals);
    if (min === max) { min -= 1; max += 1; }
    const pad = (max - min) * 0.12;
    min -= pad; max += pad;
    const x = (i) => L + (rows.length === 1 ? (W - L - R) / 2 : i * (W - L - R) / (rows.length - 1));
    const y = (v) => T + (1 - (v - min) / (max - min)) * (H - T - B);
    const pts = rows.map((r, i) => [x(i), y(r.value)]);
    const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
    const area = `${line} L${pts[pts.length - 1][0].toFixed(1)},${H - B} L${pts[0][0].toFixed(1)},${H - B} Z`;
    const gid = 'grad' + Math.floor(Math.random() * 100000);
    const dots = pts.map((p, i) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="2.6" fill="${color}"/>` +
      (i === pts.length - 1 ? `<text x="${Math.min(p[0], W - 44).toFixed(1)}" y="${(p[1] - 8).toFixed(1)}" font-size="11" font-weight="600" fill="${color}">${fmt(rows[i].value, 1)}</text>` : '')).join('');
    return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="趋势图">
      <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${color}" stop-opacity="0.26"/><stop offset="100%" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
      <line x1="${L}" y1="${H - B}" x2="${W - R}" y2="${H - B}" stroke="currentColor" stroke-opacity="0.12"/>
      <path d="${area}" fill="url(#${gid})"/>
      <path d="${line}" fill="none" stroke="${color}" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>
      ${dots}
      <text x="${L}" y="${H - 5}" font-size="10" fill="var(--text-3)">${rows[0].date.slice(5)}</text>
      <text x="${W - R}" y="${H - 5}" font-size="10" text-anchor="end" fill="var(--text-3)">${rows[rows.length - 1].date.slice(5)}</text>
    </svg>`;
  }

  // 读取起止日期筛选（空 = 不限）；返回毫秒区间
  function tripFilterRange() {
    const s = $('tripStart').value;
    const e = $('tripEnd').value;
    return {
      startMs: s ? new Date(s + 'T00:00:00').getTime() : 0,
      endMs: e ? new Date(e + 'T23:59:59.999').getTime() : Infinity
    };
  }

  let tripLoadVersion = 0;
  function renderTripData(data, kind, startMs, endMs) {
      let rows = [];
      if (kind === 'trips') {
        rows = (Array.isArray(data) ? data : []).filter((r) => {
          const t = recordTime(r, 'trips');
          return t >= startMs && t <= endMs;
        });
        $('tripSummary').innerHTML = summaryBoxes([
          { k: '行程数', v: rows.length, u: '次' },
          { k: '总里程', v: fmt(rows.reduce((s, r) => s + (Number(r.distanceKm) || 0), 0), 1), u: 'km', cost: (() => {
            const ep = localStorage.getItem('diplus_price_electric');
            const fp = localStorage.getItem('diplus_price_fuel');
            const valid = (v) => v !== null && v !== '' && Number.isFinite(Number(v)) && Number(v) >= 0;
            if (!valid(ep) || !valid(fp)) return '总费用：请先设置电价和油价';
            const amount = rows.reduce((sum, r) => sum + (Number(r.electricNetKwh) || 0) * Number(ep) + (Number(r.fuelDelta) || 0) * Number(fp), 0);
            return '总费用 ' + amount.toLocaleString('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' 元';
          })() },
          { k: '净电耗', v: fmt(rows.reduce((s, r) => s + (Number(r.electricNetKwh) || 0), 0), 1), u: 'kWh', cost: costText(rows.reduce((s, r) => s + (Number(r.electricNetKwh) || 0), 0), 'electric') },
          { k: '油耗', v: fmt(rows.reduce((s, r) => s + (Number(r.fuelDelta) || 0), 0), 2), u: 'L', cost: costText(rows.reduce((s, r) => s + (Number(r.fuelDelta) || 0), 0), 'fuel') }
        ]);
      } else {
        rows = (Array.isArray(data) ? data : []).filter((r) => {
          const t = recordTime(r, 'charging');
          return t >= startMs && t <= endMs;
        });
        $('tripSummary').innerHTML = summaryBoxes([
          { k: '充电次数', v: rows.length, u: '次' },
          { k: '充入电量', v: fmt(rows.reduce((s, r) => s + (r.chargedEnergy || 0), 0), 1), u: 'kWh' },
          { k: '最大功率', v: fmt(Math.max(0, ...rows.map((r) => r.maxChargingPower || 0)), 1), u: 'kW' }
        ]);
      }
      renderTripChart(rows, kind);
      renderTripList(rows, kind);
  }
  function tripCacheNote(cached, at, message = '') {
    const el = $('tripCacheNote');
    el.hidden = false;
    el.textContent = (cached ? '本机缓存 · ' : '更新成功 · ') + new Date(at).toLocaleString('zh-CN') + (message ? ' · ' + message : '');
  }
  async function loadTrips() {
    const version = ++tripLoadVersion;
    const kind = tripKind;
    const scope = baseUrl();
    const { startMs, endMs } = tripFilterRange();
    const before = (isFinite(endMs) ? endMs : Date.now() + 86400000) + 1;
    const path = kind === 'trips' ? '/api/tripStatistics' : '/api/chargingSessions';
    const params = { before, limit: 200 };
    const key = historyCacheKey(path, params);
    const snapshot = getLocalSnapshot(key);
    const cached = snapshot && Array.isArray(snapshot.data);
    if (cached) {
      renderTripData(snapshot.data, kind, startMs, endMs);
      tripCacheNote(true, snapshot.at, '正在尝试更新');
    } else {
      $('tripSummary').innerHTML = '';
      $('tripChartWrap').innerHTML = '';
      $('tripList').innerHTML = '<div class="empty">正在读取记录…</div>';
      $('tripCacheNote').hidden = true;
    }
    try {
      const data = await api(path, params, true);
      if (version !== tripLoadVersion || scope !== baseUrl()) return;
      if (!Array.isArray(data)) throw new Error('记录格式异常');
      renderTripData(data, kind, startMs, endMs);
      tripCacheNote(false, Date.now());
    } catch (e) {
      if (version !== tripLoadVersion || scope !== baseUrl()) return;
      if (cached) {
        tripCacheNote(true, snapshot.at, '未能连接 FRP，保留上次记录');
      } else {
        $('tripList').innerHTML = '<div class="empty">暂无本机缓存，读取失败：' + esc(e.message) + '</div>';
      }
    }
  }

  // ---------- 视频 ----------
  function fmtDay(day) {
    return day && day.length === 8 ? `${day.slice(0, 4)}-${day.slice(4, 6)}-${day.slice(6, 8)}` : day;
  }

  function fmtDurSec(ms) {
    if (!ms || ms <= 0) return '—';
    const s = Math.round(ms / 1000);
    return s >= 60 ? `${Math.floor(s / 60)} 分 ${s % 60} 秒` : `${s} 秒`;
  }

  async function loadVideoDirs() {
    $('videoDays').innerHTML = '<div class="empty">加载目录中...</div>';
    $('videoList').innerHTML = '';
    videoItems = [];
    try {
      const data = await api('/api/videoDirs', { type: videoType, startTime: 0, endTime: 0 });
      const days = Array.isArray(data) ? data.filter((d) => /^\d{8}$/.test(String(d))) : [];
      if (!days.length) {
        $('videoDays').innerHTML = '<div class="empty">暂无视频目录</div>';
        $('videoCount').textContent = '';
        return;
      }
      videoDay = days.includes(videoDay) ? videoDay : days[0];
      $('videoDays').innerHTML = days.map((d) =>
        `<button class="day-chip ${d === videoDay ? 'active' : ''}" data-day="${esc(d)}">${fmtDay(d)}</button>`).join('');
      await loadVideoFiles();
    } catch (e) {
      $('videoDays').innerHTML = '<div class="empty">加载失败：' + esc(e.message) + '</div>';
    }
  }

  async function loadVideoFiles() {
    $('videoList').innerHTML = '<div class="empty">加载视频列表中...</div>';
    $('videoCount').textContent = '';
    try {
      const data = await api('/api/videoFiles', { type: videoType, dir: videoDay });
      videoItems = Array.isArray(data) ? data : [];
      renderVideoList();
    } catch (e) {
      videoItems = [];
      $('videoList').innerHTML = '<div class="empty">加载失败：' + esc(e.message) + '</div>';
    }
  }

  function videoAlarmHtml(item) {
    if (Number(videoType) !== 0) return '';
    const metric = (key, label, color, fallback) => {
      const raw = item[key] ?? (fallback ? item[fallback] : undefined);
      const value = raw !== null && raw !== undefined && raw !== '' && Number.isFinite(Number(raw)) ? Number(raw) : null;
      const paths = {
        motionG: '<path d="M3 6c3-3 5 3 8 0s5 3 10 0M3 12c3-3 5 3 8 0s5 3 10 0M3 18c3-3 5 3 8 0s5 3 10 0"/>',
        motionGyro: '<rect x="8" y="3" width="8" height="18" rx="2"/><path d="M5 6v12M2 9v6M19 6v12M22 9v6"/>',
        person: '<circle cx="12" cy="7" r="4"/><path d="M4 21v-3a8 8 0 0 1 16 0v3Z"/>',
        car: '<path d="m4 10 2-6h12l2 6M3 10h18v9H3ZM5 19v2M19 19v2M6 14h2M16 14h2"/>'
      };
      return `<span class="alarm-icon-value" title="${label}" aria-label="${label} ${value === null ? '无数据' : esc(value)}" style="color:${color}"><svg aria-hidden="true" viewBox="0 0 24 24" width="17" height="17" fill="${key === 'person' ? 'currentColor' : 'none'}" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${paths[key]}</svg><b>${value === null ? '—' : esc(value)}</b></span>`;
    };
    const supplied = item.riskLabel;
    const risk = ['高', '中', '低', '高风险', '中风险', '低风险'].includes(supplied) ? supplied.replace('风险', '') : null;
    const badge = risk ? `<span title="${risk}风险" aria-label="${risk}风险" style="font-size:11px;font-weight:700;color:${risk === '高' ? '#d73535' : risk === '中' ? '#946200' : 'var(--text-3)'}">${risk}</span>` : '';
    return `<div class="video-alarms" style="display:flex;flex-wrap:wrap;gap:5px;margin-top:8px;align-items:center">${metric('motionG', '震动', '#aa7620')}${metric('motionGyro', '晃动', '#9853b0')}${metric('person', '人员相似度', '#d73535')}${metric('car', '车辆相似度', '#aa7620', 'vehicle')}${badge}</div>`;
  }

  function renderVideoList() {
    $('videoCount').textContent = `(${videoItems.length})`;
    if (!videoItems.length) {
      $('videoList').innerHTML = '<div class="empty">该日期暂无视频</div>';
      return;
    }
    $('videoList').innerHTML = videoItems.map((item, i) => {
      const key = item.key || item.videoKey || '';
      const cover = coverCache[key];
      const thumb = cover ? `<img src="${cover}" alt="">` : '▶';
      const storage = STORAGE_NAMES[item.storage] || '未知存储';
      return `<div class="video-card" data-index="${i}" data-key="${esc(key)}">
        <div class="video-thumb" id="thumb-${i}">${thumb}</div>
        <div class="video-meta">
          <div class="video-title">${fmtTime(item.startTime)}</div>
          <div class="video-sub">时长 ${fmtDurSec((item.endTime || 0) - (item.startTime || 0))} · ${esc(storage)}</div>
          ${videoAlarmHtml(item)}
        </div>
        <div class="video-play">▶</div>
      </div>`;
    }).join('');
    const shownItems = videoItems;
    VideoCache.list(baseUrl()).then(rows => {
      if (videoItems !== shownItems) return;
      const keys = new Set(rows.map(r => r.key));
      $('videoList').querySelectorAll('.video-card').forEach(card => {
        if (keys.has(card.dataset.key)) {
          const label = document.createElement('span');
          if (card.querySelector('.cached-badge')) return;
          label.className = 'cached-badge';
          label.textContent = ' · 已下载';
          label.style.color = 'var(--blue)';
          card.querySelector('.video-title').appendChild(label);
        }
      });
    }).catch(() => {});
    fillCovers();
  }

  async function fillCovers() {
    if (!$('playerMask').hidden) return;
    const limit = Math.min(videoItems.length, 8);
    for (let i = 0; i < limit; i++) {
      if (!$('playerMask').hidden) break;
      const item = videoItems[i];
      const key = item.key || item.videoKey || '';
      if (!key || coverCache[key] !== undefined) continue;
      coverCache[key] = '';
      try {
        const info = await api('/api/videoInfo', { key });
        const raw = info && info.cover;
        if (raw) {
          coverCache[key] = raw.startsWith('data:') ? raw : 'data:image/jpeg;base64,' + raw;
          const el = $('thumb-' + i);
          if (el) el.innerHTML = `<img src="${coverCache[key]}" alt="">`;
        }
      } catch (e) { /* 无封面时保持占位 */ }
    }
  }

  function streamUrl(key, quality, direct) {
    return direct ? buildUrl('/api/videoStream', { key, quality }) : requestUrl('/api/videoStream', { key, quality });
  }

  let playerAlarmLabels = [];
  let playerAlarmRequest = 0;
  function alarmCategory(name) {
    const n = String(name || '').toLowerCase();
    if (/person|human/.test(n)) return { name: '人员', color: '#e5484d' };
    if (/car|vehicle/.test(n)) return { name: '车辆', color: '#b78410' };
    if (/gyro|shake/.test(n)) return { name: '晃动', color: '#9853b0' };
    if (/motiong|vibrat/.test(n)) return { name: '震动', color: '#cc8520' };
    return { name: String(name || '其他检测'), color: 'var(--text-2)' };
  }
  function drawPlayerAlarmTimeline() {
    const video = $('playerVideo');
    const duration = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : (Number(currentVideo?.endTime) - Number(currentVideo?.startTime)) / 1000;
    if (!(duration > 0)) { $('playerAlarmTimeline').innerHTML = ''; return; }
    $('playerAlarmTimeline').innerHTML = playerAlarmLabels.map((label, index) => {
      const sec = (Number(label.timeMS) - Number(currentVideo.startTime)) / 1000;
      if (sec < 0 || sec > duration) return '';
      const category = alarmCategory(label.results[0]?.className);
      return `<button type="button" class="alarm-marker" data-alarm-index="${index}" style="left:${sec / duration * 100}%;background:${category.color}" title="${esc(category.name)} · ${Math.floor(sec / 60)}:${String(Math.floor(sec % 60)).padStart(2, '0')}" aria-label="跳转${esc(category.name)}检测点"></button>`;
    }).join('');
  }
  function showPlayerAlarmCurrent() {
    if (!currentVideo) return;
    const time = Number(currentVideo.startTime) + $('playerVideo').currentTime * 1000;
    const nearby = playerAlarmLabels.filter((l) => Math.abs(Number(l.timeMS) - time) < 3000);
    const categories = new Map();
    nearby.forEach((l) => l.results.forEach((r) => {
      const category = alarmCategory(r.className);
      categories.set(category.name, category);
    }));
    $('playerAlarmCurrent').innerHTML = categories.size ? [...categories.values()].map((c) => `<span style="color:${c.color};margin-right:12px">● ${esc(c.name)}检测</span>`).join('') : (playerAlarmLabels.length ? '当前时刻无附近检测事件' : '');
  }
  async function loadPlayerAlarms(item) {
    const request = ++playerAlarmRequest;
    playerAlarmLabels = [];
    $('playerAlarmSummary').innerHTML = videoAlarmHtml(item);
    $('playerAlarmCount').textContent = '正在加载报警检测点…';
    $('playerAlarmTimeline').innerHTML = '';
    $('playerAlarmCurrent').textContent = '';
    try {
      const info = await api('/api/videoInfo', { key: item.key || item.videoKey });
      if (request !== playerAlarmRequest || currentVideo !== item) return;
      const labels = info?.labels || info?.data?.labels || [];
      playerAlarmLabels = (Array.isArray(labels) ? labels : [])
        .filter((l) => Number.isFinite(Number(l.timeMS)) && l.timeMS !== null && Array.isArray(l.results))
        .map((l) => ({ ...l, results: l.results.filter((r) => !/truck/i.test(String(r?.className || ''))) }))
        .filter((l) => l.results.length)
        .sort((a, b) => Number(a.timeMS) - Number(b.timeMS));
      $('playerAlarmCount').textContent = playerAlarmLabels.length ? `${playerAlarmLabels.length} 个检测点 · 点击彩色标记跳转 · 人员/车辆/震动/晃动` : '该视频暂无报警检测点';
      drawPlayerAlarmTimeline();
      showPlayerAlarmCurrent();
    } catch (e) {
      if (request !== playerAlarmRequest) return;
      $('playerAlarmCount').textContent = '检测点加载失败：' + e.message;
    }
  }
  $('playerAlarmTimeline').addEventListener('click', (e) => {
    const marker = e.target.closest('[data-alarm-index]');
    if (!marker || !currentVideo) return;
    const label = playerAlarmLabels[Number(marker.dataset.alarmIndex)];
    const video = $('playerVideo');
    if (label && Number.isFinite(video.duration)) {
      video.currentTime = Math.max(0, Math.min(video.duration, (Number(label.timeMS) - Number(currentVideo.startTime)) / 1000));
      showPlayerAlarmCurrent();
    }
  });
  $('playerVideo').addEventListener('timeupdate', showPlayerAlarmCurrent);
  $('playerVideo').addEventListener('loadedmetadata', drawPlayerAlarmTimeline);

  function openPlayer(item) {
    $('playerStage').style.removeProperty('--video-ratio');
    currentVideo = item;
    loadPlayerAlarms(item);
    const index = videoItems.indexOf(item);
    $('videoPrev').disabled = index <= 0;
    $('videoNext').disabled = index < 0 || index >= videoItems.length - 1;
    $('playerTitle').textContent = `${VIDEO_TYPES[videoType] || '视频'} · ${fmtTime(item.startTime)}`;
    $('playerStatus').textContent = '正在加载视频...';
    $('playerMask').hidden = false;
    setQuality('origin');
  }

  async function setQuality(quality) {
    if (!currentVideo) return;
    const item = currentVideo;
    const loadVersion = ++videoLoadVersion;
    const key = item.key || item.videoKey || '';
    const video = $('playerVideo');
    // 清除上一条的事件和网络源，再异步读取缓存，避免旧错误污染新播放。
    video.onerror = null; video.onloadeddata = null;
    video.pause(); video.removeAttribute('src'); video.load();
    const status = $('playerStatus');
    $('qualityOrigin').classList.toggle('primary', quality === 'origin');
    $('qualityStandard').classList.toggle('primary', quality === 'standard');
    status.textContent = '正在加载视频...';

    let cached;
    try { cached = await VideoCache.get(baseUrl(), key, quality); } catch (_) {}
    if (loadVersion !== videoLoadVersion || currentVideo !== item) return;
    if (quality === 'origin' && !cached) {
      try { cached = await VideoCache.get(baseUrl(), key, 'standard'); } catch (_) {}
    }
    if (loadVersion !== videoLoadVersion || currentVideo !== item) return;
    if (quality === 'standard' && !cached) {
      status.textContent = '正在检查预览画质...';
      try {
        let ready = false;
        for (let attempt = 0; attempt < 6; attempt++) {
          const r = await api('/api/videoPreview', { key, quality: 'standard' });
          if (r && r.state === 'ready') { ready = true; break; }
          if (r && r.state === 'error') throw new Error(r.message || '预览生成失败');
          status.textContent = `预览生成中 ${r && r.progress !== undefined ? r.progress : ''}%...`;
          await new Promise((res) => setTimeout(res, 1200));
        }
        if (!ready) { status.textContent = '预览尚未就绪，改用原画播放'; quality = 'origin'; }
      } catch (e) {
        status.textContent = '预览不可用，改用原画播放';
        quality = 'origin';
      }
    }
    if (loadVersion !== videoLoadVersion || currentVideo !== item) return;
    activeVideoQuality = cached ? cached.quality : quality;
    if (localVideoObjectUrl) URL.revokeObjectURL(localVideoObjectUrl);
    localVideoObjectUrl = cached ? URL.createObjectURL(cached.blob) : null;
    const url = localVideoObjectUrl || streamUrl(key, quality);
    let networkRetries = 0;
    video.onerror = () => {
      const code = video.error ? video.error.code : '?';
      if (!cached && code === 2 && networkRetries < 2 && loadVersion === videoLoadVersion) {
        networkRetries++;
        const resumeAt = Number.isFinite(video.currentTime) ? video.currentTime : 0;
        status.textContent = `视频连接中断，正在重连 ${networkRetries}/2…`;
        setTimeout(() => {
          if (loadVersion !== videoLoadVersion || currentVideo !== item) return;
          video.addEventListener('loadedmetadata', () => {
            if (loadVersion !== videoLoadVersion) return;
            if (resumeAt > 0) video.currentTime = resumeAt;
            video.play().catch(() => {});
          }, { once: true });
          video.src = url;
          video.load();
        }, 1000 * networkRetries);
        return;
      }
      status.textContent = cached
        ? `已下载视频无法播放（错误码 ${code}）。可尝试另一画质；需要重新下载时请先清空已下载视频。`
        : `视频读取失败（错误码 ${code}），可重试或先“下载视频”后播放`;
    };
    video.onloadeddata = () => { status.textContent = cached ? '正在播放已下载视频 · ' + (cached.quality === 'origin' ? '原画' : '预览画质') : ''; };
    video.src = url;
    video.load();
    video.play().catch(() => {
      if (status.textContent === '正在加载视频...') status.textContent = '点中间播放键或下方 ▶ 开始播放';
    });
  }

  function closePlayer() {
    videoLoadVersion++;
    if (localVideoObjectUrl) { URL.revokeObjectURL(localVideoObjectUrl); localVideoObjectUrl = null; }
    const video = $('playerVideo');
    video.pause();
    video.onerror = null;
    video.onloadeddata = null;
    video.removeAttribute('src');
    video.load();
    video.playbackRate = 1;
    $('pcRate').value = '1';
    $('playerStage').classList.remove('pc-hide');
    pcSeeking = false;
    currentVideo = null;
    $('playerMask').hidden = true;
  }

  // ---------- 自定义播放器控制 ----------
  let pcSeeking = false;
  let pcSeekRatio = 0;
  let pcWasPlaying = false;
  let pcHideTimer = null;

  function fmtClock(sec) {
    if (!isFinite(sec) || sec < 0) sec = 0;
    sec = Math.floor(sec);
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    const mm = h ? String(m).padStart(2, '0') : String(m);
    return (h ? h + ':' : '') + mm + ':' + String(s).padStart(2, '0');
  }

  function pcPaint(ratioOverride) {
    const video = $('playerVideo');
    const dur = isFinite(video.duration) ? video.duration : 0;
    let ratio = dur > 0 ? video.currentTime / dur : 0;
    if (ratioOverride !== undefined) ratio = ratioOverride;
    ratio = Math.min(1, Math.max(0, ratio));
    let buf = 0;
    try {
      if (video.buffered.length && dur > 0) buf = video.buffered.end(video.buffered.length - 1) / dur;
    } catch (e) { /* ignore */ }
    $('pcCur').textContent = fmtClock(ratio * dur);
    $('pcDur').textContent = fmtClock(dur);
    $('pcFillBar').style.width = (ratio * 100).toFixed(2) + '%';
    $('pcBuf').style.width = (Math.min(1, buf) * 100).toFixed(2) + '%';
    $('pcThumb').style.left = (ratio * 100).toFixed(2) + '%';
  }

  function pcShowControls() {
    $('playerStage').classList.remove('pc-hide');
    if (pcHideTimer) { clearTimeout(pcHideTimer); pcHideTimer = null; }
  }

  function pcArmHide() {
    if (pcHideTimer) clearTimeout(pcHideTimer);
    pcHideTimer = setTimeout(() => {
      if (!$('playerVideo').paused) $('playerStage').classList.add('pc-hide');
    }, 3200);
  }

  function pcSetPlaying(playing) {
    $('pcPlay').textContent = playing ? '⏸' : '▶';
    $('pcBigPlay').hidden = playing;
    if (playing) { pcShowControls(); pcArmHide(); } else { pcShowControls(); }
  }

  function pcSeekRatioFromEvent(e) {
    const rect = $('pcSeek').getBoundingClientRect();
    return Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
  }

  function initPlayerControls() {
    const video = $('playerVideo');
    const stage = $('playerStage');
    const seek = $('pcSeek');

    video.addEventListener('play', () => pcSetPlaying(true));
    video.addEventListener('pause', () => pcSetPlaying(false));
    video.addEventListener('ended', () => pcSetPlaying(false));
    video.addEventListener('timeupdate', () => { if (!pcSeeking) pcPaint(); });
    video.addEventListener('progress', () => pcPaint());
    video.addEventListener('loadedmetadata', () => {
      if (video.videoWidth > 0 && video.videoHeight > 0) {
        stage.style.setProperty('--video-ratio', `${video.videoWidth} / ${video.videoHeight}`);
      }
      pcPaint();
    });
    video.addEventListener('durationchange', () => pcPaint());

    $('pcPlay').addEventListener('click', () => { video.paused ? video.play().catch(() => {}) : video.pause(); });
    $('pcBigPlay').addEventListener('click', () => { video.play().catch(() => {}); });
    $('pcRate').addEventListener('change', () => {
      video.playbackRate = Number($('pcRate').value) || 1;
      toast('倍速 ' + $('pcRate').value + 'x');
    });
    $('pcFs').addEventListener('click', () => {
      $('playerBox').classList.toggle('pc-full');
      pcShowControls();
      if (!video.paused) pcArmHide();
    });

    // 点视频区域：播放中切换控制条显隐，暂停时播放
    video.addEventListener('click', () => {
      if (video.paused) { video.play().catch(() => {}); return; }
      if (stage.classList.contains('pc-hide')) pcShowControls();
      else { stage.classList.add('pc-hide'); if (pcHideTimer) clearTimeout(pcHideTimer); }
    });

    // 进度条拖动（Pointer Events，iOS 13+ 支持）
    seek.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      pcSeeking = true;
      pcWasPlaying = !video.paused;
      video.pause();
      try { seek.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      pcSeekRatio = pcSeekRatioFromEvent(e);
      pcPaint(pcSeekRatio);
    });
    seek.addEventListener('pointermove', (e) => {
      if (!pcSeeking) return;
      pcSeekRatio = pcSeekRatioFromEvent(e);
      pcPaint(pcSeekRatio);
    });
    const commitSeek = () => {
      if (!pcSeeking) return;
      pcSeeking = false;
      const dur = isFinite(video.duration) ? video.duration : 0;
      if (dur > 0) video.currentTime = pcSeekRatio * dur;
      if (pcWasPlaying) video.play().catch(() => {});
      pcPaint();
    };
    seek.addEventListener('pointerup', commitSeek);
    seek.addEventListener('pointercancel', commitSeek);
  }

  // ---------- 定时器 ----------
  function resetTimer() {
    if (timer) { clearInterval(timer); timer = null; }
    if (cfg.autoRefresh > 0) {
      timer = setInterval(() => {
        if (document.querySelector('.page.active').id === 'page-status') loadStatus();
      }, cfg.autoRefresh * 1000);
    }
  }

  // ---------- 事件绑定 ----------
  const titles = { status: '车况', trips: '行程', video: '视频', settings: '设置' };
  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      const page = tab.dataset.page;
      document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
      document.querySelectorAll('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + page));
      $('pageTitle').textContent = titles[page];
      $('content').scrollTop = 0;
      if (page === 'status') loadStatus();
      if (page === 'trips') loadTrips();
      if (page === 'video') loadVideoDirs();
    });
  });

  $('refreshBtn').addEventListener('click', async () => {
    const page = document.querySelector('.page.active').id;
    if (page === 'page-trips') await loadTrips();
    else if (page === 'page-video') await loadVideoDirs();
    else await loadStatus();
  });

  $('tripTabs').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-kind]');
    if (!b) return;
    tripKind = b.dataset.kind;
    $('tripTabs').querySelectorAll('button').forEach((x) => x.classList.toggle('active', x === b));
    loadTrips();
  });

  let dateTarget = 'tripStart';
  const dateMenuLabels = () => {
    $('tripStartMenu').textContent = $('tripStart').value ? $('tripStart').value.replaceAll('-', '/') + ' ▾' : '选择开始日期 ▾';
    $('tripEndMenu').textContent = $('tripEnd').value ? $('tripEnd').value.replaceAll('-', '/') + ' ▾' : '选择结束日期 ▾';
  };
  function updateDateDays() {
    const old = Number($('dateDay').value) || 1;
    const days = new Date(Number($('dateYear').value), Number($('dateMonth').value), 0).getDate();
    $('dateDay').value = String(Math.min(old, days));
    const year = Number($('dateYear').value);
    const month = Number($('dateMonth').value);
    const offset = (new Date(year, month - 1, 1).getDay() + 6) % 7;
    const other = $(dateTarget === 'tripStart' ? 'tripEnd' : 'tripStart').value;
    const today = new Date();
    $('dateCalendar').innerHTML = '<span></span>'.repeat(offset) + Array.from({ length: days }, (_, i) => {
      const day = i + 1;
      const value = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
      const disabled = other && (dateTarget === 'tripStart' ? value > other : value < other);
      const selected = day === Number($('dateDay').value);
      const isToday = year === today.getFullYear() && month === today.getMonth() + 1 && day === today.getDate();
      return `<button type="button" class="calendar-day${selected ? ' selected' : ''}${isToday ? ' today' : ''}" data-date-day="${day}" aria-label="${value}" aria-pressed="${selected}" ${disabled ? 'disabled' : ''}>${day}</button>`;
    }).join('');
    $('dateSelectedLabel').textContent = `${year}年${month}月${$('dateDay').value}日`;
    $('dateMenuError').textContent = '';
  }
  function openDateMenu(target) {
    dateTarget = target;
    const date = $(target).value ? new Date($(target).value + 'T12:00:00') : new Date();
    const year = new Date().getFullYear();
    $('dateYear').innerHTML = Array.from({ length: 31 }, (_, i) => `<option value="${year - 20 + i}">${year - 20 + i}年</option>`).join('');
    $('dateMonth').innerHTML = Array.from({ length: 12 }, (_, i) => `<option value="${i + 1}">${i + 1}月</option>`).join('');
    $('dateYear').value = String(date.getFullYear());
    $('dateMonth').value = String(date.getMonth() + 1);
    updateDateDays();
    $('dateDay').value = String(date.getDate());
    updateDateDays();
    $('dateMenuTitle').textContent = target === 'tripStart' ? '选择开始日期' : '选择结束日期';
    $('dateMenuError').textContent = '';
    $('dateMenuMask').hidden = false;
    $('dateYear').focus();
  }
  function closeDateMenu() {
    $('dateMenuMask').hidden = true;
    $(dateTarget + 'Menu').focus();
  }
  $('tripStartMenu').addEventListener('click', () => openDateMenu('tripStart'));
  $('tripEndMenu').addEventListener('click', () => openDateMenu('tripEnd'));
  $('dateYear').addEventListener('change', updateDateDays);
  $('dateMonth').addEventListener('change', updateDateDays);
  $('dateCalendar').addEventListener('click', (e) => {
    const button = e.target.closest('[data-date-day]');
    if (!button || button.disabled) return;
    $('dateDay').value = button.dataset.dateDay;
    updateDateDays();
  });
  function shiftCalendarMonth(delta) {
    const date = new Date(Number($('dateYear').value), Number($('dateMonth').value) - 1 + delta, 1);
    if (![...$('dateYear').options].some((o) => Number(o.value) === date.getFullYear())) return;
    $('dateYear').value = String(date.getFullYear());
    $('dateMonth').value = String(date.getMonth() + 1);
    updateDateDays();
  }
  $('datePrevMonth').addEventListener('click', () => shiftCalendarMonth(-1));
  $('dateNextMonth').addEventListener('click', () => shiftCalendarMonth(1));
  $('dateToday').addEventListener('click', () => {
    const today = new Date();
    $('dateYear').value = String(today.getFullYear());
    $('dateMonth').value = String(today.getMonth() + 1);
    $('dateDay').value = String(today.getDate());
    updateDateDays();
  });
  $('dateMenuCancel').addEventListener('click', closeDateMenu);
  $('dateMenuMask').addEventListener('click', (e) => { if (e.target === $('dateMenuMask')) closeDateMenu(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('dateMenuMask').hidden) closeDateMenu(); });
  $('dateMenuConfirm').addEventListener('click', () => {
    const value = `${$('dateYear').value}-${$('dateMonth').value.padStart(2, '0')}-${$('dateDay').value.padStart(2, '0')}`;
    const start = dateTarget === 'tripStart' ? value : $('tripStart').value;
    const end = dateTarget === 'tripEnd' ? value : $('tripEnd').value;
    if (start && end && start > end) {
      $('dateMenuError').textContent = '开始日期不能晚于结束日期，请重新选择';
      return;
    }
    $(dateTarget).value = value;
    dateMenuLabels();
    closeDateMenu();
  });
  $('tripFilterBtn').addEventListener('click', () => {
    if ($('tripStart').value && $('tripEnd').value && $('tripStart').value > $('tripEnd').value) {
      toast('开始日期不能晚于结束日期'); return;
    }
    loadTrips();
  });
  $('tripFilterReset').addEventListener('click', () => {
    $('tripStart').value = '';
    $('tripEnd').value = '';
    dateMenuLabels();
    loadTrips();
  });

  $('videoTypeTabs').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-type]');
    if (!b) return;
    videoType = Number(b.dataset.type);
    videoDay = '';
    $('videoTypeTabs').querySelectorAll('button').forEach((x) => x.classList.toggle('active', x === b));
    loadVideoDirs();
  });
  $('videoDays').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-day]');
    if (!b) return;
    videoDay = b.dataset.day;
    $('videoDays').querySelectorAll('button').forEach((x) => x.classList.toggle('active', x === b));
    loadVideoFiles();
  });
  $('videoList').addEventListener('click', (e) => {
    const card = e.target.closest('.video-card');
    if (!card) return;
    const item = videoItems[Number(card.dataset.index)];
    if (item) openPlayer(item);
  });
  function adjacentVideo(step) {
    const index = videoItems.indexOf(currentVideo);
    if (index >= 0 && videoItems[index + step]) openPlayer(videoItems[index + step]);
  }
  $('videoPrev').addEventListener('click', () => adjacentVideo(-1));
  $('videoNext').addEventListener('click', () => adjacentVideo(1));
  const jumpVideo = (seconds) => {
    const video = $('playerVideo');
    if (!Number.isFinite(video.duration)) return;
    video.currentTime = Math.max(0, Math.min(video.duration, video.currentTime + seconds));
  };
  $('videoBack').addEventListener('click', () => jumpVideo(-10));
  $('videoForward').addEventListener('click', () => jumpVideo(10));
  $('playerVideo').addEventListener('ended', () => {
    const finished = currentVideo;
    const quality = activeVideoQuality;
    if (finished) {
      cacheCurrentVideo(finished, quality, false).finally(() => {
        if (currentVideo === finished && $('playerVideo').ended) adjacentVideo(1);
      });
    }
  });
  $('playerClose').addEventListener('click', closePlayer);
  initPlayerControls();
  $('playerMask').addEventListener('click', (e) => { if (e.target === $('playerMask')) closePlayer(); });
  async function cacheCurrentVideo(item, quality, manual) {
    const scope = baseUrl();
    const key = item.key || item.videoKey;
    const button = $('downloadVideo');
    if (manual) { button.disabled = true; button.textContent = '下载中…'; }
    if (currentVideo === item) $('playerStatus').textContent = manual ? '正在下载原画，请稍候…' : '播放结束，正在下载视频…';
    try {
      await VideoCache.save(scope, item, quality, streamUrl(key, quality));
      if (scope === baseUrl()) {
        $('videoList').querySelectorAll('.video-card').forEach(card => {
          if (card.dataset.key !== String(key) || card.querySelector('.cached-badge')) return;
          const badge = document.createElement('span');
          badge.className = 'cached-badge'; badge.textContent = ' · 已下载';
          badge.style.color = 'var(--blue)'; card.querySelector('.video-title').appendChild(badge);
        });
      }
      if (currentVideo === item) $('playerStatus').textContent = '已下载视频，可离线重播';
      toast('视频已下载视频，可在软件内离线播放');
      return true;
    } catch (e) {
      if (currentVideo === item) $('playerStatus').textContent = '下载失败：' + (e.message || e);
      toast('视频下载失败：' + (e.message || e));
      return false;
    }
    finally { if (manual) { button.disabled = false; button.textContent = '下载视频'; } }
  }
  $('downloadVideo').addEventListener('click', () => {
    if (!currentVideo) return;
    const item = currentVideo;
    videoLoadVersion++;
    const video = $('playerVideo');
    video.pause(); video.onerror = null; video.onloadeddata = null;
    video.removeAttribute('src'); video.load();
    cacheCurrentVideo(item, 'origin', true).then((saved) => {
      if (saved && currentVideo === item) setQuality('origin');
    });
  });
  $('showCachedVideos').addEventListener('click', async () => {
    try {
      const rows = await VideoCache.list(baseUrl());
      const unique = new Map(rows.map(r => [r.key, r.item]));
      videoItems = [...unique.values()];
      document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.page === 'video'));
      document.querySelectorAll('.page').forEach(p => p.classList.toggle('active', p.id === 'page-video'));
      $('pageTitle').textContent = '下载视频';
      renderVideoList();
      $('videoCount').textContent = `已下载视频 (${videoItems.length})`;
    } catch (e) { toast('下载视频不可用：' + e.message); }
  });
  $('clearCachedVideos').addEventListener('click', async () => {
    if (!confirm('清空下载视频？之后需要重新联网读取。')) return;
    try { await VideoCache.clear(baseUrl()); toast('下载视频已清空'); }
    catch (e) { toast(e.message); }
  });
  $('qualityOrigin').addEventListener('click', () => setQuality('origin'));
  $('qualityStandard').addEventListener('click', () => setQuality('standard'));
  $('copyStreamUrl').addEventListener('click', async () => {
    if (!currentVideo) return;
    const url = streamUrl(currentVideo.key || currentVideo.videoKey || '', 'origin', true);
    try {
      await navigator.clipboard.writeText(url);
      toast('直连播放链接已复制（含 auth 参数，可在 Safari 打开）');
    } catch (e) {
      $('playerStatus').textContent = '复制失败，请手动复制：' + url;
    }
  });

  $('electricPrice').value = localStorage.getItem('diplus_price_electric') ?? '';
  $('fuelPrice').value = localStorage.getItem('diplus_price_fuel') ?? '';
  $('savePrices').addEventListener('click', () => {
    const values = [$('electricPrice').value.trim(), $('fuelPrice').value.trim()];
    if (values.some((v) => v !== '' && (!Number.isFinite(Number(v)) || Number(v) < 0)) || !$('electricPrice').validity.valid || !$('fuelPrice').validity.valid) {
      toast('请输入非负单价，最多保留两位小数'); return;
    }
    ['electric', 'fuel'].forEach((key, i) => {
      if (values[i] === '') localStorage.removeItem('diplus_price_' + key);
      else localStorage.setItem('diplus_price_' + key, values[i]);
    });
    toast('单价已保存，费用按当前单价估算');
    loadTrips();
  });
  $('accessProtocol').value = cfg.protocol || 'http';
  $('carIp').value = cfg.ip;
  $('carPort').value = cfg.port;
  $('authCode').value = cfg.auth;
  $('autoRefresh').value = String(cfg.autoRefresh);
  $('saveCfgBtn').addEventListener('click', () => { saveCfg(); toast('配置已保存'); loadStatus(); });
  $('testBtn').addEventListener('click', async () => {
    saveCfg();
    $('testStatus').textContent = '正在连接...';
    try {
      const r = await api('/api/getExpiry', {});
      $('testStatus').textContent = `连接成功 · 迪加 ${r.versionName || '?'} (v${r.versionCode || '?'})` +
        (proxyPort ? ` · 本地代理 ${proxyPort}` : '');
      setConn(true, '已连接 · 迪加 ' + (r.versionName || '?'));
      toast('连接成功');
    } catch (e) {
      $('testStatus').textContent = '连接失败：' + e.message;
      setConn(false, '连接失败');
      toast('连接失败：' + e.message);
    }
  });

  restoreStatusSnapshot();
  initProxy().finally(() => {
    updateConnText();
    resetTimer();
    if (cfg.ip) loadStatus();
    else setConn(false, '等待配置访问地址');
  });
})();
