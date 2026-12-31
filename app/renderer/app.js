'use strict';

(() => {
  const api = window.warp;

  const TRANSIENT = new Set(['queued', 'registering', 'probing', 'scanning']);

  const PRESET_HINTS = {
    '3.1': 'Мусор, QUIC-I1, паддинг, таймеры, RandomTrailers и DisableCookies.',
    '3.0': 'Мусор, QUIC-I1, паддинг и таймеры — без флагов 3.1.',
    '2.0': 'База: Jc/Jmin/Jmax, H1–H4 = 1–4, S1–S4 = 0 и QUIC-I1.',
  };

  const STAGE_HEADLINES = {
    register: 'Cloudflare не выдал аккаунт',
    enable: 'Не удалось включить WARP в аккаунте',
    args: 'Ошибка параметров запроса',
    keygen: 'Ошибка генерации ключей',
    handshake: 'Эндпоинт не ответил на рукопожатие',
    trace: 'Туннель поднялся, но HTTPS через WARP не прошёл',
    warp: 'WARP не активен внутри туннеля',
    scan: 'Рабочий эндпоинт WARP не найден',
    tunnel: 'Не удалось создать тестовый туннель',
    config: 'AmneziaWG не принял параметры конфига',
    parse: 'Ошибка в сгенерированном конфиге',
    helper: 'Сбой помощника проверки',
    interrupted: 'Операция прервана',
    internal: 'Внутренняя ошибка',
    missing: 'Конфиг ещё не создан',
  };

  let state = { settings: null, configs: [] };
  let amnezia = null;
  let helperVersion = '';
  let cardBusy = new Map();
  let bulkBusy = new Set();
  let settingsOpen = false;
  let modalState = null;
  let dismissedStartup = null;
  let startupToastRun = null;
  const cardCache = new Map();

  const $ = (id) => document.getElementById(id);

  const els = {
    awgChip: $('awg-chip'),
    awgText: $('awg-text'),
    startupBanner: $('startup-banner'),
    startupMark: $('startup-mark'),
    startupTitle: $('startup-title'),
    startupText: $('startup-text'),
    startupProgress: $('startup-progress'),
    startupList: $('startup-list'),
    startupDismiss: $('startup-dismiss'),
    btnSettings: $('btn-settings'),
    countDec: $('count-dec'),
    countInc: $('count-inc'),
    countInput: $('count-input'),
    presetSeg: $('preset-seg'),
    presetHint: $('preset-hint'),
    endpointSeg: $('endpoint-seg'),
    endpointHint: $('endpoint-hint'),
    btnGenerate: $('btn-generate'),
    generateMain: $('generate-main'),
    generateSub: $('generate-sub'),
    settingsPanel: $('settings-panel'),
    settingsForm: $('settings-form'),
    settingsError: $('settings-error'),
    btnSettingsCancel: $('btn-settings-cancel'),
    btnOpenFolder: $('btn-open-folder'),
    empty: $('empty'),
    workspaceBody: $('workspace-body'),
    summaryStats: $('summary-stats'),
    btnImportBest: $('btn-import-best'),
    btnImportVerified: $('btn-import-verified'),
    btnCheckAll: $('btn-check-all'),
    btnExportVerified: $('btn-export-verified'),
    btnClear: $('btn-clear'),
    cards: $('cards'),
    footerLeft: $('footer-left'),
    modal: $('modal'),
    modalTitle: $('modal-title'),
    modalMeta: $('modal-meta'),
    modalPre: $('modal-pre'),
    modalClose: $('modal-close'),
    modalReveal: $('modal-reveal'),
    modalCopy: $('modal-copy'),
    toasts: $('toasts'),
  };

  // --------------------------------------------------------------- helpers

  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function plural(n, forms) {
    const abs = Math.abs(n) % 100;
    const last = abs % 10;
    if (abs > 10 && abs < 20) return forms[2];
    if (last > 1 && last < 5) return forms[1];
    if (last === 1) return forms[0];
    return forms[2];
  }

  function formatTime(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    return `${hh}:${mm}`;
  }

  function numOrDash(v) {
    const n = Number(v);
    if (!Number.isFinite(n)) return '—';
    return String(Math.round(n));
  }

  function localizeError(raw) {
    const s = String(raw || '').trim();
    if (!s) return 'Причина не указана';
    let m = /^no handshake reply from (.+) within ([\d.]+)s$/.exec(s);
    if (m) return `${m[1]} не ответил за ${m[2]} с.`;
    m = /^no working WARP endpoint found in (\d+)s \((\d+) candidates tried\)$/.exec(s);
    if (m) return `Перебрано кандидатов: ${m[2]} за ${m[1]} с — ни один не поднял туннель.`;
    m = /^no working WARP endpoint found \((\d+) candidates tried\)$/.exec(s);
    if (m) return `Перебрано кандидатов: ${m[1]} — ни один не поднял туннель.`;
    if (s === 'Cloudflare trace request timed out inside the tunnel') {
      return 'HTTPS-запрос к 1.1.1.1/cdn-cgi/trace через туннель не уложился в таймаут.';
    }
    m = /^tunnel is up but WARP is not active \(warp=([^)]+)\)$/.exec(s);
    if (m) return `Туннель поднят, но Cloudflare сообщает warp=${m[1]}.`;
    return s;
  }

  function toast(message, kind = 'info', opts = {}) {
    const el = document.createElement('div');
    el.className = `toast toast--${kind}`;
    el.textContent = String(message);
    const ttl = Number.isFinite(opts.duration) ? opts.duration : kind === 'error' ? 5600 : 3800;
    els.toasts.appendChild(el);
    setTimeout(() => {
      el.classList.add('toast--out');
      setTimeout(() => el.remove(), 220);
    }, ttl);
  }

  // ----------------------------------------------------------- amneziawg

  function amneziaReady() {
    return !!(amnezia && amnezia.installed && amnezia.running);
  }

  function renderAmnezia() {
    const chip = els.awgChip;
    let kind = 'idle';
    let label = 'Проверяем AmneziaWG…';
    if (amnezia) {
      const ver = amnezia.version ? ` ${amnezia.version}` : '';
      if (!amnezia.installed) {
        kind = 'bad';
        label = 'AmneziaWG не найден';
      } else if (!amnezia.running) {
        kind = 'warn';
        label = `AmneziaWG${ver} · служба остановлена`;
      } else if (!amnezia.elevated) {
        kind = 'warn';
        label = `AmneziaWG${ver} · импорт через UAC`;
      } else {
        kind = 'ok';
        label = `AmneziaWG${ver} · служба работает`;
      }
    }
    chip.dataset.kind = kind;
    els.awgText.textContent = label;
    if (amnezia) {
      chip.title = `${amnezia.dir}\nСлужба AmneziaWGManager: ${amnezia.service}. Нажмите, чтобы обновить статус.`;
    }
  }

  function amneziaSummary() {
    if (!amnezia) return 'Статус AmneziaWG ещё не получен.';
    if (!amnezia.installed) return 'AmneziaWG не найден в Program Files. Установите AmneziaWG 3.x — импорт появится автоматически.';
    if (!amnezia.running) return 'AmneziaWG установлен, но служба AmneziaWGManager остановлена: импорт не сработает, пока она не запущена.';
    if (!amnezia.elevated) return 'Служба работает. Для импорта потребуются права администратора — приложение покажет запрос UAC.';
    return 'AmneziaWG готов: служба работает, каталог конфигураций доступен для записи.';
  }

  async function refreshAmnezia() {
    try {
      const res = await api.detectAmnezia();
      if (res && res.ok && res.amnezia) {
        amnezia = res.amnezia;
        renderAmnezia();
      }
    } catch {
      // ignore, status will be refreshed on next attempt
    }
  }

  // ------------------------------------------------------------- settings

  function fillSettingsForm(s) {
    if (!s) return;
    const f = els.settingsForm.elements;
    f.apiPort.value = s.apiPort;
    f.customEndpoint.value = s.customEndpoint || '';
    f.checkTimeoutSec.value = s.checkTimeoutSec;
    f.scanTimeoutSec.value = s.scanTimeoutSec;
    f.concurrency.value = s.concurrency;
    f.mtu.value = s.mtu;
    f.dns.value = s.dns;
    f.keepalive.value = s.keepalive;
    f.proxy.value = s.proxy || '';
    f.ipv6.checked = !!s.ipv6;
  }

  function showSettingsMessage(text, kind = 'error') {
    els.settingsError.textContent = text;
    els.settingsError.className = kind === 'warn' ? 'settings-error warn' : 'settings-error';
    els.settingsError.hidden = false;
  }

  function clearSettingsMessage() {
    els.settingsError.hidden = true;
    els.settingsError.textContent = '';
  }

  function openSettings(focusCustom = false) {
    settingsOpen = true;
    els.settingsPanel.hidden = false;
    els.btnSettings.setAttribute('aria-expanded', 'true');
    fillSettingsForm(state.settings);
    clearSettingsMessage();
    if (focusCustom) {
      const input = els.settingsForm.elements.customEndpoint;
      input.focus();
      if (typeof input.select === 'function') input.select();
      showSettingsMessage('Укажите свой эндпоинт в формате host:порт — например, 162.159.192.1:2408', 'warn');
    }
  }

  function closeSettings() {
    settingsOpen = false;
    els.settingsPanel.hidden = true;
    els.btnSettings.setAttribute('aria-expanded', 'false');
    clearSettingsMessage();
  }

  function toggleSettings() {
    if (settingsOpen) closeSettings();
    else openSettings(false);
  }

  async function saveQuick(patch) {
    const res = await api.setSettings(patch);
    if (!res || !res.ok) {
      toast((res && res.error) || 'Не удалось применить настройку', 'error');
      syncControlsFromState();
      return false;
    }
    if (state.settings) {
      state.settings = { ...state.settings, ...res.settings };
    }
    syncControlsFromState();
    return true;
  }

  function syncControlsFromState() {
    const s = state.settings;
    if (!s) return;
    if (document.activeElement !== els.countInput) {
      els.countInput.value = String(s.count);
    }
    for (const b of els.presetSeg.querySelectorAll('button[data-value]')) {
      b.classList.toggle('active', b.dataset.value === s.preset);
    }
    for (const b of els.endpointSeg.querySelectorAll('button[data-value]')) {
      b.classList.toggle('active', b.dataset.value === s.endpointMode);
    }
    els.presetHint.textContent = PRESET_HINTS[s.preset] || '';
    let epHint = '';
    if (s.endpointMode === 'auto') epHint = 'Сам найдёт рабочий эндпоинт среди адресов и портов WARP.';
    else if (s.endpointMode === 'api') epHint = `IP из ответа Cloudflare, порт ${s.apiPort}.`;
    else epHint = s.customEndpoint ? `Свой адрес: ${s.customEndpoint}` : 'Укажите адрес в настройках ↓';
    els.endpointHint.textContent = epHint;
    els.endpointHint.classList.toggle('hint--warn', s.endpointMode === 'custom' && !s.customEndpoint);

    const parts = [];
    parts.push(helperVersion ? `warp-probe ${helperVersion}` : 'warp-probe не найден');
    parts.push(`AmneziaWG ${s.preset} по умолчанию`);
    els.footerLeft.textContent = parts.join(' · ');

    renderControls();
  }

  function startupBusy() {
    return !!(state.startup && state.startup.active);
  }

  function renderControls() {
    const s = state.settings;
    if (!s) return;
    const configs = state.configs || [];
    const working = configs.some((c) => TRANSIENT.has(c.status));
    const generating = working || bulkBusy.has('generate') || startupBusy();
    els.btnGenerate.disabled = generating;
    els.generateMain.textContent = generating ? 'Идёт работа…' : 'Сгенерировать';
    els.generateSub.textContent = generating
      ? 'дождитесь результата'
      : `${s.count} ${plural(s.count, ['конфиг', 'конфига', 'конфигов'])} · AmneziaWG ${s.preset}`;
  }

  async function onGenerate() {
    const s = state.settings;
    if (!s) return;
    if (s.endpointMode === 'custom' && !s.customEndpoint) {
      openSettings(true);
      toast('Укажите свой эндпоинт в настройках', 'error');
      return;
    }
    if (els.btnGenerate.disabled) return;
    bulkBusy.add('generate');
    renderControls();
    try {
      const res = await api.generate();
      if (!res || !res.ok) {
        toast((res && res.error) || 'Не удалось запустить генерацию', 'error');
      }
    } finally {
      bulkBusy.delete('generate');
      renderControls();
    }
  }

  function currentCountFromUi() {
    const n = parseInt(els.countInput.value, 10);
    if (Number.isFinite(n)) return Math.min(12, Math.max(1, n));
    return (state.settings && state.settings.count) || 3;
  }

  function changeCount(delta) {
    if (!state.settings) return;
    const next = Math.min(12, Math.max(1, currentCountFromUi() + delta));
    els.countInput.value = String(next);
    saveQuick({ count: next });
  }

  function onEndpointModeClick(value) {
    const s = state.settings;
    if (!s) return;
    if (value === 'custom' && !s.customEndpoint) {
      saveQuick({ endpointMode: 'custom' });
      openSettings(true);
      return;
    }
    saveQuick({ endpointMode: value });
  }

  // ---------------------------------------------------------------- cards

  function setCardBusy(id, what) {
    if (what) cardBusy.set(id, what);
    else cardBusy.delete(id);
    renderSummary();
    renderCards();
  }

  function setBulkBusy(name, on) {
    if (on) bulkBusy.add(name);
    else bulkBusy.delete(name);
    renderSummary();
    renderControls();
  }

  function statHtml(value, label, cls) {
    return `<div class="stat ${cls || ''}"><span class="stat-v">${esc(String(value))}</span><span class="stat-k">${esc(label)}</span></div>`;
  }

  function renderSummary() {
    const configs = state.configs || [];
    const total = configs.length;
    const verified = configs.filter((c) => c.status === 'verified' && c.probe && c.probe.ok).length;
    const failed = configs.filter((c) => c.status === 'failed' || c.status === 'error').length;
    const working = configs.filter((c) => TRANSIENT.has(c.status)).length;
    const imported = configs.filter((c) => c.importedAs).length;

    els.summaryStats.innerHTML = [
      statHtml(total, 'Всего', ''),
      statHtml(verified, 'Работают', 'ok'),
      statHtml(failed, 'С ошибкой', 'fail'),
      statHtml(imported, 'В AmneziaWG', 'imported'),
      working ? statHtml(working, 'В работе', 'work') : '',
    ].join('');

    const toImport = configs.filter((c) => c.status === 'verified' && c.probe && c.probe.ok && !c.importedAs).length;
    const anyWithConf = configs.some((c) => c.hasConf);
    const startupActive = startupBusy();
    const importBestBusy = bulkBusy.has('importBest');
    const importVerifiedBusy = bulkBusy.has('importVerified');
    const importBusy = importBestBusy || importVerifiedBusy;
    const checkBusy = bulkBusy.has('checkAll');
    const exportBusy = bulkBusy.has('export');
    // While the startup re-check is running the previous results are stale:
    // don't advertise a "best" config until fresh probes are in.
    const best = startupActive ? null : state.best || null;

    els.btnImportBest.disabled = !best || importBusy || checkBusy || startupActive;
    els.btnImportBest.textContent = importBestBusy
      ? 'Импортируем лучший…'
      : best
        ? `Импортировать лучший · ${best.name}`
        : 'Импортировать лучший';
    els.btnImportBest.title = best
      ? best.score != null
        ? `Самый быстрый проверенный конфиг: ${best.name} — ${best.score} мс (рукопожатие + HTTPS через WARP)`
        : `Самый быстрый проверенный конфиг: ${best.name}`
      : 'Нет проверенных конфигов, которые ещё не импортированы в AmneziaWG';

    els.btnImportVerified.disabled = toImport === 0 || importBusy || checkBusy || startupActive;
    els.btnImportVerified.textContent = importVerifiedBusy
      ? 'Импортируем…'
      : toImport
        ? `Импортировать рабочие (${toImport})`
        : 'Импортировать рабочие';

    els.btnCheckAll.disabled = !anyWithConf || checkBusy || importBusy || startupActive;
    els.btnCheckAll.textContent = checkBusy ? 'Проверяем…' : 'Проверить все';

    els.btnExportVerified.disabled = verified === 0 || exportBusy || importBusy || startupActive;
    els.btnExportVerified.textContent = exportBusy ? 'Экспортируем…' : 'Экспорт .conf';

    els.btnClear.disabled = importBusy || exportBusy || checkBusy || startupActive;
  }

  function buildCard(cfg, idx, isNew) {
    const busy = cardBusy.get(cfg.id) || '';
    const startupActive = startupBusy();
    const locked = !!busy || startupActive;
    const isBest = !startupActive && !!(state.best && state.best.id === cfg.id);
    const status = cfg.status || 'error';
    const transient = TRANSIENT.has(status);
    const probe = cfg.probe || null;
    const verified = status === 'verified' && !!probe && !!probe.ok;
    const hasConf = !!cfg.hasConf;
    const imported = !!cfg.importedAs;

    let statusClass = 'card--idle';
    let chipClass = 'chip--idle';
    let chipText = 'В очереди';
    if (verified) {
      statusClass = 'card--verified';
      chipClass = 'chip--ok';
      chipText = 'Работает';
    } else if (status === 'failed') {
      statusClass = 'card--failed';
      chipClass = 'chip--fail';
      chipText = 'Не прошёл';
    } else if (status === 'error') {
      statusClass = 'card--failed';
      chipClass = 'chip--fail';
      chipText = 'Ошибка';
    } else if (status === 'registering') {
      statusClass = 'card--work';
      chipClass = 'chip--work';
      chipText = 'Аккаунт WARP';
    } else if (status === 'probing') {
      statusClass = 'card--work';
      chipClass = 'chip--work';
      chipText = 'Проверка';
    } else if (status === 'scanning') {
      statusClass = 'card--work';
      chipClass = 'chip--work';
      chipText = 'Поиск эндпоинта';
    } else if (status === 'queued') {
      statusClass = 'card--idle';
      chipClass = 'chip--idle';
      chipText = 'В очереди';
    }

    const el = document.createElement('article');
    el.className = `card ${statusClass}${isBest ? ' card--best' : ''}${isNew ? ' is-new' : ''}`;
    el.dataset.id = cfg.id;

    const bestScore = state.best && state.best.score != null ? ` (${state.best.score} мс)` : '';
    const bestStamp = isBest
      ? `<span class="stamp stamp--best" title="Самый быстрый проверенный конфиг${esc(bestScore)}: минимальная сумма рукопожатия и HTTPS-запроса через WARP">★ Лучший</span>`
      : '';
    const stamp = verified
      ? '<span class="stamp" title="Рукопожатие и HTTPS-запрос через WARP подтверждены">Проверено</span>'
      : '';

    const top = `<div class="card-top">
      <span class="card-index" title="Номер в списке">${String(idx + 1).padStart(2, '0')}</span>
      <span class="chip ${chipClass}"><i class="chip-dot"></i>${esc(chipText)}</span>
      <span class="card-preset">AmneziaWG ${esc(cfg.preset || '')}</span>
      ${bestStamp}
      ${stamp}
    </div>`;

    const head = `<div class="card-head">
      <h3 class="card-name">${esc(cfg.name || 'WARP')}</h3>
      <div class="card-ep"><span class="lbl">Endpoint</span><code title="${esc(cfg.endpoint || '')}">${esc(cfg.endpoint || 'ещё не назначен')}</code></div>
    </div>`;

    let obf = '';
    if (cfg.meta && (cfg.meta.sni || cfg.meta.jc != null)) {
      const parts = [];
      if (cfg.meta.sni) parts.push(`<span>I1 → <b>${esc(cfg.meta.sni)}</b></span>`);
      if (cfg.meta.jc != null) {
        parts.push(
          `<span>Jc <b>${esc(String(cfg.meta.jc))}</b> · Jmin <b>${esc(String(cfg.meta.jmin))}</b> · Jmax <b>${esc(String(cfg.meta.jmax))}</b></span>`
        );
      }
      parts.push('<span>H1–H4 = 1–4 · S1–S4 = 0</span>');
      obf = `<div class="card-obf">${parts.join('')}</div>`;
    }

    let body = '';
    if (transient) {
      const statusText =
        {
          queued: 'Ждёт своей очереди',
          registering: 'Регистрируем новый аккаунт в Cloudflare WARP…',
          probing: 'Поднимаем туннель и ждём рукопожатие…',
          scanning: 'Перебираем эндпоинты WARP и проверяем каждый…',
        }[status] || 'Выполняется…';
      body += '<div class="progress" role="progressbar" aria-label="Идёт работа"><span></span></div>';
      body += `<div class="card-status"><span class="status-square"></span><span>${esc(statusText)}</span></div>`;
    } else if (verified) {
      const warpCell = `${esc(probe.colo || '—')}${probe.warp || probe.loc ? ` <small>${esc(probe.warp || '')}${probe.loc ? ' · ' + esc(probe.loc) : ''}</small>` : ''}`;
      body += `<div class="metrics">
        <div class="metric" title="Время до подтверждённого рукопожатия"><span class="metric-k">Рукопожатие</span><span class="metric-v">${numOrDash(probe.handshake_ms)}<small>мс</small></span></div>
        <div class="metric" title="Ответ https://1.1.1.1/cdn-cgi/trace через туннель"><span class="metric-k">HTTPS через WARP</span><span class="metric-v">${numOrDash(probe.trace_ms)}<small>мс</small></span></div>
        <div class="metric metric--ip" title="Адрес выхода в интернет"><span class="metric-k">Выход</span><span class="metric-v">${esc(probe.exit_ip || '—')}</span></div>
        <div class="metric" title="warp=${esc(probe.warp || '')} · colo=${esc(probe.colo || '')} · loc=${esc(probe.loc || '')}"><span class="metric-k">ЦОД / WARP</span><span class="metric-v">${warpCell}</span></div>
      </div>`;
      if (isBest) {
        const b = state.best || {};
        const parts = [];
        if (b.handshake_ms != null) parts.push(`рукопожатие ${b.handshake_ms} мс`);
        if (b.trace_ms != null) parts.push(`HTTPS ${b.trace_ms} мс`);
        const detail = parts.length
          ? `: ${parts.join(' + ')}${b.score != null ? ` = ${b.score} мс` : ''}`
          : '';
        body += `<div class="best-note"><b>★ Лучший</b> среди проверенных${esc(detail)}</div>`;
      }
    } else {
      const stage = (probe && probe.stage) || 'unknown';
      const headline = STAGE_HEADLINES[stage] || 'Проверка не пройдена';
      const detail = localizeError(probe && probe.error);
      body += `<div class="card-error">
        <span class="error-head">${esc(headline)}</span>
        <span class="error-detail">${esc(detail)}</span>
        <span class="error-ep">Эндпоинт: ${esc(cfg.endpoint || '—')}</span>
      </div>`;
    }

    if (imported) {
      const when = cfg.importedAt ? `<span class="import-time">${esc(formatTime(cfg.importedAt))}</span>` : '';
      body += `<div class="import-line"><span class="import-mark">✓</span><span>В AmneziaWG как <code>${esc(cfg.importedAs)}</code></span>${when}</div>`;
    }

    const disabled = (cond) => (cond ? ' disabled' : '');
    let mainRow = '';
    if (verified) {
      mainRow += `<button class="btn btn-solid" type="button" data-act="check"${disabled(locked)}>${busy === 'check' ? 'Проверяем…' : 'Проверить'}</button>`;
      if (imported) {
        mainRow += '<button class="btn btn-done" type="button" disabled>В AmneziaWG ✓</button>';
      } else {
        mainRow += `<button class="btn btn-primary" type="button" data-act="import"${disabled(locked)}>${busy === 'import' ? 'Импортируем…' : 'В AmneziaWG'}</button>`;
      }
    } else if (status === 'failed' && hasConf) {
      mainRow += `<button class="btn btn-solid" type="button" data-act="check"${disabled(locked)}>${busy === 'check' ? 'Проверяем…' : 'Проверить'}</button>`;
      mainRow += `<button class="btn btn-warn" type="button" data-act="scan"${disabled(locked)}>${busy === 'scan' ? 'Ищем эндпоинт…' : 'Найти эндпоинт'}</button>`;
    }

    const moreRow = [
      `<button class="btn btn-mini" type="button" data-act="view"${disabled(!hasConf || locked)}>Конфиг</button>`,
      `<button class="btn btn-mini" type="button" data-act="copy"${disabled(!hasConf || locked)}>${busy === 'copy' ? 'Копируем…' : 'Копировать'}</button>`,
      `<button class="btn btn-mini" type="button" data-act="save"${disabled(!hasConf || locked)}>${busy === 'save' ? 'Сохраняем…' : 'Экспорт .conf'}</button>`,
      '<span class="spacer"></span>',
      `<button class="btn btn-mini btn-mini-danger" type="button" data-act="delete"${disabled(locked)}>Удалить</button>`,
    ].join('');

    const actions = `<div class="card-actions">
      ${mainRow ? `<div class="actions-row">${mainRow}</div>` : ''}
      <div class="actions-row">${moreRow}</div>
    </div>`;

    el.innerHTML = top + head + obf + body + actions;
    return el;
  }

  function renderCards() {
    const configs = state.configs || [];
    const seen = new Set();
    const startupActive = startupBusy();
    const bestId = !startupActive && state.best ? state.best.id : null;
    configs.forEach((cfg, idx) => {
      seen.add(cfg.id);
      const sig = JSON.stringify([idx, cfg, cardBusy.get(cfg.id) || '', bestId, startupActive]);
      const cached = cardCache.get(cfg.id);
      if (cached && cached.sig === sig) return;
      const el = buildCard(cfg, idx, !cached);
      if (cached && cached.el.parentNode === els.cards) {
        els.cards.replaceChild(el, cached.el);
      } else {
        els.cards.appendChild(el);
      }
      cardCache.set(cfg.id, { el, sig });
    });
    for (const [id, entry] of [...cardCache]) {
      if (!seen.has(id)) {
        entry.el.remove();
        cardCache.delete(id);
      }
    }
  }

  function renderWorkspace() {
    const configs = state.configs || [];
    const has = configs.length > 0;
    els.empty.hidden = has;
    els.workspaceBody.hidden = !has;
    if (has) renderSummary();
    renderCards();
    renderControls();
  }

  async function handleCardAction(id, act) {
    const cfg = state.configs.find((c) => c.id === id);
    if (!cfg || cardBusy.has(id)) return;

    if (act === 'check') {
      setCardBusy(id, 'check');
      try {
        const res = await api.check(id);
        if (res && res.ok === false && res.error) toast(res.error, 'error');
      } finally {
        setCardBusy(id, null);
      }
      return;
    }

    if (act === 'scan') {
      setCardBusy(id, 'scan');
      try {
        const res = await api.scan(id);
        if (res && res.ok) {
          const cur = state.configs.find((c) => c.id === id);
          toast(`Найден рабочий эндпоинт: ${(cur && cur.endpoint) || ''}`, 'success');
        } else {
          toast((res && res.error) || 'Рабочий эндпоинт не найден', 'error');
        }
      } finally {
        setCardBusy(id, null);
      }
      return;
    }

    if (act === 'import') {
      setCardBusy(id, 'import');
      try {
        const res = await api.importOne(id);
        await refreshAmnezia();
        if (res && res.ok && res.imported && res.imported.length) {
          toast(`Импортирован в AmneziaWG как ${res.imported[0].name}`, 'success');
        } else {
          const f = res && res.failed && res.failed[0];
          toast((f && f.error) || (res && res.error) || 'Не удалось импортировать конфиг', 'error');
        }
      } finally {
        setCardBusy(id, null);
      }
      return;
    }

    if (act === 'copy') {
      setCardBusy(id, 'copy');
      try {
        const res = await api.copy(id);
        if (res && res.ok) toast('Конфиг скопирован в буфер обмена', 'success');
        else toast((res && res.error) || 'Не удалось скопировать', 'error');
      } finally {
        setCardBusy(id, null);
      }
      return;
    }

    if (act === 'save') {
      setCardBusy(id, 'save');
      try {
        const res = await api.exportOne(id);
        if (res && res.ok) toast(`Конфиг сохранён: ${res.path}`, 'success', { duration: 4600 });
        else if (!res || !res.canceled) toast((res && res.error) || 'Не удалось сохранить конфиг', 'error');
      } finally {
        setCardBusy(id, null);
      }
      return;
    }

    if (act === 'view') {
      await openModal(id);
      return;
    }

    if (act === 'delete') {
      const msg = cfg.importedAs
        ? `Удалить ${cfg.name} из списка? Конфиг уже импортирован в AmneziaWG — туннель там останется.`
        : `Удалить ${cfg.name} из списка?`;
      if (!window.confirm(msg)) return;
      try {
        await api.remove(id);
      } catch {
        // ignore
      }
    }
  }

  // ------------------------------------------------------------- bulk ops

  async function onCheckAll() {
    if (bulkBusy.has('checkAll')) return;
    setBulkBusy('checkAll', true);
    try {
      const res = await api.checkAll();
      if (res && res.ok === false && res.error) toast(res.error, 'error');
    } finally {
      setBulkBusy('checkAll', false);
    }
  }

  async function onImportVerified() {
    if (bulkBusy.has('importVerified') || bulkBusy.has('importBest')) return;
    setBulkBusy('importVerified', true);
    try {
      const res = await api.importVerified();
      await refreshAmnezia();
      if (res && res.imported && res.imported.length) {
        const names = res.imported.map((x) => x.name).join(', ');
        toast(`Импортировано в AmneziaWG: ${res.imported.length} (${names})`, 'success');
        if (res.failed && res.failed.length) {
          const f = res.failed[0];
          toast(`Не импортировано: ${res.failed.length} — ${f.name}: ${f.error}`, 'error');
        }
      } else {
        const f = res && res.failed && res.failed[0];
        toast((f && f.error) || (res && res.error) || 'Не удалось импортировать', 'error');
      }
    } finally {
      setBulkBusy('importVerified', false);
    }
  }

  async function onImportBest() {
    if (bulkBusy.has('importBest') || bulkBusy.has('importVerified')) return;
    const offered = state.best ? { ...state.best } : null;
    setBulkBusy('importBest', true);
    try {
      const res = await api.importBest();
      await refreshAmnezia();
      if (res && res.ok && res.imported && res.imported.length) {
        const importedAs = res.imported[0].name;
        const bestName = (res.best && res.best.name) || (offered && offered.name) || importedAs;
        const scoreTxt = offered && offered.score != null ? ` (${offered.score} мс)` : '';
        const same = importedAs === bestName;
        toast(
          same
            ? `Лучший конфиг ${bestName}${scoreTxt} импортирован в AmneziaWG`
            : `Лучший конфиг ${bestName}${scoreTxt} импортирован в AmneziaWG как ${importedAs}`,
          'success'
        );
      } else {
        const f = res && res.failed && res.failed[0];
        toast((f && f.error) || (res && res.error) || 'Не удалось импортировать лучший конфиг', 'error');
      }
    } finally {
      setBulkBusy('importBest', false);
    }
  }

  async function onExportVerified() {
    if (bulkBusy.has('export')) return;
    setBulkBusy('export', true);
    try {
      const res = await api.exportVerified();
      if (res && res.ok) {
        toast(`Экспортировано файлов: ${res.count} → ${res.dir}`, 'success', { duration: 4600 });
        if (res.errors && res.errors.length) toast(`Не сохранено: ${res.errors[0]}`, 'error');
      } else if (!res || !res.canceled) {
        toast((res && res.error) || 'Не удалось экспортировать конфиги', 'error');
      }
    } finally {
      setBulkBusy('export', false);
    }
  }

  async function onClear() {
    if (bulkBusy.size) return;
    const configs = state.configs || [];
    const imported = configs.filter((c) => c.importedAs).length;
    const msg = imported
      ? `Очистить список? Импортированные в AmneziaWG конфиги (${imported}) останутся в AmneziaWG.`
      : 'Очистить список конфигов?';
    if (!window.confirm(msg)) return;
    try {
      await api.clearAll();
    } catch {
      // ignore
    }
  }

  // ------------------------------------------------------------ startup check

  function pluralConfigs(n) {
    return plural(n, ['конфиг', 'конфига', 'конфигов']);
  }

  function startupAllAliveTitle(n) {
    return n === 1
      ? 'Автопроверка: конфиг работает'
      : `Автопроверка: все ${n} ${pluralConfigs(n)} ${plural(n, ['работает', 'работают', 'работают'])}`;
  }

  function renderStartupBanner() {
    const s = state.startup;
    const el = els.startupBanner;
    if (!s || dismissedStartup === s.runId) {
      el.hidden = true;
      return;
    }
    el.hidden = false;
    let kind = 'work';
    let mark = '↻';
    let title = '';
    let text = '';
    let items = [];
    const active = !!s.active;
    const n = Number(s.total) || 0;
    const dead = Array.isArray(s.dead) ? s.dead : [];

    if (active) {
      if (s.phase === 'removing') {
        kind = 'work';
        mark = '↻';
        title = 'Убираем сдохшие конфиги из AmneziaWG';
        text = 'Удаляем старые конфиги из AmneziaWG. Если потребуются права администратора, появится запрос UAC.';
      } else {
        kind = 'work';
        mark = '↻';
        title = 'Автопроверка после запуска';
        text = `Проверяем старые конфиги: ${Math.min(s.done || 0, n)} из ${n}. Это может занять до минуты.`;
      }
    } else if (s.error) {
      kind = 'bad';
      mark = '!';
      title = 'Автопроверка не завершилась';
      text = `Автопроверка прервана: ${s.error}. Проверьте карточки конфигов ниже.`;
    } else if (s.skippedRemoval) {
      kind = 'warn';
      mark = '!';
      title = 'Автопроверка не удалась: ни один конфиг не ответил';
      text =
        'Похоже, проблема с сетью или WARP недоступен. Чтобы не удалить рабочие туннели из-за сбоя, конфиги в AmneziaWG не тронуты. Попробуйте «Проверить все» позже.';
    } else if (!dead.length) {
      kind = 'ok';
      mark = '✓';
      title = startupAllAliveTitle(n);
      text = 'Рукопожатие и HTTPS через WARP прошли. В AmneziaWG ничего не меняли.';
    } else {
      kind = 'bad';
      mark = '✕';
      const alive = Number.isFinite(s.alive) ? s.alive : Math.max(0, n - dead.length);
      const removed = dead.filter((d) => d.removed);
      const importedDead = dead.filter((d) => d.wasImported);
      const failedRem = dead.filter((d) => d.wasImported && !d.removed);
      title = `Сдохшие конфиги: ${dead.length}`;
      const parts = [];
      if (removed.length) parts.push(`Удалено из AmneziaWG: ${removed.map((d) => d.name).join(', ')}.`);
      if (failedRem.length) parts.push(`Не удалось удалить из AmneziaWG: ${failedRem.map((d) => d.name).join(', ')}.`);
      if (!importedDead.length) parts.push('Сдохшие конфиги не были импортированы — в AmneziaWG ничего не удалялось.');
      parts.push(`Работают: ${alive} из ${n}.`);
      text = parts.join(' ');
    }

    if (!active && dead.length) {
      items = dead.map((d) => {
        let tag = 'не был импортирован';
        let tagKind = 'plain';
        if (d.removed) {
          tag = 'удалён из AmneziaWG';
          tagKind = 'removed';
        } else if (d.wasImported && s.skippedRemoval) {
          tag = 'в AmneziaWG не тронут';
          tagKind = 'kept';
        } else if (d.wasImported) {
          tag = 'остался в AmneziaWG';
          tagKind = 'failed';
        }
        let why = localizeError(d.error);
        if (d.wasImported && !d.removed && !s.skippedRemoval && d.removeError) {
          why += ` · удаление: ${d.removeError}`;
        }
        return `<li class="startup-dead">
          <span class="startup-dead-name">${esc(d.name)}</span>
          <span class="startup-dead-tag" data-kind="${tagKind}">${esc(tag)}</span>
          <span class="startup-dead-why">${esc(why)}</span>
        </li>`;
      });
      els.startupList.innerHTML = items.join('');
      els.startupList.hidden = false;
    } else {
      els.startupList.innerHTML = '';
      els.startupList.hidden = true;
    }

    el.dataset.kind = kind;
    els.startupMark.textContent = mark;
    els.startupTitle.textContent = title;
    els.startupText.textContent = text;
    els.startupProgress.hidden = !active;
    els.startupDismiss.hidden = active;
  }

  function maybeToastStartup(s) {
    if (!s || s.active || s.phase !== 'done') return;
    if (startupToastRun === s.runId) return;
    startupToastRun = s.runId;
    const n = Number(s.total) || 0;
    if (s.error) {
      toast(`Автопроверка не завершилась: ${s.error}`, 'error', { duration: 7000 });
      return;
    }
    const dead = Array.isArray(s.dead) ? s.dead : [];
    if (s.skippedRemoval) {
      toast('Автопроверка: ни один конфиг не ответил. Конфиги в AmneziaWG не тронуты', 'warn', { duration: 7500 });
      return;
    }
    if (!dead.length) {
      if (n > 0) {
        toast(startupAllAliveTitle(n), 'success', { duration: 5000 });
      }
      return;
    }
    const removed = dead.filter((d) => d.removed).map((d) => d.name);
    const failed = dead.filter((d) => d.wasImported && !d.removed).map((d) => d.name);
    let msg = `Сдохли: ${dead.map((d) => d.name).join(', ')}.`;
    if (removed.length) msg += ` Удалены из AmneziaWG: ${removed.join(', ')}.`;
    if (failed.length) msg += ` Не удалось удалить: ${failed.join(', ')}.`;
    toast(msg, failed.length ? 'error' : 'warn', { duration: 8000 });
  }

  // ---------------------------------------------------------------- modal

  function displayConf(conf, revealed) {
    let text = String(conf || '');
    if (!revealed) {
      text = text.replace(/^(PrivateKey\s*=\s*)(\S+)\s*$/m, (_m, a) => `${a}${'•'.repeat(44)}`);
    }
    text = text.replace(/^(I1\s*=\s*)<b 0x([0-9a-fA-F]+)>\s*$/m, (_m, a, hex) => {
      const bytes = Math.floor(hex.length / 2);
      return `${a}<b 0x… ${bytes} байт QUIC Initial>`;
    });
    return text;
  }

  function renderModal() {
    if (!modalState) return;
    const cfg = modalState.cfg;
    els.modalTitle.textContent = `Конфиг ${cfg.name}`;
    const bits = [
      `AmneziaWG ${cfg.preset}`,
      `Endpoint ${cfg.endpoint || '—'}`,
      cfg.importedAs ? `импортирован как ${cfg.importedAs}` : 'в AmneziaWG не импортирован',
      `PrivateKey ${modalState.revealed ? 'показан' : 'скрыт'}`,
      'I1 сокращён для просмотра — в буфере и файле конфиг полностью',
    ];
    els.modalMeta.textContent = bits.join(' · ');
    els.modalPre.textContent = displayConf(modalState.conf, modalState.revealed);
    els.modalReveal.textContent = modalState.revealed ? 'Скрыть приватный ключ' : 'Показать приватный ключ';
  }

  async function openModal(id) {
    const cfg = state.configs.find((c) => c.id === id);
    if (!cfg) return;
    const res = await api.getConf(id);
    if (!res || !res.ok) {
      toast((res && res.error) || 'Не удалось открыть конфиг', 'error');
      return;
    }
    modalState = { id, conf: res.conf, cfg, revealed: false };
    els.modal.hidden = false;
    renderModal();
    els.modalClose.focus();
  }

  function closeModal() {
    modalState = null;
    els.modal.hidden = true;
    els.modalPre.textContent = '';
  }

  // --------------------------------------------------------------- binding

  function bindEvents() {
    els.btnSettings.addEventListener('click', toggleSettings);
    els.btnSettingsCancel.addEventListener('click', closeSettings);
    els.countDec.addEventListener('click', () => changeCount(-1));
    els.countInc.addEventListener('click', () => changeCount(1));
    els.countInput.addEventListener('input', () => {
      els.countInput.value = els.countInput.value.replace(/[^\d]/g, '').slice(0, 3);
    });
    els.countInput.addEventListener('change', () => {
      let n = parseInt(els.countInput.value, 10);
      if (!Number.isFinite(n)) n = (state.settings && state.settings.count) || 3;
      n = Math.min(12, Math.max(1, n));
      els.countInput.value = String(n);
      if (!state.settings || n !== state.settings.count) saveQuick({ count: n });
    });
    els.countInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') els.countInput.blur();
    });
    els.presetSeg.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-value]');
      if (b) saveQuick({ preset: b.dataset.value });
    });
    els.endpointSeg.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-value]');
      if (b) onEndpointModeClick(b.dataset.value);
    });
    els.btnGenerate.addEventListener('click', onGenerate);

    els.settingsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = els.settingsForm.elements;
      const patch = {
        apiPort: String(f.apiPort.value).trim(),
        customEndpoint: String(f.customEndpoint.value).trim(),
        checkTimeoutSec: String(f.checkTimeoutSec.value).trim(),
        scanTimeoutSec: String(f.scanTimeoutSec.value).trim(),
        concurrency: String(f.concurrency.value).trim(),
        mtu: String(f.mtu.value).trim(),
        dns: String(f.dns.value).trim(),
        keepalive: String(f.keepalive.value).trim(),
        proxy: String(f.proxy.value).trim(),
        ipv6: !!f.ipv6.checked,
      };
      const res = await api.setSettings(patch);
      if (!res || !res.ok) {
        showSettingsMessage((res && res.error) || 'Не удалось сохранить настройки');
        return;
      }
      clearSettingsMessage();
      if (state.settings) state.settings = { ...state.settings, ...res.settings };
      fillSettingsForm(res.settings);
      syncControlsFromState();
      toast('Настройки сохранены', 'success');
    });

    els.btnOpenFolder.addEventListener('click', async () => {
      const res = await api.openConfigFolder();
      if (res && res.ok === false) toast(res.error || 'Не удалось открыть папку', 'error');
    });

    els.cards.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn || btn.disabled) return;
      const card = btn.closest('.card');
      if (!card) return;
      handleCardAction(card.dataset.id, btn.dataset.act);
    });

    els.btnCheckAll.addEventListener('click', onCheckAll);
    els.btnImportBest.addEventListener('click', onImportBest);
    els.btnImportVerified.addEventListener('click', onImportVerified);
    els.btnExportVerified.addEventListener('click', onExportVerified);
    els.btnClear.addEventListener('click', onClear);
    els.startupDismiss.addEventListener('click', () => {
      if (state.startup) dismissedStartup = state.startup.runId;
      renderStartupBanner();
    });

    els.awgChip.addEventListener('click', async () => {
      await refreshAmnezia();
      const good = amneziaReady() && amnezia && amnezia.elevated;
      toast(amneziaSummary(), good ? 'success' : 'warn');
    });

    els.modalClose.addEventListener('click', closeModal);
    els.modal.addEventListener('click', (e) => {
      if (e.target && e.target.dataset && e.target.dataset.close === '1') closeModal();
    });
    els.modalReveal.addEventListener('click', () => {
      if (!modalState) return;
      modalState.revealed = !modalState.revealed;
      renderModal();
    });
    els.modalCopy.addEventListener('click', async () => {
      if (!modalState) return;
      const res = await api.copy(modalState.id);
      if (res && res.ok) toast('Конфиг скопирован в буфер обмена', 'success');
      else toast((res && res.error) || 'Не удалось скопировать', 'error');
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && modalState) closeModal();
    });
  }

  async function init() {
    bindEvents();
    api.onState((newState) => {
      if (!newState || !newState.settings) return;
      state = newState;
      syncControlsFromState();
      renderWorkspace();
      renderStartupBanner();
      maybeToastStartup(state.startup);
    });
    try {
      const res = await api.init();
      if (!res || !res.ok) {
        toast('Не удалось запустить приложение', 'error');
        return;
      }
      state = res.state;
      amnezia = res.amnezia;
      helperVersion = res.helperVersion || '';
      renderAmnezia();
      syncControlsFromState();
      renderWorkspace();
      renderStartupBanner();
      maybeToastStartup(state.startup);
      if (!helperVersion) {
        toast('Помощник warp-probe.exe не найден — проверка и генерация недоступны', 'error', { duration: 7000 });
      }
    } catch (err) {
      toast(`Ошибка запуска: ${(err && err.message) || err}`, 'error', { duration: 7000 });
    }
  }

  init();
})();
