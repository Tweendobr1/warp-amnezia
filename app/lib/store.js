'use strict';

const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const DEFAULT_SETTINGS = Object.freeze({
  count: 3,
  preset: '3.1',
  endpointMode: 'auto',
  apiPort: 2408,
  customEndpoint: '',
  checkTimeoutSec: 12,
  scanTimeoutSec: 18,
  concurrency: 3,
  mtu: 1280,
  dns: '1.1.1.1, 1.0.0.1',
  keepalive: 25,
  ipv6: true,
  proxy: '',
});

const TRANSIENT = new Set(['queued', 'registering', 'probing', 'scanning']);
const ENDPOINT_RE = /^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?):(\d{1,5})$/;

function intInRange(value, lo, hi, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  const i = Math.round(n);
  if (i < lo || i > hi) return fallback;
  return i;
}

function validateEndpoint(value) {
  const s = String(value || '').trim();
  const m = ENDPOINT_RE.exec(s);
  if (!m) return null;
  const port = Number(m[3]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return `${m[1]}:${port}`;
}

function validateDns(value) {
  const parts = String(value || '')
    .split(/[,\s]+/)
    .map((v) => v.trim())
    .filter(Boolean);
  if (parts.length === 0 || parts.length > 3) return null;
  const out = [];
  for (const p of parts) {
    const kind = net.isIP(p);
    if (!kind) return null;
    // Reject IPv6 link-local zone ids and garbage; net.isIP already validates syntax.
    out.push(p);
  }
  return out.join(', ');
}

function validateProxy(value) {
  const s = String(value || '').trim();
  if (!s) return { ok: true, value: '' };
  let u;
  try {
    u = new URL(s);
  } catch {
    return { ok: false, error: 'Прокси должен быть URL вида http://host:port или socks5://host:port' };
  }
  const scheme = u.protocol.replace(':', '').toLowerCase();
  if (!['http', 'https', 'socks5', 'socks5h'].includes(scheme)) {
    return { ok: false, error: 'Поддерживаются только прокси http://, https://, socks5:// и socks5h://' };
  }
  if (!u.hostname) return { ok: false, error: 'В адресе прокси нет хоста' };
  return { ok: true, value: s };
}

/**
 * Validates a settings patch and merges it with the current settings.
 * Returns { ok, settings } or { ok: false, error }.
 */
function normalizeSettings(input, prev) {
  const base = { ...DEFAULT_SETTINGS, ...(prev || {}) };
  const raw = { ...base, ...(input || {}) };

  const count = intInRange(raw.count, 1, 12, null);
  if (count === null) return { ok: false, error: 'Количество конфигов — целое число от 1 до 12' };

  const preset = String(raw.preset);
  if (!['3.1', '3.0', '2.0'].includes(preset)) {
    return { ok: false, error: 'Неизвестная версия AmneziaWG (доступны 3.1, 3.0, 2.0)' };
  }

  const endpointMode = String(raw.endpointMode);
  if (!['auto', 'api', 'custom'].includes(endpointMode)) {
    return { ok: false, error: 'Неизвестный режим выбора эндпоинта' };
  }

  const apiPort = intInRange(raw.apiPort, 1, 65535, null);
  if (apiPort === null) return { ok: false, error: 'Порт эндпоинта из API — число от 1 до 65535' };

  const customEndpointRaw = String(raw.customEndpoint || '').trim();
  let customEndpoint = '';
  if (customEndpointRaw) {
    const normalized = validateEndpoint(customEndpointRaw);
    if (!normalized) {
      return { ok: false, error: 'Свой эндпоинт должен быть в формате IP:порт или host:порт, например 162.159.192.1:2408' };
    }
    customEndpoint = normalized;
  }

  const checkTimeoutSec = intInRange(raw.checkTimeoutSec, 4, 60, null);
  if (checkTimeoutSec === null) return { ok: false, error: 'Таймаут проверки — целое число от 4 до 60 секунд' };

  const scanTimeoutSec = intInRange(raw.scanTimeoutSec, 5, 90, null);
  if (scanTimeoutSec === null) return { ok: false, error: 'Таймаут поиска эндпоинта — целое число от 5 до 90 секунд' };

  const concurrency = intInRange(raw.concurrency, 1, 6, null);
  if (concurrency === null) return { ok: false, error: 'Параллельных задач — целое число от 1 до 6' };

  const mtu = intInRange(raw.mtu, 576, 1500, null);
  if (mtu === null) return { ok: false, error: 'MTU — целое число от 576 до 1500' };

  const keepalive = intInRange(raw.keepalive, 0, 120, null);
  if (keepalive === null) return { ok: false, error: 'PersistentKeepalive — целое число от 0 до 120' };

  const dns = validateDns(raw.dns);
  if (!dns) return { ok: false, error: 'DNS — от одного до трёх IP-адресов через запятую' };

  const proxyCheck = validateProxy(raw.proxy);
  if (!proxyCheck.ok) return { ok: false, error: proxyCheck.error };

  return {
    ok: true,
    settings: {
      count,
      preset,
      endpointMode,
      apiPort,
      customEndpoint,
      checkTimeoutSec,
      scanTimeoutSec,
      concurrency,
      mtu,
      dns,
      keepalive,
      ipv6: raw.ipv6 !== false,
      proxy: proxyCheck.value,
    },
  };
}

function normalizeStoredConfig(cfg) {
  if (!cfg || typeof cfg !== 'object') return null;
  const out = {
    id: String(cfg.id || ''),
    name: String(cfg.name || 'WARP'),
    createdAt: cfg.createdAt || new Date().toISOString(),
    preset: ['3.1', '3.0', '2.0'].includes(cfg.preset) ? cfg.preset : '3.1',
    endpointMode: ['auto', 'api', 'custom'].includes(cfg.endpointMode) ? cfg.endpointMode : 'auto',
    endpoint: String(cfg.endpoint || ''),
    status: String(cfg.status || 'failed'),
    probe: cfg.probe && typeof cfg.probe === 'object' ? cfg.probe : null,
    conf: typeof cfg.conf === 'string' ? cfg.conf : '',
    obf: cfg.obf && typeof cfg.obf === 'object' ? cfg.obf : null,
    meta: cfg.meta && typeof cfg.meta === 'object' ? cfg.meta : null,
    account: cfg.account && typeof cfg.account === 'object' ? cfg.account : null,
    scannedEndpoint: !!cfg.scannedEndpoint,
    confirmed: !!cfg.confirmed,
    importedAs: cfg.importedAs ? String(cfg.importedAs) : null,
    importedAt: cfg.importedAt || null,
  };
  if (!out.id) out.id = require('node:crypto').randomUUID();
  if (TRANSIENT.has(out.status)) {
    // The app was closed while this config was being processed.
    if (out.conf) {
      out.status = 'failed';
      out.probe = {
        ok: false,
        stage: 'interrupted',
        error: 'проверка была прервана закрытием приложения',
        endpoint: out.endpoint,
      };
    } else {
      out.status = 'error';
      out.probe = {
        ok: false,
        stage: 'interrupted',
        error: 'генерация была прервана закрытием приложения',
      };
    }
  }
  return out;
}

// publicConfig strips everything secret (config text, private keys, I1) before
// a config is sent to the renderer.
function publicConfig(cfg) {
  const probe = cfg.probe
    ? {
        ok: !!cfg.probe.ok,
        stage: cfg.probe.stage || '',
        error: cfg.probe.error || '',
        endpoint: cfg.probe.endpoint || '',
        awg: cfg.probe.awg || '',
        handshake_ms: cfg.probe.handshake_ms,
        trace_ms: cfg.probe.trace_ms,
        total_ms: cfg.probe.total_ms,
        exit_ip: cfg.probe.exit_ip || '',
        colo: cfg.probe.colo || '',
        loc: cfg.probe.loc || '',
        warp: cfg.probe.warp || '',
        tx_bytes: cfg.probe.tx_bytes,
        rx_bytes: cfg.probe.rx_bytes,
        via: cfg.probe.via || '',
      }
    : null;
  return {
    id: cfg.id,
    name: cfg.name,
    createdAt: cfg.createdAt,
    preset: cfg.preset,
    endpointMode: cfg.endpointMode,
    endpoint: cfg.endpoint,
    status: cfg.status,
    probe,
    meta: cfg.meta ? { sni: cfg.meta.sni || '', i1Bytes: cfg.meta.i1Bytes || 0, jc: cfg.meta.jc, jmin: cfg.meta.jmin, jmax: cfg.meta.jmax } : null,
    account: cfg.account ? { ipv4: cfg.account.ipv4 || '', warpPlus: !!cfg.account.warpPlus } : null,
    scannedEndpoint: !!cfg.scannedEndpoint,
    hasConf: !!cfg.conf,
    importedAs: cfg.importedAs || null,
    importedAt: cfg.importedAt || null,
  };
}

class Store {
  constructor(file) {
    this.file = file;
    this.state = { settings: { ...DEFAULT_SETTINGS }, configs: [] };
    this.load();
  }

  load() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      const checked = normalizeSettings(raw.settings || {}, DEFAULT_SETTINGS);
      this.state.settings = checked.ok ? checked.settings : { ...DEFAULT_SETTINGS };
      const list = Array.isArray(raw.configs) ? raw.configs : [];
      this.state.configs = list.map(normalizeStoredConfig).filter(Boolean);
    } catch {
      // first launch or corrupt file: start clean
      this.state = { settings: { ...DEFAULT_SETTINGS }, configs: [] };
    }
    // Persist normalized state (for example, transient statuses resolved).
    this.save();
  }

  save() {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, this.file);
    } catch (err) {
      console.error('[store] save failed:', err.message);
    }
  }

  snapshot() {
    return {
      settings: { ...this.state.settings },
      configs: this.state.configs.map(publicConfig),
    };
  }
}

module.exports = {
  DEFAULT_SETTINGS,
  Store,
  normalizeSettings,
  publicConfig,
  validateEndpoint,
  validateDns,
};
