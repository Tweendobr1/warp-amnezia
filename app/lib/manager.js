'use strict';

const crypto = require('node:crypto');
const generator = require('./generator');
const { publicConfig } = require('./store');

const T = {
  QUEUED: 'queued',
  REGISTERING: 'registering',
  PROBING: 'probing',
  SCANNING: 'scanning',
  VERIFIED: 'verified',
  FAILED: 'failed',
  ERROR: 'error',
};

const STARTUP_BUSY_ERROR = 'Дождитесь окончания автопроверки при запуске';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runPool(items, limit, worker) {
  const queue = [...items];
  const n = Math.max(1, Math.min(limit || 1, queue.length));
  const runners = [];
  for (let i = 0; i < n; i++) {
    runners.push(
      (async () => {
        while (queue.length) {
          const item = queue.shift();
          try {
            await worker(item);
          } catch (err) {
            console.error('[pool] worker failed:', err && err.message ? err.message : err);
          }
        }
      })()
    );
  }
  await Promise.all(runners);
}

function nextWarpName(takenLower) {
  for (let n = 1; n < 10000; n++) {
    const name = `WARP-${String(n).padStart(2, '0')}`;
    if (!takenLower.has(name.toLowerCase())) {
      takenLower.add(name.toLowerCase());
      return name;
    }
  }
  return `WARP-${crypto.randomBytes(3).toString('hex')}`;
}

class Manager {
  constructor({ store, helper, importer, emit }) {
    this.store = store;
    this.helper = helper;
    this.importer = importer;
    this.emit = emit || (() => {});
    // Endpoints that recently passed a real probe, fastest first. Kept in
    // memory only: they depend on the current network.
    this.workingEndpoints = [];
    this.scanChain = Promise.resolve();
    // Startup re-check of saved configs (in memory only: the report is shown
    // in the window of the current run).
    this.startup = null;
    this.startupPromise = null;
    // Configs whose import is currently in flight.
    this.importing = new Set();
  }

  snapshot() {
    const snap = this.store.snapshot();
    snap.best = this.bestInfo();
    snap.startup = this.publicStartup();
    return snap;
  }

  startupBusy() {
    return !!(this.startup && this.startup.active);
  }

  publicStartup() {
    const st = this.startup;
    if (!st) return null;
    return {
      runId: st.runId,
      active: st.active,
      phase: st.phase,
      total: st.total,
      done: st.done,
      alive: st.alive,
      skippedRemoval: st.skippedRemoval,
      error: st.error || '',
      startedAt: st.startedAt,
      finishedAt: st.finishedAt,
      dead: st.dead.map((d) => ({ ...d })),
    };
  }

  persist() {
    this.store.save();
    this.emit();
  }

  find(id) {
    return this.store.state.configs.find((c) => c.id === id);
  }

  publicList() {
    return this.store.state.configs.map(publicConfig);
  }

  rememberEndpoint(endpoint, { front = false } = {}) {
    if (!endpoint) return;
    const list = this.workingEndpoints.filter((ep) => ep !== endpoint);
    if (front) list.unshift(endpoint);
    else list.push(endpoint);
    this.workingEndpoints = list.slice(0, 8);
  }

  withScanLock(fn) {
    const run = this.scanChain.then(fn, fn);
    this.scanChain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  // ---------------------------------------------------------------- settings

  updateSettings(patch) {
    const { normalizeSettings } = require('./store');
    const res = normalizeSettings(patch, this.store.state.settings);
    if (!res.ok) return res;
    this.store.state.settings = res.settings;
    this.persist();
    return { ok: true, settings: { ...res.settings } };
  }

  // -------------------------------------------------------------- generation

  generate() {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR };
    if (!this.helper.exists()) {
      return { ok: false, error: 'Не найден помощник warp-probe.exe — переустановите приложение' };
    }
    const s = this.store.state.settings;
    if (s.endpointMode === 'custom' && !s.customEndpoint) {
      return { ok: false, error: 'Укажите свой эндпоинт в настройках (формат host:порт)' };
    }
    const taken = new Set(this.store.state.configs.map((c) => String(c.name).toLowerCase()));
    for (const n of this.importer.listNames()) taken.add(String(n).toLowerCase());

    const created = [];
    for (let i = 0; i < s.count; i++) {
      const cfg = {
        id: crypto.randomUUID(),
        name: nextWarpName(taken),
        createdAt: new Date().toISOString(),
        preset: s.preset,
        endpointMode: s.endpointMode,
        endpoint: '',
        status: T.QUEUED,
        probe: null,
        conf: '',
        obf: null,
        meta: null,
        account: null,
        scannedEndpoint: false,
        confirmed: false,
        importedAs: null,
        importedAt: null,
      };
      this.store.state.configs.push(cfg);
      created.push(cfg);
    }
    this.persist();

    const ids = created.map((c) => c.id);
    runPool(ids, s.concurrency, (id) => this.runJob(id)).catch(() => {});
    return { ok: true, ids };
  }

  async runJob(id) {
    const cfg = this.find(id);
    if (!cfg) return;
    try {
      if (!cfg.conf) {
        cfg.status = T.REGISTERING;
        cfg.probe = null;
        this.persist();

        const s = this.store.state.settings;
        const reg = await this.helper.register({ proxy: s.proxy, timeoutMs: 30000 });
        const cur = this.find(id);
        if (!cur) return;
        if (!reg.ok || !reg.account) {
          cur.status = T.ERROR;
          cur.probe = {
            ok: false,
            stage: reg.stage || 'register',
            error: reg.error || 'Cloudflare API не выдал аккаунт',
          };
          this.persist();
          return;
        }

        const account = reg.account;
        const { obf, meta } = generator.generateObfuscation(cur.preset);
        const endpoint = this.initialEndpoint(account, cur.endpointMode, this.store.state.settings);
        const conf = generator.renderConfig({
          account,
          endpoint,
          obf,
          preset: cur.preset,
          mtu: this.store.state.settings.mtu,
          keepalive: this.store.state.settings.keepalive,
          dns: this.store.state.settings.dns,
          ipv6: this.store.state.settings.ipv6,
        });
        cur.obf = obf;
        cur.meta = meta;
        cur.conf = conf;
        cur.endpoint = endpoint;
        cur.account = {
          id: account.id,
          host: account.endpoint_v4 || '',
          ipv4: account.ipv4 || '',
          warpPlus: !!account.warp_plus,
        };
        cur.registeredAt = new Date().toISOString();
        this.persist();
      }
      await this.verifyConfig(id, { useEndpointMode: true });
    } catch (err) {
      const cur = this.find(id);
      if (!cur) return;
      cur.status = T.ERROR;
      cur.probe = { ok: false, stage: 'internal', error: String((err && err.message) || err) };
      this.persist();
    }
  }

  initialEndpoint(account, mode, settings) {
    if (mode === 'custom' && settings.customEndpoint) {
      return settings.customEndpoint;
    }
    const host = account.endpoint_v4 || '162.159.192.1';
    return `${host}:${settings.apiPort || 2408}`;
  }

  // ---------------------------------------------------------------- checking

  // verifyConfig runs the verification flow for a config:
  //  - configs created in "auto" mode: try the known working endpoint / scan;
  //  - configs in "api"/"custom" mode: check exactly their endpoint.
  async verifyConfig(id, { useEndpointMode = true } = {}) {
    const cfg = this.find(id);
    if (!cfg || !cfg.conf) return;
    const auto = useEndpointMode && cfg.endpointMode === 'auto';
    if (auto) {
      await this.autoVerify(id);
      return;
    }
    const s = this.store.state.settings;
    await this.directCheck(id, s.checkTimeoutSec * 1000);
  }

  async directCheck(id, timeoutMs) {
    const cfg = this.find(id);
    if (!cfg || !cfg.conf) return false;
    cfg.status = T.PROBING;
    cfg.probe = null;
    this.persist();

    const res = await this.helper.check(cfg.conf, timeoutMs);
    const cur = this.find(id);
    if (!cur) return false;
    if (res.ok) {
      cur.status = T.VERIFIED;
      cur.probe = res;
      cur.confirmed = true;
      this.rememberEndpoint(res.endpoint || cur.endpoint);
      this.persist();
      return true;
    }
    cur.status = T.FAILED;
    cur.probe = res;
    this.persist();
    return false;
  }

  // tryEndpoint temporarily switches the config to the given endpoint, probes
  // it, and keeps the switch only if the probe succeeds.
  async tryEndpoint(id, endpoint, timeoutMs) {
    const cfg = this.find(id);
    if (!cfg || !cfg.conf) return false;
    cfg.status = T.PROBING;
    cfg.probe = null;
    this.persist();

    const conf = generator.replaceEndpointInConfig(cfg.conf, endpoint);
    const res = await this.helper.check(conf, timeoutMs);
    const cur = this.find(id);
    if (!cur) return false;
    if (res.ok) {
      cur.conf = conf;
      cur.endpoint = endpoint;
      cur.status = T.VERIFIED;
      cur.probe = res;
      cur.confirmed = true;
      this.rememberEndpoint(endpoint);
      // force the probe's endpoint to match the applied one
      cur.probe.endpoint = endpoint;
      this.persist();
      return true;
    }
    cur.status = T.FAILED;
    cur.probe = res;
    this.persist();
    return false;
  }

  applyScanResult(id, result) {
    const cfg = this.find(id);
    if (!cfg) return;
    const ep = result.endpoint;
    cfg.conf = generator.replaceEndpointInConfig(cfg.conf, ep);
    cfg.endpoint = ep;
    cfg.scannedEndpoint = true;
    cfg.confirmed = true;
    cfg.status = T.VERIFIED;
    cfg.probe = {
      ok: true,
      stage: 'done',
      endpoint: ep,
      awg: cfg.preset,
      handshake_ms: result.handshake_ms,
      trace_ms: result.trace_ms,
      total_ms: (Number(result.handshake_ms) || 0) + (Number(result.trace_ms) || 0),
      exit_ip: result.exit_ip || '',
      colo: result.colo || '',
      loc: result.loc || '',
      warp: result.warp || '',
      via: 'scan',
    };
    this.rememberEndpoint(ep, { front: true });
    this.persist();
  }

  async runScan(id, { useLock = true } = {}) {
    const s = this.store.state.settings;
    const cfg = this.find(id);
    if (!cfg || !cfg.conf) {
      return { ok: false, stage: 'missing', error: 'конфиг ещё не создан' };
    }
    cfg.status = T.SCANNING;
    cfg.probe = null;
    this.persist();

    const exec = () =>
      this.helper.scan(cfg.conf, {
        timeoutMs: s.scanTimeoutSec * 1000,
        workers: 24,
        want: 4,
        attemptMs: 1600,
      });
    const scanRes = useLock ? await this.withScanLock(exec) : await exec();

    const cur = this.find(id);
    if (!cur) return { ok: false, stage: 'deleted', error: 'конфиг удалён' };
    const results = Array.isArray(scanRes.results)
      ? scanRes.results.filter((r) => r && typeof r.endpoint === 'string' && r.endpoint)
      : [];
    if (scanRes.ok && results.length) {
      // results are sorted fastest-first by the helper; register all of them
      // so later configs can reuse them.
      for (let i = results.length - 1; i >= 1; i--) {
        this.rememberEndpoint(results[i].endpoint, { front: true });
      }
      this.applyScanResult(id, results[0]);
      return { ok: true, result: results[0] };
    }
    cur.status = T.FAILED;
    cur.probe = {
      ok: false,
      stage: scanRes.stage || 'scan',
      error: scanRes.error || 'рабочий эндпоинт не найден',
      endpoint: cur.endpoint,
      via: 'scan',
    };
    this.persist();
    return { ok: false, error: cur.probe.error };
  }

  async autoVerify(id) {
    const cfg0 = this.find(id);
    if (!cfg0 || !cfg0.conf) return;
    const s = this.store.state.settings;

    // 1. If this exact endpoint has already passed a real probe, check it
    //    first. A brand-new config points at the API endpoint, which may be
    //    blocked on this network, so it skips this step.
    if (cfg0.confirmed && cfg0.endpoint) {
      const ok = await this.tryEndpoint(id, cfg0.endpoint, Math.min(s.checkTimeoutSec, 8) * 1000);
      if (ok) return;
    }

    // 2. Try endpoints that worked recently on this network.
    const cached = this.workingEndpoints.filter((ep) => {
      const c = this.find(id);
      return c && ep !== c.endpoint;
    });
    for (const ep of cached.slice(0, 2)) {
      if (!this.find(id)) return;
      const ok = await this.tryEndpoint(id, ep, 6000);
      if (ok) return;
    }

    // 3. Full scan under a global lock (scans are heavy: 24 parallel tunnels).
    await this.withScanLock(async () => {
      let cur = this.find(id);
      if (!cur) return;
      if (cur.status === T.VERIFIED) return;

      // Another job may have found working endpoints while we were waiting.
      const best = this.workingEndpoints[0];
      if (best) {
        const ok = await this.tryEndpoint(id, best, 6000);
        if (ok) return;
      }
      cur = this.find(id);
      if (!cur) return;
      const res = await this.runScan(id, { useLock: false });
      if (!res.ok) return;
    });
  }

  async check(id) {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR };
    const cfg = this.find(id);
    if (!cfg) return { ok: false, error: 'Конфиг не найден' };
    if (!cfg.conf) {
      const msg = (cfg.probe && cfg.probe.error) || 'Конфиг не был создан — удалите его и сгенерируйте заново';
      return { ok: false, error: msg };
    }
    await this.verifyConfig(id, { useEndpointMode: true });
    return { ok: true };
  }

  async checkAll() {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR };
    const s = this.store.state.settings;
    const ids = this.store.state.configs.filter((c) => c.conf).map((c) => c.id);
    await runPool(ids, s.concurrency, (id) => this.verifyConfig(id, { useEndpointMode: true }));
    return { ok: true };
  }

  async scanNow(id) {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR };
    if (!this.helper.exists()) return { ok: false, error: 'Не найден помощник warp-probe.exe' };
    const cfg = this.find(id);
    if (!cfg) return { ok: false, error: 'Конфиг не найден' };
    if (!cfg.conf) return { ok: false, error: 'Конфиг не был создан' };
    const res = await this.withScanLock(() => this.runScan(id, { useLock: false }));
    return { ok: res.ok, error: res.error };
  }

  // ------------------------------------------------------------------- best

  // Lower is better: real handshake time plus the real HTTPS round trip
  // through the tunnel. Returns null for configs that cannot be imported.
  scoreConfig(cfg) {
    if (!cfg || cfg.importedAs) return null;
    if (cfg.status !== T.VERIFIED || !cfg.probe || !cfg.probe.ok || !cfg.conf) return null;
    const hs = Number(cfg.probe.handshake_ms);
    const tr = Number(cfg.probe.trace_ms);
    if (Number.isFinite(hs) && Number.isFinite(tr)) return hs + tr;
    const total = Number(cfg.probe.total_ms);
    if (Number.isFinite(total)) return total;
    return Number.POSITIVE_INFINITY;
  }

  bestCandidate() {
    let best = null;
    let bestScore = Number.POSITIVE_INFINITY;
    for (const cfg of this.store.state.configs) {
      const score = this.scoreConfig(cfg);
      if (score === null) continue;
      if (!best || score < bestScore) {
        best = cfg;
        bestScore = score;
      }
    }
    return best ? { cfg: best, score: bestScore } : null;
  }

  bestInfo() {
    const found = this.bestCandidate();
    if (!found) return null;
    const p = found.cfg.probe || {};
    const hs = Number(p.handshake_ms);
    const tr = Number(p.trace_ms);
    return {
      id: found.cfg.id,
      name: found.cfg.name,
      score: Number.isFinite(found.score) ? Math.round(found.score) : null,
      handshake_ms: Number.isFinite(hs) ? Math.round(hs) : null,
      trace_ms: Number.isFinite(tr) ? Math.round(tr) : null,
    };
  }

  async importBest() {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR, imported: [], failed: [] };
    const found = this.bestCandidate();
    if (!found) {
      return {
        ok: false,
        error: 'Нет проверенных конфигов, которые ещё не импортированы в AmneziaWG',
        imported: [],
        failed: [],
      };
    }
    const info = this.bestInfo();
    const res = await this.importIds([found.cfg.id]);
    if (res.ok) res.best = info;
    return res;
  }

  // ------------------------------------------------------------- importing

  async importIds(ids) {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR, imported: [], failed: [] };
    const preFailed = [];
    const eligible = [];
    for (const id of ids) {
      const cfg = this.find(id);
      if (!cfg) continue;
      if (this.importing.has(cfg.id)) {
        preFailed.push({ id, name: cfg.name, error: 'импорт уже выполняется' });
      } else if (cfg.importedAs) {
        preFailed.push({ id, name: cfg.name, error: `уже импортирован как ${cfg.importedAs}` });
      } else if (cfg.status !== T.VERIFIED || !cfg.probe || !cfg.probe.ok) {
        preFailed.push({ id, name: cfg.name, error: 'импортировать можно только проверенный конфиг' });
      } else if (!cfg.conf) {
        preFailed.push({ id, name: cfg.name, error: 'конфиг пуст' });
      } else {
        eligible.push(cfg);
      }
    }
    if (!eligible.length) {
      return {
        ok: false,
        error: preFailed.length ? preFailed[0].error : 'нет подходящих конфигов',
        imported: [],
        failed: preFailed,
      };
    }

    for (const cfg of eligible) this.importing.add(cfg.id);
    try {
      const { results } = await this.importer.importMany(
        eligible.map((c) => ({ name: c.name, conf: c.conf }))
      );
      const imported = [];
      const failed = [...preFailed];
      results.forEach((r) => {
        const cfg = eligible[r.index];
        if (!cfg) return;
        if (r.ok) {
          cfg.name = r.name;
          cfg.importedAs = r.name;
          cfg.importedAt = new Date().toISOString();
          imported.push({ id: cfg.id, name: r.name });
        } else {
          failed.push({ id: cfg.id, name: cfg.name, error: r.error || 'не удалось импортировать' });
        }
      });
      this.persist();
      return { ok: imported.length > 0, imported, failed };
    } finally {
      for (const cfg of eligible) this.importing.delete(cfg.id);
    }
  }

  async importVerified() {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR, imported: [], failed: [] };
    const ids = this.store.state.configs
      .filter((c) => c.status === T.VERIFIED && c.probe && c.probe.ok && !c.importedAs)
      .map((c) => c.id);
    if (!ids.length) {
      return { ok: false, error: 'Нет проверенных конфигов для импорта', imported: [], failed: [] };
    }
    return this.importIds(ids);
  }

  // ----------------------------------------------------------- startup check

  // If a config was removed in AmneziaWG outside of this app, forget that it
  // was imported. Skipped when the config directory is unavailable.
  reconcileImported() {
    const names = typeof this.importer.listNamesSafe === 'function' ? this.importer.listNamesSafe() : null;
    if (!names) return;
    const onDisk = new Set(names.map((n) => String(n).toLowerCase()));
    let changed = false;
    for (const cfg of this.store.state.configs) {
      if (cfg.importedAs && !onDisk.has(String(cfg.importedAs).toLowerCase())) {
        cfg.importedAs = null;
        cfg.importedAt = null;
        changed = true;
      }
    }
    if (changed) this.persist();
  }

  // Re-checks every saved config exactly as it is (current endpoint, no auto
  // switching). Dead imported configs are removed from AmneziaWG, unless none
  // of the configs answered at all — that looks like a network outage, and
  // wiping AmneziaWG because of it would be worse than keeping stale entries.
  startupCheck() {
    if (this.startupPromise) return this.startupPromise;
    if (this.startupBusy()) return Promise.resolve(null);
    if (!this.helper.exists()) return Promise.resolve(null);
    const ids = this.store.state.configs.filter((c) => c.conf).map((c) => c.id);
    if (!ids.length) return Promise.resolve(null);

    const st = {
      runId: `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      active: true,
      phase: 'checking',
      total: ids.length,
      done: 0,
      alive: 0,
      dead: [],
      skippedRemoval: false,
      error: '',
      startedAt: new Date().toISOString(),
      finishedAt: null,
    };
    this.startup = st;
    this.emit();

    this.startupPromise = (async () => {
      try {
        const s = this.store.state.settings;
        await runPool(ids, s.concurrency, async (id) => {
          try {
            const cfg = this.find(id);
            if (!cfg || !cfg.conf) return;
            await this.directCheck(id, s.checkTimeoutSec * 1000);
          } catch (err) {
            const cur = this.find(id);
            if (cur) {
              cur.status = T.FAILED;
              cur.probe = {
                ok: false,
                stage: 'internal',
                error: String((err && err.message) || err),
                endpoint: cur.endpoint || '',
              };
              this.persist();
            }
          } finally {
            st.done = Math.min(st.total, st.done + 1);
            this.emit();
          }
        });

        const dead = [];
        let alive = 0;
        for (const id of ids) {
          const cfg = this.find(id);
          if (!cfg) continue;
          if (cfg.status === T.VERIFIED) {
            alive += 1;
            continue;
          }
          if (cfg.status !== T.FAILED) continue;
          dead.push({
            id: cfg.id,
            name: cfg.name,
            error: (cfg.probe && cfg.probe.error) || '',
            endpoint: cfg.endpoint || '',
            wasImported: !!cfg.importedAs,
            importedAs: cfg.importedAs || null,
            removed: false,
            removeError: '',
          });
        }
        st.alive = alive;
        st.dead = dead;

        const deadImported = dead.filter((d) => d.wasImported && d.importedAs);
        const allDead = dead.length > 0 && alive === 0;
        // Not a single config answered: treat it as a network/WARP outage and
        // do not touch AmneziaWG, even if some dead configs were imported.
        if (allDead) st.skippedRemoval = true;

        if (deadImported.length && !allDead) {
          st.phase = 'removing';
          this.emit();
          const byName = new Map();
          for (const d of deadImported) {
            if (!byName.has(d.importedAs)) byName.set(d.importedAs, []);
            byName.get(d.importedAs).push(d);
          }
          let results;
          try {
            const rm = await this.importer.removeNames([...byName.keys()]);
            results = Array.isArray(rm && rm.results) ? rm.results : [];
          } catch (err) {
            const msg = String((err && err.message) || err);
            results = [...byName.keys()].map((name) => ({ name, ok: false, error: msg }));
          }
          for (const r of results) {
            const items = byName.get(r.name);
            if (!items) continue;
            for (const d of items) {
              if (r.ok) {
                d.removed = true;
                d.removeError = '';
                const cfg = this.find(d.id);
                if (cfg && cfg.importedAs === d.importedAs) {
                  cfg.importedAs = null;
                  cfg.importedAt = null;
                }
              } else {
                d.removeError = r.error || 'не удалось удалить из AmneziaWG';
              }
            }
          }
          for (const [name, items] of byName) {
            if (results.some((r) => r.name === name)) continue;
            for (const d of items) d.removeError = 'не получен результат удаления';
          }
        }

        st.phase = 'done';
        st.active = false;
        st.finishedAt = new Date().toISOString();
        this.persist();
      } catch (err) {
        st.error = String((err && err.message) || err);
        st.phase = 'done';
        st.active = false;
        st.finishedAt = new Date().toISOString();
        this.emit();
      } finally {
        this.startupPromise = null;
      }
    })();
    return this.startupPromise;
  }

  // --------------------------------------------------------------- deletion

  remove(id) {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR };
    const before = this.store.state.configs.length;
    this.store.state.configs = this.store.state.configs.filter((c) => c.id !== id);
    if (this.store.state.configs.length !== before) this.persist();
    return { ok: true };
  }

  clear() {
    if (this.startupBusy()) return { ok: false, error: STARTUP_BUSY_ERROR };
    this.store.state.configs = [];
    this.startup = null;
    this.persist();
    return { ok: true };
  }
}

module.exports = { Manager, T };
