'use strict';

// Runs the Go helper (warp-probe.exe): registration in the WARP API, real
// tunnel probing and endpoint scanning. Every helper invocation prints one
// JSON object on stdout.

const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP_DIR = path.join(os.tmpdir(), 'warp-amnezia');

function ensureTmpDir() {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  return TMP_DIR;
}

// Removes leftover probe configs (they contain private keys) from crashed runs.
// Only one instance of the app can run at a time, so any probe-*.conf present at
// startup is a leftover and is removed right away; other temp files (e.g. the
// UAC helper script) are only removed once they are old enough.
function cleanupStaleTemps(maxAgeMs = 30 * 60 * 1000) {
  try {
    const now = Date.now();
    for (const name of fs.readdirSync(TMP_DIR)) {
      if (!name.endsWith('.conf') && !name.endsWith('.ps1') && !name.endsWith('.json')) continue;
      const p = path.join(TMP_DIR, name);
      try {
        if (name.startsWith('probe-') && name.endsWith('.conf')) {
          fs.unlinkSync(p);
          continue;
        }
        const st = fs.statSync(p);
        if (now - st.mtimeMs > maxAgeMs) fs.unlinkSync(p);
      } catch {
        // ignore
      }
    }
  } catch {
    // directory does not exist yet
  }
}

function spawnHelper(exe, args, { timeoutMs = 30000, stdoutLimit = 4 * 1024 * 1024 } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timer = null;
    let child = null;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(result);
    };

    try {
      child = spawn(exe, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      resolve({ spawnError: err.message });
      return;
    }

    timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // ignore
      }
      finish({ timeout: true, stdout, stderr });
    }, timeoutMs);

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      if (stdout.length < stdoutLimit) stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 65536) stderr += chunk;
    });
    child.on('error', (err) => finish({ spawnError: err.message }));
    child.on('close', (code) => finish({ code, stdout, stderr }));
  });
}

function parseJsonLine(stdout) {
  const lines = String(stdout || '')
    .trim()
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const obj = JSON.parse(lines[i]);
      if (obj && typeof obj === 'object') return obj;
    } catch {
      // not JSON, keep looking
    }
  }
  return null;
}

function clampInt(value, lo, hi, fallback) {
  const n = Math.round(Number(value));
  if (!Number.isFinite(n)) return fallback;
  return Math.min(hi, Math.max(lo, n));
}

class Helper {
  constructor(exePath) {
    this.exePath = exePath;
  }

  exists() {
    try {
      return fs.existsSync(this.exePath);
    } catch {
      return false;
    }
  }

  failure(stage, error, extra = {}) {
    return { ok: false, stage, error, ...extra };
  }

  async runJson(args, timeoutMs) {
    if (!this.exists()) {
      return this.failure('helper', `warp-probe.exe не найден: ${this.exePath}`);
    }
    const raw = await spawnHelper(this.exePath, args, { timeoutMs });
    if (raw.spawnError) {
      return this.failure('helper', `не удалось запустить warp-probe.exe: ${raw.spawnError}`);
    }
    if (raw.timeout) {
      return this.failure('helper', 'помощник не ответил вовремя и был остановлен');
    }
    const parsed = parseJsonLine(raw.stdout);
    if (!parsed) {
      const detail = String(raw.stderr || raw.stdout || '').trim().slice(0, 300);
      return this.failure('helper', `некорректный ответ warp-probe${detail ? ': ' + detail : ''}`);
    }
    return parsed;
  }

  async version() {
    const res = await this.runJson(['version'], 8000);
    return res && res.version ? String(res.version) : '';
  }

  async register({ proxy = '', timeoutMs = 30000 } = {}) {
    const secs = clampInt(timeoutMs / 1000, 5, 90, 30);
    const args = ['register', `-timeout=${secs}s`];
    const proxyTrim = String(proxy || '').trim();
    if (proxyTrim) args.push(`-proxy=${proxyTrim}`);
    const res = await this.runJson(args, secs * 1000 + 8000);
    if (!res.ok || !res.account) {
      return {
        ok: false,
        stage: res.stage || 'register',
        error: res.error || 'Cloudflare API не вернул аккаунт',
        account: null,
      };
    }
    return res;
  }

  writeTempConf(confText) {
    ensureTmpDir();
    const file = path.join(TMP_DIR, `probe-${crypto.randomBytes(8).toString('hex')}.conf`);
    fs.writeFileSync(file, confText, { encoding: 'utf8', mode: 0o600 });
    return file;
  }

  removeTemp(file) {
    try {
      fs.unlinkSync(file);
    } catch {
      // ignore
    }
  }

  async check(confText, timeoutMs = 12000) {
    const secs = clampInt(timeoutMs / 1000, 2, 60, 12);
    let file = '';
    try {
      file = this.writeTempConf(confText);
    } catch (err) {
      return this.failure('helper', `не удалось создать временный конфиг: ${err.message}`);
    }
    try {
      const res = await this.runJson(['check', `-timeout=${secs}s`, file], secs * 1000 + 9000);
      if (typeof res.ok !== 'boolean') {
        return this.failure('helper', res.error || 'пустой ответ проверки');
      }
      if (!res.ok) res.stage = res.stage || 'unknown';
      return res;
    } finally {
      this.removeTemp(file);
    }
  }

  async scan(confText, { timeoutMs = 18000, workers = 24, want = 4, attemptMs = 1600 } = {}) {
    const secs = clampInt(timeoutMs / 1000, 3, 90, 18);
    const wk = clampInt(workers, 1, 40, 24);
    const wt = clampInt(want, 1, 16, 4);
    const att = clampInt(attemptMs, 600, 4000, 1600);
    let file = '';
    try {
      file = this.writeTempConf(confText);
    } catch (err) {
      return this.failure('helper', `не удалось создать временный конфиг: ${err.message}`);
    }
    try {
      const args = [
        'scan',
        `-timeout=${secs}s`,
        `-workers=${wk}`,
        `-want=${wt}`,
        `-attempt=${att}ms`,
        file,
      ];
      const res = await this.runJson(args, secs * 1000 + 10000);
      if (typeof res.ok !== 'boolean') {
        return this.failure('helper', res.error || 'пустой ответ поиска эндпоинта');
      }
      if (!res.ok) res.stage = res.stage || 'scan';
      return res;
    } finally {
      this.removeTemp(file);
    }
  }
}

module.exports = {
  Helper,
  TMP_DIR,
  ensureTmpDir,
  cleanupStaleTemps,
  parseJsonLine,
};
