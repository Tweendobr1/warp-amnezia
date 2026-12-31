'use strict';

// Imports generated configs into the installed AmneziaWG for Windows.
//
// AmneziaWG 3.x keeps tunnel configs in
//   C:\Program Files\AmneziaWG\Data\Configurations\<name>.conf.dpapi
// and its manager service watches that directory: a plain <name>.conf file
// dropped there is picked up, validated, encrypted with DPAPI and stored as
// <name>.conf.dpapi. Writing into the directory needs administrator rights;
// if the current process is not elevated we fall back to a UAC-elevated copy.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');

const DEFAULT_CONFIG_DIR = 'C:\\Program Files\\AmneziaWG\\Data\\Configurations';
const CONFIG_DIR = process.env.WARP_AMNEZIA_DIR
  ? path.resolve(process.env.WARP_AMNEZIA_DIR)
  : DEFAULT_CONFIG_DIR;

const SCRIPT_DIR = path.join(os.tmpdir(), 'warp-amnezia');
const ELEVATED_PS1 = path.join(SCRIPT_DIR, 'import-elevated.ps1');

const VALID_NAME = /^[A-Za-z0-9_=+.-]{1,32}$/;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function configDir() {
  return CONFIG_DIR;
}

function installDir() {
  return path.dirname(path.dirname(CONFIG_DIR));
}

function sanitizeName(raw) {
  let name = String(raw || '').trim().replace(/[^A-Za-z0-9_=+.-]/g, '-');
  name = name.replace(/^[.-]+/, '').slice(0, 32);
  if (!name || !VALID_NAME.test(name)) return 'WARP';
  return name;
}

function listFiles() {
  try {
    return fs.readdirSync(CONFIG_DIR, { withFileTypes: true }).filter((e) => e.isFile());
  } catch {
    return [];
  }
}

function listNames() {
  const names = new Set();
  for (const entry of listFiles()) {
    if (entry.name.endsWith('.conf.dpapi')) {
      names.add(entry.name.slice(0, -'.conf.dpapi'.length));
    } else if (entry.name.endsWith('.conf')) {
      names.add(entry.name.slice(0, -'.conf'.length));
    }
  }
  return [...names].sort((a, b) => a.localeCompare(b, 'en'));
}

function listEncryptedNames() {
  const names = [];
  for (const entry of listFiles()) {
    if (entry.name.endsWith('.conf.dpapi')) {
      names.push(entry.name.slice(0, -'.conf.dpapi'.length));
    }
  }
  return names.sort((a, b) => a.localeCompare(b, 'en'));
}

// Picks a tunnel name that is free on disk and not yet reserved by the batch.
function pickName(rawBase, takenLower) {
  const base = sanitizeName(rawBase);
  const isTaken = (n) => takenLower.has(n.toLowerCase());
  if (!isTaken(base)) {
    takenLower.add(base.toLowerCase());
    return base;
  }
  for (let i = 2; i < 10000; i++) {
    const suffix = `-${i}`;
    const trimmed = base.slice(0, 32 - suffix.length).replace(/[.-]+$/, '') || 'WARP';
    const candidate = trimmed + suffix;
    if (!isTaken(candidate)) {
      takenLower.add(candidate.toLowerCase());
      return candidate;
    }
  }
  throw new Error('не удалось подобрать свободное имя конфига');
}

function runPowerShell(script, timeoutMs = 15000) {
  return new Promise((resolve) => {
    const encoded = Buffer.from(script, 'utf16le').toString('base64');
    execFile(
      'powershell.exe',
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      { windowsHide: true, timeout: timeoutMs, encoding: 'utf8', maxBuffer: 1024 * 1024 },
      (error, stdout, stderr) => {
        resolve({
          error,
          stdout: String(stdout || '').trim(),
          stderr: String(stderr || '').trim(),
        });
      }
    );
  });
}

function psQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function checkWritable() {
  if (!fs.existsSync(CONFIG_DIR)) return false;
  const probe = path.join(CONFIG_DIR, `.wa-write-probe-${crypto.randomBytes(4).toString('hex')}.tmp`);
  try {
    fs.writeFileSync(probe, 'probe', { encoding: 'utf8', flag: 'wx' });
    try {
      fs.unlinkSync(probe);
    } catch {
      // ignore
    }
    return true;
  } catch {
    return false;
  }
}

// detect() inspects the AmneziaWG installation, its manager service and the
// config directory. It never modifies anything except a temporary probe file.
async function detect() {
  const dirExists = fs.existsSync(CONFIG_DIR);
  const exePath = path.join(installDir(), 'amneziawg.exe');
  const exeExists = fs.existsSync(exePath);
  const overridden = !!process.env.WARP_AMNEZIA_DIR;
  const installed = dirExists && (exeExists || overridden);
  const writable = checkWritable();

  const script = `
$ErrorActionPreference = 'SilentlyContinue'
$svc = Get-Service -Name 'AmneziaWGManager'
$ver = ''
$exe = ${psQuote(exePath)}
if (Test-Path -LiteralPath $exe) { $ver = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion }
$status = 'absent'
if ($null -ne $svc) { $status = $svc.Status.ToString() }
[pscustomobject]@{ service = $status; version = [string]$ver } | ConvertTo-Json -Compress
`;
  const ps = await runPowerShell(script, 12000);
  let service = 'unknown';
  let version = '';
  if (ps.stdout) {
    try {
      const parsed = JSON.parse(ps.stdout);
      service = String(parsed.service || 'unknown');
      version = String(parsed.version || '');
      const m = version.match(/\d+\.\d+(?:\.\d+)?/);
      version = m ? m[0] : '';
    } catch {
      // keep unknown
    }
  }

  return {
    installed,
    dir: CONFIG_DIR,
    dirExists,
    exeExists,
    writable,
    elevated: writable,
    service,
    running: service.toLowerCase() === 'running',
    version,
    configs: listNames(),
    encrypted: listEncryptedNames(),
  };
}

function waitForEncrypted(name, timeoutMs) {
  const dpapiPath = path.join(CONFIG_DIR, `${name}.conf.dpapi`);
  const deadline = Date.now() + timeoutMs;
  return (async () => {
    for (;;) {
      if (fs.existsSync(dpapiPath)) return true;
      if (Date.now() >= deadline) return false;
      await sleep(250);
    }
  })();
}

function writeElevatedScript() {
  fs.mkdirSync(SCRIPT_DIR, { recursive: true });
  const content = [
    'param([Parameter(Mandatory=$true)][string]$Source, [Parameter(Mandatory=$true)][string]$Target)',
    "$ErrorActionPreference = 'Stop'",
    'try {',
    '  Copy-Item -LiteralPath $Source -Destination $Target -Force -ErrorAction Stop',
    '  exit 0',
    '} catch {',
    '  exit 1',
    '}',
    '',
  ].join('\r\n');
  fs.writeFileSync(ELEVATED_PS1, content, 'utf8');
}

// importElevated copies a config through a UAC-elevated PowerShell process.
async function importElevated(name, confText) {
  const target = path.join(CONFIG_DIR, `${name}.conf`);
  const source = path.join(SCRIPT_DIR, `elevated-${crypto.randomBytes(6).toString('hex')}.conf`);
  try {
    fs.mkdirSync(SCRIPT_DIR, { recursive: true });
    writeElevatedScript();
    fs.writeFileSync(source, confText, 'utf8');
  } catch (err) {
    return { ok: false, error: `не удалось подготовить временный файл: ${err.message}` };
  }

  const inner = [
    '-NoProfile',
    '-NonInteractive',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    `"${ELEVATED_PS1}"`,
    '-Source',
    `"${source}"`,
    '-Target',
    `"${target}"`,
  ].join(' ');

  const outer = `
$ErrorActionPreference = 'Stop'
try {
  $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList ${psQuote(inner)}
  exit $p.ExitCode
} catch {
  exit 1223
}
`;
  try {
    const res = await runPowerShell(outer, 90000);
    const code = res.error && typeof res.error.code === 'number' ? res.error.code : 0;
    if (!res.error) {
      return { ok: true };
    }
    if (code === 1223) {
      return {
        ok: false,
        error: 'нужны права администратора: подтвердите запрос UAC или запустите приложение от имени администратора',
        canceled: true,
      };
    }
    if (code === 1) {
      return { ok: false, error: 'не удалось скопировать конфиг в каталог AmneziaWG' };
    }
    return { ok: false, error: `копирование с правами администратора завершилось с кодом ${code}` };
  } finally {
    try {
      fs.unlinkSync(source);
    } catch {
      // ignore
    }
  }
}

/**
 * Imports a batch of configs.
 * @param {{name: string, conf: string}[]} items
 * @returns {Promise<{results: {index: number, ok: boolean, name: string, error?: string}[]}>}
 */
async function importMany(items, { migrationTimeoutMs = 12000 } = {}) {
  const results = items.map((it, index) => ({
    index,
    ok: false,
    name: sanitizeName(it.name),
    error: '',
  }));

  if (!fs.existsSync(CONFIG_DIR)) {
    for (const r of results) r.error = `каталог конфигураций AmneziaWG не найден: ${CONFIG_DIR}`;
    return { results };
  }

  const taken = new Set(listNames().map((n) => n.toLowerCase()));
  const plans = items.map((it, index) => {
    try {
      const name = pickName(it.name, taken);
      return { index, name, conf: it.conf, state: 'pending', error: '' };
    } catch (err) {
      results[index].error = err.message;
      return { index, name: results[index].name, state: 'failed', error: err.message };
    }
  });

  // 1. Direct write for the configs we have permission for.
  const forceElevation = process.env.WARP_AMNEZIA_FORCE_ELEVATION === '1';
  for (const plan of plans) {
    if (plan.state === 'failed') continue;
    if (forceElevation) {
      plan.state = 'elevate';
      continue;
    }
    const target = path.join(CONFIG_DIR, `${plan.name}.conf`);
    try {
      fs.writeFileSync(target, plan.conf, { encoding: 'utf8', flag: 'wx' });
      plan.state = 'written';
    } catch (err) {
      if (err.code === 'EPERM' || err.code === 'EACCES' || err.code === 'EROFS') {
        plan.state = 'elevate';
      } else {
        plan.state = 'failed';
        plan.error = `не удалось записать файл конфига: ${err.message}`;
      }
    }
  }

  // 2. Wait until the AmneziaWG service encrypts the dropped configs.
  const written = plans.filter((p) => p.state === 'written');
  await Promise.all(
    written.map(async (plan) => {
      const ok = await waitForEncrypted(plan.name, migrationTimeoutMs);
      if (ok) {
        plan.state = 'imported';
      } else {
        const plainStillThere = fs.existsSync(path.join(CONFIG_DIR, `${plan.name}.conf`));
        plan.state = 'failed';
        plan.error = plainStillThere
          ? 'файл записан, но служба AmneziaWG не зашифровала его за 12 с — проверьте, что служба AmneziaWGManager запущена'
          : 'служба AmneziaWG удалила файл конфига — похоже, конфиг не принят';
      }
    })
  );

  // 3. Configs that need elevation: one UAC prompt per file, sequential.
  for (const plan of plans.filter((p) => p.state === 'elevate')) {
    const up = await importElevated(plan.name, plan.conf);
    if (!up.ok) {
      plan.state = 'failed';
      plan.error = up.error;
      continue;
    }
    const ok = await waitForEncrypted(plan.name, migrationTimeoutMs);
    if (ok) {
      plan.state = 'imported';
    } else {
      const plainStillThere = fs.existsSync(path.join(CONFIG_DIR, `${plan.name}.conf`));
      plan.state = 'failed';
      plan.error = plainStillThere
        ? 'файл скопирован, но служба AmneziaWG не зашифровала его — проверьте, что служба AmneziaWGManager запущена'
        : 'служба AmneziaWG удалила файл конфига — похоже, конфиг не принят';
    }
  }

  for (const plan of plans) {
    const r = results[plan.index];
    r.name = plan.name;
    r.ok = plan.state === 'imported';
    r.error = r.ok ? '' : plan.error || 'не удалось импортировать конфиг';
  }
  return { results };
}

module.exports = {
  CONFIG_DIR,
  configDir: () => CONFIG_DIR,
  installDir,
  detect,
  listNames,
  listEncryptedNames,
  sanitizeName,
  importMany,
};
