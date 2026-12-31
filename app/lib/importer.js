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
const REMOVE_PS1 = path.join(SCRIPT_DIR, 'remove-elevated.ps1');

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

// Same as listNames(), but returns null when the directory cannot be read at
// all. Callers use this to tell "AmneziaWG has no configs" apart from
// "AmneziaWG is not installed / inaccessible" before clearing state.
function listNamesSafe() {
  try {
    fs.readdirSync(CONFIG_DIR);
  } catch {
    return null;
  }
  return listNames();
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

// Elevated removal: stops the tunnel service (AmneziaWGTunnel$<name>) if it is
// running, deletes the service entry and removes the config files. The script
// receives a JSON manifest and writes a JSON result array, so callers never
// have to parse localized PowerShell error text.
function writeRemoveScript() {
  fs.mkdirSync(SCRIPT_DIR, { recursive: true });
  const content = [
    'param([Parameter(Mandatory=$true)][string]$Manifest, [Parameter(Mandatory=$true)][string]$Result)',
    "$ErrorActionPreference = 'Continue'",
    '$utf8 = New-Object System.Text.UTF8Encoding($false)',
    '$raw = [System.IO.File]::ReadAllText($Manifest, [System.Text.Encoding]::UTF8)',
    '$items = @((ConvertFrom-Json -InputObject $raw).items)',
    '$out = @()',
    'foreach ($item in $items) {',
    '  $name = [string]$item.name',
    "  $svcName = 'AmneziaWGTunnel$' + $name",
    '  $svcBlocked = $false',
    "  $svcError = ''",
    '  try {',
    '    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue',
    '    if ($null -ne $svc) {',
    "      if ($svc.Status -ne 'Stopped') {",
    '        try {',
    '          Stop-Service -Name $svcName -Force -ErrorAction Stop',
    "          $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(8))",
    '        } catch { $svcError = [string]$_.Exception.Message }',
    '      }',
    '      try { & sc.exe delete $svcName 2>$null | Out-Null } catch {}',
    '      Start-Sleep -Milliseconds 250',
    '      $left = Get-Service -Name $svcName -ErrorAction SilentlyContinue',
    "      if ($null -ne $left -and $left.Status -ne 'Stopped') {",
    '        $svcBlocked = $true',
    "        if (-not $svcError) { $svcError = 'служба туннеля не остановилась' }",
    '      }',
    '    }',
    '  } catch { $svcBlocked = $true; $svcError = [string]$_.Exception.Message }',
    '  $ok = $true',
    "  $err = ''",
    '  foreach ($p in @($item.paths)) {',
    '    try {',
    '      if (Test-Path -LiteralPath $p) { [System.IO.File]::Delete($p) }',
    "      if (Test-Path -LiteralPath $p) { $ok = $false; if (-not $err) { $err = 'файл не удалился' } }",
    "    } catch { $ok = $false; if (-not $err) { $err = [string]$_.Exception.Message } }",
    '  }',
    "  if ($svcBlocked) { $ok = $false; if (-not $err) { $err = 'не удалось остановить туннель в AmneziaWG: ' + $svcError } }",
    '  $out += [pscustomobject]@{ name = $name; ok = [bool]$ok; error = [string]$err }',
    '}',
    '$json = ConvertTo-Json -InputObject @($out) -Compress',
    '[System.IO.File]::WriteAllText($Result, $json, $utf8)',
    'if (@($out | Where-Object { -not $_.ok }).Count -gt 0) { exit 1 } else { exit 0 }',
    '',
  ].join('\r\n');
  // Windows PowerShell 5.1 reads BOM-less scripts as ANSI, so the Cyrillic
  // messages below would break parsing without the UTF-8 BOM.
  fs.writeFileSync(REMOVE_PS1, `\uFEFF${content}`, 'utf8');
}

function configPathsForName(name) {
  return [path.join(CONFIG_DIR, `${name}.conf.dpapi`), path.join(CONFIG_DIR, `${name}.conf`)];
}

// Best-effort direct stop of AmneziaWG tunnel services for the given config
// names. Returns Map<name, {existed, stopped, error}>. When the process is not
// elevated and a service exists, stopping fails with access denied — callers
// then retry through the UAC-elevated removal script.
async function stopTunnelServices(names) {
  const out = new Map();
  if (!names.length) return out;
  const script = `
$ErrorActionPreference = 'SilentlyContinue'
$names = ConvertFrom-Json -InputObject @'
${JSON.stringify(names)}
'@
$out = @()
foreach ($n in @($names)) {
  $name = [string]$n
  $svcName = 'AmneziaWGTunnel$' + $name
  $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
  if ($null -eq $svc) {
    $out += [pscustomobject]@{ name = $name; existed = $false; stopped = $true; error = '' }
    continue
  }
  $err = ''
  try {
    if ($svc.Status -ne 'Stopped') {
      Stop-Service -Name $svcName -Force -ErrorAction Stop
      $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(8))
    }
  } catch { $err = [string]$_.Exception.Message }
  if (-not $err) {
    try { & sc.exe delete $svcName 2>$null | Out-Null } catch {}
  }
  $out += [pscustomobject]@{ name = $name; existed = $true; stopped = [bool](-not $err); error = [string]$err }
}
ConvertTo-Json -InputObject @($out) -Compress
`;
  const res = await runPowerShell(script, 30000);
  try {
    const parsed = JSON.parse((res.stdout || '[]').replace(/^\uFEFF/, ''));
    for (const item of Array.isArray(parsed) ? parsed : [parsed]) {
      if (item && item.name) out.set(String(item.name), item);
    }
  } catch {
    // PowerShell unavailable: treat as "no services found" and let file
    // deletion / the elevated fallback decide.
  }
  return out;
}

async function removeElevated(items) {
  const out = new Map();
  const token = crypto.randomBytes(6).toString('hex');
  const manifest = path.join(SCRIPT_DIR, `remove-${token}.json`);
  const resultPath = path.join(SCRIPT_DIR, `remove-${token}.out.json`);
  try {
    fs.mkdirSync(SCRIPT_DIR, { recursive: true });
    writeRemoveScript();
    fs.writeFileSync(manifest, JSON.stringify({ items }), 'utf8');
    try {
      fs.unlinkSync(resultPath);
    } catch {
      // ignore
    }
  } catch (err) {
    for (const it of items) {
      out.set(it.name, { name: it.name, ok: false, error: `не удалось подготовить удаление: ${err.message}` });
    }
    return out;
  }

  const inner = [
    '-NoProfile',
    '-NonInteractive',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    `"${REMOVE_PS1}"`,
    '-Manifest',
    `"${manifest}"`,
    '-Result',
    `"${resultPath}"`,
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
    const res = await runPowerShell(outer, 120000);
    const code = res.error && typeof res.error.code === 'number' ? res.error.code : 0;
    let list = [];
    try {
      const text = fs.readFileSync(resultPath, 'utf8').replace(/^\uFEFF/, '');
      const parsed = JSON.parse(text);
      list = Array.isArray(parsed) ? parsed : parsed ? [parsed] : [];
    } catch {
      list = [];
    }
    for (const it of list) {
      if (it && it.name) {
        out.set(String(it.name), { name: String(it.name), ok: !!it.ok, error: String(it.error || '') });
      }
    }
    for (const item of items) {
      if (out.has(item.name)) continue;
      let error;
      if (code === 1223) {
        error = 'нужны права администратора: подтвердите запрос UAC или запустите приложение от имени администратора';
      } else if (res.error) {
        error = `удаление с правами администратора завершилось с кодом ${code}`;
      } else {
        error = 'не удалось получить результат удаления';
      }
      out.set(item.name, { name: item.name, ok: false, error });
    }
  } finally {
    try {
      fs.unlinkSync(manifest);
    } catch {
      // ignore
    }
    try {
      fs.unlinkSync(resultPath);
    } catch {
      // ignore
    }
  }
  return out;
}

/**
 * Removes configs previously imported into AmneziaWG. Both the encrypted
 * .conf.dpapi and a pending plain .conf are deleted; a running tunnel service
 * for the config is stopped first. If the app is not elevated, a single UAC
 * prompt covers the whole batch.
 * @param {string[]} rawNames
 * @returns {Promise<{results: {name: string, ok: boolean, error: string}[]}>}
 */
async function removeNames(rawNames) {
  const unique = [];
  const seen = new Set();
  for (const raw of rawNames || []) {
    const name = String(raw || '');
    if (!name || !VALID_NAME.test(name)) continue;
    if (seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    unique.push(name);
  }
  const results = unique.map((name) => ({ name, ok: false, error: '' }));
  if (!unique.length) return { results };
  const byName = new Map(results.map((r) => [r.name, r]));

  if (!fs.existsSync(CONFIG_DIR)) {
    for (const r of results) r.ok = true;
    return { results };
  }

  const svc = await stopTunnelServices(unique);
  const forceElevation = process.env.WARP_AMNEZIA_FORCE_ELEVATION === '1';
  const needElevation = [];

  for (const name of unique) {
    const r = byName.get(name);
    const paths = configPathsForName(name);
    const existing = paths.filter((p) => fs.existsSync(p));
    const s = svc.get(name);
    const svcBlocked = !!(s && s.existed && s.stopped === false);

    if ((forceElevation && (existing.length || svcBlocked)) || svcBlocked) {
      needElevation.push({ name, paths });
      continue;
    }

    let failed = false;
    for (const p of existing) {
      try {
        fs.unlinkSync(p);
      } catch (err) {
        if (err && err.code === 'ENOENT') continue;
        failed = true;
        break;
      }
    }
    if (failed) {
      needElevation.push({ name, paths });
      continue;
    }
    r.ok = true;
  }

  if (needElevation.length) {
    const elevated = await removeElevated(needElevation);
    for (const item of needElevation) {
      const r = byName.get(item.name);
      const er = elevated.get(item.name);
      if (er && er.ok) {
        r.ok = true;
        r.error = '';
      } else {
        r.ok = false;
        r.error = (er && er.error) || 'не удалось удалить конфиг из AmneziaWG';
      }
    }
  }

  for (const r of results) {
    if (!r.ok) continue;
    if (configPathsForName(r.name).some((p) => fs.existsSync(p))) {
      r.ok = false;
      r.error = 'файл конфига всё ещё существует';
    }
  }
  return { results };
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
  listNamesSafe,
  listEncryptedNames,
  sanitizeName,
  importMany,
  removeNames,
};
