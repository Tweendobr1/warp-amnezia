'use strict';

// Builds the portable Windows application with @electron/packager.
// Usage: npm run package
// Result: dist/WARP-Amnezia-win32-x64/WARP-Amnezia.exe

const fs = require('node:fs');
const path = require('node:path');
const { packager } = require('@electron/packager');

const ROOT = path.resolve(__dirname, '..');
const pkg = require(path.join(ROOT, 'package.json'));

const APP_NAME = 'WARP-Amnezia';
const OUT_DIR = path.join(ROOT, 'dist');

async function main() {
  const helperExe = path.join(ROOT, 'bin', 'warp-probe.exe');
  const icon = path.join(ROOT, 'build', 'icon.ico');
  if (!fs.existsSync(helperExe)) {
    throw new Error('bin/warp-probe.exe не найден — соберите помощник из каталога helper/');
  }
  if (!fs.existsSync(icon)) {
    throw new Error('build/icon.ico не найден — выполните python scripts/make-icon.py');
  }

  const ignore = [
    /^\/?dist($|\/)/,
    /^\/?helper($|\/)/,
    /^\/?scripts($|\/)/,
    /^\/?build($|\/)/,
    /^\/?bin($|\/)/,
    /^\/?node_modules($|\/)/,
    /^\/?README\.md$/,
    /^\/?package-lock\.json$/,
    /^\/?\.gitignore$/,
    /^\/?\.git($|\/)/,
  ];

  const appPaths = await packager({
    dir: ROOT,
    out: OUT_DIR,
    name: APP_NAME,
    executableName: APP_NAME,
    platform: 'win32',
    arch: 'x64',
    appVersion: pkg.version,
    buildVersion: pkg.version,
    icon,
    asar: true,
    prune: true,
    overwrite: true,
    quiet: true,
    ignore,
    // A directory is copied as resources/bin/warp-probe.exe; main.js resolves
    // the helper at <resources>/bin/warp-probe.exe in packaged builds.
    extraResource: [path.join(ROOT, 'bin')],
    appCopyright: 'MIT License',
    win32metadata: {
      CompanyName: 'WARP-Amnezia',
      FileDescription: 'WARP × Amnezia — генератор и честная проверка конфигов Cloudflare WARP для AmneziaWG',
      ProductName: 'WARP Amnezia',
      OriginalFilename: `${APP_NAME}.exe`,
      InternalName: APP_NAME,
      ShortcutName: 'WARP Amnezia',
    },
  });

  for (const appPath of appPaths) {
    const exe = path.join(appPath, `${APP_NAME}.exe`);
    const helper = path.join(appPath, 'resources', 'bin', 'warp-probe.exe');
    const asar = path.join(appPath, 'resources', 'app.asar');
    const ok = fs.existsSync(exe) && fs.existsSync(helper) && fs.existsSync(asar);
    console.log(`${ok ? 'OK ' : 'BAD'} ${appPath}`);
    console.log(`    exe:    ${exe}`);
    console.log(`    helper: ${helper} (${Math.round(fs.statSync(helper).size / 1024)} КБ)`);
    if (!ok) process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('package failed:', err && err.stack ? err.stack : err);
  process.exit(1);
});
