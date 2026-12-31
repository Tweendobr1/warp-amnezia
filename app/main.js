'use strict';

const { app, BrowserWindow, ipcMain, dialog, clipboard, Menu, shell } = require('electron');
const fs = require('node:fs');
const path = require('node:path');

const { Helper, cleanupStaleTemps } = require('./lib/helper');
const importer = require('./lib/importer');
const { Store } = require('./lib/store');
const { Manager } = require('./lib/manager');

const APP_NAME = 'WARP-Amnezia';
app.setName(APP_NAME);
if (process.env.WARP_AMNEZIA_USERDATA) {
  app.setPath('userData', path.resolve(process.env.WARP_AMNEZIA_USERDATA));
} else {
  app.setPath('userData', path.join(app.getPath('appData'), APP_NAME));
}

function resolveHelperPath() {
  if (process.env.WARP_PROBE_EXE) return path.resolve(process.env.WARP_PROBE_EXE);
  if (app.isPackaged) return path.join(process.resourcesPath, 'bin', 'warp-probe.exe');
  return path.join(__dirname, '..', 'bin', 'warp-probe.exe');
}

let mainWindow = null;
let store = null;
let helper = null;
let manager = null;
let helperVersion = '';
let lastAmnezia = null;

function broadcastState() {
  if (!manager) return;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('state', manager.snapshot());
  }
}

function safeBaseName(name) {
  const s = String(name || 'WARP').replace(/[^A-Za-z0-9_=+.-]/g, '-').replace(/^[.-]+/, '');
  return s.slice(0, 60) || 'WARP';
}

function writeUniqueConf(dir, baseName, content) {
  const base = safeBaseName(baseName);
  for (let i = 1; i < 1000; i++) {
    const candidate = i === 1 ? base : `${base}-${i}`;
    const file = path.join(dir, `${candidate}.conf`);
    try {
      fs.writeFileSync(file, content, { encoding: 'utf8', flag: 'wx' });
      return file;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
    }
  }
  throw new Error('не удалось подобрать свободное имя файла');
}

function registerIpc() {
  const handle = (channel, fn) => {
    ipcMain.handle(channel, async (_event, ...args) => {
      try {
        return await fn(...args);
      } catch (err) {
        console.error(`[ipc] ${channel}: ${err && err.message ? err.message : err}`);
        return { ok: false, error: String((err && err.message) || err) };
      }
    });
  };

  handle('app:init', async () => {
    lastAmnezia = await importer.detect();
    return {
      ok: true,
      state: manager.snapshot(),
      amnezia: lastAmnezia,
      helperVersion,
      appVersion: app.getVersion(),
      paths: {
        configDir: importer.configDir(),
        userData: app.getPath('userData'),
      },
    };
  });

  handle('settings:set', async (patch) => manager.updateSettings(patch || {}));

  handle('configs:generate', async () => manager.generate());
  handle('configs:check', async (id) => manager.check(String(id || '')));
  handle('configs:checkAll', async () => manager.checkAll());
  handle('configs:scan', async (id) => manager.scanNow(String(id || '')));
  handle('configs:delete', async (id) => manager.remove(String(id || '')));
  handle('configs:clear', async () => manager.clear());

  handle('configs:copy', async (id) => {
    const cfg = manager.find(String(id || ''));
    if (!cfg || !cfg.conf) return { ok: false, error: 'Конфиг не найден' };
    clipboard.writeText(cfg.conf);
    return { ok: true, name: cfg.name };
  });

  handle('configs:get', async (id) => {
    const cfg = manager.find(String(id || ''));
    if (!cfg || !cfg.conf) return { ok: false, error: 'Конфиг не найден' };
    return { ok: true, conf: cfg.conf, name: cfg.name, preset: cfg.preset };
  });

  handle('configs:import', async (id) => manager.importIds([String(id || '')]));
  handle('configs:importVerified', async () => manager.importVerified());
  handle('configs:importBest', async () => manager.importBest());

  handle('configs:export', async (id) => {
    const cfg = manager.find(String(id || ''));
    if (!cfg || !cfg.conf) return { ok: false, error: 'Конфиг не найден' };
    const defaultPath = path.join(app.getPath('documents'), `${safeBaseName(cfg.name)}.conf`);
    const res = await dialog.showSaveDialog(mainWindow, {
      title: 'Сохранить конфиг AmneziaWG',
      defaultPath,
      filters: [{ name: 'AmneziaWG / WireGuard', extensions: ['conf'] }],
    });
    if (res.canceled || !res.filePath) return { ok: false, canceled: true };
    let target = res.filePath;
    if (!path.extname(target)) target += '.conf';
    fs.writeFileSync(target, cfg.conf, 'utf8');
    return { ok: true, path: target };
  });

  handle('configs:exportVerified', async () => {
    const verified = store.state.configs.filter((c) => c.status === 'verified' && c.probe && c.probe.ok && c.conf);
    if (!verified.length) return { ok: false, error: 'Нет проверенных конфигов для экспорта' };
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Куда сохранить проверенные конфиги',
      properties: ['openDirectory', 'createDirectory'],
    });
    if (res.canceled || !res.filePaths || !res.filePaths.length) return { ok: false, canceled: true };
    const dir = res.filePaths[0];
    const files = [];
    const errors = [];
    for (const cfg of verified) {
      try {
        files.push(path.basename(writeUniqueConf(dir, cfg.name, cfg.conf)));
      } catch (err) {
        errors.push(`${cfg.name}: ${err.message}`);
      }
    }
    return { ok: files.length > 0, count: files.length, dir, files, errors };
  });

  handle('amnezia:detect', async () => {
    lastAmnezia = await importer.detect();
    return { ok: true, amnezia: lastAmnezia };
  });

  handle('amnezia:openFolder', async () => {
    const dir = importer.configDir();
    if (!fs.existsSync(dir)) return { ok: false, error: 'Каталог конфигураций не найден' };
    const err = await shell.openPath(dir);
    return err ? { ok: false, error: err } : { ok: true };
  });
}

function createWindow() {
  const iconFile = path.join(__dirname, '..', 'build', 'icon.ico');
  mainWindow = new BrowserWindow({
    width: 1320,
    height: 940,
    minWidth: 1000,
    minHeight: 680,
    show: false,
    backgroundColor: '#EFE9DD',
    title: 'WARP × Amnezia',
    icon: fs.existsSync(iconFile) ? iconFile : undefined,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      spellcheck: false,
    },
  });
  Menu.setApplicationMenu(null);

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file:')) event.preventDefault();
  });
  mainWindow.webContents.once('did-finish-load', () => {
    if (!manager) return;
    manager.startupCheck().catch((err) => {
      console.error('[startup] check failed:', err && err.message ? err.message : err);
    });
  });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    cleanupStaleTemps();
    helper = new Helper(resolveHelperPath());
    helperVersion = await helper.version();
    store = new Store(path.join(app.getPath('userData'), 'state.json'));
    manager = new Manager({
      store,
      helper,
      importer,
      emit: broadcastState,
    });
    manager.reconcileImported();
    registerIpc();
    createWindow();
  });

  app.on('window-all-closed', () => {
    app.quit();
  });
}
