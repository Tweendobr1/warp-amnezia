'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('warp', {
  init: () => ipcRenderer.invoke('app:init'),
  onState: (callback) => {
    const listener = (_event, state) => callback(state);
    ipcRenderer.on('state', listener);
    return () => ipcRenderer.removeListener('state', listener);
  },
  setSettings: (patch) => ipcRenderer.invoke('settings:set', patch),
  generate: () => ipcRenderer.invoke('configs:generate'),
  check: (id) => ipcRenderer.invoke('configs:check', id),
  checkAll: () => ipcRenderer.invoke('configs:checkAll'),
  scan: (id) => ipcRenderer.invoke('configs:scan', id),
  importOne: (id) => ipcRenderer.invoke('configs:import', id),
  importVerified: () => ipcRenderer.invoke('configs:importVerified'),
  importBest: () => ipcRenderer.invoke('configs:importBest'),
  copy: (id) => ipcRenderer.invoke('configs:copy', id),
  getConf: (id) => ipcRenderer.invoke('configs:get', id),
  exportOne: (id) => ipcRenderer.invoke('configs:export', id),
  exportVerified: () => ipcRenderer.invoke('configs:exportVerified'),
  remove: (id) => ipcRenderer.invoke('configs:delete', id),
  clearAll: () => ipcRenderer.invoke('configs:clear'),
  detectAmnezia: () => ipcRenderer.invoke('amnezia:detect'),
  openConfigFolder: () => ipcRenderer.invoke('amnezia:openFolder'),
});
