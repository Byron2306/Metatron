/**
 * Seraph AI Browser Defender - Background Service Worker
 * Uses configurable SERAPH backend URL (default https://127.0.0.1:3443, fallback http://127.0.0.1:8001)
 * with optional Bearer auth token from chrome.storage.local, dynamic blocklist sync,
 * and local phishing heuristics.
 */

const DEFAULT_SERAPH_API = 'https://127.0.0.1:3443';
const FALLBACK_SERAPH_API = 'http://127.0.0.1:8001';

let seraphApiUrl = DEFAULT_SERAPH_API;
let seraphAuthToken = '';
let syncedBlocklist = new Map();
let alertQueue = [];
let isProcessing = false;

function loadConfig() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['seraphApiUrl', 'seraphAuthToken', 'enabled'], (data) => {
      if (data.seraphApiUrl && typeof data.seraphApiUrl === 'string') {
        seraphApiUrl = data.seraphApiUrl.replace(/\/+$/, '');
      }
      if (data.seraphAuthToken && typeof data.seraphAuthToken === 'string') {
        seraphAuthToken = data.seraphAuthToken.trim();
      }
      resolve({ enabled: data.enabled !== false, seraphApiUrl, seraphAuthToken });
    });
  });
}

function buildHeaders() {
  const headers = { 'Content-Type': 'application/json' };
  if (seraphAuthToken) {
    headers['Authorization'] = `Bearer ${seraphAuthToken}`;
  }
  return headers;
}

async function apiFetch(path, options = {}) {
  await loadConfig();
  const opts = { ...options, headers: { ...buildHeaders(), ...(options.headers || {}) } };
  try {
    const resp = await fetch(`${seraphApiUrl}${path}`, opts);
    return resp;
  } catch (err) {
    if (seraphApiUrl === DEFAULT_SERAPH_API) {
      return fetch(`${FALLBACK_SERAPH_API}${path}`, opts);
    }
    throw err;
  }
}

function localPhishingCheck(urlObj) {
  const host = (urlObj.hostname || '').toLowerCase();
  const full = urlObj.href.toLowerCase();
  if (!host || host === 'localhost' || host === '127.0.0.1' || host.endsWith('.local') || host.endsWith('.ts.net')) {
    return null;
  }
  if (syncedBlocklist.has(host)) {
    return { reason: syncedBlocklist.get(host), type: 'blocked_navigation', severity: 'high' };
  }
  if (host.includes('xn--')) {
    return { reason: 'IDN punycode homograph domain detected', type: 'phishing_blocked', severity: 'high' };
  }
  const ipRegex = /^\d{1,3}(\.\d{1,3}){3}$/;
  if (ipRegex.test(host) && /(login|signin|verify|account|wallet|password)/i.test(full)) {
    return { reason: 'Credential lure on raw IP literal host', type: 'phishing_blocked', severity: 'high' };
  }
  return null;
}

async function syncBlocklist() {
  try {
    const resp = await apiFetch('/api/extension/blocklist', { method: 'GET' });
    if (resp && resp.ok) {
      const data = await resp.json();
      const next = new Map();
      for (const entry of data.domains || []) {
        if (entry && entry.domain) {
          next.set(String(entry.domain).toLowerCase(), String(entry.reason || 'Blocked by SERAPH'));
        }
      }
      syncedBlocklist = next;
      chrome.storage.local.set({ lastSync: Date.now(), blocklistSize: next.size });
    }
  } catch (_e) {
    // Backend unreachable; keep cached blocklist
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({
    enabled: true,
    seraphApiUrl: DEFAULT_SERAPH_API,
    blockedCount: 0,
    alertsCount: 0,
    lastSync: Date.now(),
  });
  syncBlocklist();
});

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const cfg = await loadConfig();
  if (!cfg.enabled) return;

  try {
    const urlObj = new URL(details.url);
    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') return;
    const domain = urlObj.hostname.toLowerCase();

    const localHit = localPhishingCheck(urlObj);
    let blockedReason = localHit ? localHit.reason : null;
    let alertType = localHit ? localHit.type : 'blocked_navigation';

    if (!blockedReason) {
      const response = await apiFetch('/api/extension/check-domain', {
        method: 'POST',
        body: JSON.stringify({ domain, url: details.url }),
      });
      if (response && response.ok) {
        const result = await response.json();
        if (result.is_malicious) {
          blockedReason = result.reason || 'Malicious domain detected by SERAPH';
        }
      }
    }

    if (blockedReason) {
      chrome.tabs.update(details.tabId, {
        url: chrome.runtime.getURL(
          `blocked.html?domain=${encodeURIComponent(domain)}&reason=${encodeURIComponent(blockedReason)}`
        ),
      });
      chrome.storage.local.get('blockedCount', (data) =>
        chrome.storage.local.set({ blockedCount: (data.blockedCount || 0) + 1 })
      );
      queueAlert({
        type: alertType,
        domain,
        url: details.url,
        reason: blockedReason,
        severity: 'high',
        timestamp: Date.now(),
      });
    }
  } catch (_e) {
    // Non-fatal navigation check error
  }
});

function queueAlert(alert) {
  alertQueue.push(alert);
  chrome.storage.local.get('alertsCount', (data) =>
    chrome.storage.local.set({ alertsCount: (data.alertsCount || 0) + 1 })
  );
  processAlertQueue();
}

async function processAlertQueue() {
  if (isProcessing || alertQueue.length === 0) return;
  isProcessing = true;
  const alerts = alertQueue.splice(0, 10);
  try {
    await apiFetch('/api/extension/report-alerts', {
      method: 'POST',
      body: JSON.stringify({ alerts }),
    });
  } catch (_e) {
    alertQueue.unshift(...alerts);
  }
  isProcessing = false;
  if (alertQueue.length > 0) setTimeout(processAlertQueue, 1000);
}

chrome.alarms.create('sync', { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'sync') {
    syncBlocklist();
    processAlertQueue();
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SUSPICIOUS_SCRIPT') {
    queueAlert({
      type: 'suspicious_script',
      url: sender.tab?.url,
      domain: sender.tab?.url ? new URL(sender.tab.url).hostname : 'unknown',
      tabId: sender.tab?.id,
      script: message.script,
      severity: 'medium',
      timestamp: Date.now(),
    });
    sendResponse({ received: true });
  } else if (message.type === 'SYNC_NOW') {
    syncBlocklist().then(() => sendResponse({ synced: true, count: syncedBlocklist.size }));
    return true;
  }
  return true;
});
