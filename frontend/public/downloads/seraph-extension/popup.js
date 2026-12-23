document.addEventListener('DOMContentLoaded', () => {
  const urlInput = document.getElementById('seraphApiUrl');
  const tokenInput = document.getElementById('seraphAuthToken');
  const saveBtn = document.getElementById('saveConfig');
  const blockedEl = document.getElementById('blockedCount');
  const alertsEl = document.getElementById('alertsCount');
  const statusEl = document.getElementById('statusMessage');

  chrome.storage.local.get(
    ['seraphApiUrl', 'seraphAuthToken', 'blockedCount', 'alertsCount', 'blocklistSize'],
    (data) => {
      if (urlInput) urlInput.value = data.seraphApiUrl || 'https://127.0.0.1:3443';
      if (tokenInput) tokenInput.value = data.seraphAuthToken || '';
      if (blockedEl) blockedEl.textContent = String(data.blockedCount || 0);
      if (alertsEl) alertsEl.textContent = String(data.alertsCount || 0);
    }
  );

  if (saveBtn) {
    saveBtn.addEventListener('click', () => {
      const seraphApiUrl = (urlInput?.value || 'https://127.0.0.1:3443').trim().replace(/\/+$/, '');
      const seraphAuthToken = (tokenInput?.value || '').trim();
      chrome.storage.local.set({ seraphApiUrl, seraphAuthToken }, () => {
        chrome.runtime.sendMessage({ type: 'SYNC_NOW' }, () => {
          if (statusEl) statusEl.textContent = 'Saved & synced with SERAPH backend.';
        });
      });
    });
  }
});
