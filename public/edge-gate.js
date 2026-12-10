(function () {
  'use strict';

  const appEl = document.getElementById('edge-gate-app');
  const form = document.getElementById('edge-gate-form');
  const birthYearEl = document.getElementById('gate-birth-year');
  const ageChk = document.getElementById('gate-age-confirm');
  const consentChk = document.getElementById('gate-consent-confirm');
  const statusEl = document.getElementById('gate-status');

  if (!appEl || !form) return;
  const siteId = appEl.getAttribute('data-site-id') || '';

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (statusEl) {
      statusEl.className = 'gate-status';
      statusEl.textContent = 'Minting cryptographic HMAC-SHA256 edge token…';
    }

    try {
      const birthYearVal = birthYearEl && birthYearEl.value ? Number(birthYearEl.value) : null;
      const res = await fetch(`/api/sites/${encodeURIComponent(siteId)}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({
          ageConfirmed: Boolean(ageChk && ageChk.checked),
          consentAccepted: Boolean(consentChk && consentChk.checked),
          birthYear: birthYearVal
        })
      });
      const data = await res.json();
      if (!res.ok) {
        if (statusEl) {
          statusEl.className = 'gate-status is-error';
          statusEl.textContent = data.error || 'Verification failed — 0 protected bytes released.';
        }
        return;
      }
      if (statusEl) {
        statusEl.className = 'gate-status is-ok';
        statusEl.textContent = `Token verified (${data.tokenPreview}). Reloading unlocked payload…`;
      }
      window.location.reload();
    } catch (err) {
      if (statusEl) {
        statusEl.className = 'gate-status is-error';
        statusEl.textContent = `Error: ${err.message}`;
      }
    }
  });
})();
