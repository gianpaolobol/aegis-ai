// Copyright 2026 Gian Paolo Franceschini. See LICENSE.
// [Codex] Browser-specific advisory; no network, history or storage.
const unavailable = () => ({status: 'unavailable', reasons: []});
export function assess(raw) {
  if (typeof raw !== 'string' || raw.length < 1 || raw.length > 2048 ||
      /[\u0000-\u0020\u007f\\]/u.test(raw) || !/^https?:\/\//i.test(raw)) return unavailable();
  let url;
  try { url = new URL(raw); } catch { return unavailable(); }
  if (!url.hostname || !['http:', 'https:'].includes(url.protocol)) return unavailable();
  const reasons = [];
  if (url.protocol === 'http:') reasons.push('Unencrypted HTTP');
  if (url.username || url.password) reasons.push('Embedded credentials');
  if (/^\[.*\]$|^(?:\d{1,3}\.){3}\d{1,3}$/u.test(url.hostname)) reasons.push('IP address host');
  if (url.hostname.split('.').some(label => label.startsWith('xn--'))) reasons.push('Internationalized domain');
  if (url.port) reasons.push('Nonstandard port');
  return {status: reasons.length ? 'review' : 'no-selected-indicators', reasons};
}
export async function inspect(query) {
  try {
    const tabs = await query({active: true, currentWindow: true});
    if (!Array.isArray(tabs) || tabs.length !== 1) return unavailable();
    const tab = tabs[0];
    if (!tab || tab.active !== true || tab.status !== 'complete' || tab.pendingUrl) return unavailable();
    return assess(tab.url);
  } catch { return unavailable(); }
}
export function message(report) {
  if (report.status === 'unavailable') return 'Unavailable. No safety conclusion.';
  if (report.status === 'review') return 'Review: ' + report.reasons.join('; ') + '. No safety conclusion.';
  return 'No selected structural indicators. This does not establish safety.';
}
export function wire(button, output, query) {
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    button.disabled = true;
    output.textContent = 'Checking local tab snapshot...';
    try { output.textContent = message(await inspect(query)); }
    finally { button.disabled = false; }
  });
}
if (typeof document !== 'undefined') {
  wire(document.getElementById('check'), document.getElementById('result'),
       options => chrome.tabs.query(options));
}
