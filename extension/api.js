// Shared by the service worker and extension pages. The pairing token is a
// local bootstrap credential stored in chrome.storage.local; LLM keys never
// reach the extension.
const CSA_API = 'http://127.0.0.1:8787';

class BackendError extends Error {
  constructor(message, status, body) { super(message); this.status = status; this.body = body; }
}

async function csaApi(path, { method = 'GET', body } = {}) {
  const { pairingToken } = await chrome.storage.local.get('pairingToken');
  if (!pairingToken) throw new BackendError('Pairing token not set. Open the popup settings.', 0);
  let res;
  try {
    res = await fetch(`${CSA_API}${path}`, {
      method,
      headers: { authorization: `Bearer ${pairingToken}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new BackendError('Backend offline (http://127.0.0.1:8787). Start it with npm start.', 0);
  }
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok && res.status !== 409) throw new BackendError(data?.error || `Backend error ${res.status}`, res.status, data);
  return { status: res.status, data };
}

// Safe DOM helper: text only, never innerHTML.
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
