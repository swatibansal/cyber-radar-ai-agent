// Shared by extension pages. All data lives in the service worker; pages ask
// it through runtime messages. API keys typed into Settings are sent once to
// the worker (in-process IPC, never the network) and encrypted there.
class ApiError extends Error {
  constructor(message, status, body) { super(message); this.status = status; this.body = body; }
}

async function csaApi(path, { method = 'GET', body } = {}) {
  let res;
  try { res = await chrome.runtime.sendMessage({ type: 'api', method, path, body: body ?? null }); }
  catch { throw new ApiError('The extension is starting up. Try again in a moment.', 0); }
  if (!res || res.error && res.status == null) throw new ApiError(res?.error ?? 'No response from the extension', 0);
  if (res.status >= 400) throw new ApiError(res.data?.error || `Error ${res.status}`, res.status, res.data);
  return res;
}

// Links shown to the user must point at an official source host this
// extension is allowed to read (from the manifest), over https.
const SOURCE_HOSTS = new Set((chrome.runtime.getManifest().host_permissions ?? []).map((p) => { try { return new URL(p.replace('/*', '/')).host; } catch { return null; } }).filter(Boolean));
function safeLink(u) {
  try {
    const x = new URL(u);
    return x.protocol === 'https:' && SOURCE_HOSTS.has(x.host) ? el('a', { href: x.href, target: '_blank', rel: 'noopener noreferrer' }, x.href) : null;
  } catch { return null; }
}

// Safe DOM helper: text only, no HTML parsing.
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
