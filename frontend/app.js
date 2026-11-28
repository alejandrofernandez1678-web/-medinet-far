// Sin scripts en línea: permite una Content-Security-Policy estricta (script-src 'self').
fetch('/health', { cache: 'no-store' })
  .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
  .then(({ ok, d }) => {
    document.getElementById('estado').textContent = ok ? 'operativa' : 'degradada';
    document.getElementById('nodo').textContent = d.nodo || '—';  // textContent: sin riesgo de XSS
  })
  .catch(() => { document.getElementById('estado').textContent = 'sin conexión'; });
