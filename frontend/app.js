// Frontend del módulo FAR (MediNet-Core).
// Controles: sin scripts en línea (CSP script-src 'self'), todo el contenido dinámico se inserta con
// textContent (sin innerHTML => sin XSS), token solo en memoria (no localStorage), llamadas same-origin por HTTPS.
'use strict';

const API = '/api/v1';
const estado = { token: null, usuario: null, medicamentos: [], receta: null };
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

// ------------------------------------------------------------------ utilidades
function el(tag, texto, clase) {
  const e = document.createElement(tag);
  if (texto !== undefined && texto !== null) e.textContent = String(texto);
  if (clase) e.className = clase;
  return e;
}

function fila(celdas) {
  const tr = document.createElement('tr');
  celdas.forEach((c) => {
    if (c instanceof Node) { const td = document.createElement('td'); td.appendChild(c); tr.appendChild(td); }
    else if (c && typeof c === 'object') { tr.appendChild(el('td', c.t, c.c)); }
    else tr.appendChild(el('td', c));
  });
  return tr;
}

function vaciar(nodo) { while (nodo.firstChild) nodo.removeChild(nodo.firstChild); }

function mensaje(nodo, texto, tipo) {
  nodo.textContent = texto || '';
  nodo.className = 'msg' + (tipo ? ' ' + tipo : '');
}

function datosForm(form) {
  const d = {};
  new FormData(form).forEach((v, k) => { d[k] = v; });
  return d;
}

async function api(ruta, opciones = {}) {
  const cab = { 'Content-Type': 'application/json' };
  if (estado.token) cab.Authorization = 'Bearer ' + estado.token;
  const r = await fetch(ruta.startsWith('/api') ? ruta : API + ruta, {
    method: opciones.method || 'GET', headers: cab, cache: 'no-store',
    body: opciones.body ? JSON.stringify(opciones.body) : undefined,
  });
  const nodo = r.headers.get('X-Served-By');
  if (nodo) $('#chip-nodo').textContent = 'Nodo: ' + nodo;
  let cuerpo = null;
  try { cuerpo = await r.json(); } catch (_) { /* respuesta sin JSON */ }
  if (r.status === 401 && estado.token) { salir('La sesión expiró o el token fue rechazado.'); }
  if (!r.ok) {
    const err = new Error((cuerpo && cuerpo.detail) || ('Error HTTP ' + r.status));
    err.status = r.status;
    err.errores = cuerpo && cuerpo.errores;
    throw err;
  }
  return cuerpo;
}

function textoError(e) {
  if (e.errores && e.errores.length) return e.message + ': ' + e.errores.map((x) => x.campo).join(', ');
  return (e.status ? e.status + ' · ' : '') + e.message;
}

// RUT chileno: validación local de cortesía (el backend vuelve a validar: nunca se confía en el cliente)
function rutValido(rut) {
  const m = rut.replace(/\./g, '').trim().toUpperCase().match(/^(\d{7,8})-([\dK])$/);
  if (!m) return false;
  let suma = 0; let f = 2;
  for (let i = m[1].length - 1; i >= 0; i -= 1) { suma += Number(m[1][i]) * f; f = f === 7 ? 2 : f + 1; }
  const r = 11 - (suma % 11);
  return (r === 11 ? '0' : r === 10 ? 'K' : String(r)) === m[2];
}

function decodificarJwt(token) {
  const parte = (p) => JSON.parse(decodeURIComponent(escape(atob(p.replace(/-/g, '+').replace(/_/g, '/')))));
  const [h, p] = token.split('.');
  return { cabecera: parte(h), datos: parte(p) };
}

const esGestor = () => estado.usuario && ['ADMIN', 'QUIMICO_FARMACEUTICO'].includes(estado.usuario.rol);

// ------------------------------------------------------------------ salud del servicio
async function salud() {
  try {
    const r = await fetch('/health', { cache: 'no-store' });
    const d = await r.json();
    $('#chip-api').textContent = 'API: ' + (r.ok ? 'operativa' : 'degradada');
    $('#chip-api').className = 'chip ' + (r.ok ? 'verde' : 'rojo');
    $('#chip-nodo').textContent = 'Nodo: ' + (d.nodo || '—');
  } catch (_) {
    $('#chip-api').textContent = 'API: sin conexión';
    $('#chip-api').className = 'chip rojo';
  }
}

// ------------------------------------------------------------------ sesión
$('#form-login').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = $('#msg-login');
  mensaje(msg, 'Autenticando con IAM…');
  try {
    const d = datosForm(ev.target);
    const t = await api('/auth/login', { method: 'POST', body: { email: d.email, password: d.password } });
    estado.token = t.access_token;
    ev.target.reset();
    estado.usuario = await api('/auth/yo');
    entrar();
  } catch (e) {
    estado.token = null;
    mensaje(msg, e.status === 423 ? 'Cuenta bloqueada temporalmente.' : e.status === 502
      ? 'IAM no disponible.' : 'Credenciales inválidas.', 'error');
  }
});

function entrar() {
  $('#vista-login').classList.add('oculto');
  $('#vista-app').classList.remove('oculto');
  $('#btn-salir').classList.remove('oculto');
  const chip = $('#chip-usuario');
  chip.textContent = estado.usuario.email + ' · ' + estado.usuario.rol;
  chip.classList.remove('oculto');
  $$('#pestanas button').forEach((b) => {
    const roles = b.dataset.roles;
    b.classList.toggle('oculto', Boolean(roles) && !roles.split(' ').includes(estado.usuario.rol));
  });
  $$('.solo-gestor').forEach((n) => n.classList.toggle('oculto', !esGestor()));
  mostrarTab('stock');
}

function salir(texto) {
  estado.token = null; estado.usuario = null;
  $('#vista-app').classList.add('oculto');
  $('#vista-login').classList.remove('oculto');
  $('#btn-salir').classList.add('oculto');
  $('#chip-usuario').classList.add('oculto');
  mensaje($('#msg-login'), texto || '', texto ? 'error' : '');
}
$('#btn-salir').addEventListener('click', () => salir());

// ------------------------------------------------------------------ pestañas
const cargadores = {
  stock: cargarStock, recetas: () => cargarMedicamentosSelect(), despacho: () => {},
  auditoria: cargarAuditoria, integraciones: cargarIntegraciones, admin: () => {},
};

function mostrarTab(nombre) {
  $$('#pestanas button').forEach((b) => b.classList.toggle('activa', b.dataset.tab === nombre));
  $$('.tab').forEach((t) => t.classList.toggle('oculto', t.id !== 'tab-' + nombre));
  cargadores[nombre]();
}
$('#pestanas').addEventListener('click', (ev) => { if (ev.target.dataset.tab) mostrarTab(ev.target.dataset.tab); });

// ------------------------------------------------------------------ stock
function nivel(m) {
  if (m.stock_total <= m.stock_minimo) return { t: 'CRÍTICO', c: 'critico' };
  if (m.stock_total <= m.stock_minimo * 1.5) return { t: 'BAJO', c: 'bajo' };
  return { t: 'NORMAL', c: 'ok' };
}

async function cargarStock(buscar) {
  const q = buscar ? '?limite=100&buscar=' + encodeURIComponent(buscar) : '?limite=100';
  const lista = await api('/medicamentos' + q);
  if (!buscar) estado.medicamentos = lista;
  const tb = $('#tbody-stock'); vaciar(tb);
  let criticos = 0; let controlados = 0;
  lista.forEach((m) => {
    const n = nivel(m);
    if (n.c === 'critico') criticos += 1;
    if (m.es_controlado) controlados += 1;
    const tr = fila([m.codigo, m.nombre, m.principio_activo,
      m.es_controlado ? el('span', 'Controlado', 'insignia') : 'General',
      { t: m.stock_total, c: 'num' }, { t: m.stock_minimo, c: 'num' }, el('span', n.t, 'estado ' + n.c)]);
    tr.classList.add('clicable', 'fila-' + n.c);
    tr.addEventListener('click', () => verLotes(m));
    tb.appendChild(tr);
  });
  const k = $('#kpis'); vaciar(k);
  [['Fármacos', lista.length, ''], ['En stock crítico', criticos, criticos ? 'critico' : ''],
    ['Controlados', controlados, '']].forEach(([t, v, c]) => {
    const d = el('div', null, 'kpi ' + c); d.appendChild(el('span', v, 'valor')); d.appendChild(el('span', t)); k.appendChild(d);
  });
  rellenarSelects();
}

async function verLotes(m) {
  const lotes = await api('/lotes/medicamento/' + m.id);
  $('#titulo-lotes').textContent = 'Lotes de ' + m.nombre;
  const tb = $('#tbody-lotes'); vaciar(tb);
  lotes.forEach((l) => tb.appendChild(fila([l.id, l.numero_lote, l.fecha_vencimiento, { t: l.cantidad, c: 'num' }])));
  if (!lotes.length) tb.appendChild(fila(['—', 'Sin lotes', '', '']));
  $('#panel-lotes').classList.remove('oculto');
}

$('#form-buscar').addEventListener('submit', (ev) => {
  ev.preventDefault();
  cargarStock(datosForm(ev.target).buscar.trim()).catch((e) => alert(textoError(e)));
});

async function cargarMedicamentosSelect() {
  if (!estado.medicamentos.length) estado.medicamentos = await api('/medicamentos?limite=100');
  rellenarSelects();
}

function rellenarSelects() {
  $$('.sel-medicamento').forEach((s) => {
    const previo = s.value; vaciar(s);
    estado.medicamentos.forEach((m) => {
      const o = el('option', m.nombre + (m.es_controlado ? ' (controlado)' : '')); o.value = m.id; s.appendChild(o);
    });
    if (previo) s.value = previo;
  });
}

$('#form-medicamento').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  const d = datosForm(ev.target);
  try {
    const m = await api('/medicamentos', { method: 'POST', body: {
      codigo: d.codigo.trim().toUpperCase(), nombre: d.nombre, principio_activo: d.principio_activo,
      stock_minimo: Number(d.stock_minimo || 0), es_controlado: Boolean(d.es_controlado) } });
    mensaje(msg, 'Registrado: ' + m.nombre, 'ok'); ev.target.reset(); estado.medicamentos = []; await cargarStock();
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

$('#form-lote').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  const d = datosForm(ev.target);
  try {
    const l = await api('/lotes', { method: 'POST', body: {
      medicamento_id: Number(d.medicamento_id), numero_lote: d.numero_lote.trim().toUpperCase(),
      fecha_vencimiento: d.fecha_vencimiento, cantidad: Number(d.cantidad) } });
    mensaje(msg, 'Lote ' + l.numero_lote + ' ingresado (ID ' + l.id + '). Movimiento INGRESO auditado.', 'ok');
    ev.target.reset(); await cargarStock();
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

// ------------------------------------------------------------------ recetas
const nombreMed = (id) => (estado.medicamentos.find((m) => m.id === id) || { nombre: '#' + id }).nombre;

function pintarRecetas(lista) {
  const tb = $('#tbody-recetas'); vaciar(tb);
  lista.forEach((r) => tb.appendChild(fila([r.id, r.paciente_rut, nombreMed(r.medicamento_id),
    { t: r.cantidad_prescrita, c: 'num' }, el('span', r.estado, 'estado ' + (r.estado === 'PENDIENTE' ? 'bajo' : 'ok'))])));
}

$('#form-receta').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  const d = datosForm(ev.target);
  if (!rutValido(d.paciente_rut)) { mensaje(msg, 'RUT inválido (dígito verificador).', 'error'); return; }
  try {
    const r = await api('/recetas', { method: 'POST', body: {
      paciente_rut: d.paciente_rut, medicamento_id: Number(d.medicamento_id), cantidad_prescrita: Number(d.cantidad_prescrita) } });
    mensaje(msg, 'Receta N.º ' + r.id + ' registrada. Paciente: ' + r.paciente_rut, 'ok');
    ev.target.reset(); pintarRecetas([r]);
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

$('#form-buscar-receta').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  const rut = datosForm(ev.target).paciente_rut;
  if (!rutValido(rut)) { mensaje(msg, 'RUT inválido (dígito verificador).', 'error'); return; }
  try {
    const lista = await api('/recetas/buscar', { method: 'POST', body: { paciente_rut: rut } });
    mensaje(msg, lista.length + ' receta(s). Búsqueda por índice ciego HMAC (el RUT no viaja en la URL).', 'ok');
    pintarRecetas(lista);
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

// ------------------------------------------------------------------ despacho
$('#form-cargar-receta').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  const dl = $('#detalle-receta'); vaciar(dl);
  const sel = $('#sel-lote'); vaciar(sel);
  $('#btn-despachar').disabled = true;
  try {
    await cargarMedicamentosSelect();
    const r = await api('/recetas/' + Number(datosForm(ev.target).receta_id));
    estado.receta = r;
    [['Paciente', r.paciente_rut], ['Fármaco', nombreMed(r.medicamento_id)], ['Cantidad', r.cantidad_prescrita], ['Estado', r.estado]]
      .forEach(([k, v]) => { dl.appendChild(el('dt', k)); dl.appendChild(el('dd', v)); });
    const lotes = await api('/lotes/medicamento/' + r.medicamento_id);
    lotes.forEach((l) => {
      const o = el('option', l.numero_lote + ' · vence ' + l.fecha_vencimiento + ' · stock ' + l.cantidad);
      o.value = l.id; sel.appendChild(o);
    });
    $('#btn-despachar').disabled = r.estado !== 'PENDIENTE' || !lotes.length;
    mensaje(msg, r.estado === 'PENDIENTE' ? 'Receta lista para despachar.' : 'La receta no está pendiente.', r.estado === 'PENDIENTE' ? 'ok' : 'error');
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

$('#form-despacho').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  try {
    const d = await api('/dispensaciones', { method: 'POST', body: {
      receta_id: estado.receta.id, lote_id: Number($('#sel-lote').value) } });
    mensaje(msg, 'Despacho N.º ' + d.id + ' registrado. Stock restante del lote: ' + d.stock_restante + '. Evento enviado a AUD.', 'ok');
    $('#btn-despachar').disabled = true; estado.medicamentos = [];
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

// ------------------------------------------------------------------ auditoría
async function cargarAuditoria() {
  const tb = $('#tbody-mov'); vaciar(tb);
  (await api('/movimientos?limite=25')).forEach((m) => tb.appendChild(fila([m.id, m.tipo, m.lote_id,
    { t: m.cantidad, c: 'num' }, { t: m.hash.slice(0, 12) + '…', c: 'mono' }])));
  const ta = $('#tbody-aud'); vaciar(ta);
  try {
    (await api('/api/mock/aud/v1/eventos?limite=25')).forEach((e) => ta.appendChild(fila([e.id, e.tipo,
      el('span', e.severidad, 'sev ' + e.severidad.toLowerCase()), e.actor, e.ocurrido_en.slice(11, 19)])));
    $('#aviso-aud').textContent = 'Webhook AUD SIMULADO (mock declarado): reemplaza al endpoint del Grupo 1 mientras no esté publicado.';
  } catch (e) {
    $('#aviso-aud').textContent = e.status === 404
      ? 'Eventos entregados al AUD real del Grupo 1: se consultan en su propia consola.' : textoError(e);
  }
}

async function verificar(ruta, nodo) {
  try {
    const c = await api(ruta);
    mensaje(nodo, c.integra ? 'Cadena íntegra: ' + c.total_registros + ' registros verificados (SHA-256 encadenado).'
      : 'ALTERACIÓN detectada en el registro ' + c.primer_registro_invalido, c.integra ? 'ok' : 'error');
  } catch (e) { mensaje(nodo, textoError(e), 'error'); }
}
$('#btn-verificar-far').addEventListener('click', () => verificar('/movimientos/verificar', $('#msg-cadena-far')));
$('#btn-verificar-aud').addEventListener('click', () => verificar('/api/mock/aud/v1/verificar', $('#msg-cadena-aud')));

// ------------------------------------------------------------------ integraciones
function tarjetaIntegracion(titulo, modo, filas) {
  const t = el('div', null, 'tarjeta integ');
  const cab = el('div', null, 'fila-titulo');
  cab.appendChild(el('h3', titulo));
  const enVivo = modo === 'remoto' || modo === 'local';
  cab.appendChild(el('span', modo === 'mock' ? 'MOCK declarado' : modo === 'off' ? 'Desactivado' : enVivo ? 'En vivo' : modo,
    'estado ' + (modo === 'mock' ? 'bajo' : modo === 'off' ? 'critico' : 'ok')));
  t.appendChild(cab);
  const dl = el('dl', null, 'detalle');
  filas.forEach(([k, v]) => { dl.appendChild(el('dt', k)); dl.appendChild(el('dd', v === null || v === undefined ? '—' : v)); });
  t.appendChild(dl);
  return t;
}

async function cargarIntegraciones() {
  const s = await api('/integraciones/estado');
  const c = $('#tarjetas-integracion'); vaciar(c);
  c.appendChild(tarjetaIntegracion('IAM · Grupo 2', s.iam.modo, [['Emisor (iss)', s.iam.emisor],
    ['Audiencia (aud)', s.iam.audiencia], ['Algoritmo', s.iam.algoritmo], ['JWKS', s.iam.jwks]]));
  c.appendChild(tarjetaIntegracion('AUD · Grupo 1', s.aud.modo, [['Destino', s.aud.destino], ['Entrega', s.aud.envio],
    ['Enviados (este nodo)', s.aud.enviados], ['Fallidos', s.aud.fallidos], ['Último estado', s.aud.ultimo_estado]]));
  const dep = el('div', null, 'tarjeta integ');
  dep.appendChild(el('h3', 'Dependencias con datos sintéticos'));
  const ul = el('ul', null, 'lista');
  s.dependencias_sinteticas.forEach((d) => ul.appendChild(el('li', d.modulo + ' — ' + d.proveedor + ': ' + d.tratamiento)));
  dep.appendChild(ul); c.appendChild(dep);

  const dl = $('#detalle-token'); vaciar(dl);
  const { cabecera, datos } = decodificarJwt(estado.token);
  const restante = Math.max(0, Math.round((datos.exp * 1000 - Date.now()) / 60000));
  [['Algoritmo / kid', cabecera.alg + ' / ' + (cabecera.kid || '—')], ['Emisor (iss)', datos.iss],
    ['Audiencia (aud)', datos.aud || '—'], ['Sujeto (sub)', datos.sub], ['Expira en', restante + ' min'],
    ['Rol aplicado por FAR', estado.usuario.rol + ' (leído desde la BD de FAR, no del token)']]
    .forEach(([k, v]) => { dl.appendChild(el('dt', k)); dl.appendChild(el('dd', v)); });
}

// ------------------------------------------------------------------ usuarios
$('#form-usuario').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const msg = ev.target.querySelector('.msg');
  try {
    const u = await api('/auth/usuarios', { method: 'POST', body: datosForm(ev.target) });
    mensaje(msg, 'Usuario ' + u.email + ' habilitado con rol ' + u.rol + '.', 'ok'); ev.target.reset();
  } catch (e) { mensaje(msg, textoError(e), 'error'); }
});

salud();
