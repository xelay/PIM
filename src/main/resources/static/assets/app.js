(() => {
  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => [...root.querySelectorAll(s)];
  const state = { auth: '', user: null, view: 'overview', kind: '', eventStatus: 'OPEN', sites: [], dashboard: null };
  const modalRoot = $('#modal-root');
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const val = (obj, key) => obj?.[key] ?? obj?.[key.toUpperCase()] ?? obj?.[key.toLowerCase()];
  const date = value => { if (!value) return 'Нет данных'; const d = new Date(value); return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString('ru-RU', {day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'}); };
  const shortHash = value => value ? String(value).slice(0, 14) + '…' : '—';
  const toast = (message, error = false) => { const el = document.createElement('div'); el.className = `toast${error?' error':''}`; el.textContent = message; $('#toast-root').append(el); setTimeout(() => el.remove(), 3900); };
  const api = async (path, options = {}) => {
    const headers = {'Accept':'application/json', 'X-Requested-With':'XMLHttpRequest', ...(options.body ? {'Content-Type':'application/json'} : {}), ...(state.auth ? {'Authorization':`Basic ${state.auth}`} : {}), ...(options.headers || {})};
    const response = await fetch(path, {...options, headers});
    if (response.status === 401) { $('#login').classList.remove('hidden'); throw new Error('Войдите в систему'); }
    if (response.status === 403) throw new Error('Недостаточно прав для этого действия');
    if (!response.ok) { let message = `Ошибка ${response.status}`; try { message = (await response.json()).error || message; } catch {} throw new Error(message); }
    if (response.status === 204) return null;
    if (response.headers.get('content-type')?.includes('application/json')) return response.json();
    return response;
  };
  const apiBody = (path, method, body) => api(path, {method, body: JSON.stringify(body)});
  const empty = (title, text) => `<div class="empty-state"><strong>${esc(title)}</strong>${esc(text)}</div>`;
  const scanPill = site => {
    if (val(site,'archived')) return '<span class="pill neutral">Архив</span>';
    const scan = val(site,'lastScanStatus');
    const labels = {UNVERIFIED:'Не проверен', PARTIAL:'Частично', FAILED:'Ошибка обхода', RUNNING:'Проверяется'};
    if (labels[scan]) return `<span class="pill ${scan==='RUNNING'?'blue':'warning'}">${labels[scan]}</span>`;
    if (!val(site,'lastScan')) return '<span class="pill neutral">Нет проверок</span>';
    const count = Number(val(site,'openEvents') || 0);
    return count ? `<span class="pill warning">${count} открытых</span>` : '<span class="pill good">Без отклонений</span>';
  };
  const statCard = (icon, label, value, foot, warning = false) => `<article class="stat-card${warning?' warning':''}"><div class="stat-top"><span class="stat-icon">${icon}</span>${label}</div><div class="stat-value">${value}</div><div class="stat-foot">${foot}</div></article>`;
  const resourceKind = kind => `<span class="type-tag ${kind.toLowerCase()}">${esc(kind)}</span>`;

  async function load() {
    const [me, dashboard, sites] = await Promise.all([api('/api/me'), api('/api/dashboard'), state.view === 'sites' ? api('/api/sites') : null]);
    state.user = me; state.dashboard = dashboard; state.sites = sites || dashboard.sitesList || [];
    applyRoleUI(me);
    $('#login').classList.add('hidden'); $('#user-name').textContent = me.username; $('#user-avatar').textContent = me.username.slice(0,1).toUpperCase();
    $('#event-badge').textContent = dashboard.openEvents || 0; $('#today').textContent = new Date().toLocaleDateString('ru-RU',{day:'numeric',month:'long'});
    renderOverview(dashboard); if (state.view === 'sites') renderSites(state.sites); if (state.view === 'events') await renderEvents();
    if (state.view === 'scripts') await renderResources('script'); if (state.view === 'headers') await renderResources('header');
  }
  function applyRoleUI(me) {
    const admin = (me.roles || []).includes('ROLE_ADMIN');
    $$('[data-view="admin"], [data-action="new-site"]').forEach(el => { el.classList.toggle('hidden', !admin); });
  }
  function renderOverview(d) {
    $('#stats').innerHTML = [
      statCard('◎','Сайтов под контролем',d.sites || 0,'Настроено в PIM'),
      statCard('⌘','Ресурсов в реестре',d.resources || 0,`${val(d.resourceTypes||{},'js')||0} JS · ${val(d.resourceTypes||{},'wasm')||0} WASM`),
      statCard('◉','Ожидают решения',d.openEvents || 0,'Новые ресурсы и изменения',Number(d.openEvents)>0),
      statCard('!','Непроверенные обходы',d.unverifiedScans || 0,'Доступ к странице не подтверждён',Number(d.unverifiedScans)>0)
    ].join('');
    const sites = d.sitesList || [];
    $('#coverage').innerHTML = sites.length ? sites.map(site => {
      const last = val(site,'lastScan'); const total=Number(val(site,'lastPagesTotal')||0); const verified=Number(val(site,'lastPagesVerified')||0); const pct=total?Math.round(verified*100/total):0; const scanStatus=val(site,'lastScanStatus');
      const note=!last?'Ожидает первого обхода':`${verified} из ${total} страниц проверено · ${esc(scanStatus||'')}`;
      return `<div class="coverage-row"><div><div class="site-name">${esc(val(site,'name'))}</div><div class="site-url">${esc(val(site,'url'))} · глубина ${esc(val(site,'maxDepth'))}</div></div><div><div class="progress-track"><span style="width:${pct}%;${scanStatus==='UNVERIFIED'?'background:#c96e62':''}"></span></div><div class="coverage-note">${note}</div></div><div class="scan-date">${last ? esc(date(last)) : 'Не запускался'}</div><div class="coverage-pill">${scanPill(site)}</div></div>`;
    }).join('') : empty('Охват пока пуст','Подключите сайт, чтобы начать мониторинг.');
    const rows = d.recentEvents || [];
    $('#recent-events').innerHTML = rows.length ? rows.slice(0,5).map(e => eventCard(e)).join('') : empty('Открытых событий нет','Новые и изменившиеся ресурсы появятся здесь после обхода.');
  }
  function eventCard(e) {
    const kind = val(e,'kind'); const url = val(e,'resource_url') || val(e,'resourceUrl') || '';
    return `<button class="event-card ${val(e,'status')==='INCIDENT'?'incident':''}" data-event="${esc(val(e,'id'))}" style="text-align:left;width:100%"><span class="event-marker">${kind==='NEW'?'＋':'↻'}</span><span><span class="event-title">${esc(val(e,'title'))}</span><span class="event-sub">${esc(val(e,'site_name')||val(e,'siteName'))} · ${esc(kind)}${url?' · '+esc(url):''}</span></span><span class="event-hash">${shortHash(val(e,'new_hash')||val(e,'newHash'))}</span><span class="event-when">${esc(date(val(e,'created_at')||val(e,'createdAt')))}</span></button>`;
  }
  function renderSites(sites) {
    const query = ($('#site-search')?.value || '').toLowerCase(); const filtered = sites.filter(s => `${val(s,'name')} ${val(s,'url')}`.toLowerCase().includes(query));
    const admin = (state.user?.roles || []).includes('ROLE_ADMIN');
    $('#site-count').textContent = `${filtered.length} ${filtered.length===1?'сайт':'сайтов'}`;
    $('#site-table').innerHTML = filtered.length ? `<div class="table-overflow"><table class="data-table"><thead><tr><th>Сайт</th><th>Доступ · email</th><th>Глубина</th><th>Последняя проверка</th><th>События</th><th></th></tr></thead><tbody>${filtered.map(s=>`<tr><td><div class="cell-title">${esc(val(s,'name'))}${val(s,'archived')?' · архив':''}</div><div class="cell-muted">${esc(val(s,'url'))}</div></td><td>${val(s,'authConfigured')?`<span class="type-tag">${esc(val(s,'authType'))}</span>`:'<span class="cell-muted">Публичный</span>'}<div class="cell-muted">${esc(val(s,'notificationEmail')||'email не настроен')}</div></td><td>${esc(val(s,'maxDepth'))}</td><td>${esc(date(val(s,'lastScan')))}</td><td>${scanPill(s)}</td><td><div class="table-actions">${admin&&!val(s,'archived')?`<button class="button small" data-test-access="${esc(val(s,'id'))}">Доступ</button><button class="button small" data-test-email="${esc(val(s,'id'))}">Email</button><button class="button small" data-scan="${esc(val(s,'id'))}">Запустить</button><button class="button small" data-baseline="${esc(val(s,'id'))}">Эталон</button><button class="button small danger" data-delete="${esc(val(s,'id'))}" title="Убрать сайт из активного мониторинга">×</button>`:'—'}</div></td></tr>`).join('')}</tbody></table></div>` : empty(query?'Ничего не найдено':'Сайты ещё не добавлены',query?'Измените поисковый запрос.':'Подключите первый сайт для мониторинга.');
  }
  const renderId = {header:0, script:0, events:0};
  const scriptSort = { key:'last_seen', direction:'desc' };
  const selected = new Map();
  const columns = [
    ['kind','Тип'], ['site','Сайт и URL'], ['current_hash','Текущий SHA-256'],
    ['baseline','Эталон'], ['last_seen','Последнее наблюдение']
  ];
  function resourceHead(isHeader) {
    if (isHeader) return columns.map(([,label])=>`<th>${label}</th>`).join('');
    const selectAll = '<th><input type="checkbox" id="select-visible" aria-label="Выбрать все доступные строки на странице"></th>';
    return selectAll + columns.map(([key,label])=>{
      const active = scriptSort.key === key;
      const asc = scriptSort.direction === 'asc';
      const order = active ? (asc ? 'ascending' : 'descending') : 'none';
      return `<th scope="col" aria-sort="${order}"><button type="button" data-sort="${key}">${label} <span aria-hidden="true">${active ? (asc ? '↑' : '↓') : '↕'}</span></button></th>`;
    }).join('');
  }
  function selectionCell(row) {
    const disabled = row.missing || row.approved_hash === row.current_hash;
    return `<td><input type="checkbox" data-select-id="${row.id}" data-version="${esc(row.current_hash)}"
      aria-label="Выбрать ${esc(row.site_name)} · ${esc(row.url)}" ${disabled ? 'disabled' : ''}></td>`;
  }
  function syncSelection() {
    const boxes = $$('#resource-table [data-select-id]:enabled');
    for (const box of boxes) {
      box.checked = selected.get(box.dataset.selectId) === box.dataset.version;
      box.closest('tr').classList.toggle('is-selected',box.checked);
    }
    const all = $('#select-visible');
    if (all) {
      all.disabled = !boxes.length;
      all.checked = boxes.length > 0 && selected.size === boxes.length;
      all.indeterminate = selected.size > 0 && !all.checked;
    }
    $('#selection-count').textContent = `Выбрано: ${selected.size}`;
    $('#selection-bar').classList.toggle('hidden',!selected.size);
  }
  function approveSelection() {
    const resources = Array.from(selected, ([id,expectedHash])=>({id:Number(id), expectedHash}));
    if (!resources.length) return;
    rationaleModal(`Одобрить выбранные ресурсы (${resources.length})`, async rationale=>{
      await apiBody('/api/resources/approve','POST',{resources,rationale});
      selected.clear();
      syncSelection();
    });
  }
  async function renderResources(which, keepSelection=false) {
    const current = ++renderId[which];
    const isHeader = which === 'header';
    const target = isHeader ? '#header-table' : '#resource-table';
    const params = new URLSearchParams({
      kind:isHeader ? 'HEADER' : state.kind || 'SCRIPT',
      q:$(isHeader ? '#header-search' : '#script-search').value
    });
    if (!isHeader) {
      if (!keepSelection) selected.clear();
      syncSelection();
      params.set('sort',scriptSort.key);
      params.set('direction',scriptSort.direction);
    }
    const rows = await api('/api/resources?' + params);
    if (current !== renderId[which]) return;
    const body = rows.map(r=>{
      const badge = r.missing ? ['warning','Не обнаружен'] : r.approved_hash===r.current_hash ?
        ['good','Совпадает'] : r.approved_hash ? ['warning','Изменён'] : ['neutral','Не утверждён'];
      return `<tr>
        ${isHeader ? '' : selectionCell(r)}
        <td>${resourceKind(r.kind)}</td>
        <td><div class="cell-title">${esc(r.site_name)}</div><div class="cell-muted" title="${esc(r.url)}">${esc(r.url)}</div></td>
        <td><span class="hash" title="${esc(r.current_hash)}">${esc(shortHash(r.current_hash))}</span></td>
        <td><span class="pill ${badge[0]}">${badge[1]}</span></td>
        <td>${esc(date(r.last_seen))}</td>
        <td><div class="table-actions"><button class="button small" data-resource="${r.id}">Детали</button></div></td>
      </tr>`;
    }).join('');
    $(target).innerHTML = rows.length ? `<div class="table-overflow"><table class="data-table">
      <thead><tr>${resourceHead(isHeader)}<th></th></tr></thead><tbody>${body}</tbody></table></div>`
      : empty('Ресурсов пока нет','Запустите обход, чтобы наполнить реестр скриптов и заголовков.');
    if (!isHeader) {
      const visible = new Map(rows.filter(r=>!r.missing && r.current_hash!==r.approved_hash).map(r=>[String(r.id),r.current_hash]));
      for (const [id,hash] of selected) if (visible.get(id)!==hash) selected.delete(id);
      syncSelection();
    }
  }
  async function renderEvents() {
    const current = ++renderId.events;
    const rows = await api(`/api/events?status=${encodeURIComponent(state.eventStatus)}`);
    if (current !== renderId.events) return;
    $('#events-count').textContent = `${rows.length} событий`;
    $('#event-table').innerHTML = rows.length ? `<div class="table-overflow"><table class="data-table"><thead><tr><th>Тип</th><th>Событие и ресурс</th><th>Статус ИБ</th><th>Создано</th><th>Действие</th></tr></thead><tbody>${rows.map(e=>`<tr data-event-hash="${esc(val(e,'new_hash'))}"><td>${resourceKind(val(e,'kind'))}</td><td><button class="text-button" data-event="${esc(val(e,'id'))}">${esc(val(e,'title'))}</button><div class="cell-muted">${esc(val(e,'site_name'))} · ${esc(val(e,'resource_url'))}${val(e,'ignored_rule_id')?' · уведомление подавлено правилом':''}</div></td><td>${val(e,'status')==='OPEN'?'<span class="pill warning">Новое</span>':val(e,'status')==='IN_PROGRESS'?'<span class="pill blue">В работе</span>':val(e,'status')==='INCIDENT'?'<span class="pill bad">Инцидент</span>':val(e,'status')==='FALSE_POSITIVE'?'<span class="pill neutral">Ложное</span>':'<span class="pill good">Разрешено</span>'}</td><td>${esc(date(val(e,'created_at')))}</td><td>${['OPEN','IN_PROGRESS'].includes(val(e,'status'))?`<div class="table-actions">${val(e,'status')==='OPEN'?`<button class="button small" data-event-start="${esc(val(e,'id'))}">В работу</button>`:''}<button class="button small" data-event-approve="${esc(val(e,'id'))}">Разрешить</button><button class="button small danger" data-event-incident="${esc(val(e,'id'))}">Инцидент</button><button class="button small" data-event-false="${esc(val(e,'id'))}">Ложное</button></div>`:esc(val(e,'decided_by')||'—')}</td></tr>`).join('')}</tbody></table></div>` : empty('Событий нет',state.eventStatus==='OPEN'?'Все изменения уже рассмотрены.':'Для выбранного статуса записей пока нет.');
  }
  function modal(title, body, footer = '', wide = false) {
    modalRoot.innerHTML = `<div class="modal-backdrop"><section class="modal${wide?' wide':''}"><header class="modal-head"><h2>${title}</h2><button class="modal-close" aria-label="Закрыть">×</button></header><div class="modal-body">${body}</div>${footer?`<footer class="modal-footer">${footer}</footer>`:''}</section></div>`;
    $('.modal-close', modalRoot).onclick = closeModal; $('.modal-backdrop', modalRoot).onclick = e => { if (e.target.classList.contains('modal-backdrop')) closeModal(); };
  }
  const closeModal = () => { modalRoot.innerHTML = ''; };
  function authFields(type) {
    const area = $('#auth-fields'); if (!area) return;
    if (type === 'BASIC') area.innerHTML = `<label>Имя пользователя<input name="authUser" required autocomplete="off"></label><label>Пароль<input name="authPassword" type="password" required autocomplete="new-password"></label>`;
    else if (type === 'TOKEN') area.innerHTML = `<label>Имя заголовка<input name="authHeader" value="Authorization" required></label><label>Значение токена<input name="authToken" type="password" required autocomplete="new-password"></label><p class="field-help span-2">Для Bearer token укажите значение целиком: Bearer …</p>`;
    else if (type === 'COOKIES') area.innerHTML = `<label class="span-2">Cookies<input name="authCookies" type="password" placeholder="session=…; csrf=…" required autocomplete="new-password"></label>`;
    else if (type === 'HEADERS') area.innerHTML = `<label class="span-2">Дополнительные заголовки<textarea name="authHeaders" placeholder="X-Access-Key: значение" required></textarea><span class="field-help">По одному заголовку на строку. Секреты зашифруются в базе.</span></label>`;
    else area.innerHTML = '<div class="span-2 field-help">Обход без учётных данных. Проверяются только публично доступные страницы.</div>';
  }
  function openSiteModal() {
    modal('Подключить сайт', `<form id="site-form"><div class="modal-section">1 · Область обхода</div><div class="form-grid"><label>Название<input name="name" placeholder="Интернет-банк" required maxlength="160"></label><label>Начальный URL<input name="url" type="url" placeholder="https://shop.example.com" required></label><label class="span-2">Дополнительные прямые URL<textarea name="startUrls" placeholder="https://shop.example.com/account/overview&#10;https://shop.example.com/payment/confirm"></textarea><span class="field-help">Необязательно. По одному URL на строку, только на том же origin. Для закрытых страниц укажите прямые URL и профиль доступа ниже.</span></label><label>Email для обязательных уведомлений<input name="notificationEmail" type="email" placeholder="security@example.com" required><span class="field-help">Адрес получателей событий этого сайта. SMTP задаётся при развёртывании.</span></label><label>Максимальная глубина<input name="maxDepth" type="number" min="0" max="12" value="3" required><span class="field-help">Сканер ищет ссылки на этом же домене. Ограничение обхода — 1000 страниц.</span></label><label>Расписание · Quartz cron<input name="scheduleCron" value="0 0 2 ? * MON" required><span class="field-help">По умолчанию — каждый понедельник в 02:00 UTC.</span></label><label class="span-2">Профиль доступа<select name="authType" id="auth-type"><option value="NONE">Публичный доступ</option><option value="BASIC">Basic</option><option value="TOKEN">Токен в заголовке</option><option value="COOKIES">Cookies</option><option value="HEADERS">Свои заголовки</option></select></label><div id="auth-fields" class="form-grid span-2"></div></div><p id="site-error" class="field-error"></p></form>`, '<button class="button" data-close>Отмена</button><button class="button primary" id="save-site">Сохранить и подключить</button>');
    $('#auth-type').onchange = e => authFields(e.target.value); authFields('NONE'); $('[data-close]',modalRoot).onclick=closeModal; $('#save-site').onclick = saveSite;
  }
  async function saveSite() {
    const form = $('#site-form'); if (!form.reportValidity()) return;
    const fd = new FormData(form); const type = fd.get('authType'); let auth = {};
    if (type==='BASIC') auth={username:fd.get('authUser'),password:fd.get('authPassword')};
    if (type==='TOKEN') auth={headerName:fd.get('authHeader'),token:fd.get('authToken')};
    if (type==='COOKIES') auth={cookies:fd.get('authCookies')};
    if (type==='HEADERS') { auth.headers={}; String(fd.get('authHeaders')).split('\n').forEach(line=>{const i=line.indexOf(':');if(i>0)auth.headers[line.slice(0,i).trim()]=line.slice(i+1).trim();}); }
    const startUrls=String(fd.get('startUrls')||'').split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
    const button = $('#save-site');
    button.disabled = true;
    try { await apiBody('/api/sites','POST',{name:fd.get('name'),url:fd.get('url'),startUrls,notificationEmail:fd.get('notificationEmail'),maxDepth:Number(fd.get('maxDepth')),scheduleCron:fd.get('scheduleCron'),authType:type,auth}); closeModal(); toast('Сайт подключён. Можно проверить доступ или запустить первый обход.'); await showView('sites'); }
    catch(e){ if ($('#site-error')) $('#site-error').textContent=e.message; else toast(e.message,true); }
    finally {button.disabled=false;}
  }
  async function runScan(id) {
    const button = $(`[data-scan="${CSS.escape(String(id))}"]`); if(button){button.disabled=true;button.textContent='Сканирование…';}
    toast('Сканирование запущено. Оно может занять несколько минут.');
    try { const result=await api(`/api/sites/${id}/scan`,{method:'POST'}); toast(`Обход завершён: ${result.pagesVerified}/${result.pagesTotal} страниц, ${result.errors} ошибок.`); await load(); }
    catch(e){toast(e.message,true);} finally{if(button){button.disabled=false;button.textContent='Запустить';}}
  }
  async function testAccess(id) { toast('Проверяю начальный и прямые URL…');try{const result=await api(`/api/sites/${id}/test-access`,{method:'POST'});const failed=(result.checks||[]).filter(c=>!c.accessible).map(c=>`${c.url} (${c.loginPage?'показана форма входа':'HTTP '+c.httpStatus})`).join('; ');toast(`${result.accessible?'Доступ подтверждён':'Доступ не подтверждён'} · ${result.message}${failed?' · '+failed:''}`,!result.accessible);}catch(e){toast(e.message,true);} }
  async function testEmail(id) { try{const r=await api(`/api/sites/${id}/test-email`,{method:'POST'});toast(`Email · ${r.status} · ${r.recipient}${r.message?' · '+r.message:''}`,r.status!=='SENT');}catch(e){toast(e.message,true);} }
  function rationaleModal(title, onSave, decision = '') {
    modal(title, `<label>Обоснование решения<textarea id="decision-rationale" minlength="5" placeholder="Укажите основание и, при необходимости, номер изменения или заявки."></textarea></label><p id="decision-error" class="field-error"></p>`, '<button class="button" data-close>Отмена</button><button class="button primary" id="save-decision">Сохранить решение</button>');
    $('[data-close]',modalRoot).onclick=closeModal; $('#save-decision').onclick=async()=>{const rationale=$('#decision-rationale').value.trim();if(rationale.length<5){$('#decision-error').textContent='Нужно указать обоснование (не менее 5 символов).';return;}const button=$('#save-decision');button.disabled=true;try{await onSave(rationale);closeModal();toast('Решение сохранено.');await load();}catch(e){if($('#decision-error'))$('#decision-error').textContent=e.message;else toast(e.message,true);}finally{button.disabled=false;}};
  }
  async function showEvent(id) {
    const event=await api(`/api/events/${id}`);
    const expectedHash=val(event,'new_hash') || '';
    const resourceId=val(event,'resource_id');
    let versions=[], priorVersion=null, resource=null;
    if (resourceId) {
      versions=await api(`/api/resources/${resourceId}/versions`);
      const findVersion=async hash=>{
        if (!hash) return null;
        const version=versions.find(v=>val(v,'content_hash')===hash);
        if (version) return api(`/api/resource-versions/${val(version,'id')}`);
        const current=await api(`/api/resources/${resourceId}`);
        return val(current,'current_hash')===hash ? current : null;
      };
      [priorVersion,resource]=await Promise.all([findVersion(val(event,'old_hash')),findVersion(expectedHash)]);
    }
    let metadata={};try{metadata=JSON.parse(val(resource,'metadata_json')||'{}');}catch{}
    const sourcePage=metadata._sourcePage;
    const history=versions.length?`<div class="detail-block"><h3>Цепочка версий</h3>${versions.slice(0,6).map(v=>`<div class="diff-line" style="margin-bottom:5px">${shortHash(val(v,'content_hash'))} · ${esc(date(val(v,'first_seen')))} → ${esc(date(val(v,'last_seen')))}</div>`).join('')}</div>`:'';
    const limitEvidence=value=>{const s=String(value||'');return s.length>120000?s.slice(0,120000)+'\n… свидетельство сокращено в окне просмотра':s;};
    const body=`<div class="detail-meta"><div class="detail-box"><small>Сайт · тип</small><span>${esc(val(event,'site_name'))} · ${esc(val(event,'kind'))}</span></div><div class="detail-box"><small>Технический статус</small><span>${esc(val(event,'status'))} · ${esc(date(val(event,'created_at')))}</span></div><div class="detail-box"><small>Затронутый ресурс</small><span>${esc(val(event,'resource_url'))}</span></div><div class="detail-box"><small>Решение ИБ</small><span>${esc(val(event,'decided_by')||'Ожидает решения')} ${val(event,'rationale')?'· '+esc(val(event,'rationale')):''}</span></div></div>${sourcePage?`<div class="detail-block"><h3>Цепочка загрузки</h3><div class="diff-line">${esc(sourcePage)} → ${esc(val(event,'resource_url'))}</div></div>`:''}<div class="detail-block"><h3>Сравнение версий SHA-256</h3><div class="diff-line">${esc(val(event,'old_hash')||'Нет утверждённой версии')} → ${esc(val(event,'new_hash')||'—')}</div></div>${history}${priorVersion&&val(priorVersion,'evidence')?`<div class="detail-block"><h3>Предыдущая версия</h3><pre class="code-block">${esc(limitEvidence(val(priorVersion,'evidence')))}</pre></div>`:''}${resource&&val(resource,'evidence')?`<div class="detail-block"><h3>Версия события · сохранённое свидетельство</h3><pre class="code-block">${esc(limitEvidence(val(resource,'evidence')))}</pre></div>`:''}`;
    const active=['OPEN','IN_PROGRESS'].includes(val(event,'status'));
    const actions=active?`<button class="button" data-close>Закрыть</button>${val(event,'status')==='OPEN'?'<button class="button" id="detail-start">Взять в работу</button>':''}<button class="button" id="detail-false">Ложное срабатывание</button><button class="button danger" id="detail-incident">Отметить инцидент</button><button class="button primary" id="detail-approve">Подтвердить изменение</button>`:`<button class="button" data-close>Закрыть</button>`;
    modal(esc(val(event,'title')),body,actions,true); $('[data-close]',modalRoot).onclick=closeModal;
    if($('#detail-approve'))$('#detail-approve').onclick=()=>rationaleModal('Подтвердить изменение',r=>apiBody(`/api/events/${id}/decision`,'POST',{decision:'APPROVE',rationale:r,expectedHash}));
    if($('#detail-incident'))$('#detail-incident').onclick=()=>rationaleModal('Зафиксировать инцидент',r=>apiBody(`/api/events/${id}/decision`,'POST',{decision:'INCIDENT',rationale:r,expectedHash}));
    if($('#detail-false'))$('#detail-false').onclick=()=>rationaleModal('Отметить ложное срабатывание',r=>apiBody(`/api/events/${id}/decision`,'POST',{decision:'FALSE_POSITIVE',rationale:r,expectedHash}));
    if($('#detail-start'))$('#detail-start').onclick=()=>rationaleModal('Взять событие в работу',r=>apiBody(`/api/events/${id}/start`,'POST',{rationale:r}));
  }
  async function showResource(id) {
    const r=await api(`/api/resources/${id}`); const body=`<div class="detail-meta"><div class="detail-box"><small>Сайт · тип</small><span>${esc(val(r,'site_name'))} · ${esc(val(r,'kind'))}</span></div><div class="detail-box"><small>Текущее состояние</small><span>${val(r,'missing')?'<span class="pill warning">Не обнаружен</span>':val(r,'approved_hash')===val(r,'current_hash')?'<span class="pill good">Совпадает с эталоном</span>':'<span class="pill warning">Требует решения</span>'}</span></div><div class="detail-box"><small>URL</small><span>${esc(val(r,'url'))}</span></div><div class="detail-box"><small>Текущий SHA-256</small><span class="hash">${esc(val(r,'current_hash'))}</span></div></div><div class="detail-block"><h3>Сохранённое свидетельство</h3><pre class="code-block">${esc(val(r,'evidence')||'Нет текстового содержимого')}</pre></div>`;
    modal(`${esc(val(r,'kind'))} · ресурс`,body,`${!val(r,'missing')&&val(r,'approved_hash')!==val(r,'current_hash')?`<button class="button primary" id="resource-approve">Утвердить текущую версию</button>`:''}<button class="button" data-close>Закрыть</button>`,true); $('[data-close]',modalRoot).onclick=closeModal;
    if($('#resource-approve'))$('#resource-approve').onclick=()=>rationaleModal('Утвердить ресурс',async rationale=>{await apiBody(`/api/resources/${id}/approve`,'POST',{rationale,expectedHash:val(r,'current_hash')});});
  }
  function baseline(id) {
    const site=state.sites.find(s=>String(s.id)===String(id));
    const expectedScanId=site?.lastScanId || '';
    rationaleModal('Утвердить эталон сайта',rationale=>apiBody(`/api/sites/${id}/baseline/approve`,'POST',{rationale,expectedScanId}));
  }
  async function removeSite(id) { if(!confirm('Перенести сайт в архив? Обходы прекратятся, история и события сохранятся.'))return;try{await api(`/api/sites/${id}`,{method:'DELETE'});toast('Сайт перенесён в архив.');await load();}catch(e){toast(e.message,true);} }
  async function exportCsv() { try{const response=await api('/api/reports/inventory.csv');const blob=await response.blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='pim-inventory.csv';a.click();URL.revokeObjectURL(a.href);}catch(e){toast(e.message,true);} }
  async function download(path,filename) { try{const response=await api(path);const blob=await response.blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=filename;a.click();URL.revokeObjectURL(a.href);}catch(e){toast(e.message,true);} }
  async function loadWebhook() { try{const d=await api('/api/webhook');$('#webhook-enabled').checked=Boolean(val(d,'enabled'));$('#webhook-endpoint').value=val(d,'endpoint')||'';$('#webhook-state').textContent=`${val(d,'delivery')==='stub'?'Заглушка': 'Настроено'} · ${val(d,'configured')?'секрет сохранён':'секрет не задан'}`;}catch(e){$('#webhook-state').textContent=e.message;} }
  async function loadIgnoreRules() { const rows=await api('/api/ignore-rules');$('#ignore-rule-table').innerHTML=rows.length?`<div class="table-overflow"><table class="data-table"><thead><tr><th>Сайт</th><th>Ключ</th><th>Обоснование</th><th>Автор</th><th>Истекает</th><th>Состояние</th><th></th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(val(r,'site_name'))}</td><td><span class="type-tag">${esc(val(r,'match_type'))}</span><div class="cell-muted">${esc(val(r,'pattern'))}</div></td><td>${esc(val(r,'rationale'))}</td><td>${esc(val(r,'author'))}</td><td>${esc(date(val(r,'expires_at')))}</td><td>${val(r,'active')?'<span class="pill good">Активно</span>':'<span class="pill neutral">Отключено</span>'}</td><td>${val(r,'active')?`<button class="button small danger" data-disable-rule="${esc(val(r,'id'))}">Отключить</button>`:'—'}</td></tr>`).join('')}</tbody></table></div>`:empty('Правил пока нет','Добавьте правило по URL, SHA-256 или ключу ресурса.'); }
  function openIgnoreRuleModal() {
    const options=state.sites.filter(s=>!val(s,'archived')).map(s=>`<option value="${esc(val(s,'id'))}">${esc(val(s,'name'))} · ${esc(val(s,'url'))}</option>`).join('');
    modal('Новое правило игнорирования',`<form id="ignore-form"><div class="form-grid"><label>Сайт<select name="siteId" required>${options||'<option value="">Сначала добавьте сайт</option>'}</select></label><label>Тип совпадения<select name="matchType"><option value="URL">URL</option><option value="SHA256">SHA-256</option><option value="KEY">Ключ ресурса (тип:URL)</option></select></label><label class="span-2">URL, хэш или ключ<input name="pattern" required placeholder="https://… или 64 символа SHA-256"></label><label>Срок действия, дней<input name="expiresInDays" type="number" min="1" max="3650" value="90" required></label><label class="toggle-row"><span><strong>Включить дочерние URL</strong><small>По умолчанию действует только на точное совпадение.</small></span><input name="includeDescendants" type="checkbox"><i class="toggle"></i></label><label class="span-2">Причина и основание<textarea name="rationale" minlength="5" required placeholder="Например: ресурс согласован в заявке CR-123"></textarea></label></div><p id="ignore-error" class="field-error"></p></form>`,'<button class="button" data-close>Отмена</button><button class="button primary" id="save-ignore-rule">Создать правило</button>');
    $('[data-close]',modalRoot).onclick=closeModal;$('#save-ignore-rule').onclick=async()=>{const form=$('#ignore-form');if(!form.reportValidity())return;const fd=new FormData(form);const body={siteId:Number(fd.get('siteId')),matchType:fd.get('matchType'),pattern:fd.get('pattern'),expiresInDays:Number(fd.get('expiresInDays')),includeDescendants:fd.has('includeDescendants'),rationale:fd.get('rationale')};try{const result=await apiBody('/api/ignore-rules','POST',body);closeModal();toast(`Правило создано · сейчас совпадает с ${result.affectedResources} ресурсами.`);await loadIgnoreRules();}catch(e){$('#ignore-error').textContent=e.message;}};
  }
  async function disableRule(id){if(!confirm('Отключить это правило?'))return;try{await api(`/api/ignore-rules/${id}`,{method:'DELETE'});toast('Правило отключено.');await loadIgnoreRules();}catch(e){toast(e.message,true);}}
  async function loadAudit() { const rows=await api('/api/audit');$('#audit-table').classList.remove('hidden');$('#audit-table').innerHTML=rows.length?`<div class="table-overflow"><table class="data-table"><thead><tr><th>Время</th><th>Пользователь</th><th>Действие</th><th>Объект</th><th>Детали</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(date(val(r,'created_at')))}</td><td>${esc(val(r,'actor'))}</td><td>${esc(val(r,'action'))}</td><td>${esc(val(r,'object_type'))} · ${esc(val(r,'object_id'))}</td><td>${esc(val(r,'details'))}</td></tr>`).join('')}</tbody></table></div>`:empty('Журнал пока пуст','Действия появятся после настройки сайтов и проверок.'); }
  async function loadNotifications() { const rows=await api('/api/notifications');$('#notification-table').classList.remove('hidden');$('#notification-table').innerHTML=rows.length?`<div class="table-overflow"><table class="data-table"><thead><tr><th>Время</th><th>Сайт</th><th>Канал</th><th>Получатель</th><th>Статус</th><th>Результат</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(date(val(r,'created_at')))}</td><td>${esc(val(r,'site_name'))}</td><td>${esc(val(r,'channel'))}</td><td>${esc(val(r,'recipient'))}</td><td>${esc(val(r,'status'))}</td><td>${esc(val(r,'message'))}</td></tr>`).join('')}</tbody></table></div>`:empty('Уведомлений пока нет','Статус появится после тестовой отправки или события.'); }
  async function showView(name) {
    state.view=name; $$('.view').forEach(v=>v.classList.toggle('active',v.id===`view-${name}`)); $$('.nav-link[data-view]').forEach(b=>b.classList.toggle('active',b.dataset.view===name));
    $('#crumb-title').textContent=({overview:'Обзор',sites:'Сайты и страницы',scripts:'Скрипты и WASM',headers:'HTTP-заголовки',events:'События',reports:'Отчёты',admin:'Администрирование'})[name]||name;
    if(name==='sites' || name==='overview') await load();
    if(name==='scripts') await renderResources('script');
    if(name==='headers') await renderResources('header');
    if(name==='events') await renderEvents();
    if(name==='admin') await Promise.all([loadWebhook(),loadIgnoreRules()]);
  }
  function bind() {
    const reportError=err=>toast(err.message,true);
    $('#resource-table').addEventListener('change',e=>{
      const box = e.target;
      if (box.id === 'select-visible') {
        selected.clear();
        if (box.checked) for (const item of $$('#resource-table [data-select-id]:enabled'))
          selected.set(item.dataset.selectId,item.dataset.version);
      } else if (box.matches('[data-select-id]')) {
        if (box.checked) selected.set(box.dataset.selectId,box.dataset.version);
        else selected.delete(box.dataset.selectId);
      }
      syncSelection();
    });
    $('#clear-selection').onclick=()=>{ selected.clear(); syncSelection(); };
    $('#approve-selected').onclick=approveSelection;
    $('#resource-table').addEventListener('click',async e=>{
      const button=e.target.closest('[data-sort]');
      if (!button) return;
      const key=button.dataset.sort;
      scriptSort.direction=scriptSort.key===key && scriptSort.direction==='asc' ? 'desc' : 'asc';
      scriptSort.key=key;
      try {
        await renderResources('script',true);
        $('#resource-table [data-sort="'+key+'"]')?.focus({preventScroll:true});
      } catch (error) { reportError(error); }
    });
    document.addEventListener('click',e=>{
      if(e.target.closest('[data-action="new-site"]'))openSiteModal();
      const nav=e.target.closest('[data-nav], [data-view]');
      if(nav)showView(nav.dataset.nav || nav.dataset.view).catch(reportError);
      const scan=e.target.closest('[data-scan]');if(scan)runScan(scan.dataset.scan);
      const access=e.target.closest('[data-test-access]');if(access)testAccess(access.dataset.testAccess);
      const email=e.target.closest('[data-test-email]');if(email)testEmail(email.dataset.testEmail);
      const rule=e.target.closest('[data-disable-rule]');if(rule)disableRule(rule.dataset.disableRule);
      const del=e.target.closest('[data-delete]');if(del)removeSite(del.dataset.delete);
      const base=e.target.closest('[data-baseline]');if(base)baseline(base.dataset.baseline);
      const event=e.target.closest('[data-event]');if(event)showEvent(event.dataset.event).catch(reportError);
      const rowHash=e.target.closest('[data-event-hash]')?.dataset.eventHash;
      const approve=e.target.closest('[data-event-approve]');if(approve)rationaleModal('Подтвердить изменение',r=>apiBody(`/api/events/${approve.dataset.eventApprove}/decision`,'POST',{decision:'APPROVE',rationale:r,expectedHash:rowHash}));
      const incident=e.target.closest('[data-event-incident]');if(incident)rationaleModal('Зафиксировать инцидент',r=>apiBody(`/api/events/${incident.dataset.eventIncident}/decision`,'POST',{decision:'INCIDENT',rationale:r,expectedHash:rowHash}));
      const start=e.target.closest('[data-event-start]');if(start)rationaleModal('Взять событие в работу',r=>apiBody(`/api/events/${start.dataset.eventStart}/start`,'POST',{rationale:r}));
      const falsePositive=e.target.closest('[data-event-false]');if(falsePositive)rationaleModal('Отметить ложное срабатывание',r=>apiBody(`/api/events/${falsePositive.dataset.eventFalse}/decision`,'POST',{decision:'FALSE_POSITIVE',rationale:r,expectedHash:rowHash}));
      const resource=e.target.closest('[data-resource]');if(resource)showResource(resource.dataset.resource).catch(reportError);
      const kind=e.target.closest('[data-kind]');if(kind){state.kind=kind.dataset.kind;$$('[data-kind]').forEach(b=>b.classList.toggle('selected',b===kind));renderResources('script');}
      const status=e.target.closest('[data-status]');if(status){state.eventStatus=status.dataset.status;$$('[data-status]').forEach(b=>b.classList.toggle('selected',b===status));renderEvents();}
      if(e.target.closest('[data-action="export"]'))exportCsv();
      if(e.target.closest('[data-action="export-xlsx"]'))download('/api/reports/inventory.xlsx','pim-inventory.xlsx');
      if(e.target.closest('[data-action="export-pdf"]'))download('/api/reports/coverage.pdf','pim-coverage.pdf');
    });
    $('#site-search').addEventListener('input',()=>renderSites(state.sites)); $('#script-search').addEventListener('input',()=>renderResources('script'));$('#header-search').addEventListener('input',()=>renderResources('header'));
    $('#login-form').onsubmit=async e=>{e.preventDefault();const user=$('#login-user').value;const pass=$('#login-password').value;state.auth=btoa(unescape(encodeURIComponent(`${user}:${pass}`)));try{await load();$('#login-error').textContent='';}catch(err){state.auth='';$('#login-error').textContent='Не удалось войти. Проверьте имя и пароль.';}};
    $('#logout').onclick=()=>{state.auth='';state.user=null;$('#login-form').reset();location.reload();};
    $('#webhook-form').onsubmit=async e=>{e.preventDefault();try{await apiBody('/api/webhook','PUT',{enabled:$('#webhook-enabled').checked,endpoint:$('#webhook-endpoint').value,secret:$('#webhook-secret').value});$('#webhook-secret').value='';toast('Настройки webhook сохранены. Доставка сообщений пока выключена.');await loadWebhook();}catch(err){toast(err.message,true);}};
    $('#show-audit').onclick=()=>loadAudit();
    $('#show-notifications').onclick=()=>loadNotifications();
    $('#new-ignore-rule').onclick=()=>openIgnoreRuleModal();
  }
  bind();
  $('#login').classList.remove('hidden');
  $('#login-user').focus();
})();
