'use strict';
const trafficRows = new Map(), applicationRows = new Map(), ruleRows = new Map(), deviceRows = new Map();
const promptedApplications = new Set();
let nextApplicationPrompt = 0, promptedApplication = null;

// Keep existing DOM nodes and their position. Polling may update counters, but
// must not move a button under the pointer, discard focus or collapse details.
function reconcileRows(list, values, keyOf, cache, create, patch, orderedInsert = false) {
  const keys = new Set(values.map(keyOf));
  for (const [key, node] of cache) if (!keys.has(key)) { node.remove(); cache.delete(key); }
  list.querySelectorAll(':scope > .empty').forEach(node => node.remove());
  for (const [index, value] of values.entries()) {
    const key = keyOf(value);
    let node = cache.get(key);
    if (!node) {
      node = create(value); node.dataset.key = key; cache.set(key, node);
      const next = orderedInsert && values.slice(index + 1).map(keyOf).map(key => cache.get(key)).find(Boolean);
      list.insertBefore(node, next || null);
    }
    patch(node, value);
  }
}
function setText(node, text) { if (node.textContent !== text) node.textContent = text; }
function matchesSearch(inputID, fields) {
  const words = $(inputID).value.trim().toLocaleLowerCase('ru').split(/\s+/).filter(Boolean);
  const text = fields.filter(value => value !== undefined && value !== null).join(' ').toLocaleLowerCase('ru');
  return words.every(word => text.includes(word));
}
function sourceFields(sources) { return (sources || []).flatMap(a => [a.id, a.name, a.path, a.platform]); }
function searchStatus(id, shown, total) {
  setText($(id), total ? (shown ? 'Показано: ' + shown + ' из ' + total : 'Ничего не найдено. Измените или очистите поиск.') : '');
}
function sourceSummary(sources, unknown) {
  const names = [...new Set((sources || []).map(source => source.name))];
  if (!names.length) return 'Приложение-источник не определено';
  return names.join(', ') + (unknown ? ' · есть запросы с неизвестным источником' : '');
}
function requestGroups() {
  return state.request_groups || (state.requests || []).filter(r => r.direct_failed).map(r => ({...r, requests:[r]}));
}
function trafficMatches(group) {
  return matchesSearch('traffic-search', [group.target, ...sourceFields(group.sources),
    ...(group.requests || []).flatMap(r => [r.target, ...sourceFields(r.sources)])]);
}
function buildRequestGroup(group) {
  const card = element('div', undefined, 'request-group');
  const header = row(group.target, '', [button('Разрешить VPN ↗', 'primary', () => approve(group.target)), button('Оставить напрямую', 'secondary', () => act('dismiss', {target:group.target}))]);
  const sources = element('p', '', 'request-sources');
  const details = element('details', undefined, 'request-details');
  details.append(element('summary', 'Адреса и приложения'), element('div', undefined, 'target-list'));
  card.append(header, sources, details);
  card.targetRows = new Map();
  return card;
}
function patchRequestGroup(card, group) {
  const entries = group.requests || [];
  setText(card.querySelector('.row-actions .secondary'), state.traffic_mode==='dual'?'Отклонить запрос':'Оставить напрямую');
  setText(card.querySelector('.row-copy p'), 'Нет ответа напрямую · адресов: ' + entries.length + ' · наблюдений: ' + group.count);
  setText(card.querySelector('.request-sources'), sourceSummary(group.sources, group.unknown_source));
  setText(card.querySelector('summary'), 'Адреса и приложения (' + entries.length + ')');
  reconcileRows(card.querySelector('.target-list'), entries, r => r.target, card.targetRows,
    r => {
      const node = row(r.target, '', [button('Разрешить адрес ↗', 'secondary', () => approve(r.target))]);
      const details = element('details', undefined, 'source-details');
      details.append(element('summary', 'Подробнее об источниках'), element('p', '', 'application-path'));
      node.querySelector('.row-copy').append(details);
      return node;
    },
    (node, r) => {
      const sources = r.sources || [];
      setText(node.querySelector('.row-copy p'), sourceSummary(sources, r.unknown_source));
      node.querySelector('.row-copy p').title = sources.map(a => a.name + ' — ' + a.path).join('\n');
      node.querySelector('.source-details').hidden = !sources.length;
      setText(node.querySelector('.application-path'), sources.map(a => a.name + ' · ' + a.platform + '\n' + a.path).join('\n\n'));
    });
  card.hidden = !trafficMatches(group);
}
function renderTraffic() {
  const groups = requestGroups();
  reconcileRows($('requests-list'), groups, g => g.target, trafficRows, buildRequestGroup, patchRequestGroup);
  empty($('requests-list'), state.traffic_mode==='dual'&&state.vpn_enabled!==false?'Запросов нет. В режиме «Два VPN» прямые подключения не используются.':'Прямые подключения работают. Предложения появятся только после повторных ошибок или отсутствия ответа.');
  searchStatus('traffic-search-status', groups.filter(trafficMatches).length, groups.length);
  renderApplications();
}
function isSecondaryClient(id) {
  return state.traffic_mode==='dual' && !!id && state.secondary_external?.app_id===id;
}
function dualApplicationNote(decision,id) {
  if(isSecondaryClient(id)){
    const adapter=state.secondary_external.adapter;
    return decision==='trusted'?'Снимите полное доверие с клиента второго VPN':
      (adapter?'Второй VPN · '+adapter.name:'Клиент SOCKS5')+' · прямой доступ только к серверу второго VPN';
  }
  if(decision==='trusted')return state.app_tunnel?'Весь трафик через «Сеть»':'Ждём «Сеть» · второй VPN не используется';
  if(decision==='addresses')return 'Разрешённые адреса через «Сеть», остальные через второй VPN';
  return 'Защищённые адреса заблокированы, остальные через второй VPN';
}
function applicationDecisionMessage(decision,id) {
  if(state.vpn_enabled===false)return 'Решение сохранено. Оно начнёт действовать после включения VPN.';
  if(state.traffic_mode==='all')return 'Решение сохранено для выборочного режима. Сейчас VPN разрешён всем приложениям.';
  if(state.traffic_mode==='dual')return dualApplicationNote(decision,id);
  return decision==='trusted'?'Приложение использует VPN':decision==='denied'?'Доступ приложения к VPN запрещён':'Разрешён VPN для выбранных адресов';
}
async function decideApplication(app, decision) {
  if (decision === 'trusted' && !await confirmChange('Доверить VPN приложению «' + app.name + '»?', 'Весь трафик этого приложения пойдёт через «Сеть». Решение сохранится в аккаунте для этого приложения и платформы, в том числе после переустановки. При сбое VPN прямое подключение для него запрещено. Правила адресов для остальных приложений не изменятся.\n' + app.path)) return;
  const result = await act('applications', {id:app.id, decision});
  toast(result.message || applicationDecisionMessage(decision,app.id));
}
function renderApplications() {
  const apps = state.applications || [];
  const dual = state.traffic_mode==='dual';
  setText($('application-prompt').querySelector('[value="denied"]'), dual?'Запретить «Сеть»':'Запретить VPN');
  $('application-consent').hidden=dual;
  $('application-count').textContent = (state.pending_applications || []).filter(a=>!isSecondaryClient(a.id)).length;
  $('attribution-note').hidden = !!state.attribution_available;
  const warning = $('catalogue-warning');
  warning.hidden = !state.catalogue_error;
  setText(warning, warning.hidden ? '' : 'Не удалось обновить список приложений. ' +
    (state.vpn_enabled === false ? 'Повторим при включении VPN. ' : 'Повторяем автоматически. ') + state.catalogue_error);
  reconcileRows($('applications-list'), apps, a => a.id, applicationRows,
    app => {
      const choices = [
        ['trusted', 'Доверить весь трафик', 'primary'],
        ['addresses', 'Разрешить по адресам', 'secondary'],
        ['denied', 'Запретить VPN', 'secondary deny-vpn']
      ];
      const card = row(app.name, '', choices.map(([decision, label, style]) => button(label, style,
        () => decideApplication(app, decision),
        () => (decision==='trusted'&&isSecondaryClient(app.id)) || (state.applications || []).some(a => a.id === app.id && a.decision === decision))));
      card.querySelector('.row-copy').append(element('p', app.path, 'application-path'), element('p', '', 'application-target'));
      return card;
    },
    (card, app) => {
      setText(card.querySelector('.row-copy strong'), app.name);
      const excluded=state.native_app_scope&&!dual&&state.traffic_mode!=='all'&&state.vpn_enabled!==false&&app.decision!=='trusted'&&app.decision!=='addresses';
      setText(card.querySelector('.row-copy p'), excluded ? (state.guard ? 'Вне VPN · интернет заблокирован настройкой Android' : 'Вне VPN · обычная сеть и DNS') : powerRouteNote('Решение') || (dual ? dualApplicationNote(app.decision,app.id) : state.traffic_mode === 'all' ? 'Весь трафик через VPN · выборочное решение сохранено' : app.decision === 'trusted' ? (state.app_tunnel ? 'Доверенное · весь трафик через VPN' : 'Доверенное · VPN недоступен, прямое подключение запрещено') : app.decision === 'addresses' ? 'VPN только для разрешённых адресов' : app.decision === 'denied' ? 'VPN запрещён · защищённые адреса заблокированы' : 'VPN ещё не разрешён · защищённые адреса заблокированы'));
      setText(card.querySelector('.application-target'), app.target ? 'Последний адрес: ' + app.target : 'Сетевых наблюдений нет');
      setText(card.querySelector('.application-path'), app.path);
      card.hidden = !matchesSearch('applications-search', [app.target, app.decision, ...sourceFields([app])]);
      card.querySelector('.primary').disabled = app.decision === 'trusted' || isSecondaryClient(app.id);
      card.querySelector('.secondary').disabled = app.decision === 'addresses';
      setText(card.querySelector('.deny-vpn'), dual?'Запретить «Сеть»':'Запретить VPN');
      card.querySelector('.deny-vpn').disabled = app.decision === 'denied';
    });
  $('add-application').hidden = !(window.linevpn?.pickApplication || window.LineBridge?.applicationChoices);
  empty($('applications-list'), $('add-application').hidden ? 'Приложения появятся после первого сетевого подключения, если система позволит определить источник.' : 'Добавьте приложение вручную или дождитесь первого сетевого подключения.');
  searchStatus('applications-search-status', [...applicationRows.values()].filter(node => !node.hidden).length, apps.length);
  maybePromptApplication();
}
function maybePromptApplication() {
  if (powerBusy) return;
	if ($('application-prompt').open && promptedApplication && (isSecondaryClient(promptedApplication.id) || state.traffic_mode === 'all' || !(state.pending_applications || []).some(a => a.id === promptedApplication.id))) {
		$('application-prompt').close('later');
		return;
	}
  if (trafficBusy || state.traffic_mode === 'all' || state.vpn_enabled === false || !state.account_id || state.status === 'auth_required' || document.hidden || Date.now() < nextApplicationPrompt || document.querySelector('dialog[open]')) return;
  const app = (state.pending_applications || []).find(a => !isSecondaryClient(a.id) && !promptedApplications.has(a.id));
  if (!app) return;
  promptedApplication = app;
  promptedApplications.add(app.id);
  $('application-title').textContent = 'Использовать «' + app.name + '» через VPN?';
  $('application-description').textContent = 'Приложение обращается к ' + app.target + '. Разрешите ему VPN для выбранных адресов или для всего трафика. Без разрешения защищённые адреса останутся заблокированы.';
  if(state.traffic_mode==='dual'){
    $('application-title').textContent='Разрешить «'+app.name+'» доступ к «Сети»?';
    $('application-description').textContent='Приложение обращается к '+app.target+'. Без разрешения защищённые адреса заблокированы, остальные идут через второй VPN. Доверие направит всё через «Сеть». Решение сохранится в аккаунте.';
  }
  $('application-identity').textContent = app.path;
  $('application-prompt').returnValue = '';
  $('application-prompt').showModal();
}
function renderStableRules() {
  const pending = state.pending_protection || [];
  reconcileRows($('rules-list'), state.rules || [], target => target, ruleRows,
    target => {
      const remove = button('Удалить', 'secondary danger', async () => {
        const description=state.traffic_mode==='dual'
          ?'Для адреса и поддоменов без других правил будет использоваться второй VPN. Доверенные приложения продолжат использовать «Сеть».'
          :'Адрес и не покрытые другими правилами поддомены смогут подключаться напрямую. Доверенные приложения продолжат использовать VPN.';
        if(await confirmChange('Убрать ' + target + '?', description))await act('rules', {target, action:'remove', revision:state.revision});
      });
      const node = row(target, '', [button('Повторить', 'primary', () => approve(target)), remove]);
      const details = element('details', undefined, 'source-details');
      details.append(element('summary', 'Подробнее об источниках'), element('p', '', 'application-path'));
      node.querySelector('.row-copy').append(element('p', '', 'rule-sources'), details);
      return node;
    },
    (node, target) => {
      const traffic = (state.rule_sources || {})[target];
      const sources = traffic?.sources || [];
      setText(node.querySelector('.row-copy p'), powerRouteNote('Правило') || (pending.includes(target) ? 'Правило сохранено · сервер ещё не подтвердил' : 'Только VPN · включая поддомены'));
      node.querySelector('.primary').hidden = !pending.includes(target);
      setText(node.querySelector('.rule-sources'), traffic ? 'Запросы с этого устройства: ' + sourceSummary(sources, traffic.unknown_source) : 'Запросов с этого устройства ещё не наблюдали');
      node.querySelector('.source-details').hidden = !sources.length;
      setText(node.querySelector('.application-path'), sources.map(a => a.name + ' · ' + a.platform + '\n' + a.path).join('\n\n'));
      node.hidden = !matchesSearch('rules-search', [target, ...sourceFields(sources)]);
    });
  empty($('rules-list'), 'Адреса ещё не разрешены. Доверенные приложения могут использовать VPN отдельно.');
  searchStatus('rules-search-status', [...ruleRows.values()].filter(node => !node.hidden).length, (state.rules || []).length);
}
function renderStableDevices() {
  reconcileRows($('devices-list'), state.devices || [], d => d.id, deviceRows,
    d => row(d.name, '', [button('Удалить устройство', 'secondary danger', async () => { if (await confirmChange('Удалить устройство?', 'Устройство исчезнет из списка. Его доступ к VPN, синхронизации и выданные им коды подключения будут отозваны. Для повторного подключения потребуется новый вход.')) await act('revoke', {id:d.id}); })]),
    (node, d) => { setText(node.querySelector('.row-copy strong'), d.name); setText(node.querySelector('.row-copy p'), (d.id === state.device_id ? 'Это устройство · ' : '') + d.platform + ' · ' + (d.revoked ? 'Доступ отозван' : 'До ' + new Date(d.expires).toLocaleDateString('ru'))); node.hidden = !matchesSearch('devices-search', [d.id, d.name, d.platform, node.querySelector('.row-copy p').textContent]); });
  empty($('devices-list'), 'Устройства пока не добавлены.');
  searchStatus('devices-search-status', [...deviceRows.values()].filter(node => !node.hidden).length, (state.devices || []).length);
}
function initApplicationPicker() {
  const trigger=$('add-application'), picker=$('package-picker'), query=$('package-query'), options=$('package-options');
  let choices=[];
  function filterPackages() {
    const term=query.value.trim().toLocaleLowerCase('ru');
    options.replaceChildren(new Option('Выберите приложение', ''));
    for(const app of choices) {
      if((app.name+' '+app.path).toLocaleLowerCase('ru').includes(term))options.add(new Option(app.name+' · '+app.path,app.path));
    }
    $('package-error').textContent='';
  }
  async function reveal(app) {
    await update();
    const card=applicationRows.get(app.id);
    if(card?.hidden) {
      $('applications-search').value='';
      renderApplications();
    }
    if(card) {
      card.scrollIntoView({block:'nearest'});
      card.querySelector('button:not(:disabled)')?.focus({preventScroll:true});
    }
    toast('В списке приложений — '+app.name);
  }
  trigger.onclick=async()=>{
    trigger.disabled=true;
    try {
      if(window.linevpn?.pickApplication) {
        const app=await window.linevpn.pickApplication();
        if(app)await reveal(app);
      } else {
        const fresh=JSON.parse(window.LineBridge.applicationChoices());
        choices=(fresh.length ? fresh : state.applications||[]).slice().sort((a,b)=>a.name.localeCompare(b.name,'ru'));
        query.value='';
        filterPackages();
        picker.showModal();
        query.focus();
      }
    } catch(error) {toast(error.message)}
    finally {trigger.disabled=false}
  };
  query.oninput=filterPackages;
  options.onchange=()=>{if(options.value)query.value=options.value;};
  $('package-cancel').onclick=()=>picker.close();
  $('package-form').onsubmit=async event=>{
    event.preventDefault();
    const name=query.value.trim();
    const onlyMatch=name && options.options.length===2 && !name.includes('.');
    const pkg=options.value || (onlyMatch ? options.options[1].value : name);
    if(!pkg || !/^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$/.test(pkg)) {
      $('package-error').textContent='Выберите приложение или введите полное имя пакета.';
      return;
    }
    const submit=$('package-add');
    if(submit.disabled)return;
    submit.disabled=true;
    try {
      const app=await api('applications/add',{package:pkg});
      picker.close();
      await reveal(app);
    } catch(error) {$('package-error').textContent=error.message}
    finally {submit.disabled=false}
  };
}

function initTraffic() {
  initApplicationPicker();
  $('traffic-search').oninput = renderTraffic;
  $('rules-search').oninput = renderStableRules;
  $('applications-search').oninput = renderApplications;
  $('devices-search').oninput = renderStableDevices;
  $('application-prompt').addEventListener('close', async () => {
    const app = promptedApplication, decision = $('application-prompt').returnValue;
    promptedApplication = null;
    nextApplicationPrompt = Date.now() + 60000;
    if (!app || !['trusted', 'addresses', 'denied'].includes(decision)) return;
    try {
      const result = await act('applications', {id:app.id, decision});
      toast(result.message || applicationDecisionMessage(decision,app.id));
    } catch { /* act displays the error; the decision can be retried on Applications. */ }
  });
  document.addEventListener('visibilitychange', maybePromptApplication);
}

function powerRouteNote(noun) {
  if(state.power_transition)return 'Переключаем сеть · '+noun+' сохранено';
  if(state.power_error)return 'Ошибка настройки сети · '+noun+' сохранено';
  if(state.status==='system_blocked')return 'Android блокирует интернет · '+noun+' сохранено';
  if(state.partial_outage)return 'Ошибка части соединений · только VPN; '+noun+' сохранено';
  if(state.protection_blocked)return 'Ожидаем VPN · прямое подключение запрещено';
  if(state.vpn_enabled===false&&state.status==='disabled'&&state.secondary_external?.adapter)return '«Сеть» выключена · '+noun.toLowerCase()+' сохранено';
  return state.vpn_enabled===false&&state.status==='disabled'?'VPN выключен · напрямую; '+noun.toLowerCase()+' сохранено':'';
}
