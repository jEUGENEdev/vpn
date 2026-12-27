'use strict';
const $=id=>document.getElementById(id);let token=sessionStorage.getItem('local-token')||'',state={},mode='login',toastTimer,updateSequence=0,powerBusy=false,trafficBusy=false;
const params=new URLSearchParams(location.hash.slice(1));if(params.has('token')){token=params.get('token');sessionStorage.setItem('local-token',token);history.replaceState(null,'',location.pathname)}
let theme=localStorage.getItem('theme')||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');
function applyTheme() {
  const dark=theme==='dark';
  document.documentElement.dataset.theme=theme;
  document.body.classList.toggle('dark',dark);
  document.querySelector('meta[name="theme-color"]').content=dark?'#141d30':'#f4f5f8';
  $('theme').textContent=dark?'Светлая тема ◐':'Тёмная тема ◐';
  $('theme').setAttribute('aria-label',dark?'Включить светлую тему':'Включить тёмную тему');
  if(window.LineBridge&&window.LineBridge.theme)window.LineBridge.theme(dark);
}
applyTheme();
$('theme').onclick=()=>{theme=theme==='dark'?'light':'dark';applyTheme();localStorage.setItem('theme',theme)};

function toast(message){$('toast').textContent=message;$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,6500)}
async function api(path,data){if(window.linevpn?.request)return window.linevpn.request(path,data);const res=await fetch('/local/'+path,{method:data===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:data===undefined?undefined:JSON.stringify(data)});const out=await res.json();if(!res.ok)throw Error(out.error||'Ошибка запроса');return out}
let pendingActions=0;
async function act(path,data){
  pendingActions++;
  try{const out=await api(path,data);await update();return out}
  catch(e){toast(e.message);throw e}
  finally{pendingActions--}
}
function element(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
function button(text,cls,fn,isDisabled=()=>false){
  const b=element('button',text,cls);
  b.onclick=async()=>{
    const hadFocus=document.activeElement===b;
    b.disabled=true;
    try{await fn()}catch(e){}finally{
      b.disabled=isDisabled();
      const focused=document.activeElement;
      // A native dialog may retain focus in its hidden contents after close.
      // Restore the trigger only when focus has not moved to another control.
      if(hadFocus&&(focused===document.body||focused?.closest('dialog:not([open])'))&&b.isConnected&&b.getClientRects().length)b.focus({preventScroll:true});
    }
  };
  return b;
}
const viewTitles={overview:'Всё под контролем.',requests:'Вы выбираете маршрут.',rules:'Ваши разрешения.',devices:'Ваши устройства.',applications:'Приложения и маршруты.'};
function view(name) {
  if(!viewTitles[name])return;
  for(const v of document.querySelectorAll('.view'))v.hidden=v.id!=='view-'+name;
  for(const b of document.querySelectorAll('[data-view]')) {
    const active=b.dataset.view===name;
    b.classList.toggle('active',active);
    if(active)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  }
  $('page-title').textContent=viewTitles[name];
  document.title=viewTitles[name]+' — Сеть';
  // The overview CTA disappears on navigation. Give keyboard users a stable target.
  $('page-title').focus({preventScroll:true});
  $('main-content').scrollIntoView({block:'start'});
}
for(const b of document.querySelectorAll('[data-view]'))b.onclick=()=>view(b.dataset.view);
$('open-requests').onclick=()=>view('requests');

function confirmChange(title,description){
  $('confirm-title').textContent=title;$('confirm-description').textContent=description;
  const d=$('confirm');d.returnValue='';
  return new Promise(resolve=>{
    const finish=accepted=>{
      d.removeEventListener('submit',submit);d.removeEventListener('cancel',cancel);d.removeEventListener('close',close);
      if(d.open)d.close(accepted?'ok':'cancel');
      resolve(accepted);
    };
    // Capture the decision before a queued close event can reach a reopened dialog.
    const submit=e=>{e.preventDefault();finish(e.submitter?.value==='ok')};
    const cancel=e=>{e.preventDefault();finish(false)};
    const close=()=>{if(!d.open)finish(d.returnValue==='ok')};
    d.addEventListener('submit',submit);d.addEventListener('cancel',cancel);d.addEventListener('close',close);
    d.showModal();
  });
}
async function approve(target){
  const summary=state.traffic_mode==='dual'
    ?'Приложения с разрешением будут подключаться к этому адресу и его поддоменам только через «Сеть». Для остальных приложений адреса будут заблокированы.'
    :'Домен и его поддомены будут использовать VPN. При сбое соединения блокируются до восстановления VPN или ручного выключения.';
  if(!await confirmChange('Разрешить '+target+'?',summary+(state.status==='disabled'?' Сейчас VPN выключен. До включения трафик идёт напрямую.':'')))return;
  await act('rules',{target,action:'approve',revision:state.revision});
  toast('Разрешение сохранено');
}
function row(title,description,buttons){const e=element('div',undefined,'list-row'),copy=element('div',undefined,'row-copy');copy.append(element('strong',title),element('p',description));e.append(copy);const actions=element('div',undefined,'row-actions');actions.append(...buttons);e.append(actions);return e}
function empty(list,text){if(!list.childElementCount)list.append(element('div',text,'empty'))}
function renderDeviceIdentity(){const identity=state.device||{};$('device-detected').hidden=mode==='register';$('device-detected').textContent=identity.name?'Устройство: '+identity.name+' · определено автоматически':'Имя не определено. После входа выберите устройство или добавьте текущее.'}
function renderPolicySync(){const pending=state.policy_sync_pending||0,node=$('policy-sync-status');node.hidden=pending===0;node.textContent=pending?'Ещё не сохранено в аккаунте: '+pending+'. Перед переустановкой дождитесь синхронизации. '+(state.policy_sync_error||'Решения пока сохранены только на этом устройстве.'):'';}
function renderDNSPool(){
  const pool=state.dns_pool,node=$('dns-pool-warning');
  let message='';
  if(state.vpn_enabled!==false&&pool){
    if(pool.unavailable)message='Сведения о запасе адресов DNS недоступны.';
    else if(pool.exhausted)message='Запас адресов DNS исчерпан. Новые домены не получат адрес. Не удаляйте базу DNS. Для расширения пула потребуется обновление приложения.';
    else if(Number.isSafeInteger(pool.remaining)&&pool.remaining<=131069)message='Запас адресов DNS заканчивается. Осталось '+pool.remaining.toLocaleString('ru-RU')+'. Проверьте наличие обновлений приложения.';
  }
  node.hidden=!message;
  if(node.textContent!==message)node.textContent=message;
}
function resetDeviceChoice(){$('device-choice-label').hidden=true;$('device-choice-hint').hidden=true;$('device-choice').required=false;$('device-choice').replaceChildren()}
function chooseDevice(devices){const field=$('device-choice');field.replaceChildren(new Option('Выберите устройство',''));for(const d of devices||[])field.add(new Option(d.name+' · '+d.platform,d.id));field.add(new Option('Добавить текущее устройство','new'));field.required=true;$('device-choice-label').hidden=false;$('device-choice-hint').hidden=false;field.focus()}
function render(){
  const limited=state.limited===true;
  $('limited-status').hidden=!limited;
  document.querySelector('.shell').hidden=limited;
  if(limited){
    document.querySelectorAll('dialog[open]').forEach(dialog=>dialog.close('cancel'));
    $('toast').hidden=true;
    $('account-chip').textContent='Личная сеть';
    $('limited-heading').textContent=state.power_transition?'Переключаем VPN…':
      state.power_error?'Ошибка настройки сети':
      !state.vpn_enabled?'VPN выключен':
      state.tunnel&&state.guard?'Туннель и защита запущены':'VPN пока не готов';
    return;
  }
  const transport=state.quic?'HTTP/3 · UDP 443':'TCP';
  const hint=state.server||state.account_id?'Сохранено — '+transport+'.':'Для HTTP/3 нужна поддержка на сервере.';
  for(const id of ['bootstrap-current','replacement-profile-current']){
    if($(id).textContent!==hint)$(id).textContent=hint;
  }
  renderDeviceIdentity();const bound=!!state.account_id,reauth=state.status==='auth_required'||state.auth_required,logged=bound&&!reauth;$('tab-register').disabled=bound;$('tab-pair').disabled=bound;$('bootstrap').disabled=false;$('import-profile').disabled=false;renderPower();renderTrafficMode();$('auth-hint').textContent=reauth?'Срок доступа истёк или доступ отозван. Войдите в тот же аккаунт по актуальному ключу. При отзыве профиля сначала импортируйте новый.':mode==='register'?'Выберите имя. Сервер выдаст ключ, а администратор одобрит заявку.':'Вставьте ключ доступа. Имя аккаунта появится после входа.';if(reauth&&mode!=='login')authMode('login');$('setup').hidden=logged;$('dashboard').hidden=!logged;document.querySelectorAll('[data-view]').forEach(b=>b.disabled=!logged);if(!logged)return;const rules=state.rules||[],requests=requestGroups(),devices=state.devices||[];$('account-chip').textContent=state.login||'Аккаунт · '+state.account_id.slice(0,6);$('approved-count').textContent=rules.length;$('pending-count').textContent=requests.length;$('request-count').textContent=requests.length;$('device-count').textContent=devices.filter(d=>!d.revoked&&Date.parse(d.expires)>Date.now()).length;
const dual=state.traffic_mode==='dual', scoped=state.native_app_scope&&!dual&&state.traffic_mode!=='all';$('guard-warning').hidden=!window.LineBridge||state.vpn_enabled===false||(!scoped&&state.guard);$('guard-title').textContent=scoped&&state.guard?'Android блокирует приложения вне VPN':'Защита при остановке приложения';$('guard-description').textContent=scoped?'В выборочном режиме приложения без разрешения используют обычную сеть. Системная настройка «Блокировать соединения без VPN» лишит их интернета. Без неё Android не гарантирует защиту при остановке процесса VPN.':'Включите «Постоянная VPN» и «Блокировать соединения без VPN» в Android. Это предотвращает прямой доступ при остановке процесса приложения.';
const off=state.vpn_enabled===false&&state.status==='disabled'&&!powerBusy;
const systemRouting=off&&!!state.secondary_external?.adapter;
const offTag=systemRouting?'По правилам ОС':'Напрямую';
const missingNetwork=desktopNetwork()&&!off&&(state.vpn_enabled!==true||state.guard!==true||state.tunnel!==true);
const ok=!off&&!missingNetwork&&state.status==='ready'&&state.tunnel&&!state.protection_blocked;
$('status-badge').dataset.status=ok?'ready':'warning';
$('status-label').textContent=off?'VPN ВЫКЛЮЧЕН':ok?'ЗАЩИТА ВКЛЮЧЕНА':'ОЖИДАЕМ VPN';
$('hero-description').textContent=systemRouting?adapterOffNote:off?'Вы отключили VPN. Все адреса и приложения подключаются напрямую. Правила сохранены.'
  :missingNetwork?'Служба ещё не подтвердила готовность фильтра и туннеля.'
  :ok?(state.traffic_mode==='all'?'Весь интернет-трафик приложений и DNS — через VPN. При сбое прямого обхода нет.':'VPN доступен только разрешённым приложениям. Остальной трафик — по сохранённым правилам.')
  :state.tunnel||state.guard?(state.traffic_mode==='all'?'VPN недоступен. Весь интернет-трафик заблокирован до восстановления или ручного выключения.':'VPN недоступен. Защищённые адреса и приложения не переходят на прямое подключение.')
  :'Туннель не запущен. Защита зависит от системной блокировки. Откройте настройки VPN.';
if(dual&&ok)$('hero-description').textContent='«Сеть» обслуживает разрешённые адреса и доверенные приложения. Остальные подключения идут через второй VPN.';
if(state.partial_outage&&!missingNetwork){$('status-label').textContent='ОШИБКИ ОТДЕЛЬНЫХ СОЕДИНЕНИЙ';$('hero-description').textContent='Некоторые соединения завершились ошибкой. Повторные попытки идут через VPN; остальные соединения продолжают работать.';}
$('sync-warning').hidden=off||missingNetwork||!state.sync_pending;
$('sync-warning').textContent='Не удалось обновить правила с сервера. Сохранённые правила и работающие VPN-соединения остаются активны.';
const issues=off?[]:(state.vpn_issues||[]);
$('vpn-issues').hidden=!issues.length;
$('vpn-issues-summary').textContent='Соединения без подтверждённого восстановления: '+issues.length;
$('vpn-issues-list').replaceChildren(...issues.map(issue=>element('li',(issue.target.includes(':')?'['+issue.target+']':issue.target)+':'+issue.port+' · '+String(issue.network||'tcp').toUpperCase()+' · '+(issue.source?.name||'Источник не определён')+(issue.route==='secondary'?' · Второй VPN · ':dual?' · «Сеть» · ':' · Только через VPN · ')+new Date(issue.at).toLocaleTimeString())));
if(dual&&!off&&state.secondary_unavailable){
  $('status-badge').dataset.status='warning';
  $('status-label').textContent='ВТОРОЙ VPN НЕДОСТУПЕН';
  $('hero-description').textContent='Трафик второго VPN заблокирован. Правила «Сети» продолжают действовать.';
}
if(powerBusy||state.power_transition||state.power_error||state.status==='system_blocked'){
  $('status-badge').dataset.status='warning';
  $('status-label').textContent=(powerBusy||state.power_transition)?'ПЕРЕКЛЮЧАЕМ СЕТЬ':state.status==='system_blocked'?'ИНТЕРНЕТ ЗАБЛОКИРОВАН ANDROID':'ОШИБКА НАСТРОЙКИ СЕТИ';
  $('hero-description').textContent=(powerBusy||state.power_transition)?'Восстанавливаем сетевые настройки. Дождитесь завершения переключения.':state.power_error||'VPN выключен, но системная блокировка Android запрещает прямое подключение.';
}
const full=state.traffic_mode==='all';
$('route-summary').textContent=off?'VPN ВЫКЛЮЧЕН':dual?'ДВА VPN':full?'ВЕСЬ ТРАФИК':'ВЫБОРОЧНО';
$('address-route-description').textContent=systemRouting?'Правила сохранены. Сейчас «Сеть» не защищает эти адреса.':off?'Правила сохранены. Пока VPN выключен, эти адреса тоже идут напрямую.'
  :dual?'Через «Сеть» для приложений с разрешением. Без разрешения адрес заблокирован.'
  :'Только через VPN. При сбое — блокировка до восстановления или ручного выключения.';
$('address-route-tag').textContent=off?offTag:dual?'«Сеть»':state.protection_blocked?'Ожидаем VPN':'Только VPN';
$('other-route-description').textContent=systemRouting?'Проверьте подключение в другом клиенте.':off?'Все адреса идут напрямую.'
  :dual?'Через второй VPN. Доверенные приложения остаются в «Сети».'
  :full?'Также через VPN. При сбое — блокировка без прямого обхода.'
  :'Напрямую, кроме доверенных приложений: они всегда используют VPN.';
$('other-route-tag').textContent=off?offTag:dual?'По приложению':full?'Только VPN':'По правилам';
renderPolicySync();renderDNSPool();renderTraffic();renderStableRules();renderStableDevices();
renderActivity();
}
function resetProfileUI(){
  // Reload drops cached rows, closures, codes and searches. Android keeps the
  // local service token in sessionStorage so it can still import a profile.
  for(const field of document.querySelectorAll('input'))field.value='';
  location.reload();
}
// Skip periodic ticks during a read. Coalesce explicit refreshes into a
// single follow-up so the UI sees changes committed while a read was pending.
let statusRead, refreshRequested=false;
function update(periodic=false){
  if(statusRead){
    if(!periodic){refreshRequested=true;++updateSequence}
    return statusRead;
  }
  statusRead=readStatus().finally(()=>{
    statusRead=undefined;
    if(refreshRequested){refreshRequested=false;return update()}
  });
  return statusRead;
}
async function readStatus(){
  const sequence=++updateSequence;
  try{
    const fresh=await api('state');
    if(sequence!==updateSequence)return;
    // The logout response may have been lost after the service committed.
    if((state.server||state.account_id)&&fresh.server===''&&fresh.account_id==='')return resetProfileUI();
    state=fresh;render();
  }catch(e){
    if(sequence!==updateSequence)return;
    if(state.limited){$('limited-heading').textContent='Служба не отвечает';return}
    $('secondary-edit').disabled=true;$('secondary-remove').disabled=true;$('secondary-save').disabled=true;
    $('vpn-toggle').disabled=$('vpn-retry').disabled=$('traffic-mode').disabled=true;
    $('network-status').hidden=$('vpn-retry').hidden=$('sync-warning').hidden=true;
    $('network-status').textContent='';
    $('vpn-mode-note').hidden=false;
    $('vpn-mode-description').textContent='Служба не отвечает. Состояние фильтра и туннеля неизвестно.';
    $('status-badge').dataset.status='warning';
    $('status-label').textContent='СЛУЖБА НЕ ОТВЕЧАЕТ';
    $('hero-description').textContent='Дождитесь перезапуска службы. Состояние VPN неизвестно.';
  }
}
function authMode(m){
  mode=m;resetDeviceChoice();renderDeviceIdentity();
  ['login','register','pair'].forEach(x=>{$('tab-'+x).classList.toggle('selected',x===m);$('tab-'+x).setAttribute('aria-pressed',String(x===m))});
  $('login-label').hidden=m!=='register';$('key-label').hidden=m!=='login';$('code-label').hidden=m!=='pair';
  $('login').required=m==='register';$('access-key').required=m==='login';$('pair-code').required=m==='pair';
  $('login').disabled=m!=='register';$('access-key').disabled=m!=='login';$('pair-code').disabled=m!=='pair';
  $('auth-submit').textContent={login:'Войти по ключу →',register:'Получить ключ и отправить заявку →',pair:'Подключить устройство →'}[m];
  $('auth-hint').textContent=m==='register'?'Выберите имя. Сохраните выданный ключ и дождитесь одобрения администратора.':'Пароль не нужен. Используйте личный ключ или одноразовый код с другого устройства.';
}
['login','register','pair'].forEach(m=>$('tab-'+m).onclick=()=>authMode(m));
// Preserve all other query bytes. Let the core reject malformed or duplicate via values.
function profileTransport(uri,choice){
  if(choice==='profile')return uri;
  const match=uri.match(/^([^?#]+\?)([^#]*)(#.*)?$/);
  if(!match)return uri;
  const [,prefix,query,fragment='']=match;
  const parts=query.split('&');
  try{
    const via=parts.filter(p=>decodeURIComponent(p.split('=',1)[0])==='via');
    if(!via.length&&choice==='quic')return prefix+query+'&via=quic'+fragment;
    if(via.length===1&&choice==='tcp'&&decodeURIComponent(via[0])==='via=quic')
      return prefix+parts.filter(p=>p!==via[0]).join('&')+fragment;
  }catch{return uri}
  return uri;
}
async function importProfile(field){
  const select=$(field.id+'-transport');
  await act('bootstrap',{uri:profileTransport(field.value.trim(),select.value)});
  field.value='';select.value='profile';
  toast('Профиль сохранён. Аккаунт и правила сохранены.');
}
$('import-profile').onclick=async()=>{try{await importProfile($('bootstrap'))}catch(e){}};
$('update-profile').onclick=async()=>{try{await importProfile($('replacement-profile'))}catch(e){}};
['login','access-key','pair-code'].forEach(id=>$(id).addEventListener('input',resetDeviceChoice));
$('auth-form').onsubmit=async e=>{
  e.preventDefault();
  const data={};
  if(!$('device-choice-label').hidden){const selected=$('device-choice').value;if(!selected)return;if(selected==='new')data.new_device=true;else data.device_id=selected}
  let selecting=false;
  if(mode==='pair')data.code=$('pair-code').value;else if(mode==='register')data.login=$('login').value;else data.access_key=$('access-key').value.trim();
  $('auth-submit').disabled=true;
  try{
    const out=await act(mode==='pair'?'pair/claim':mode,data);
    if(out.select_device){selecting=true;chooseDevice(out.devices);return}
    resetDeviceChoice();
    if(mode==='register'){showKey(out,'Заявка отправлена. Сохраните ключ');authMode('login')}else toast('Устройство подключено');
  }catch(e){}finally{if(!selecting){$('access-key').value='';$('pair-code').value=''}$('auth-submit').disabled=false}
};
function showKey(out,title){
  if(!out.access_key)throw Error('Сервер не вернул ключ');
  $('key-title').textContent=title;$('key-owner').textContent='Аккаунт: '+out.login;
  $('issued-key').value=out.access_key;$('issued-key').type='password';$('key-reveal').textContent='Показать';$('key-saved').checked=false;$('key-copy-status').textContent='';
  $('key-result').showModal();
}
$('key-result').addEventListener('cancel',e=>e.preventDefault());
$('key-result').addEventListener('close',()=>{$('issued-key').value='';$('key-owner').textContent='';});
$('key-reveal').onclick=()=>{const visible=$('issued-key').type==='password';$('issued-key').type=visible?'text':'password';$('key-reveal').textContent=visible?'Скрыть':'Показать'};
$('key-copy').onclick=async()=>{try{await navigator.clipboard.writeText($('issued-key').value);$('key-copy-status').textContent='Ключ скопирован. Сохраните его в надёжном месте.'}catch{const field=$('issued-key');field.type='text';field.focus();field.select();$('key-reveal').textContent='Скрыть';$('key-copy-status').textContent='Скопируйте выделенный ключ вручную.'}};
$('rotation-cancel').onclick=()=>$('key-rotation').close('cancel');
$('rotate-access-key').onclick=async()=>{
  const dialog=$('key-rotation'), field=$('rotation-current-key');
  field.value='';dialog.returnValue='';dialog.showModal();
  const currentKey=await new Promise(resolve=>dialog.addEventListener('close',()=>{
    const value=dialog.returnValue==='rotate'?field.value.trim():'';field.value='';resolve(value);
  },{once:true}));
  if(!currentKey)return;
  const b=$('rotate-access-key');b.disabled=true;
  try{const out=await act('access-key/rotate',{confirm:true,current_key:currentKey});showKey(out,'Новый ключ доступа')}catch(e){}finally{b.disabled=false}
};
function desktopNetwork(){
  return !window.LineBridge&&(!!window.linevpn?.request||['windows','darwin'].includes(state.device?.platform));
}
function canRetryNetwork(){
  return desktopNetwork()&&state.vpn_enabled===true&&!!state.power_error;
}
const adapterOffNote='«Сеть» выключена. Маршруты определяет ОС. Проверьте другой клиент VPN.';
const adapterOffWarning='«Сеть» перестанет защищать трафик. Другой клиент останется под вашим управлением. Без него трафик может идти напрямую.';
function renderPower(){
  const enabled=state.vpn_enabled!==false, pending=powerBusy||state.power_transition;
  $('setup-logout').hidden=!state.server&&!state.account_id;
  $('setup-logout').disabled=$('logout').disabled=!!pending||trafficBusy;
  $('vpn-toggle').textContent=pending?'Переключаем…':!enabled&&state.power_error?'Повторить выключение':enabled?'Выключить VPN':'Включить VPN';
  $('vpn-toggle').disabled=!!pending||trafficBusy;$('vpn-toggle').setAttribute('aria-pressed',String(enabled));
  $('vpn-mode-note').hidden=false;
  $('vpn-retry').hidden=!canRetryNetwork();
  $('vpn-retry').disabled=!!pending||trafficBusy;
  $('network-status').hidden=!desktopNetwork();
  if(desktopNetwork()){
    const off=!enabled&&state.status==='disabled'&&!pending;
    const filter=state.guard===true?'Фильтр применён':off?'Фильтр снят':'Фильтр не подтверждён';
    const tun=state.tunnel===true?'TUN готов':off?'TUN остановлен':'TUN не готов';
    $('network-status').textContent=(enabled?'Выбрано включить VPN':'Выбрано выключить VPN')+' · '+filter+' · '+tun;
  }
  $('vpn-mode-description').textContent=pending?'Переключаем сетевые настройки. Фоновая служба может кратковременно перезапуститься.'
    :state.power_error?'Ошибка настройки сети. '+state.power_error+(canRetryNetwork()?' Служба повторит подключение автоматически.':'')
    :state.status==='system_blocked'?'Android блокирует интернет: прямой режим не запущен. Повторите переключение.'
    :desktopNetwork()&&enabled&&(!state.guard||!state.tunnel)?'Ждём подтверждения системной защиты и запуска туннеля.'
    :!enabled&&state.secondary_external?.adapter?adapterOffNote
    :!enabled?'VPN выключен. Все соединения идут напрямую, без VPN-сервера. Правила сохранены.'
    :state.traffic_mode==='dual'?'Два VPN. При сбое соединение блокируется до восстановления своего маршрута.'
    :state.traffic_mode==='all'?'Весь трафик через VPN. При сбое соединения блокируются. Выборочные разрешения сохранены.'
    :'Разрешённые адреса и доверенные приложения используют только VPN. При сбое ждут восстановления. Прямой доступ — после ручного выключения.';
}
function externalLabel(external){
  const app=(state.applications||[]).find(a=>a.id===external.app_id);
  const route=external.adapter?'адаптер '+external.adapter.name:'SOCKS5 на 127.0.0.1:'+external.port;
  return (app?.name||'Клиент не найден')+' · '+route+' · сервер '+external.endpoint;
}
function dualConsent(kind){
  return 'Разрешённые адреса и доверенные приложения остаются в «Сети». Без разрешения защищённые адреса заблокированы. Остальной трафик всех приложений пойдёт через второй VPN.'+
    (kind==='app'?' Если источник не определён или SOCKS5 не поддерживает UDP, такие соединения блокируются.':
     kind==='adapter'?' «Сеть» блокирует соединения с неизвестным источником. При отключении адаптера трафик второго VPN блокируется.':'')+
    ' При сбое прямого обхода нет.'+(state.vpn_enabled===false?' Режим начнёт действовать после включения VPN.':' Текущие соединения закроются.');
}
function secondaryKind(){
  if(state.secondary_external)return state.secondary_external.adapter?'adapter':'app';
  if(state.secondary_configured)return 'link';
  return Array.isArray(state.secondary_adapters)?'adapter':'app';
}
function refreshSecondaryAdapters(saved){
  const field=$('secondary-adapter'), choices=state.secondary_adapters||[];
  const selected=field.options[field.selectedIndex];
  const id=saved?saved.id:selected?.value, name=saved?saved.name:selected?.textContent;
  // Keep the open selection stable while polling. An interface name can be reused.
  if(field.options.length!==choices.length+1||choices.some((a,i)=>field.options[i+1].value!==a.id||field.options[i+1].textContent!==a.name)){
    field.replaceChildren(new Option('Выберите адаптер',''),...choices.map(a=>new Option(a.name,a.id)));
  }
  const value=choices.some(a=>a.id===id&&a.name===name)?id:'';
  if(field.value!==value)field.value=value;
  setText($('secondary-adapter-note'),!choices.length?'Подходящих адаптеров пока нет. Список обновится автоматически.':
    !field.value?'Сверьте название адаптера с настройками второго клиента.':'');
}
function updateSecondarySave(){
  const noApps=!$('secondary-external').hidden&&!$('secondary-empty').hidden;
  const noAdapter=!$('secondary-adapter').disabled&&!$('secondary-adapter').value;
  $('secondary-save').disabled=$('traffic-mode').disabled||noApps||noAdapter;
}
function renderTrafficMode(){
  const full=state.traffic_mode==='all', dual=state.traffic_mode==='dual';
  const disabled=trafficBusy||powerBusy||!!state.power_transition||!state.account_id;
  $('traffic-mode').value=state.traffic_mode||'selective';
  $('traffic-mode').disabled=disabled;
  $('secondary-actions').hidden=!dual&&!state.secondary_configured;
  $('secondary-warning').hidden=!dual||!state.secondary_unavailable||state.vpn_enabled===false;
  setText($('secondary-warning'),state.secondary_external?.adapter
    ?'Трафик второго VPN заблокирован. Проверьте подключение в другом клиенте. Если адаптер изменился, выберите его заново.'
    :'Не удалось запустить второй VPN. Его трафик заблокирован. Замените профиль, проверьте настройки клиента или выберите другой режим.');
  $('secondary-edit').disabled=disabled;
  $('secondary-remove').disabled=disabled||dual;
  if($('secondary-dialog').open)refreshSecondaryAdapters();
  updateSecondarySave();
  $('traffic-mode-description').textContent=dual
    ?((state.secondary_external?externalLabel(state.secondary_external):'Второй VPN по ссылке VLESS')+'. Для удаления второго VPN сначала выберите другой режим.')
    :full?'Разрешение на VPN для всех приложений этого устройства, включая неизвестные. DNS и интернет-трафик идут через VPN; при сбое блокируются. Локальная сеть недоступна. Выборочные правила сохранены.'
    :'VPN требует разрешения приложению: весь его трафик или только выбранные адреса. Неизвестные приложения не получают доступ через общие правила адресов.';
  if(state.native_app_scope&&!full&&!dual)$('traffic-mode-description').textContent+=' Приложения без разрешения исключены из системной VPN-сети и используют обычный DNS. Правила адресов действуют внутри разрешённых приложений. Наличие VPN-интерфейса может быть обнаружено отдельно.';
  if(!dual&&state.secondary_configured)$('traffic-mode-description').textContent+=' Настройки второго VPN сохранены на устройстве и не используются.';
  if(state.vpn_enabled===false)$('traffic-mode-description').textContent+=' Режим начнёт действовать после включения VPN.';
}
async function changeTraffic(action,data){
  if(trafficBusy||powerBusy||state.power_transition||!state.account_id)return;
  ++updateSequence;trafficBusy=true;render();
  try{
    const out=await api(action,data);
    ++updateSequence;state=out;render();
    toast(data.remove?'Настройки второго VPN удалены.':'Режим сохранён.'+(state.protection_blocked?' Ждём VPN; прямой обход запрещён.':''));
  }catch(e){toast(e.message);await update()}finally{trafficBusy=false;render()}
}
function secondaryTab(kind){
  const external=kind!=='link';
  for(const key of ['adapter','app','link']){
    const tab=$('secondary-'+key+'-tab'), active=kind===key;
    tab.classList.toggle('selected',active);
    tab.setAttribute('aria-pressed',String(active));
  }
  $('secondary-import').hidden=external;
  $('secondary-external').hidden=!external;
  $('secondary-tunnel').hidden=$('secondary-adapter').disabled=kind!=='adapter';
  $('secondary-proxy').hidden=$('secondary-port').disabled=kind!=='app';
  $('secondary-uri').disabled=external;
  if(external)$('secondary-uri').value='';
  for(const id of ['secondary-app','secondary-endpoint'])$(id).disabled=!external;
  $('secondary-scope').textContent=dualConsent(kind);
  updateSecondarySave();
}
function editSecondary(){
  const external=state.secondary_external;
  $('secondary-title').textContent=state.secondary_configured||state.traffic_mode==='dual'?'Настроить второй VPN':'Добавить второй VPN';
  $('secondary-uri').value='';
  const apps=$('secondary-app');
  apps.replaceChildren(new Option('Выберите приложение',''));
  for(const app of state.applications||[]){
    if(app.decision!=='trusted')apps.add(new Option(app.name+' · '+app.path,app.id));
  }
  $('secondary-empty').hidden=apps.options.length>1;
  $('secondary-app-help').hidden=!$('secondary-empty').hidden;
  apps.value=external?.app_id||'';
  apps.onchange();
  $('secondary-port').value=external?.port||'';
  $('secondary-endpoint').value=external?.endpoint||'';
  $('secondary-android').hidden=!(window.LineBridge||state.native_app_scope||state.device?.platform==='android');
  $('secondary-adapter-tab').hidden=!Array.isArray(state.secondary_adapters);
  $('secondary-adapter').value='';
  refreshSecondaryAdapters(external?.adapter);
  secondaryTab(secondaryKind());
  $('secondary-dialog').showModal();
  $('secondary-dialog').scrollTop=0;
}
$('secondary-app').onchange=()=>{
  const selected=(state.applications||[]).find(a=>a.id===$('secondary-app').value);
  $('secondary-app-path').textContent=selected?.path||'';
  $('secondary-app-path').hidden=!selected;
};
$('secondary-adapter').onchange=()=>{refreshSecondaryAdapters();updateSecondarySave()};
for(const key of ['adapter','app','link'])$('secondary-'+key+'-tab').onclick=()=>secondaryTab(key);
$('secondary-edit').onclick=editSecondary;
$('secondary-cancel').onclick=()=>$('secondary-dialog').close();
$('secondary-dialog').addEventListener('close',()=>{
  if(!$('secondary-dialog').open)$('secondary-uri').value='';
});
$('secondary-form').onsubmit=async event=>{
  event.preventDefault();
  if($('secondary-save').disabled||!$('secondary-dialog').open||!$('secondary-form').reportValidity())return;
  const data={confirm:true};
  if(!$('secondary-external').hidden){
    data.app_id=$('secondary-app').value;
    if(!$('secondary-adapter').disabled){
      const field=$('secondary-adapter');
      const adapter=state.secondary_adapters?.find(a=>a.id===field.value&&a.name===field.options[field.selectedIndex]?.textContent);
      if(!adapter)return;
      data.adapter={name:adapter.name,id:adapter.id};
    }else data.port=$('secondary-port').valueAsNumber;
    data.endpoint=$('secondary-endpoint').value.trim();
  }else{
    data.uri=$('secondary-uri').value.trim();
    $('secondary-uri').value='';
    if(!data.uri)return;
  }
  $('secondary-dialog').close();
  await changeTraffic('secondary-vpn',data);
};
$('secondary-remove').onclick=async()=>{
  if($('secondary-remove').disabled||!await confirmChange('Удалить второй VPN?', 'Настройки второго VPN будут удалены из «Сети» на этом устройстве. Текущий режим сохранится.'))return;
  await changeTraffic('secondary-vpn',{remove:true,confirm:true});
};
$('traffic-mode').onchange=async()=>{
  const requested=$('traffic-mode').value, previous=state.traffic_mode||'selective';
  renderTrafficMode();
  if(requested===previous||$('traffic-mode').disabled)return;
  if(requested==='dual'&&!state.secondary_configured){editSecondary();return}
  const accepted=requested==='dual'?await confirmChange('Использовать два VPN?',
    (state.secondary_external?externalLabel(state.secondary_external)+'. Прямой доступ к серверу получит только выбранный клиент. ':'')+dualConsent(secondaryKind()))
    :await confirmChange(requested==='all'?'Направлять весь трафик через VPN?':'Вернуть выборочные разрешения?',requested==='all'
    ?'VPN будет разрешён всем приложениям на устройстве. При сбое интернета через VPN прямого обхода не будет. Доступ к локальной сети будет заблокирован. Сохранённые разрешения приложений начнут действовать после возврата в выборочный режим.'
    :'Снова начнут действовать разрешения приложений и адресов. Остальные соединения смогут идти напрямую. Текущие подключения будут закрыты.');
  if(accepted)await changeTraffic('traffic-mode',{mode:requested});
};
async function waitForPower(enabled){
  const deadline=Date.now()+60000;
  while(Date.now()<deadline){
    await new Promise(resolve=>setTimeout(resolve,500));
    let fresh;
    try{fresh=await api('state')}catch{continue}
    ++updateSequence;state=fresh;render();
    if(fresh.power_error)throw Error(fresh.power_error);
    if(fresh.status==='system_blocked')throw Error('Android блокирует интернет. Отключите блокировку без VPN в настройках.');
    if(!fresh.power_transition&&fresh.vpn_enabled===enabled&&(!enabled||!desktopNetwork()||(fresh.guard===true&&fresh.tunnel===true))){return;}
  }
  throw Error('Служба не завершила переключение. Проверьте её состояние; сеть ещё не подтверждена.');
}
let vpnPermissionSequence=0;
function prepareAndroidVPN(){
  if(!window.LineBridge?.prepareVPN)return Promise.resolve();
  return new Promise((resolve,reject)=>{
    const id=Date.now()+':'+(++vpnPermissionSequence);
    const finish=(granted,message)=>{
      clearTimeout(timeout);window.lineVpnPermissionResult=null;
      if(granted)resolve();else reject(Error(message||'Android не разрешил VPN. Проверьте системные настройки VPN.'));
    };
    const timeout=setTimeout(()=>finish(false,'Подтверждение Android не получено. Повторите включение VPN.'),60000);
    window.lineVpnPermissionResult=(request,granted,message)=>{if(request===id)finish(granted,message)};
    try{window.LineBridge.prepareVPN(id)}catch(e){finish(false,e.message)}
  });
}
async function changePower(enabled,retry=false){
  if(enabled&&!retry)await prepareAndroidVPN();
  const out=await api('vpn',retry?{enabled:true,retry:true}:{enabled,confirm:!enabled});
  ++updateSequence;state=out;render();
  if(out.power_transition)await waitForPower(enabled);
  if(state.power_error)throw Error(state.power_error);
  if(state.status==='system_blocked')throw Error('Android блокирует интернет. Отключите блокировку без VPN в настройках.');
  if(state.vpn_enabled!==enabled)throw Error('Служба не подтвердила состояние VPN.');
}
$('vpn-toggle').onclick=()=>requestPower(false);
$('vpn-retry').onclick=()=>requestPower(true);
async function requestPower(retry){
  if(powerBusy||trafficBusy||state.power_transition||(retry&&!canRetryNetwork()))return;
  const enabled=retry||(state.vpn_enabled===false&&!state.power_error);
  if(!enabled&&!await confirmChange('Выключить VPN?',state.secondary_external?.adapter?adapterOffWarning:'Весь трафик этого устройства, включая разрешённые адреса и доверенные приложения, будет идти напрямую. Правила сохранятся.'))return;
  ++updateSequence;powerBusy=true;render();
  try{
    await changePower(enabled,retry);
    toast(retry?'Повторная попытка завершена.':enabled?'VPN включён. Проверяем соединение.':state.secondary_external?.adapter?adapterOffNote:'VPN выключен. Все соединения идут напрямую.');
  }catch(e){toast(e.message)}
  finally{powerBusy=false;await update()}
}
$('logout').onclick=$('setup-logout').onclick=async()=>{
  if(powerBusy||trafficBusy||state.power_transition||pendingActions)return toast('Дождитесь завершения текущего действия.');
  const turnOff=state.vpn_enabled!==false||!!state.power_error;
  const accepted=await confirmChange(turnOff?'Выключить VPN и выйти?':'Выйти и удалить ключ?',
    (turnOff&&state.secondary_external?.adapter?adapterOffWarning+' ':turnOff?'VPN выключится. Весь трафик устройства пойдёт напрямую. ':'')+
    'С устройства удалятся профиль сервера, ключи, настройки второго VPN и локальные правила. Несинхронизированные изменения будут потеряны. Аккаунт и другие устройства сохранятся. Для повторного входа нужны профиль сервера и личный ключ или код привязки.');
  if(!accepted)return;
  const shell=document.querySelector('.shell');
  ++updateSequence;powerBusy=true;shell.inert=true;render();
  try{
    if(turnOff)await changePower(false);
    await api('logout',{confirm:true});
    resetProfileUI();
  }catch(e){
    await update();
    shell.inert=false;powerBusy=false;render();
    const off=turnOff&&state.vpn_enabled===false&&state.status==='disabled'&&!state.power_transition&&!state.power_error;
    toast((off?'VPN выключен. ':'')+e.message);
  }
};
$('rule-form').onsubmit=async e=>{e.preventDefault();try{await approve($('rule-input').value.trim());$('rule-input').value=''}catch(e){}};
$('pair-device').onclick=async()=>{try{const out=await act('pair',{});$('pair-result').hidden=false;$('pair-result').textContent=out.code+' · действует 5 минут'}catch(e){}};
authMode('login');initTraffic();initActivity();update();setInterval(()=>update(true),2500);

$("guard-settings").onclick=()=>{if(window.LineBridge)window.LineBridge.settings()};
