// Behavioral DOM checks for restricted hosts without a browser. These do not
// replace test-ui.cjs: layout, native dialogs and screenshots need Chromium.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {JSDOM} = require(process.env.JSDOM_MODULE || 'jsdom');
const root = path.resolve(__dirname, '../internal/ui');
const app = {id:'a'.repeat(64),name:'Browser',path:'/apps/first/browser',platform:'linux',decision:'addresses',target:'api.example.net'};
const other = {...app,id:'b'.repeat(64),path:'/apps/second/browser',target:'old.example.org'};
const event = (id, target, source, kind='suggestion') => ({id:String(id),at:`2026-11-17T07:0${id}:00Z`,title:`Событие ${id}`,message:'Ошибка подключения',target,source,kind});
const fixture = {
  account_id:'test',device_id:'phone',status:'ready',tunnel:true,guard:true,revision:1,
  rules:['example.net','8.8.8.8','2001:db8::1'],
  rule_sources:{'example.net':{sources:[app],unknown_source:true},'8.8.8.8':{sources:[],unknown_source:true}},
  applications:[app,other],pending_applications:[],attribution_available:true,
  devices:[{id:'phone',name:'Мой телефон',platform:'android',expires:'2027-01-01'}, {id:'desktop',name:'Ноутбук',platform:'darwin',expires:'2027-01-01'}],
  request_groups:[{target:'example.net',count:2,sources:[],requests:[{target:'api.example.net',sources:[app]}]}, {target:'8.8.8.8',count:2,requests:[{target:'8.8.8.8'}]}],
  events:[event(1,'old.example.org',other),event(2,'2001:db8::1'),event(3,'',null,'outage'),event(4,'api.example.net',app,'application')]
};
const accounts = {accounts:[{id:'alice-id',login:'Alice',status:'active',created:'2026-01-01'}, {id:'bob-id',login:'Bob',status:'pending',created:'2026-02-01'}], devices:[{id:'phone-id',account_id:'alice-id',name:'Рабочий телефон',platform:'android',expires:'2027-01-01'}]};
const writes = [];
const copy = value => JSON.parse(JSON.stringify(value));
const tick = () => new Promise(resolve => setImmediate(resolve));
function load(name, scripts) {
  const dom = new JSDOM(fs.readFileSync(path.join(root,name,'index.html'),'utf8'), {url:`http://localhost/${name}/`,runScripts:'outside-only',pretendToBeVisual:true});
  const w = dom.window;
  w.matchMedia = () => ({matches:false});
  w.setInterval = () => 1;
  // DOM has no layout engine; scrolling is exercised by the Chromium suite.
  w.HTMLElement.prototype.scrollIntoView = function() {};
  w.HTMLDialogElement.prototype.showModal = function() { this.open = true; };
  w.HTMLDialogElement.prototype.close = function(value) { this.returnValue = value; this.open = false; this.dispatchEvent(new w.Event('close')); };
  w.sessionStorage.setItem(name === 'client' ? 'local-token' : 'admin-token','test-only');
  w.fetch = async (url, options) => {
    if (name === 'admin' && url === 'panel.html') {
      assert.equal(options.headers.Authorization, 'Bearer test-only');
      return {ok:true,status:200,text:async () => fs.readFileSync(path.join(root,name,url),'utf8')};
    }
    if (options.method === 'POST') {
      const body = JSON.parse(options.body);
      writes.push({url,body});
      if (url === '/local/traffic-mode') fixture.traffic_mode = body.mode;
      if (url === '/local/applications') fixture.applications.find(a => a.id === body.id).decision = body.decision;
      if (url === '/api/admin/account') accounts.accounts.find(a => a.id === body.id).status = body.status;
    }
    return {ok:true,status:200,json:async () => copy(name === 'client' ? fixture : accounts)};
  };
  for (const script of scripts) vm.runInContext(fs.readFileSync(path.join(root,name,script),'utf8'),dom.getInternalVMContext(),{filename:script});
  return dom;
}
function input(w, id, value) {
  const node = w.document.getElementById(id);
  node.focus(); node.value = value; node.dispatchEvent(new w.Event('input'));
  assert.equal(w.document.activeElement, node, id + ' must be visible and focusable');
}
function visible(w, selector) { return [...w.document.querySelectorAll(selector)].filter(node => !node.hidden); }

async function testDualAdapter() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window;
  const get=id=>w.document.getElementById(id);
  const first={name:'utun7',id:'a'.repeat(64)}, replacement={name:'utun7',id:'c'.repeat(64)};
  const state={...copy(fixture),device:{platform:'darwin'},traffic_mode:'selective',secondary_adapters:[]};
  const endpoint='1.1.1.1:443', actions=[];
  try {
    await tick();
    w.fetch=async(path,options)=>{
      if(options.method==='POST'){
        actions.push([path,JSON.parse(options.body)]);
        Object.assign(state,{traffic_mode:'dual',secondary_configured:true,secondary_external:{app_id:app.id,adapter:replacement,endpoint}});
      }
      return {ok:true,json:async()=>copy(state)};
    };
    const refresh=()=>w.eval('update()');
    await refresh();
    get('traffic-mode').value='dual';
    await get('traffic-mode').onchange();
    const adapter=get('secondary-adapter'), save=get('secondary-save');
    assert.ok(adapter&&!adapter.disabled,'desktop should start with the other VPN tunnel');
    assert.equal(get('secondary-port').disabled,true);
    assert.equal(get('secondary-uri').disabled,true);
    assert.equal(save.disabled,true);
    get('secondary-app').value=app.id;
    get('secondary-endpoint').value=endpoint;
    state.secondary_adapters=[first];
    await refresh();
    assert.equal(adapter.value,'','automatically selected an adapter');
    const spaced={name:'Example  Tunnel',id:'f'.repeat(64)};
    state.secondary_adapters=[first,spaced];
    await refresh();
    adapter.value=spaced.id;
    adapter.dispatchEvent(new w.Event('change'));
    assert.equal(adapter.value,spaced.id,'an adapter name must retain internal spaces');
    adapter.value=first.id;
    adapter.dispatchEvent(new w.Event('change'));
    assert.equal(save.disabled,false);
    await refresh();
    assert.equal(adapter.value,first.id,'polling lost adapter selection');
    state.secondary_adapters=[{name:'utun3',id:'d'.repeat(64)},first];
    await refresh();
    assert.equal(adapter.value,first.id,'unrelated interface change lost selection');
    state.secondary_adapters=[replacement];
    await refresh();
    assert.equal(adapter.value,'','accepted a different tunnel with the same name');
    assert.equal(save.disabled,true);
    adapter.value=replacement.id;
    adapter.dispatchEvent(new w.Event('change'));
    await get('secondary-form').onsubmit({preventDefault(){}});
    assert.deepEqual(actions,[['/local/secondary-vpn',{confirm:true,app_id:app.id,adapter:replacement,endpoint}]]);
    for(const id of ['traffic-mode-description','applications-list']){
      assert.match(get(id).textContent,/utun7/);
      assert.doesNotMatch(get(id).textContent,/SOCKS|VLESS/);
    }
    get('secondary-edit').click();
    assert.equal(adapter.value,replacement.id);
    get('secondary-app-tab').click();
    assert.equal(adapter.disabled,true);
    assert.equal(get('secondary-port').disabled,false);
    get('secondary-cancel').click();
    state.secondary_adapters=[];
    state.secondary_unavailable=true;
    await refresh();
    assert.equal(get('secondary-warning').hidden,false);
    assert.match(get('secondary-warning').textContent,/адаптер/);
    get('secondary-edit').click();
    assert.equal(adapter.value,'');
    assert.equal(save.disabled,true);
    get('secondary-cancel').click();
    const power=get('vpn-toggle').onclick();
    assert.match(get('confirm-description').textContent,/другой клиент/i);
    get('confirm').close('cancel');
    await power;
    Object.assign(state,{vpn_enabled:false,status:'disabled'});
    await refresh();
    assert.doesNotMatch(get('vpn-mode-description').textContent,/Все соединения идут напрямую/);
    assert.match(get('address-route-tag').textContent,/ОС/);
  } finally {w.close()}
}

async function testDualVPN() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window, d=w.document;
  const get=id=>d.getElementById(id);
  const state={...copy(fixture),native_app_scope:true,traffic_mode:'selective',secondary_configured:false};
  state.applications[0].decision='denied';
  state.applications[1].decision='trusted';
  const actions=[];
  const select=mode=>{get('traffic-mode').value=mode; return get('traffic-mode').onchange()};
  const secret='vless://test-only@8.8.8.8:443';
  let rejectImport=false;
  try {
    await tick();
    w.LineBridge={theme(){}};
    w.fetch=async(path,options)=>{
      if (options.method==='POST') {
        const data=JSON.parse(options.body);
        actions.push([path,data]);
        if (path==='/local/secondary-vpn') {
          if(rejectImport)return {ok:false,json:async()=>({error:'Ошибка профиля'})};
          state.secondary_configured=!data.remove;
          state.secondary_external=data.app_id?{app_id:data.app_id,port:data.port,endpoint:data.endpoint}:null;
          if(!data.remove)state.traffic_mode='dual';
        }
        if(path==='/local/traffic-mode')state.traffic_mode=data.mode;
      }
      return {ok:true,json:async()=>copy(state)};
    };
    await w.eval('update()');
    assert.ok(get('traffic-mode').querySelector('[value="dual"]'),'missing dual mode');
    const dialog=get('secondary-dialog'), field=get('secondary-uri');
    assert.equal(field.type,'password');
    assert.equal(field.autocomplete,'off');
    const submit=()=>get('secondary-form').onsubmit({preventDefault(){}});
    await select('dual');
    assert.equal(dialog.open,true);
    assert.match(dialog.textContent,/всех приложений/);
    const chooseLink=()=>get('secondary-link-tab').click();
    const apps=get('secondary-app'), port=get('secondary-port'), endpoint=get('secondary-endpoint');
    assert.equal(get('secondary-app-tab').getAttribute('aria-pressed'),'true');
    assert.equal(get('secondary-adapter-tab').hidden,true);
    assert.equal(get('secondary-android').hidden,false);
    assert.match(get('secondary-android').textContent,/Android.*отключ/);
    assert.equal(field.disabled,true);
    assert.ok(apps.options[1].textContent.includes(app.name)&&apps.options[1].textContent.includes(app.path));
    assert.deepEqual([...apps.options].map(o=>o.value),['',app.id],'trusted app can be selected as proxy');
    assert.match(get('secondary-scope').textContent,/SOCKS5/);
    chooseLink();
    assert.equal(apps.disabled,true);
    assert.equal(field.disabled,false);
    field.value=secret;
    await w.eval('update()');
    assert.equal(field.value,secret,'status polling reset input');
    get('secondary-cancel').click();
    assert.equal(field.value,'');
    assert.equal(get('traffic-mode').value,'selective');
    assert.deepEqual(actions,[]);
    await select('dual');
    apps.value=app.id;port.value='65536';endpoint.value='[2606:4700:4700::1111]:443';
    await submit();
    assert.equal(dialog.open,true);
    assert.deepEqual(actions,[]);
    port.value='10808';
    await w.eval('update()');
    assert.equal(apps.value,app.id);
    await submit();
    assert.deepEqual(actions.shift(),['/local/secondary-vpn',{app_id:app.id,port:10808,endpoint:'[2606:4700:4700::1111]:443',confirm:true}]);
    assert.match(get('traffic-mode-description').textContent,/Browser/);
    assert.match(get('traffic-mode-description').textContent,/10808/);
    assert.match(get('applications-list').firstElementChild.textContent,/SOCKS5/);
    get('secondary-edit').click();
    assert.equal(apps.value,app.id);
    assert.equal(endpoint.value,state.secondary_external.endpoint);
    assert.equal(port.value,'10808');
    chooseLink();
    field.value=' '+secret+' ';
    await submit();
    assert.deepEqual(actions.shift(),['/local/secondary-vpn',{uri:secret,confirm:true}]);
    assert.equal(dialog.open,false);
    assert.equal(field.value,'');
    assert.equal(get('traffic-mode').value,'dual');
    assert.equal(get('secondary-remove').disabled,true);
    assert.equal(get('guard-warning').hidden,true);
    assert.match(get('other-route-description').textContent,/второй VPN/);
    assert.doesNotMatch(get('traffic-mode-description').textContent,/обычный DNS/);
    const denied=get('applications-list').firstElementChild;
    assert.doesNotMatch(denied.textContent,/Вне VPN/);
    assert.match(denied.textContent,/второй VPN/);
    state.vpn_issues=[{target:'example.org',port:443,route:'secondary',at:new Date().toISOString()}];
    await w.eval('update()');
    assert.match(get('vpn-issues-list').textContent,/второй VPN/i);
    assert.ok(!d.body.textContent.includes(secret));
    for (const storage of [w.localStorage,w.sessionStorage])assert.ok(!JSON.stringify(storage).includes(secret));
    state.secondary_unavailable=true;
    state.secondary_configured=false;
    await w.eval('update()');
    assert.equal(get('secondary-actions').hidden,false);
    assert.equal(get('secondary-edit').disabled,false);
    assert.equal(get('secondary-warning').hidden,false);
    assert.match(get('secondary-warning').textContent,/Замените/);
    assert.notEqual(get('status-badge').dataset.status,'ready');
    get('secondary-edit').click();
    chooseLink();
    assert.equal(field.value,'');
    field.value=secret;
    rejectImport=true;
    await submit();
    assert.equal(field.value,'');
    assert.equal(get('traffic-mode').value,'dual');
    assert.match(get('toast').textContent,/Ошибка профиля/);
    assert.equal(get('secondary-warning').hidden,false);
    rejectImport=false;
    state.secondary_unavailable=false;
    get('secondary-edit').click();
    chooseLink();
    field.value=secret;
    await submit();
    assert.equal(get('secondary-warning').hidden,true);
    assert.equal(get('secondary-actions').hidden,false);
    assert.equal(get('traffic-mode').value,'dual');
    actions.length=0;
    let change=select('selective');get('confirm').close('ok');await change;
    assert.equal(get('secondary-remove').disabled,false);
    change=select('dual');
    assert.match(get('confirm-description').textContent,/второй VPN/);
    get('confirm').close('cancel');await change;
    change=select('dual');get('confirm').close('ok');await change;
    assert.equal(get('traffic-mode').value,'dual');
    assert.deepEqual(actions.pop(),['/local/traffic-mode',{mode:'dual'}]);
    change=select('all');get('confirm').close('ok');await change;
    const remove=get('secondary-remove').onclick();get('confirm').close('ok');await remove;
    assert.deepEqual(actions.pop(),['/local/secondary-vpn',{remove:true,confirm:true}]);
    assert.equal(get('secondary-actions').hidden,true);
    assert.equal(get('traffic-mode').value,'all');
    state.applications=[];
    await w.eval('update()');
    await select('dual');
    assert.equal(get('secondary-save').disabled,true);
    assert.match(get('secondary-empty').textContent,/Приложения/);
    chooseLink();
    assert.equal(get('secondary-save').disabled,false);
  } finally {w.close()}
}

async function testLimitedStatus() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window, d=w.document;
  try {
    await tick();
    const health={limited:true,vpn_enabled:true,tunnel:true,guard:true};
    w.linevpn={request:async()=>health,notify:()=>assert.fail('private notification in limited mode')};
    await w.eval('update()');
    assert.equal(d.querySelector('.shell').hidden,true);
    assert.equal(d.getElementById('limited-status').hidden,false);
    assert.match(d.getElementById('limited-heading').textContent,/запущены/);
    health.power_error='network_error';
    await w.eval('update()');
    assert.match(d.getElementById('limited-heading').textContent,/Ошибка/);
    delete w.linevpn;
    await w.eval('update()');
    assert.equal(d.getElementById('limited-status').hidden,true);
    assert.equal(d.querySelector('.shell').hidden,false);
    assert.equal(d.getElementById('dashboard').hidden,false);
  } finally {w.close()}
}

async function testApplicationPicker() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window, d=w.document;
  const get=id=>d.getElementById(id);
  const added={id:'c'.repeat(64),name:'Тестовый клиент',path:'example.manual',platform:'android',decision:'pending'};
  const state=copy(fixture), selected=[];
  try {
    await tick();
    assert.equal(get('add-application').hidden,true);
    w.LineBridge={applicationChoices:()=>JSON.stringify([added]),theme(){}};
    w.fetch=async(path,options)=>{
      if(path==='/local/applications/add'){
        const {package:pkg}=JSON.parse(options.body);selected.push(pkg);
        if(pkg!==added.path)return {ok:false,json:async()=>({error:'Пакет не установлен'})};
        state.applications=[...state.applications,added];
        return {ok:true,json:async()=>added};
      }
      return {ok:true,json:async()=>state};
    };
    await w.eval('update()');
    assert.equal(get('add-application').hidden,false);
    assert.equal(get('catalogue-warning').hidden,true);
    state.catalogue_error='PackageManager <img src=x>';
    await w.eval('update()');
    assert.equal(get('catalogue-warning').hidden,false);
    assert.equal(get('catalogue-warning').children.length,0);
    assert.match(get('catalogue-warning').textContent,/Повторяем автоматически/);
    delete state.catalogue_error;
    await w.eval('update()');
    assert.equal(get('catalogue-warning').textContent,'');
    w.eval("view('applications')");
    await get('add-application').onclick();
    assert.equal(get('package-picker').open,true);
    get('package-cancel').click();assert.deepEqual(selected,[]);
    const submit=()=>get('package-form').onsubmit({preventDefault(){}});
    await get('add-application').onclick();
    get('package-query').value='example.missing';get('package-query').oninput();await submit();
    assert.equal(get('package-picker').open,true);assert.match(get('package-error').textContent,/не установлен/);
    get('applications-search').value='other row';get('applications-search').oninput();
    get('package-query').value='тестовый';get('package-query').oninput();await submit();
    assert.deepEqual(selected,['example.missing',added.path]);
    assert.equal(get('package-picker').open,false);
    const card=d.querySelector('#applications-list [data-key="'+added.id+'"]');
    assert.equal(card.hidden,false);assert.equal(card.contains(d.activeElement),true);
    delete w.LineBridge;
    let picked=null;
    w.linevpn={pickApplication:async()=>picked,notify(){}};
    await get('add-application').onclick();
    assert.equal(selected.length,2,'cancelled desktop picker changed settings');
    picked=added;await get('add-application').onclick();assert.equal(card.contains(d.activeElement),true);
  } finally {w.close()}
}

async function testQueuedConfirmation(w, confirm) {
  const dialog = w.document.getElementById('confirm'), originalClose = dialog.close, queued = [];
  // Native dialog close events arrive later; a user may already reopen it.
  dialog.close = function(value) { this.returnValue=value; this.open=false; queued.push(()=>this.dispatchEvent(new w.Event('close'))); };
  const submit = value => {
    const button = dialog.querySelector('button[value="'+value+'"]');
    const event = new w.SubmitEvent('submit',{bubbles:true,cancelable:true,submitter:button});
    if(button.form.dispatchEvent(event))dialog.close(value);
  };
  try {
    let first, second;
    confirm('First','Cancel this request').then(value=>{first=value;});
    submit('cancel');
    confirm('Second','Confirm this request').then(value=>{second=value;});
    queued.shift()(); await tick();
    assert.equal(first,false,'cancelled request changed its decision');
    assert.equal(second,undefined,'old close event answered the reopened dialog');
    assert.equal(dialog.open,true,'old close event closed the new dialog');
    submit('ok'); await tick();
    assert.equal(second,true,'confirmation waited for an unrelated close event');
    queued.shift()(); await tick();
    let escaped;
    confirm('Third','Cancel with Escape').then(value=>{escaped=value;});
    const cancel=new w.Event('cancel',{cancelable:true});
    if(dialog.dispatchEvent(cancel))dialog.close('');
    await tick(); assert.equal(escaped,false,'Escape did not cancel immediately');
    queued.shift()();
  } finally { dialog.close=originalClose; }
}

(async () => {
  await testDualAdapter();
  await testDualVPN();
  await testLimitedStatus();
  await testApplicationPicker();
  const client = load('client',['traffic.js','activity.js','app.js']);
  const w = client.window, d = w.document, $ = id => d.getElementById(id);
  try {
    await tick();
    await testQueuedConfirmation(w,w.confirmChange);
    assert.equal($('dashboard').hidden,false,'client failed to render');
    assert.ok($('traffic-mode'), 'missing device-wide traffic mode control');
    assert.equal($('traffic-mode').value, 'selective');
    let changing=$('traffic-mode').onchange;
    $('traffic-mode').value='all';
    let transition=changing();
    await tick();
    assert.equal($('confirm').open,true,'full mode lacks explicit device-wide consent');
    assert.equal(fixture.traffic_mode,undefined,'mode changed before consent');
    $('confirm').close('cancel');await transition;
    assert.equal($('traffic-mode').value,'selective','cancel did not restore selection');
    $('traffic-mode').value='all';transition=changing();await tick();
    $('confirm').close('ok');await transition;
    assert.equal(fixture.traffic_mode,'all');
    assert.match($('traffic-mode-description').textContent,/всех приложений/);
    assert.match($('hero-description').textContent,/DNS/);
    assert.equal($('other-route-tag').textContent,'Только VPN');
    fixture.pending_applications=[{...app,decision:'pending'}];
    await w.eval('update()');
    assert.equal($('application-prompt').open,false,'full mode still asks for individual app permission');
    fixture.pending_applications=[];
    $('traffic-mode').value='selective';transition=changing();await tick();
    $('confirm').close('ok');await transition;
    assert.equal(fixture.traffic_mode,'selective');
    assert.equal(fixture.applications[0].decision,'addresses','mode changed saved application decisions');
    const originalFetch=w.fetch;
    w.fetch=async(url,options)=>url==='/local/traffic-mode'?{ok:false,json:async()=>({error:'save failed'})}:originalFetch(url,options);
    $('traffic-mode').value='all';transition=changing();await tick();$('confirm').close('ok');await transition;
    assert.equal($('traffic-mode').value,'selective','failed save falsely displayed full mode');
    assert.match($('toast').textContent,/save failed/);
    w.fetch=originalFetch;
    assert.equal(writes.filter(x=>x.url==='/local/traffic-mode').length,2,'unexpected mode writes');
    const firstAppCard=$('applications-list').firstElementChild;
    firstAppCard.querySelector('.deny-vpn').click();await tick();await tick();
    assert.deepEqual(writes.at(-1),{url:'/local/applications',body:{id:app.id,decision:'denied'}});
    assert.match(firstAppCard.textContent,/VPN запрещён/);
    assert.equal(firstAppCard.querySelector('.deny-vpn').disabled,true);
    assert.equal(fixture.applications[1].decision,'addresses','denial changed another application');
    const beforeScope={native_app_scope:fixture.native_app_scope,guard:fixture.guard,status:fixture.status,protection_blocked:fixture.protection_blocked};
    Object.assign(fixture,{native_app_scope:true,guard:false,status:'blocked',protection_blocked:true});
    await w.eval('update()');
    assert.match(firstAppCard.querySelector('.row-copy p').textContent,/Вне VPN.*обычная сеть и DNS/,'excluded app falsely shown as protected during an outage');
    Object.assign(fixture,{guard:true});await w.eval('update()');
    assert.match(firstAppCard.querySelector('.row-copy p').textContent,/заблокирован настройкой Android/);
    Object.assign(fixture,beforeScope);await w.eval('update()');
    firstAppCard.querySelector('.secondary:not(.deny-vpn)').click();await tick();await tick();
    assert.equal(fixture.applications[0].decision,'addresses');
    assert.match(firstAppCard.textContent,/VPN только для разрешённых адресов/);
    writes.length=0;

    fixture.policy_sync_pending=2;
    fixture.policy_sync_error='Для сохранения решений обновите сервер';
    await w.eval('update()');
    assert.equal($('policy-sync-status').hidden,false,'unsaved rules warning hidden');
    assert.match($('policy-sync-status').textContent,/2.*переустановкой/);
    assert.match($('policy-sync-status').textContent,/обновите сервер/);
    fixture.policy_sync_pending=0;
    fixture.policy_sync_error='';
    await w.eval('update()');
    assert.equal($('policy-sync-status').hidden,true,'saved rules still reported unsaved');
    d.querySelector('[data-view="requests"]').click();
    input(w,'traffic-search','  FIRST   BROWSER ');
    assert.equal(visible(w,'#requests-list > .request-group').length,1,'nested source path not found');
    const group = d.querySelector('#requests-list > .request-group');
    group.querySelector('details').open = true;
    group.querySelector('.source-details').open = true;
    assert.match(group.querySelector('.application-path').textContent,/\/apps\/first\/browser/);
    fixture.request_groups.reverse();
    await w.eval('update()');
    assert.equal(d.querySelector('#requests-list > .request-group'),group,'polling moved the group');
    assert.equal(group.querySelector('details').open,true);
    assert.equal(group.querySelector('.source-details').open,true);
    assert.equal(d.activeElement,$('traffic-search'));
    assert.equal($('traffic-search').value,'  FIRST   BROWSER ');
    assert.equal($('request-count').textContent,'2','search changed overall totals');
    input(w,'traffic-search','8.8.8');
    assert.equal(visible(w,'#requests-list > .request-group').length,1);
    input(w,'traffic-search','not-present');
    assert.equal(visible(w,'#requests-list > .request-group').length,0);
    assert.match($('traffic-search-status').textContent,/Ничего не найдено/);
    input(w,'traffic-search','');
    assert.equal(visible(w,'#requests-list > .request-group').length,2);

    for (const [field,selector,query] of [
      ['rules','#rules-list > .list-row',' 2001:DB8 '],
      ['rules','#rules-list > .list-row','FIRST browser'],
      ['applications','#applications-list > .list-row','SECOND browser'],
      ['applications','#applications-list > .list-row','api.example'],
      ['devices','#devices-list > .list-row','МОЙ android'],
      ['devices','#devices-list > .list-row','desktop']
    ]) {
      d.querySelector(`[data-view="${field}"]`).click();
      input(w,field+'-search',query);
      assert.equal(visible(w,selector).length,1,field+' search failed');
      input(w,field+'-search','missing-value');
      assert.equal(visible(w,selector).length,0);
      assert.match($(field+'-search-status').textContent,/Ничего не найдено/);
      input(w,field+'-search','');
    }

    assert.match($('rules-list').textContent,/есть запросы с неизвестным источником/);
    assert.match($('rules-list').textContent,/Запросов с этого устройства ещё не наблюдали/);
    assert.equal(visible(w,'#activity-list > .activity-item').length,3);
    d.querySelector('[data-view="overview"]').click();
    input(w,'activity-search','SECOND browser');
    const older = visible(w,'#activity-list > .activity-item');
    assert.equal(older.length,1,'search did not include old events');
    assert.match(older[0].textContent,/old.example.org/);
    assert.match(older[0].querySelector('.application-path').textContent,/\/apps\/second\/browser/);
    older[0].querySelector('button').click();
    await tick();
    assert.match($('confirm-title').textContent,/old.example.org/,'wrong filtered approval target');
    $('confirm').close('cancel');
    await tick();
    input(w,'activity-search','2001:DB8');
    assert.match(visible(w,'#activity-list > .activity-item')[0].textContent,/Приложение-источник не определено/);
    input(w,'activity-search','Событие службы');
    assert.equal(visible(w,'#activity-list > .activity-item').length,1);
    input(w,'activity-search','not-present');
    assert.equal(visible(w,'#activity-list > .activity-item').length,0);
    assert.match($('activity-search-status').textContent,/Ничего не найдено/);
    input(w,'activity-search','');
    $('activity-toggle').click();
    assert.equal(visible(w,'#activity-list > .activity-item').length,4);
    const saved = d.querySelector('#activity-list > .activity-item');
    const savedButton = saved.querySelector('button');
    savedButton.focus();
    fixture.events.push({...event(5,'latest.example.net',app),title:'<img src=x onerror=alert(1)>'});
    await w.eval('update()');
    assert.equal(d.querySelectorAll('#activity-list > .activity-item')[1],saved,'new events replaced old rows');
    assert.equal(d.activeElement,savedButton,'new events lost focus');
    assert.equal(d.querySelectorAll('#activity-list img').length,0,'event text interpreted as HTML');
    assert.equal(writes.length,0,'search or cancellation changed policy');
    fixture.events = fixture.events.slice(1);
    await w.eval('update()');
    assert.equal(d.querySelectorAll('#activity-list > .activity-item').length,4,'evicted event stayed in history');
    $('activity-toggle').click();
    assert.equal(visible(w,'#activity-list > .activity-item').length,3);
  } finally { w.close(); }

  const admin = load('admin',['app.js']);
  const a = admin.window, ad = a.document;
  try {
    assert.equal(ad.querySelector('#accounts, #profile-view, #key-result, [data-filter]'),null);
    await tick();
    await testQueuedConfirmation(a,a.confirm);
    ad.querySelector('[data-filter="all"]').click();
    input(a,'accounts-search',' ALICE ');
    assert.equal(ad.querySelectorAll('#accounts > .list-row').length,1);
    input(a,'accounts-search','Рабочий ANDROID');
    assert.equal(ad.querySelectorAll('#accounts > .list-row').length,1);
    await a.eval('refresh()');
    assert.equal(ad.activeElement,ad.getElementById('accounts-search'));
    assert.equal(ad.getElementById('accounts-search').value,'Рабочий ANDROID');
    ad.querySelector('#accounts .danger').click();
    await tick();
    ad.getElementById('confirm').close('ok');
    await tick(); await tick();
    assert.equal(accounts.accounts[0].status,'blocked','filtered action hit wrong account');
    assert.equal(accounts.accounts[1].status,'pending');
    ad.querySelector('[data-filter="pending"]').click();
    assert.equal(ad.querySelectorAll('#accounts > .list-row').length,0,'search bypassed pending filter');
    ad.querySelector('[data-filter="all"]').click();
    input(a,'accounts-search','not-present');
    assert.match(ad.getElementById('accounts').textContent,/Ничего не найдено/);
    input(a,'accounts-search','');
    assert.equal(ad.querySelectorAll('#accounts > .list-row').length,2);
    a.fetch = async () => ({status:401,ok:false,json:async () => ({})});
    await a.eval('refresh()');
    assert.equal(ad.getElementById('login-card').hidden,false);
    assert.equal(ad.querySelector('#accounts, #server-profile, #issued-key'),null);
    assert.equal(a.sessionStorage.getItem('admin-token'),null);
  } finally { a.close(); }
  await testPollingBackpressure();
  await testDesktopRecovery();
  await testProfileTransport();
  await testCombinedAuthentication();
  await testReopenedConfirmation();
  console.log('DOM checks passed: sources, historical search, every list, stable polling, correct action targets and safe text rendering.');
})().catch(error => { console.error(error); process.exitCode = 1; });

async function testReopenedConfirmation() {
  for (const name of ['client', 'admin']) {
    const dom=load(name,name==='client'?['traffic.js','activity.js','app.js']:['app.js']);
    const w=dom.window,queued=[];
    try {
      await tick();
      const d=w.document.getElementById('confirm');
      // Native dialog.close queues its event; a user can reopen before it runs.
      d.close=function(value){this.returnValue=value;this.open=false;queued.push(()=>this.dispatchEvent(new w.Event('close')))};
      const submit=value=>{
        const button=d.querySelector(`button[value="${value}"]`);
        if(d.querySelector('form').dispatchEvent(new w.SubmitEvent('submit',{bubbles:true,cancelable:true,submitter:button})))d.close(value);
      };
      const ask=()=>w.eval(`${name==='client'?'confirmChange':'confirm'}('Confirm test','Test-only action')`);
      const cancelled=ask();submit('cancel');
      const accepted=ask();
      queued.shift()();
      assert.equal(d.open,true,'old close event dismissed the new confirmation');
      submit('ok');while(queued.length)queued.shift()();
      assert.equal(await cancelled,false,'cancelled action was approved by a later confirmation');
      assert.equal(await accepted,true,'old close event consumed the new confirmation');
      const escaped=ask();
      if(d.dispatchEvent(new w.Event('cancel',{cancelable:true})))d.close('');
      while(queued.length)queued.shift()();
      assert.equal(await escaped,false,'Escape approved the action');
    } finally { w.close(); }
  }
}

async function testDesktopRecovery() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window;
  const $=id=>w.document.getElementById(id);
  const state={...copy(fixture),device:{platform:'windows'},vpn_enabled:true,fail_closed:true,guard:false,tunnel:true,status:'ready'};
  const calls=[];
  let unavailable=false;
  w.fetch=async (url,options)=>{
    if(unavailable)throw Error('restarting');
    if(options.method==='POST'){
      calls.push({url,body:JSON.parse(options.body)});
      Object.assign(state,{power_error:'',status:'ready',tunnel:true,guard:true});
    }
    return {ok:true,json:async()=>copy(state)};
  };
  try {
    await w.eval('update()');
    assert.notEqual($('status-label').textContent,'ЗАЩИТА ВКЛЮЧЕНА','fail_closed does not confirm the OS filter');
    assert.match($('network-status').textContent,/включить VPN.*Фильтр не подтверждён.*TUN готов/);
    Object.assign(state,{account_id:'',status:'network_error',power_error:'TUN failed',tunnel:false,guard:true});
    await w.eval('update()');
    assert.match($('network-status').textContent,/Фильтр применён.*TUN не готов/);
    assert.match($('vpn-mode-note').textContent,/TUN failed/);
    assert.equal($('vpn-toggle').textContent,'Выключить VPN');
    assert.equal($('vpn-retry').hidden,false,'startup failure hidden before login');
    const retry=$('vpn-retry').onclick();
    assert.equal($('vpn-retry').disabled,true);
    await $('vpn-retry').onclick();
    await retry;
    assert.deepEqual(calls,[{url:'/local/vpn',body:{enabled:true,retry:true}}]);
    assert.equal($('confirm').open,false);
    assert.equal($('vpn-retry').hidden,true);
    assert.match($('network-status').textContent,/Фильтр применён.*TUN готов/);
    unavailable=true;
    await w.eval('update()');
    assert.doesNotMatch($('vpn-mode-note').textContent,/Фильтр применён|TUN готов/);
    assert.equal($('vpn-toggle').disabled,true);
  } finally {w.close()}
}

async function testProfileTransport() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window;
  const get=id=>w.document.getElementById(id);
  const base='linevpn://192.0.2.1:8443?pin=test%2Dx&access=abc%5Fdef';
  const state={...copy(fixture),account_id:'',status:'setup'};
  let sent;
  w.fetch=async (url,options)=>{
    if(url==='/local/bootstrap'){
      sent=JSON.parse(options.body).uri;
      state.quic=sent.includes('via=quic');
      state.server='https://192.0.2.1:8443';
    }
    return {ok:true,json:async()=>copy(state)};
  };
  try {
    await tick();
    for(const [field,button] of [['bootstrap','import-profile'],['replacement-profile','update-profile']]){
      await w.eval('update()');
      const select=get(field+'-transport');
      assert.equal(select.value,'profile');
      for(const [mode,uri,expected] of [
        ['profile',base,base], ['profile',base+'&via=quic',base+'&via=quic'],
        ['quic',base+'#note',base+'&via=quic#note'], ['quic',base+'&via=quic',base+'&via=quic'],
        ['tcp',base+'&via=quic#note',base+'#note'], ['tcp',base+'&%76ia=qui%63',base],
        ['tcp',base+'&via=other',base+'&via=other'], ['tcp',base+'&via=quic&via=quic',base+'&via=quic&via=quic']
      ]){
        get(field).value=uri;select.value=mode;
        await w.eval('update()');
        sent='';await get(button).onclick();
        assert.equal(sent,expected);
        assert.equal(select.value,'profile');
        assert.equal(get(field).value,'');
        assert.match(get(field+'-current').textContent,state.quic?/HTTP\/3/:/TCP/);
      }
      Object.assign(state,{account_id:'test',status:'ready'});
    }
  } finally {w.close()}
}

async function testCombinedAuthentication() {
  const dom = load('client', ['traffic.js', 'activity.js', 'app.js']);
  const w = dom.window, d = w.document, $ = id => d.getElementById(id);
  const key = 'lnv_' + 'A'.repeat(43), code = 'pair-test-code';
  const state = {...copy(fixture), account_id:'', status:'setup', auth_required:false,
    device:{name:'',platform:'darwin'}, login:'Alice', vpn_enabled:true};
  const calls = [];
  let restartPower = false;
  w.HTMLElement.prototype.scrollIntoView = function() {};
  w.fetch = async (url, options) => {
    const body = options.body ? JSON.parse(options.body) : null;
    if (body) calls.push({url,body});
    let out = state;
    if (url === '/local/login' || url === '/local/pair/claim') {
      assert.equal(body.name, undefined, 'renderer supplied a device name');
      assert.equal(body.platform, undefined, 'renderer guessed platform');
      assert.equal(url.endsWith('login') ? body.access_key : body.code, url.endsWith('login') ? key : code);
      if (!body.device_id && !body.new_device && !state.device.name) out = {select_device:true,devices:[{id:'desktop',name:'Saved laptop',platform:'darwin'}]};
      else { Object.assign(state, {account_id:'test',status:'ready',auth_required:false}); out = {ok:true}; }
    } else if (url === '/local/register') {
      assert.equal(body.login,'new-user');
      assert.equal(body.access_key,undefined);
      assert.equal(body.password,undefined);
      out = {login:body.login,access_key:key,status:'pending'};
    } else if (url === '/local/access-key/rotate') {
      assert.equal(body.confirm,true);
      assert.equal(body.current_key,key,'rotation did not prove knowledge of current key');
      out = {login:'Alice',access_key:key};
    } else if (url === '/local/vpn') {
      state.vpn_enabled = body.enabled;
      state.status = body.enabled ? 'setup' : 'disabled';
      if(restartPower){state.power_transition=true;state.status='switching';}
    }
    return {ok:true,status:200,json:async()=>copy(out)};
  };
  const submit = () => $('auth-form').onsubmit(new w.Event('submit',{cancelable:true}));
  try {
    await tick(); await w.eval('update()');
    assert.equal($('setup').hidden,false);
    assert.equal(d.getElementById('password'),null);
    assert.equal(d.getElementById('device-name'),null);
    input(w,'access-key',key);
    await submit();
    assert.equal($('device-choice-label').hidden,false);
    assert.equal($('access-key').value,key,'selection discarded the login key before the second step');
    assert.equal($('device-choice').required,true);
    $('device-choice').value='desktop';
    await submit();
    assert.equal(calls.at(-1).body.device_id,'desktop');
    assert.equal($('access-key').value,'','successful login retained key');
    assert.equal($('dashboard').hidden,false);
    assert.equal($('accounts-search'),null);

    const beforeRotate=calls.length;
    // HTML pattern uses Unicode sets (v), including its stricter escaping rules.
    const keyPattern=new RegExp('^(?:'+$('rotation-current-key').pattern+')$','v');
    assert.equal(keyPattern.test(key),true);
    assert.equal(keyPattern.test('lnv_'+'?'.repeat(43)),false);
    const cancelled=$('rotate-access-key').onclick();await tick();
    input(w,'rotation-current-key',key);$('rotation-cancel').click();await cancelled;
    assert.equal(calls.length,beforeRotate,'cancel submitted rotation');
    assert.equal($('rotation-current-key').value,'','cancel retained current key');
    const rotating=$('rotate-access-key').onclick();await tick();
    input(w,'rotation-current-key',key);$('key-rotation').close('rotate');await rotating;
    assert.equal(calls.at(-1).url,'/local/access-key/rotate');
    assert.equal($('rotation-current-key').value,'','rotation retained current key');
    assert.equal($('issued-key').value,key,'rotation lost one-time result');
    $('key-result').close('saved');

    Object.assign(state,{account_id:'',status:'setup'}); await w.eval('update()');
    $('tab-pair').click();input(w,'pair-code',code);
    await submit();
    assert.equal($('pair-code').value,code,'selection discarded pairing code');
    $('device-choice').value='new'; await submit();
    assert.equal(calls.at(-1).body.new_device,true);
    assert.equal($('pair-code').value,'');

    Object.assign(state,{account_id:'',status:'setup'}); await w.eval('update()');
    $('tab-register').click();input(w,'login','new-user');await submit();
    assert.equal($('key-result').open,true);
    assert.equal($('key-result').getAttribute('aria-labelledby'),'key-title');
    assert.equal($('issued-key').type,'password');
    assert.equal($('issued-key').value,key);
    assert.equal($('key-saved').required,true);
    $('key-result').close('saved');
    assert.equal($('issued-key').value,'');
    assert.equal(JSON.stringify(w.localStorage).includes(key)||JSON.stringify(w.sessionStorage).includes(key),false);

    Object.assign(state,{account_id:'test',status:'disabled',auth_required:true,vpn_enabled:false});
    await w.eval('update()');
    assert.equal($('setup').hidden,false,'disabled VPN hid revoked account');
    assert.equal($('tab-register').disabled,true,'revoked account allowed replacement');
    await $('vpn-toggle').onclick();
    assert.equal($('setup').hidden,false,'power toggle hid required login');
    assert.equal($('dashboard').hidden,true);
    Object.assign(state,{status:'disabled',vpn_enabled:false,power_error:'',power_transition:false});
    let permissionID, permissionRequests=0;
    w.LineBridge={theme(){},settings(){},prepareVPN(id){permissionID=id;permissionRequests++;}};
    await w.eval('update()');
    const beforeConsent=calls.length;
    const deniedEnable=$('vpn-toggle').onclick();
    await tick();
    assert.equal(permissionRequests,1,'Android enable did not request native VPN permission');
    assert.equal(calls.length,beforeConsent,'enable reached API before Android consent');
    assert.equal($('vpn-toggle').disabled,true,'enable can race the permission dialog');
    w.lineVpnPermissionResult(permissionID,false,'Проверьте «Постоянная VPN» другого приложения.');
    await deniedEnable;
    assert.equal(calls.length,beforeConsent,'cancelled permission enabled VPN');
    assert.equal(state.vpn_enabled,false);
    assert.match($('toast').textContent,/Постоянная VPN/);
    const deniedID=permissionID;
    const allowedEnable=$('vpn-toggle').onclick();
    await tick();
    w.lineVpnPermissionResult(deniedID,true,'');
    assert.equal(calls.length,beforeConsent,'stale permission result enabled VPN');
    w.lineVpnPermissionResult(permissionID,true,'');
    await allowedEnable;
    assert.equal(calls.length,beforeConsent+1);
    assert.equal(calls.at(-1).body.enabled,true);
    assert.equal(state.vpn_enabled,true);
    Object.assign(state,{account_id:'test',auth_required:false,status:'ready',vpn_enabled:true,guard:false,power_error:'',power_transition:false});
    restartPower=true;await w.eval('update()');
    const switchOff=$('vpn-toggle').onclick();
    await tick();$('confirm').close('ok');await tick();
    assert.equal($('vpn-toggle').disabled,true);
    assert.match($('vpn-mode-note').textContent,/Переключаем/);
    assert.doesNotMatch($('toast').textContent,/настройки восстановлены/);
    Object.assign(state,{status:'disabled',power_transition:false,tunnel:false,guard:false});
    await switchOff;
    assert.equal(permissionRequests,2,'explicit off requested Android VPN permission');
    delete w.LineBridge;
    assert.equal($('vpn-toggle').textContent,'Включить VPN');
    assert.match($('toast').textContent,/Все соединения идут напрямую/);
    restartPower=false;
    Object.assign(state,{account_id:'test',auth_required:false,status:'switching',vpn_enabled:false,power_transition:true});
    await w.eval('update()');
    assert.equal($('vpn-toggle').disabled,true);
    assert.match($('status-label').textContent,/ПЕРЕКЛЮЧАЕМ/);
    assert.doesNotMatch($('vpn-mode-note').textContent,/идёт напрямую|восстановлены/);
    Object.assign(state,{status:'network_error',power_transition:false,power_error:'DNS restore failed'});
    await w.eval('update()');
    assert.equal($('vpn-toggle').textContent,'Повторить выключение');
    assert.equal($('vpn-retry').hidden,true);
    assert.match($('hero-description').textContent,/DNS restore failed/);
    Object.assign(state,{status:'system_blocked',power_error:'',guard:true});
    w.LineBridge={settings(){},theme(){}};
    await w.eval('update()');
    assert.equal($('guard-warning').hidden,true);
    assert.match($('vpn-mode-note').textContent,/Android блокирует интернет/);
    Object.assign(state,{status:'ready',vpn_enabled:true,tunnel:true,guard:false,direct_fallback:false,power_error:'',sync_pending:true});
    await w.eval('update()');
    assert.equal($('status-label').textContent,'ЗАЩИТА ВКЛЮЧЕНА','API failure changed transport status');
    assert.equal($('sync-warning').hidden,false);
    assert.match($('sync-warning').textContent,/соединения остаются активны/);
    const poolWarning=$('dns-pool-warning');
    assert.ok(poolWarning?.hidden,'DNS pool warning should be hidden without diagnostics');
    state.dns_pool={remaining:131069,exhausted:false,target:'private.example'};
    await w.eval('update()');
    assert.equal(poolWarning.hidden,false);
    assert.match(poolWarning.textContent.replace(/\s/g,''),/131069/);
    assert.doesNotMatch(poolWarning.textContent,/private\.example/);
    state.dns_pool={remaining:0,exhausted:true};
    await w.eval('update()');
    assert.match(poolWarning.textContent,/Новые домены.*Не удаляйте/);
    assert.equal($('sync-warning').hidden,false,'pool warning displaced sync warning');
    Object.assign(state,{status:'disabled',vpn_enabled:false});
    await w.eval('update()');
    assert.equal(poolWarning.hidden,true);
    Object.assign(state,{status:'ready',vpn_enabled:true,dns_pool:{unavailable:true}});
    await w.eval('update()');
    assert.equal(poolWarning.hidden,false);
    assert.match(poolWarning.textContent,/недоступн/);
    state.dns_pool={remaining:131070,exhausted:false};
    await w.eval('update()');
    assert.equal(poolWarning.hidden,true);
    assert.equal($('guard-warning').hidden,false);
    assert.match($('vpn-mode-note').textContent,/Прямой доступ.*ручного выключения/);
    Object.assign(state,{status:'degraded',partial_outage:true,sync_pending:false,vpn_issues:[{target:'<img src=x onerror=alert(1)>.example',network:'tcp',port:443,at:'2026-11-17T10:00:00Z',source:{name:'Browser'}}]});
    await w.eval('update()');
    assert.equal($('status-label').textContent,'ОШИБКИ ОТДЕЛЬНЫХ СОЕДИНЕНИЙ');
    assert.match($('hero-description').textContent,/Повторные попытки идут через VPN/);
    assert.equal($('address-route-tag').textContent,'Только VPN');
    assert.match(w.eval("powerRouteNote('Разрешение')"),/Ошибка части соединений/);
    assert.equal($('sync-warning').hidden,true);
    assert.equal($('vpn-issues').hidden,false);
    assert.match($('vpn-issues-list').textContent,/443.*TCP.*Browser/);
    assert.equal($('vpn-issues-list').querySelectorAll('img').length,0,'diagnostic target became HTML');
    state.vpn_issues=[{target:'2a06:98c1:3101::ac40:9000',network:'tcp',port:443,at:'2026-11-17T10:00:00Z',source:{name:'Приложение'}}];
    await w.eval('update()');
    assert.match($('vpn-issues-list').textContent,/\[2a06:98c1:3101::ac40:9000\]:443.*TCP.*Только через VPN/);
    Object.assign(state,{status:'ready',partial_outage:false,vpn_issues:[],guard:true});
    await w.eval('update()');
    assert.equal($('vpn-issues').hidden,true);
    assert.equal($('guard-warning').hidden,true,'working Android lockdown shown as a warning');
    Object.assign(state,{status:'blocked',vpn_enabled:true,tunnel:true,guard:false,protection_blocked:true,power_error:''});
    await w.eval('update()');
    assert.equal($('status-label').textContent,'ОЖИДАЕМ VPN');
    assert.match($('hero-description').textContent,/не переходят на прямое/);
    assert.equal($('guard-warning').hidden,false,'Android crash protection guidance hidden');
    assert.match($('vpn-mode-note').textContent,/только VPN/);
    assert.equal($('vpn-toggle').textContent,'Выключить VPN');
    Object.assign(state,{status:'degraded',partial_outage:true});
    await w.eval('update()');
    assert.equal($('status-label').textContent,'ОШИБКИ ОТДЕЛЬНЫХ СОЕДИНЕНИЙ');
    assert.match($('hero-description').textContent,/остальные соединения продолжают работать/);
    assert.equal($('address-route-tag').textContent,'Ожидаем VPN');
    assert.match(w.eval("powerRouteNote('Разрешение')"),/только VPN/);
    Object.assign(state,{status:'ready',protection_blocked:false,partial_outage:false,guard:true});
    await w.eval('update()');
    assert.equal($('guard-warning').hidden,true,'working Android lockdown shown as a warning');
    Object.assign(state,{native_app_scope:true,traffic_mode:'selective',guard:true});
    await w.eval('update()');
    assert.equal($('guard-warning').hidden,false,'Android selective lockdown silently disconnects excluded apps');
    assert.match($('guard-title').textContent,/блокирует приложения вне VPN/);
    assert.match($('traffic-mode-description').textContent,/обычный DNS/);
    assert.match($('traffic-mode-description').textContent,/может быть обнаружено/);
    Object.assign(state,{native_app_scope:false});
    // Even failed native enable must leave the explicit off button usable.
    Object.assign(state,{status:'network_error',power_error:'TUN failed'});
    await w.eval('update()');
    assert.equal($('vpn-retry').hidden,true,'desktop retry must not bypass Android consent');
    assert.equal($('vpn-toggle').textContent,'Выключить VPN');
    const offAfterFailure=$('vpn-toggle').onclick();
    await tick();$('confirm').close('ok');await offAfterFailure;
    assert.equal(calls.at(-1).body.enabled,false);
    console.log('DOM integration passed: key login, device selection, pairing, one-time key and revoked-session power toggle.');
  } finally { w.close(); }
}

async function testPollingBackpressure() {
  const dom=load('client',['traffic.js','activity.js','app.js']), w=dom.window;
  try {
    await tick();
    const fetch=w.fetch;
    let release,calls=0;
    w.fetch=async (...args)=>{
      if(++calls===1)await new Promise(r=>{release=r});
      return fetch(...args);
    };
    const pending=w.eval('update()');
    for(let i=0;i<20;i++)w.eval('update(true)');
    assert.equal(calls,1);
    w.eval('update()'); w.eval('update()');
    assert.equal(calls,1);
    release(); await pending;
    assert.equal(calls,2,'coalesce refreshes after a mutation');
    await w.eval('update(true)');
    assert.equal(calls,3);
  } finally {w.close()}
}
