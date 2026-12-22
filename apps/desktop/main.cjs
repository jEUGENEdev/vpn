'use strict';
const {app,BrowserWindow,ipcMain,Notification,dialog,shell,Tray,Menu,nativeImage,screen}=require('electron');
const fs=require('node:fs');const path=require('node:path');
const {createControl,pickExecutable}=require('./control.cjs');
const {pathToFileURL}=require('node:url');
const uiPath=path.join(__dirname,app.isPackaged?'ui/index.html':'../../internal/ui/client/index.html');
const uiURL=pathToFileURL(uiPath).href;
const userData=path.join(app.getPath('appData'),'LineVPN');
fs.mkdirSync(userData,{recursive:true});
app.setPath('userData',userData);
app.setName('Сеть');
const iconPath=path.join(__dirname,'branding','set.png');
let controlAPI;
let win,tray,quitting=false,failures=0,serviceUnavailable=false;
const smokeReport=process.env.GITHUB_ACTIONS==='true'?process.env.LINEVPN_SMOKE_TEST_REPORT:'';
const stateDir=process.platform==='win32'?path.join(process.env.PROGRAMDATA,'LineVPN'):'/var/lib/linevpn';
function operatorToken(field='token'){
 const dir=process.platform==='win32'?stateDir:'/Library/Application Support/LineVPN';
 try {
  const token=JSON.parse(fs.readFileSync(path.join(dir,'desktop-operator.json'),'utf8'))[field];
  if(typeof token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(token))throw Error();
  return token;
 }catch(error){
  if(field==='status_token'||['ENOENT','EACCES','EPERM'].includes(error.code))return null;
  throw Error('Не удалось прочитать данные пользователя управления');
 }
}
function publicFile(name){
 try{return fs.readFileSync(path.join(stateDir,name),'utf8').trim()}
 catch{throw Error('Сеанс службы недоступен')}
}
// The OS may keep notifications in history and show them on the lock screen.
// Neither text nor metadata may come from diagnostic fields in the snapshot.
const notices=new Map([
 ['outage',['Ошибка VPN-соединения','Откройте приложение и проверьте состояние VPN.']],
 ['recovered',['VPN-соединение восстановлено','Текущее состояние защиты можно проверить в приложении.']],
 ['suggestion',['Нет ответа напрямую','Откройте приложение и проверьте правила адресов.']],
 ['application',['Нет ответа напрямую','Откройте приложение и проверьте разрешения.']],
 ['revoked',['Доступ к VPN отозван или истёк','Откройте приложение и войдите снова.']],
 ['disabled',['VPN выключен','Чтобы включить VPN, откройте приложение.']],
 ['networkError',['Ошибка настройки VPN','Откройте приложение и проверьте состояние защиты.']],
 ['blocked',['VPN выключен, сеть заблокирована','Откройте приложение и проверьте настройки сети.']],
 ['serviceDown',['Служба не отвечает','Состояние VPN неизвестно. Дождитесь запуска службы и откройте приложение.']],
 ['serviceUp',['Связь со службой восстановлена','Проверьте состояние VPN в приложении.']],
]);
const noticeTimes=new Map(),seenEvents=new Set();
let profile,previousMode;
function notify(kind){
 const text=notices.get(kind);
 if(!text)return;
 const key=kind==='application'?'suggestion':kind;
 const interval=key==='suggestion'?300000:key==='recovered'||key==='serviceUp'?60000:900000;
 const now=Date.now(),last=noticeTimes.get(key);
 if(last!==undefined&&now-last<interval)return;
 noticeTimes.set(key,now);
 try{
  if(!Notification.isSupported())return;
  const notice=new Notification({title:text[0],body:text[1]});
  notice.on('click',()=>{win?.show();win?.focus()});
  notice.show();
 }catch{
  // Denial of desktop notifications is not a service failure. History remains in the UI.
 }
}
function noticeMode(state){
 if(state.power_transition)return 'switching';
 if(state.power_error)return 'networkError';
 if(state.status==='system_blocked')return 'blocked';
 if(state.auth_required||state.status==='auth_required')return 'revoked';
 if(state.vpn_enabled===false)return 'disabled';
 return '';
}
function notifyState(state){
 const next=state.limited?undefined:JSON.stringify([state.account_id,state.device_id]);
 const baseline=profile!==next;
 if(baseline){
  profile=next;
  seenEvents.clear();
  for(const kind of noticeTimes.keys())if(kind!=='serviceUp'&&kind!=='serviceDown')noticeTimes.delete(kind);
 }
 if(state.limited)return;
 // On launch or a profile change, remember the existing history without replaying it.
 const mode=noticeMode(state);
 if(!baseline&&mode&&mode!=='switching'&&mode!==previousMode)notify(mode);
 previousMode=mode;
 for(const event of state.events||[]){
  if(!event?.id||!event.at)continue;
  const id=event.at+':'+event.id;
  if(seenEvents.has(id))continue;
  seenEvents.add(id);
  if(seenEvents.size>300)seenEvents.delete(seenEvents.values().next().value);
  if(baseline||mode)continue;
  if(event.kind==='recovered'&&(state.status!=='ready'||!state.tunnel||state.protection_blocked))continue;
  // A stale revocation in history must not prompt for login after reauthentication.
  if(['outage','recovered','suggestion','application'].includes(event.kind))notify(event.kind);
 }
}
app.setAppUserModelId('dev.linevpn.desktop');
if(!app.requestSingleInstanceLock())app.quit();else{
app.on('before-quit',()=>{quitting=true});
app.on('second-instance',()=>{win?.show();win?.focus()});
app.whenReady().then(async()=>{
 if(app.isPackaged&&!smokeReport){
  const legacyMarker=path.join(app.getPath('userData'),'background-enabled-set');
  const marker=process.platform==='win32'?legacyMarker+'-033':legacyMarker;
  if(!fs.existsSync(marker)){
   // Migrate our renamed launcher while retaining an explicitly disabled login item.
   const openAtLogin=!fs.existsSync(legacyMarker)||app.getLoginItemSettings({path:path.join(path.dirname(process.execPath),'LineVPN.exe'),args:['--background']}).openAtLogin;
   if(openAtLogin)app.setLoginItemSettings({openAtLogin:true,openAsHidden:true,args:['--background']});
   fs.mkdirSync(path.dirname(marker),{recursive:true});fs.writeFileSync(marker,'1');
  }
 }
 const workArea=screen.getPrimaryDisplay().workAreaSize;
 win=new BrowserWindow({show:!process.argv.includes("--background")&&!app.getLoginItemSettings().wasOpenedAtLogin,width:Math.min(1240,workArea.width),height:Math.min(850,workArea.height),minWidth:Math.min(640,workArea.width),minHeight:Math.min(480,workArea.height),title:'Сеть',icon:iconPath,backgroundColor:'#f4f5f8',webPreferences:{preload:path.join(__dirname,'preload.cjs'),contextIsolation:true,nodeIntegration:false,sandbox:true}});win.removeMenu();win.on('close',e=>{if(!quitting){e.preventDefault();win.hide()}});
 const trayIcon=nativeImage.createFromPath(path.join(__dirname,'branding','tray.png'));
 tray=new Tray(trayIcon);tray.setToolTip('Сеть · открыть приложение');tray.on('click',()=>{win.show();win.focus()});tray.setContextMenu(Menu.buildFromTemplate([{label:'Открыть Сеть',click:()=>{win.show();win.focus()}},{type:'separator'},{label:'Удалить Сеть',click:async()=>{if(process.platform==='darwin'){await shell.openPath(path.join(process.resourcesPath,'agent','Uninstall-LineVPN.command'))}else{await shell.openExternal('ms-settings:appsfeatures')}}},{label:'Завершить интерфейс и уведомления',click:()=>{quitting=true;app.quit()}}]));
 win.webContents.setWindowOpenHandler(()=>({action:'deny'}));win.webContents.on('will-navigate',(event,url)=>{if(url.split('#')[0]!==uiURL)event.preventDefault()});
 function trustedFrame(event){return event.sender===win.webContents&&event.senderFrame===win.webContents.mainFrame&&event.senderFrame.url.split('#')[0]===uiURL}
 ipcMain.handle('local-request',(event,action,data)=>{if(!trustedFrame(event)||!controlAPI)throw Error('Недоверенный источник команды');return controlAPI(action,data)});
 // Load the installed UI even while the service is starting; never leave a blank window.
 controlAPI=createControl({
  operatorToken,statusToken:()=>operatorToken('status_token'),
  selectApplication:()=>pickExecutable(options=>dialog.showOpenDialog(win,options)),
  token:()=>publicFile('ui-token'),session:()=>JSON.parse(publicFile('ui-session.json')),
 });
 await win.loadURL(uiURL);
 let startupNoticeShown=false,checking=false;
 async function check(){
  if(checking)return;
  checking=true;
  try{
   const state=await controlAPI('state');failures=0;
   if(smokeReport){const valid=await win.webContents.executeJavaScript("document.readyState === 'complete' && !!document.getElementById('auth-form')");if(!valid)throw Error('Packaged client UI did not load');fs.writeFileSync(smokeReport,'PASS: packaged Electron UI loaded with authenticated service state\n');app.exit(0);return}
   if(serviceUnavailable){notify('serviceUp');serviceUnavailable=false}
   notifyState(state);
  }catch(e){
   failures++;
   if(smokeReport){console.error('Packaged UI smoke test failed:',e.message);app.exit(1);return}
   // Allow startup/restart time. An API error is not proof that no service exists.
   if(failures>=4&&!startupNoticeShown){
    startupNoticeShown=true;
    await dialog.showMessageBox(win,{type:'warning',title:'Нет связи со службой «Сеть»',message:'Фоновая служба не ответила',detail:process.platform==='darwin'?'Откройте «Установщик Сеть» из нового DMG, выберите «Удалить», затем запустите установщик снова и выберите «Установить». Локальные настройки и вход будут удалены. Понадобятся профиль сервера и ключ доступа.':'Если служба остановлена, откройте Диспетчер задач → Службы → LineVPN → Запустить. При включённой защите до запуска может быть недоступен интернет.\n\nЕсли нужна переустановка, сохраните профиль сервера и ключ доступа. Удалите «Сеть» в параметрах Windows → Приложения. Локальные настройки и вход будут удалены. Перезагрузите компьютер, если Windows попросит, затем установите новый MSI.',buttons:['Понятно']});
   }
   if(failures>=4){serviceUnavailable=true;notify('serviceDown')}
  }finally{checking=false}
 }
 await check();setInterval(check,5000);
});app.on('window-all-closed',()=>{});}
