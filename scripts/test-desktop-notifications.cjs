'use strict';
// Run the installed main process against synthetic service snapshots. No OS calls.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const main=fs.readFileSync(process.argv[2]||path.join(__dirname,'../apps/desktop/main.cjs'),'utf8');
const markers=['fixture.invalid','192.0.2.35','2001:db8::35','/fixture/Traffic.app','C:\\Fixture\\Traffic.exe','TrafficFixture','login-fixture','token-fixture','https://127.0.0.1:1234/#fixture'];
const privateText=markers.join(' ');
function event(kind,id) {
 return {kind,id:String(id),at:new Date(Date.UTC(2026,1,1,12,0,id)).toISOString(),title:privateText,message:privateText,
  target:markers[0],source:{name:markers[5],path:markers[3]}};
}
function assertPrivate(options) {
 for(const marker of markers)assert.ok(!JSON.stringify(options).includes(JSON.stringify(marker).slice(1,-1)),'private field reached an OS surface');
}
async function start(platform,state) {
 let poll,now=Date.UTC(2026,1,1,12),shown=0,focused=0;
 const notices=[],dialogs=[],handlers=new Map();
 class Window {
  constructor(){this.webContents={setWindowOpenHandler(){},on(){},mainFrame:{}}}
  removeMenu(){} on(){} async loadURL(url){this.webContents.mainFrame.url=url} show(){shown++} focus(){focused++}
 }
 class Tray {setToolTip(text){assertPrivate(text)} on(){} setContextMenu(menu){assertPrivate(menu)}}
 class Notice {
  static isSupported(){return true}
  constructor(options){this.options=options}
  on(name,fn){if(name==='click')this.click=fn}
  show(){notices.push(this)}
 }
 const app={isPackaged:false,getPath:()=>'/fixture',setPath(){},setName(){},setAppUserModelId(){},
  requestSingleInstanceLock:()=>true,on(){},whenReady:()=>Promise.resolve(),getLoginItemSettings:()=>({})};
 const electron={app,BrowserWindow:Window,ipcMain:{on:(name,fn)=>handlers.set(name,fn),handle(){}},Notification:Notice,
  dialog:{showMessageBox:async(_window,options)=>{dialogs.push(options);return {response:0}}},shell:{},Tray,
  Menu:{buildFromTemplate:x=>x},nativeImage:{createFromPath:()=>({})},screen:{getPrimaryDisplay:()=>({workAreaSize:{width:1440,height:1000}})}};
 vm.runInNewContext(main,{
  require:name=>name==='electron'?electron:name==='node:fs'?{mkdirSync(){}}:
   name==='./control.cjs'?{createControl:()=>async()=>{if(!state)throw Error(privateText);return state}}:require(name),
  __dirname:'/fixture/app',process:{platform,env:{PROGRAMDATA:'C:\\ProgramData'},argv:[]},
  setInterval:fn=>{poll=fn},console,URL,Date:class extends Date {static now(){return now}},
 });
 for(let i=0;i<10&&!poll;i++)await new Promise(resolve=>setImmediate(resolve));
 assert.ok(poll,'missing background poll');
 return {notices,dialogs,handlers,Notice,async tick(snapshot,ms=5000){state=snapshot;now+=ms;await poll()},
  checkClick(){notices[0].click();assert.equal(shown,1);assert.equal(focused,1)}};
}
async function test(platform) {
 const state={vpn_enabled:true,account_id:'A',device_id:'d',login:markers[6],status:'ready',tunnel:true,guard:true,events:[]};
 const app=await start(platform,state);
 state.events.push(event('outage',1));
 await app.tick(state);
 assert.equal(app.notices.length,1,'expected an outage notification');
 assertPrivate(app.notices[0].options);
 app.checkClick();
 assert.ok(!app.handlers.has('network-event'),'renderer can still supply an arbitrary notification');
 const title=()=>app.notices.at(-1).options.title;
 assert.match(title(),/ошиб|сбой/iu);
 await app.tick(state,901000);
 assert.equal(app.notices.length,1,'an old event resurfaced after cooldown');
 state.events.push(event('suggestion',2),event('application',3),event('unknown',4),event('recovered',5));
 await app.tick(state);
 assert.equal(app.notices.length,3,'suggestions must share one cooldown and unknown kinds must be ignored');
 assert.match(title(),/восстанов/iu);
 state.events.push(event('application',6),event('outage',7));
 await app.tick(state,301000);
 assert.equal(app.notices.length,5,'new events should pass after cooldown');
 state.events.push(event('outage',8));
 await app.tick(state);
 assert.equal(app.notices.length,5,'outage cooldown');
 state.events.push(event('recovered',9));
 await app.tick({...state,vpn_enabled:false,status:'disabled'});
 assert.equal(app.notices.length,6);
 assert.match(title(),/выключ/iu);
 await app.tick({...state,vpn_enabled:false,status:'disabled'},901000);
 assert.equal(app.notices.length,6,'off notification repeated');
 state.events.push(event('revoked',10));
 await app.tick({...state,auth_required:true,status:'auth_required'});
 assert.equal(app.notices.length,7);
 assert.match(title(),/отозван/iu);
 const restarted=await start(platform,state);
 assert.equal(restarted.notices.length,0,'restart replayed service history');
 state.account_id='B';
 await app.tick(state);
 assert.equal(app.notices.length,7,'account switch replayed service history');
 state.events=[event('outage',1)];
 state.events[0].at=new Date(Date.UTC(2026,1,1,15)).toISOString();
 await app.tick(state);
 assert.equal(app.notices.length,8,'a new service event with reused ID was lost');
 await app.tick({...state,limited:true,events:[event('suggestion',11)]});
 assert.equal(app.notices.length,8,'a non-owner received a personal event');
 for(const notice of app.notices){
  assertPrivate(notice.options);
  assert.ok(notice.options.title&&notice.options.body);
 }
 const unavailable=await start(platform,{...state,events:[]});
 await unavailable.tick({...state,status:'degraded',protection_blocked:true,events:[event('recovered',1)]});
 await unavailable.tick({...state,events:[event('recovered',1),event('revoked',2)]});
 assert.equal(unavailable.notices.length,0,'stale recovery or revocation reported');
 await unavailable.tick({...state,power_transition:true,vpn_enabled:false,events:[]});
 assert.equal(unavailable.notices.length,0,'a pending request was reported as off');
 await unavailable.tick({...state,power_error:privateText,vpn_enabled:false,events:[]});
 assert.equal(unavailable.notices.length,1);
 assertPrivate(unavailable.notices[0].options);
 assert.match(unavailable.notices[0].options.title,/ошиб/iu);
 const denied=await start(platform,{...state,events:[]});
 denied.Notice.isSupported=()=>false;
 await denied.tick({...state,events:[event('application',1)]});
 assert.equal(denied.notices.length,0,'unsupported notification was attempted');
 denied.Notice.isSupported=()=>true;
 denied.Notice.prototype.show=()=>{throw Error(privateText)};
 for(let i=0;i<4;i++)await denied.tick({...state,events:[event('outage',i+2)]},901000);
 assert.equal(denied.dialogs.length,0,'OS notification denial was treated as a service failure');
 const service=await start(platform,null);
 for(let i=0;i<3;i++)await service.tick(null);
 assert.equal(service.dialogs.length,1);
 assertPrivate(service.dialogs[0]);
 assert.equal(service.notices.length,1);
 assertPrivate(service.notices[0].options);
 assert.match(service.notices[0].options.body,/неизвестно/iu);
 await service.tick({...state,protection_blocked:true,tunnel:false});
 assert.equal(service.notices.length,2);
 assertPrivate(service.notices[1].options);
 assert.match(service.notices[1].options.title,/служб/iu);
 assert.doesNotMatch(service.notices[1].options.title,/защита восстановлена/iu);
}
(async()=>{
 for(const platform of ['win32','darwin'])await test(platform);
 console.log('PASS: private desktop notifications on simulated Windows and macOS');
})().catch(error=>{console.error(error);process.exitCode=1});
