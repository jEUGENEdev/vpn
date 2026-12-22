'use strict';
const assert=require('node:assert/strict');
const {createControl,elevationCommand,pickExecutable}=require('../apps/desktop/control.cjs');
const id='a'.repeat(43),receipt='b'.repeat(43);
(async()=>{
 for(const platform of ['darwin','win32']){
  await testSettingsSession(platform);
  await testInstallerDelegation(platform);
  await testOwnerStatus(platform);
 }
 for(const [platform,system,selected,agent] of [
  ['darwin','darwin','/Applications/Тест.app','/Library/Application Support/LineVPN/set-agent'],
  ['win32','windows',"C:\\Test's Apps\\Тест.exe",'C:\\Program Files\\LineVPN\\resources\\agent\\set-agent.exe'],
 ]){
  const [,elevated]=elevationCommand(platform,'C:\\Program Files\\LineVPN\\resources',id,'C:\\Windows');
  assert.ok(elevated.at(-1).includes(agent),'approval must invoke the installed agent');
  const info={id:'a'.repeat(64),path:selected,name:'Тест',platform:system};
  let calls=0;
  const choose=async options=>{
   assert.deepEqual(options.properties,['openFile']);
   if(platform==='win32')assert.deepEqual(options.filters[0].extensions,['exe']);
   return {canceled:false,filePaths:[selected]};
  };
  const exec=async(program,args)=>{
   calls++;assert.equal(program,agent);assert.deepEqual(args,['--identify-application',selected]);
   return {stdout:JSON.stringify(info)};
  };
  assert.deepEqual(await pickExecutable(choose,platform,'C:\\Program Files\\LineVPN\\resources',exec),info);
  assert.equal(await pickExecutable(async()=>({canceled:true,filePaths:[]}),platform,'',exec),null);
  assert.equal(calls,1,'cancelled file picker launched a process');
 }
 const [exe,args]=elevationCommand('win32',"C:\\Program Files\\Сеть's\\resources",id,'C:\\Windows');
 assert.match(exe,/WindowsPowerShell/);assert.match(args.at(-1),/-Verb RunAs/);assert.match(args.at(-1),/Сеть''s/);
 assert.throws(()=>elevationCommand('darwin','',"'invalid",''),/Неверное/);
 let currentToken='first';
 const rotating=createControl({token:()=>currentToken,fetchImpl:async(_url,opts)=>({ok:true,json:async()=>({current:opts.headers.Authorization})})});
 assert.equal((await rotating('state')).current,'Bearer first');
 currentToken='second';assert.equal((await rotating('state')).current,'Bearer second','stale status token after service restart');
 await testPinnedStatusChannel();
 console.log('PASS: delegated Windows and macOS users manage settings and accounts without elevation; administrative fallback requires consent');
})().catch(e=>{console.error(e);process.exitCode=1});

async function testOwnerStatus(platform) {
 let owner=null, reads=0;
 const api=createControl({platform,token:()=>'shared',statusToken:()=>owner,
  operatorToken:()=>assert.fail('polling used consent token'),
  execute:()=>assert.fail('polling requested elevation'),
  fetchImpl:async(url,opts)=>{
   assert.equal(new URL(url).pathname,'/local/state');
   assert.equal(opts.method,'GET');reads++;
   const auth=opts.headers.Authorization;
   if(auth==='Bearer obsolete')return {ok:false,status:401,json:async()=>({error:'unauthorized'})};
   if(auth==='Bearer shared')return {ok:true,json:async()=>({vpn_enabled:true})};
   assert.ok(auth==='Bearer '+owner);
   return {ok:true,json:async()=>({login:'fixture',events:[{source:{name:'fixture'}}]})};
  }});
 assert.deepEqual(await api('state'),{vpn_enabled:true,limited:true});
 owner='first-owner';
 assert.equal((await api('state')).login,'fixture');
 owner='obsolete';
 assert.deepEqual(await api('state'),{vpn_enabled:true,limited:true});
 owner='next-owner';
 assert.equal((await api('state')).events[0].source.name,'fixture');
 owner=null;
 assert.deepEqual(await api('state'),{vpn_enabled:true,limited:true});
 assert.equal(reads,6);
}

async function testInstallerDelegation(platform) {
 const grant='s'.repeat(96), operator='o'.repeat(43), approvals=[];
 let action, denied=false, loseLogoutReceipt=false;
 const response=(body,status=200)=>({ok:status===200,status,json:async()=>body});
 const api=createControl({platform,resources:'/fixture',systemRoot:'C:\\Windows',token:'status-token',operatorToken:()=>operator,
  execute:async()=>{throw Error('unexpected administrator prompt')},
  fetchImpl:async(url,opts)=>{
   switch(new URL(url).pathname){
    case '/local/state':return response({vpn_enabled:true});
    case '/local/control/request':
     action=JSON.parse(opts.body).action;
     if(action==='logout')assert.deepEqual(JSON.parse(opts.body).data,{confirm:true});
     return response({id,receipt});
    case '/local/control/confirm':
     assert.equal(opts.headers.Authorization,'Bearer '+operator);
     assert.deepEqual(JSON.parse(opts.body),{id,receipt});
     approvals.push(action);return response({ok:true});
    case '/local/control/result/'+id:
     if(action==='logout'&&loseLogoutReceipt)throw Error('logout receipt lost');
     return response(denied?{status:403,body:{error:'Отменено'}}:{status:200,body:action==='settings-session'?{token:grant,expires_at:Math.floor(Date.now()/1000)+3600}:{saved:true}});
    case '/local/control/settings/rules': case '/local/control/settings/dismiss':
     assert.equal(opts.headers.Authorization,'Bearer '+grant);return response({saved:true});
    default:throw Error('unexpected request');
   }
  }});
 await api('rules',{action:'approve',target:'example.com'});await api('dismiss',{target:'example.net'});
 await api('login',{access_key:'test-only'});
 assert.deepEqual(await api('secondary-vpn',{remove:true,confirm:true}),{vpn_enabled:true,limited:true});
 assert.deepEqual(await api('logout',{confirm:true}),{saved:true});
 await api('dismiss',{target:'example.org'});
 denied=true;await assert.rejects(()=>api('revoke',{id:'other'}),/Отменено/);
 await assert.rejects(()=>api('logout',{confirm:true}),/Отменено/);
 assert.deepEqual(approvals,['settings-session','login','secondary-vpn','logout','settings-session','revoke','logout']);
 denied=false;
 await api('dismiss',{target:'example.org'});
 loseLogoutReceipt=true;
 await assert.rejects(()=>api('logout',{confirm:true}),/logout receipt lost/);
 await api('dismiss',{target:'example.org'});
 assert.deepEqual(approvals.slice(-2),['logout','settings-session'],'old grant survived a lost logout receipt');
}

async function testSettingsSession(platform) {
 const staged=[], changes=[], commands=[], readiness=[];
 const grant='s'.repeat(96), selected={id:'a'.repeat(64),path:'/Applications/Test.app/Contents/MacOS/Test',name:'Test',platform:'darwin'};
 let cancelled=false, picked=null, enabled=true, stateReads=0, failStateOnce=false, denyGrant=false;
 const response=(body,status=200)=>({ok:status>=200&&status<300,status,json:async()=>body});
 const fetchImpl=async(url,opts)=>{
  const path=new URL(url).pathname, auth=opts.headers.Authorization;
  if(path==='/local/state'){
   assert.equal(auth,'Bearer read-only');stateReads++;
   if(failStateOnce){failStateOnce=false;throw Error('restarting')}
   if(readiness.length)return response({vpn_enabled:enabled,fail_closed:true,...readiness.shift()});
   return response({vpn_enabled:enabled});
  }
  if(path==='/local/control/request'){
   assert.equal(auth,'Bearer read-only');
   staged.push(JSON.parse(opts.body).action);return response({id,receipt},201);
  }
  if(path==='/local/control/result/'+id){
   assert.equal(auth,'Bearer '+receipt);
   const body=staged.at(-1)==='settings-session'?{token:grant,expires_at:Math.floor(Date.now()/1000)+3600}:{saved:true};
   return response({status:200,body});
  }
  assert.ok(path.startsWith('/local/control/settings/'),'unmediated write');
  if(denyGrant)return response({error:'Сеанс завершён'},401);
  assert.equal(auth,'Bearer '+grant);
  const action=path.slice('/local/control/settings/'.length),data=JSON.parse(opts.body);
  changes.push({action,data});
  if(action==='vpn'){enabled=data.enabled;failStateOnce=true}
  return response(action==='applications/add'?data:{saved:true});
 };
 const execute=async(program,args)=>{
  commands.push({program,args});
  if(cancelled)throw Error('cancel');
 };
 const api=createControl({platform,resources:'C:\\Program Files\\Сеть\\resources',systemRoot:'C:\\Windows',token:'read-only',fetchImpl,execute,
  selectApplication:async()=>picked,delay:async()=>{}});
 await api('state');assert.equal(commands.length,0);
 assert.equal(await api('pick-application'),null);assert.equal(commands.length,0,'cancelled picker requested admin');
 cancelled=true;
 await assert.rejects(()=>api('traffic-mode',{mode:'all'}),/подтверждение/);
 assert.equal(changes.length,0,'cancel changed policy');
 cancelled=false;
 assert.deepEqual(await api('applications',{id:'app',decision:'trusted'}),{saved:true});
 await api('rules',{action:'approve',target:'example.com'});
 await api('dismiss',{target:'example.net'});
 assert.deepEqual(await api('vpn',{enabled:false,confirm:true}),{vpn_enabled:false,limited:true});
 await api('traffic-mode',{mode:'selective'});
 picked=selected;assert.deepEqual(await api('pick-application'),selected);
 assert.equal(commands.length,2,'a setting or service power cycle repeated OS approval');
 assert.deepEqual(staged,['settings-session','settings-session']);
 assert.deepEqual(changes.map(item=>item.action),['applications','rules','dismiss','vpn','traffic-mode','applications/add']);
 assert.ok(stateReads>=3,'did not wait through service restart');
 readiness.push({tunnel:true,guard:false},{tunnel:false,guard:true},{tunnel:true,guard:true});
 const retried=await api('vpn',{enabled:true,retry:true});
 assert.ok(retried.guard&&retried.tunnel,'saved intent does not confirm the actual network');
 assert.deepEqual(changes.slice(6),[{action:'vpn',data:{enabled:true,retry:true}}]);
 assert.equal(commands.length,2,'retry ignored the live settings grant');
 await assert.rejects(()=>api('applications/add',selected),/Неверная команда/);
 await assert.rejects(()=>api('pick-application',selected),/Неверная команда/);
 await assert.rejects(()=>api('../vpn',{}),/Неверная команда/);
 await api('access-key/rotate',{current_key:'fixture-secret'});
 assert.equal(staged.at(-1),'access-key/rotate','settings grant used for account keys');
 await api('logout',{confirm:true});
 assert.equal(staged.at(-1),'logout','settings grant used for logout');
 for(const {args} of commands)for(const secret of ['read-only',receipt,grant,'fixture-secret','trusted'])assert.ok(!args.join(' ').includes(secret),'secret or policy in command line');
 denyGrant=true;await assert.rejects(()=>api('rules',{action:'approve',target:'example.com'}));
 denyGrant=false;await api('rules',{action:'approve',target:'example.com'});
 assert.equal(staged.at(-1),'settings-session','invalid grant was retained');
}

async function testPinnedStatusChannel(){
 const fs=require('node:fs'),os=require('node:os'),https=require('node:https');
 const {execFileSync}=require('node:child_process');
 const {X509Certificate}=require('node:crypto');
 const {pinnedFetch}=require('../apps/desktop/control.cjs');
 const directory=fs.mkdtempSync(pathForTest().join(os.tmpdir(),'set-tls-'));
 let server;
 try {
  for(const name of ['real','impostor'])execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',directory+'/'+name+'.key','-out',directory+'/'+name+'.pem','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],{stdio:'ignore'});
  let received=0;
  server=https.createServer({key:fs.readFileSync(directory+'/real.key'),cert:fs.readFileSync(directory+'/real.pem')},(req,res)=>{received++;res.statusCode=req.method==='POST'?403:200;res.end('{"ok":true}')});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const address='https://127.0.0.1:'+server.address().port+'/local/state';
  const options={method:'GET',headers:{Authorization:'Bearer status-fixture'},signal:AbortSignal.timeout(5000)};
  const cert=name=>new X509Certificate(fs.readFileSync(directory+'/'+name+'.pem')).raw.toString('base64');
  const response=await pinnedFetch(address,options,cert('real'));assert.deepEqual(await response.json(),{ok:true});
  await assert.rejects(()=>pinnedFetch(address,options,cert('impostor')),/сертификата/);
  assert.equal(received,1,'credentials reached untrusted loopback server');
  const rejected=await pinnedFetch(address,{...options,method:'POST',body:'{"id":"fixture"}'},cert('real'));assert.equal(rejected.status,403);assert.equal(rejected.ok,false);
  console.log('PASS: real desktop TLS validates the service certificate before sending data');
 }finally{if(server)await new Promise(resolve=>server.close(resolve));fs.rmSync(directory,{recursive:true,force:true})}
}
function pathForTest(){return require('node:path')}
