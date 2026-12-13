// Actual production EntryAbility with instrumented platform/service boundaries; no native qualification.
import {readFileSync,writeFileSync,mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import {loadCore} from '../H017-1/host_load.mjs';
const m=await loadCore(['AbilityLifecycle.ets','OperationEnvelope.ets','ProcessOwner.ets']);
const life=m.AbilityLifecycle.processAbilityLifecycle(),owner=m.ProcessOwner.getOrCreateProcessOwner();
const turn=()=>new Promise(r=>setImmediate(r));
let release;const stop=new Promise(r=>release=r);let made=0,reads=0,stops=0;
class Storage {values=new Map();get(k){return this.values.get(k)}setOrCreate(k,v){this.values.set(k,v);return true}}
class Ability {context={filesDir:'/sandbox'}}
function store(env){made++;return {async loadBorrowed(t){assert.equal(env.authorized(t,'READ_IDENTITY'),true);reads++;return {state:'READY',identity:{deviceId:'DEVICE-ID',certPem:'CERTIFICATE-SENTINEL',keyPem:'PRIVATE-KEY-SENTINEL'}}},ensure(){const r=env.begin('IDENTITY_WRITE',()=>{},[]);assert.ok(r.ticket,'stale service admitted');return r}}}
globalThis.__entryCore={...m.AbilityLifecycle,...m.OperationEnvelope,
  createNativeIdentityStore:store,
  createNativePeerStore(env){made++;return {async loadBorrowed(t){assert.equal(env.authorized(t,'READ_CONFIG'),true);reads++;return {state:'READY',peer:{name:'peer',address:'host',port:22000,folder:'folder',deviceId:'PEER-ID',certPem:'PEER-PEM-SENTINEL'}}}}},
  nativeFolderPlatform:()=>({}),nativeFolderKeeper(_ctx,_p,env){made++;return {async stateBorrowed(t){assert.equal(env.authorized(t,'READ_STATUS'),true);return {current:null}}}},
  devicesStageOf:()=> 'no_identity',
  composeConfig:()=>{throw Error('independent config read')},productionBackupPorts:()=>undefined,PRODUCTION_BACKUP_ENABLED:false,
  BackupRecordFile:class {}, FolderRefusedError:class extends Error{},
  TrustedSyncAdapter:{forAbility(_ctx,_db,_cfg,_source,ports,ownership){assert.equal(ports,undefined);made++;const env=ownership.envelope;return {async initializeBorrowed(t){assert.equal(env.authorized(t,'READ_STATUS'),true);return {ok:true,restartRequired:false}},async shutdown(){stops++;if(stops===1)await stop},snapshot(){return {state:'CLOSED',restartRequired:false,busy:false,catalog:{uncertain:false,fsOverdue:false,retainedLeases:0}}}}}},
};
globalThis.__entryPlatform={UIAbility:Ability,LocalStorage:Storage,fileIo:{accessSync(){assert.equal(owner.snapshot().operationActive,true);return false},mkdirSync(){assert.equal(owner.snapshot().operationActive,true)}},bundleManager:{BundleFlag:{GET_BUNDLE_INFO_DEFAULT:0},getBundleInfoForSelfSync(){return {versionName:'test'}}}};
const source=readFileSync('app/entry_prod/src/main/ets/entryability/EntryAbility.ets','utf8').replace(/import\s*\{[^}]*\}\s*from\s*'[^']+';/gs,'');
const prelude='const {UIAbility,LocalStorage,fileIo,bundleManager}=globalThis.__entryPlatform;const {processAbilityLifecycle,createNativeIdentityStore,createNativePeerStore,nativeFolderPlatform,nativeFolderKeeper,composeConfig,devicesStageOf,productionBackupPorts,PRODUCTION_BACKUP_ENABLED,TrustedSyncAdapter,FolderRefusedError,BackupRecordFile}=globalThis.__entryCore;\n';
const file=join(mkdtempSync(join(tmpdir(),'entry-host-')),'Entry.ts');writeFileSync(file,prelude+source);
const Entry=(await import(pathToFileURL(file).href)).default;
const stage={loadContent(_page,storage,cb){this.storage=storage;cb({code:0})}};
const a=new Entry();a.onCreate({},{});assert.equal(made,0);a.onWindowStageCreate(stage);assert.equal(made,0);a.onForeground();await turn();await turn();
assert.equal(made,4);assert.equal(reads,2);assert.equal(stage.storage.get('servicesReady'),true);assert.equal(stage.storage.get('deviceRevision'),1);
const serialized=JSON.stringify([...stage.storage.values.values()]);for(const secret of ['PRIVATE-KEY-SENTINEL','CERTIFICATE-SENTINEL','PEER-PEM-SENTINEL'])assert.ok(!serialized.includes(secret),'secret in LocalStorage');assert.equal(stage.storage.get('ownDeviceId'),'DEVICE-ID');assert.equal(stage.storage.get('peerDeviceId'),'PEER-ID');
const ui=readFileSync('app/entry_prod/src/main/ets/pages/Index.ets','utf8');
// Simulate LocalStorage observation without weakening reference checks in the real lifecycle.
const targets=new WeakMap();
const observed={get(key){
  const value=stage.storage.get(key);
  if (!value || typeof value!=='object') return value;
  const proxy=new Proxy(value,{}); targets.set(proxy,value); return proxy;
}};
const wrapped=observed.get('lifecycleAttachment');
assert.equal(life.state(),'READY');
assert.equal(life.stateFor(wrapped),'CLOSING');
assert.equal(life.requestCheck(wrapped),false);
const helper=ui.slice(ui.indexOf('function windowReference'),ui.indexOf('const LOG_DOMAIN'));
const pageMethod=name=>ui.match(new RegExp('  private (?:async )?'+name+'[(][^]*?\\n  }'))[0];
globalThis.__observedWindow={observed,life,targets};
const pageFile=join(mkdtempSync(join(tmpdir(),'window-host-')),'Page.ts');
writeFileSync(pageFile,`
const {observed,life,targets}=globalThis.__observedWindow;
const UIUtils={getTarget:value=>targets.get(value)??value};
const processAbilityLifecycle=()=>life;
${helper}
export class Page {
  getUIContext(){return {getSharedLocalStorage:()=>observed}}
  refresh(){} refreshFolder(){}
  ${pageMethod('currentOwnerState')}
  ${pageMethod('bindServices')}
}`);
const {Page}=await import(pathToFileURL(pageFile).href);
const view=new Page();
view.bindServices();
assert.equal(view.currentOwnerState(),'READY');
for(const [field,key] of Object.entries({adapter:'trustedSyncAdapter',identities:'identityStore',peers:'peerStore',keeper:'folderKeeper',envelope:'operationEnvelope'})){
  assert.equal(view[field],life.servicesFor(stage.storage.get('lifecycleAttachment')).windowServices[field],field);
  assert.equal(stage.storage.get(key),undefined,'service leaked through LocalStorage');
}
const attachment=stage.storage.get('lifecycleAttachment'),stale=life.servicesFor(attachment).windowServices.identities;
// The two-tab UI has no manual retry button. Exercise the lifecycle API directly.
assert.equal(life.requestCheck(attachment),true);await turn();await turn();assert.equal(reads,4);assert.equal(stage.storage.get('deviceRevision'),2);
const b=new Entry();b.onCreate({},{});b.onWindowStageCreate({loadContent(_p,_s,cb){cb({code:0})}});b.onForeground();await turn();assert.equal(made,4);
a.onDestroy();await turn();assert.equal(stops,1);assert.equal(made,4);assert.throws(()=>stale.ensure());release();await turn();await turn();assert.equal(made,8);
a.onBackground();a.onDestroy();assert.equal(life.state(),'READY');assert.equal(view.currentOwnerState(),'CLOSING');assert.equal(life.requestCheck(attachment),false);b.onDestroy();await turn();await turn();
assert.equal(ui.includes('await this.identities.load()'),false);assert.equal(ui.includes('await this.peers.load()'),false);
assert.ok(ui.includes('revision > this.deviceRevision'));assert.ok(ui.includes('this.bindServices()'));
assert.ok(ui.includes('this.folderReadPending || this.grantBusy || this.backupRunning'));assert.ok(ui.includes('k.chooseConfirmed()'));assert.equal(ui.includes('AppStorage.get'),false);
console.log('PASS production EntryAbility: owned construction, borrowed init, lifecycle recheck, overlap, stale references, teardown; UI entry contracts');
