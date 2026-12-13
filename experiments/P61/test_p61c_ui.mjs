// Executes extracted, unchanged production UI methods; ArkUI rendering is not simulated.
import {readFileSync,writeFileSync,mkdtempSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import {loadCore} from '../H017-1/host_load.mjs';
const src=readFileSync('app/entry_prod/src/main/ets/pages/Index.ets','utf8');
function method(name){const start=src.includes('  private '+name+'(')?src.indexOf('  private '+name+'('):src.indexOf('  private async '+name+'(');assert.ok(start>=0,name);const begin=src.indexOf('{',start);let level=1,end=begin+1;while(level){if(src[end]==='{')level++;if(src[end]==='}')level--;end++}return src.slice(start,end)}
const d=mkdtempSync(join(tmpdir(),'p61c-ui-'));
const device=await loadCore(['DeviceId.ets']);let copied=[];globalThis.__copy={parseDeviceId:device.DeviceId.parseDeviceId,pasteboard:{MIMETYPE_TEXT_PLAIN:'text/plain',ShareOption:{LOCALDEVICE:1},createData:(_type,text)=>({text,getProperty:()=>({}),setProperty(p){this.property=p}}),getSystemPasteboard:()=>({async setData(data){copied.push(data)}})}};
writeFileSync(join(d,'UI.ts'),`const {pasteboard,parseDeviceId}=globalThis.__copy;
const $r=(name:string):string=>name;const actionAvailability=()=>({checkReadiness:false,scan:true,scheduleBackup:true,cancelOperation:true});const restartPresentationOf=()=>({readiness:'ready',summaryKey:'summary_ready',demanded:false,restartValueKey:'value_no'});
export class UI {
 ownerState='READY';snapshot:any;currentOwnerState(){return this.ownerState}
 id='';copyStatus='';ownDeviceId(){return this.id}
 keeper:any;displayedChoice:any;pageVisible=true;selectedTab=0;showDeviceSetup=false;folderEpoch=0;folderReadPending=false;grantBusy=false;backupRunning=false;folderCode='FOLDER_SELECTED';knownCount=0;historyFull=false;dialog:any;
 getUIContext():any{return {showAlertDialog:(d:any)=>{this.dialog=d}}}
 ${['dismissChoice','confirmPendingChoice','refreshFolder','presentation','copyDeviceId','actions'].map(method).join('\n')}
}`);
const {UI}=await import(pathToFileURL(join(d,'UI.ts')).href);
const ui=new UI(),choice={},decisions=[];
ui.ownerState='CHECKING';assert.equal(ui.actions().checkReadiness,true,'manual readiness retry unavailable');
ui.ownerState='QUARANTINED';assert.equal(ui.actions().checkReadiness,false,'quarantine permits retry');
ui.ownerState='READY';ui.keeper={pendingChoice:()=>choice,confirmChoice:(c,v)=>{decisions.push([c,v]);return true}};
for (const [tab,setup] of [[1,false],[0,true]]) {
  ui.selectedTab=tab;ui.showDeviceSetup=setup;
  ui.confirmPendingChoice();assert.equal(ui.dialog,undefined);assert.deepEqual(decisions.pop(),[choice,false]);
}
ui.selectedTab=0;ui.showDeviceSetup=false;
ui.confirmPendingChoice();assert.ok(ui.dialog);const old=ui.dialog;
ui.pageVisible=false;ui.dismissChoice();old.secondaryButton.action();assert.ok(decisions.every(([c,v])=>c===choice&&!v),'hidden/stale dialog accepted');
for(const [state,readiness] of [['READY','ready'],['BUSY','busy'],['CHECKING','initializing'],['CLOSING','closed'],['QUARANTINED','degraded']]){ui.ownerState=state;assert.equal(ui.presentation().readiness,readiness);if(state==='QUARANTINED')assert.equal(ui.presentation().demanded,true)}
ui.id=device.DeviceId.formatDeviceId(new Uint8Array(32));await ui.copyDeviceId();assert.equal(copied.length,1);assert.equal(copied[0].text,ui.id);assert.equal(copied[0].property.shareOption,1);ui.id='invalid';await ui.copyDeviceId();assert.equal(copied.length,1);assert.equal(ui.copyStatus,'failed');
let resolve,calls=0;const status=new Promise(r=>resolve=r);ui.keeper={status:()=>{calls++;return status}};ui.pageVisible=true;
ui.refreshFolder();assert.equal(ui.folderCode,'');ui.refreshFolder();assert.equal(calls,1);ui.folderEpoch++;ui.pageVisible=false;
resolve({code:'FOLDER_SELECTED',knownCount:1,historyFull:false});await new Promise(r=>setImmediate(r));assert.equal(ui.folderCode,'');assert.equal(ui.folderReadPending,false);
const resourceSets=['base','cs_CZ'].map(l=>new Map(JSON.parse(readFileSync(`app/entry_prod/src/main/resources/${l}/element/string.json`)).string.map(x=>[x.name,x.value])));
for(const key of resourceSets[0].keys())assert.ok(resourceSets[1].has(key),'missing Czech '+key);
for(const key of resourceSets[1].keys())assert.ok(resourceSets[0].has(key),'missing English '+key);
for(const name of ['picker_confirm_title','picker_confirm_body','picker_confirm_accept','devices_copy_hint','owner_quarantined','history_uncertain'])for(const set of resourceSets)assert.ok(set.get(name));
assert.equal(src.includes("outcomeText(r.outcome, lang, this.peerField('name'))"),false,'unverified historical recipient');
const devices=readFileSync('app/entry_prod/src/main/ets/pages/DevicesScreen.ets','utf8');assert.ok(devices.includes('QRCode(this.ownDeviceId)'));assert.ok(devices.includes('CopyOptions.LocalDevice'));
console.log('PASS production UI methods: hidden/stale dialog, serialized status, stale readiness, locales, recipient and Device ID contracts');

// A direct lifecycle query in the header is not observable by ArkUI. The label and
// both colors must subscribe to the local state updated by refresh().
assert.match(method('refresh'), /this\.ownerState\s*=\s*this\.currentOwnerState\(\)/);
assert.match(method('ownerLabel'), /switch\s*\(this\.ownerState\)/);
const header = src.slice(src.indexOf('  appHeader()'), src.indexOf('  build() {'));
assert.match(header, /fontColor\(this\.ownerState/);
assert.match(header, /backgroundColor\(this\.ownerState/);
assert.doesNotMatch(header, /currentOwnerState\(/);
console.log('PASS header subscribes to the refreshed lifecycle state');
assert.equal(src.match(/outcomeText\([^\n]*'příjemce' : 'the recipient'\)/g)?.length, 2,
  'live and restored outcomes need a non-identifying recipient');
assert.match(method('outcomeLanguage'), /app\.string\.outcome_locale/);
assert.deepEqual(resourceSets.map(set => set.get('outcome_locale')).sort(), ['cs','en']);
for(const name of ['presentation','connection','actions']) {
  assert.match(method(name),/this\.ownerState/,name+' must react to owner changes even with an unchanged adapter snapshot');
}
