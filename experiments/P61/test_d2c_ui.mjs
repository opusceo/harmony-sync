import {mkdtempSync,readFileSync,writeFileSync} from 'node:fs';import {join} from 'node:path';import {tmpdir} from 'node:os';import {pathToFileURL} from 'node:url';import assert from 'node:assert/strict';
const src=readFileSync('app/entry_prod/src/main/ets/pages/Index.ets','utf8');
function method(name){const start=src.indexOf('  private '+name+'(');assert.ok(start>=0,name);const begin=src.indexOf('{',start);let level=1,end=begin+1;while(level){if(src[end]==='{')level++;if(src[end]==='}')level--;end++}return src.slice(start,end)}
const path=join(mkdtempSync(join(tmpdir(),'d2c-ui-')),'UI.ts');writeFileSync(path,`const $r=(s:string)=>s;const restartPresentationOf=()=>({readiness:'ready',summaryKey:'ready',catalog:'ready',demanded:false});const actionAvailability=()=>({checkReadiness:true,scan:true,scheduleBackup:true,cancelOperation:true});
export class UI {pageVisible=true;selectedTab=2;displayedChoice:any;keeper:any;dialog:any;fail=false;ownerState='READY';snapshot:any={};currentOwnerState(){return this.ownerState}getUIContext(){return {showAlertDialog:(d:any)=>{if(this.fail)throw Error('dialog');this.dialog=d}}}
${['dismissChoice','confirmPendingChoice','presentation','actions'].map(method).join('\n')} }`);
const {UI}=await import(pathToFileURL(path).href);const mode=process.argv[2];const ui=new UI(),choice={},decisions=[];ui.keeper={pendingChoice:()=>choice,confirmChoice:(c,v)=>{decisions.push([c,v]);return true}};
if(mode==='dialog'){ui.fail=true;try{ui.confirmPendingChoice()}catch{}assert.deepEqual(decisions,[[choice,false]],'dialog failure left choice waiting');}
else if(mode==='tab'){ui.selectedTab=0;ui.confirmPendingChoice();assert.deepEqual(decisions,[[choice,false]],'hidden tab left choice waiting');}
else if(mode==='accept'){ui.confirmPendingChoice();const d=ui.dialog;ui.pageVisible=false;ui.dismissChoice();d.secondaryButton.action();assert.ok(decisions.every(([,v])=>!v),'late accept');}
else if(mode==='state'){for(const state of ['BUSY','CHECKING','CLOSING','QUARANTINED']){ui.ownerState=state;const p=ui.presentation();assert.notEqual(p.catalog,'ready',state+' stale healthy card');assert.equal(ui.actions().scan,false)}}
console.log('PASS',mode);
