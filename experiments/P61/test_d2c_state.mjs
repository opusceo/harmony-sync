// Actual pure production models; stale adapter READY against current owner.
import {readFileSync,writeFileSync,mkdtempSync} from 'node:fs';import {join} from 'node:path';import {tmpdir} from 'node:os';import {pathToFileURL} from 'node:url';import assert from 'node:assert/strict';
const d=mkdtempSync(join(tmpdir(),'d2c-state-'));
for(const name of ['AppViewModel','BackupViewModel']){let s=readFileSync(`app/entry_prod/src/main/ets/model/${name}.ets`,'utf8').replace("import { DiagnosticSnapshot } from '@harmonysync/core';",'type DiagnosticSnapshot = any;');writeFileSync(join(d,name+'.ts'),s)}
const app=await import(pathToFileURL(join(d,'AppViewModel.ts')).href),backup=await import(pathToFileURL(join(d,'BackupViewModel.ts')).href);
const snap={state:'READY',issueCode:'NONE',summary:'Ready',restartRequired:false,busy:false,lastTransitionMs:0,lastTerminalOutcome:'none',catalog:{ready:true,uncertain:false,inboundSchemaVersion:'1',outboundSchemaVersion:'',retainedLeases:0,fsOverdue:false}};
const source=readFileSync('app/entry_prod/src/main/ets/pages/Index.ets','utf8');
for(const state of ['BUSY','CHECKING','CLOSING','QUARANTINED']){
 const rows=app.diagnosticRows(snap,state),byKey=k=>rows.find(r=>r.labelKey===k);
 assert.notEqual(byKey('diag_state').valueKey,'state_ready',state);assert.notEqual(byKey('diag_catalog').valueKey,'catalog_ready',state);assert.notEqual(byKey('diag_summary').valueKey,'summary_ready',state);
 if(state==='QUARANTINED'){assert.equal(byKey('diag_restart').valueKey,'value_yes');assert.equal(byKey('diag_issue').valueKey,'issue_restart_required');assert.equal(byKey('diag_fs').kind,'unknown');assert.equal(byKey('diag_leases').kind,'unknown')}
 const view=backup.backupViewOf({ownerState:state,enabled:true,folderCode:'FOLDER_SELECTED',knownCount:1,historyFull:false,running:false,cancelRequested:false,grantBusy:false,restartRequired:state==='QUARANTINED'});
 assert.equal(view.canChoose,false);assert.equal(view.canStart,false);
}
assert.ok(source.includes('rows: diagnosticRows(this.snapshot, this.ownerState)'));assert.ok(source.includes("busy: this.deviceBusy || this.ownerState !== 'READY'"));
console.log('PASS stale READY: overview, devices, backup and diagnostics owner gating');
