import { SyncSession, SyncResult, FetchOutcome, SessionCancelledError, CommitConfirmation, SessionRejectedError, FileInfo } from '@harmonysync/core';
// Laboratory adapter only: verify the terminal contract, then preserve existing
// probe-specific assertions on SyncResult / the original typed Error.
export async function fetchForProbe(s:SyncSession,root:string,transaction:string,name:string,expected?:FileInfo):Promise<SyncResult>{
  const t=await s.fetch(root,transaction,name,expected);
  if(t.transaction!==transaction||t.name!==name||t.sessionId<1||t.attemptId<1||t.restartRequired!==t.diagnostics.restartRequired||t.diskCommitted!==(t.diskCommit===CommitConfirmation.Confirmed)){
    throw new Error('fetch terminal identity/diagnostics invalid');
  }
  if(t.outcome===FetchOutcome.Committed){
    if(t.result===undefined||t.cause!==undefined||!t.diskCommitted){throw new Error('fetch committed shape invalid');}
    return t.result;
  }
  const error=t.cause;
  if(error===undefined||t.result!==undefined||t.phase===''){throw new Error('fetch error shape invalid');}
  if((t.outcome===FetchOutcome.Cancelled)!==(error instanceof SessionCancelledError)||(t.outcome===FetchOutcome.Rejected&&!(error instanceof SessionRejectedError))){
    throw new Error('fetch classification invalid');
  }
  throw error;
}
