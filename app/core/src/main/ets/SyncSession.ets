import { SessionRejectedError, LeaseUncertainError } from './SessionAdmission';
import { FsBoundary, FsUncertainError } from './FsBoundary';
import { LifecycleLease } from './LifecycleLease';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { Stream, Hello, BepFrame, FrameError, helloFrame, frame, closeBody, readClose, hex, clusterBody, verifyCluster } from './BepCodec';
import { decodeIndex, encodeIndex, FileIndex, FileInfo, validPath, transferable } from './IndexCodec';
import { encodeRequest, decodeResponse } from './BlockCodec';
import { VerifiedRequests } from './BlockIntegrity';
import { SandboxAssembly, ASSEMBLY_MAX } from './SandboxAssembly';
import { LiveCatalog, CatalogIntent, ResumeSource } from './LiveCatalog';
import { readPartialBlock } from './PartialResume';
import { safeFilePath } from './SafeTree';
import { planBatch } from './BatchPlan';
import { VerifiedBlock } from './BlockIntegrity';
import { ReuseSource, ReusedBlock, readReusableBlock } from './LocalReuse';
import { InitialIndex, IndexReport, readAnnouncement } from './IndexAssembly';
import { CoreLog } from './CoreLog';
import { PeerTlsRejectedError } from './SyncDiagnostics';
import { Deadline, DeadlineTimer, MonoClock } from './outbound/Deadline';
import { monotonicClock } from './outbound/MonoTime';

export interface SyncConfig {
  address:string; port:number; folder:string; localName:string; peerName:string;
  ca:string; clientCert:string; clientKey:string;
  localDigest:Uint8Array; peerDigest:Uint8Array;
}
export interface SyncResult {path:string; name:string; size:string; sha256:string; blocks:number; sequence:string; networkBytes:number; reusedBytes:number; reusedBlocks:number; resumedBytes:number; resumedBlocks:number;}
export interface SessionIssue {phase:string;error:Error;}
// AC-ENC: the session result reports the entries it can never transfer and whether the view of the folder
// is complete. A non-zero count is an incomplete view, not a success.
export interface SessionDiagnostics {restartRequired:boolean;issues:SessionIssue[];unsupportedEntries:number;viewComplete:boolean;}
// Confirmation is positive evidence only. NotConfirmed never proves absence of bytes.
export enum FetchOutcome { Committed='committed', Rejected='rejected', Failed='failed', Cancelled='cancelled' }
export enum CommitConfirmation { NotConfirmed='not-confirmed', Confirmed='confirmed', Uncertain='uncertain' }
export interface FetchTerminal {
  outcome:FetchOutcome; sessionId:number; attemptId:number; transaction:string; name:string; transferId:string;
  result:SyncResult|undefined; cause:Error|undefined; phase:string;
  diagnostics:SessionDiagnostics; restartRequired:boolean; diskCommitted:boolean;
  diskCommit:CommitConfirmation; publication:CommitConfirmation;
}
export class SessionCancelledError extends Error {
  readonly reason:string;
  constructor(reason:string){super('session cancelled');this.reason=reason;}
}
export class SyncSession {
  private static quarantined:boolean=false;
  private static clock:MonoClock=monotonicClock();
  static useSessionClock(clock:MonoClock):void{SyncSession.clock=clock;}
  private static active:boolean=false;
  private static retainedSockets:socket.TLSSocket[]=[];
  // Process-local construction ordinal; with the process id it names one session object.
  private static nextOrdinal:number=1;
  private ordinal:number=0;
  private nextAttempt:number=1;
  private diskCommit:CommitConfirmation=CommitConfirmation.NotConfirmed;
  private publication:CommitConfirmation=CommitConfirmation.NotConfirmed;
  private kind:string='new';
  private txName:string='-';
  private transferId:string='-';
  private nativeUncertain:boolean=false;
  private accepting:boolean=true;
  private wake:(()=>void)|undefined=undefined;
  private timers:Set<DeadlineTimer>=new Set<DeadlineTimer>();
  private config:SyncConfig;
  private state:string='new';
  private sock:socket.TLSSocket|undefined=undefined;
  private stream:Stream=new Stream();
  private failure:string='';
  private failedAt:string='';
  private cancellation:SessionCancelledError|undefined=undefined;
  private helloComplete:boolean=false;
  private terminalLogged:boolean=false;
  private secondary:SessionIssue[]=[];
  private finishing:boolean=false;
  private restart:boolean=false;
  private indexReport:IndexReport|undefined=undefined;
  private requests:VerifiedRequests|undefined=undefined;
  private catalog:LiveCatalog|undefined;
  private borrowed:LifecycleLease|undefined;
  private reuse:boolean=false;
  private resume:boolean=false;
  private nested:boolean=false;
  private io:FsBoundary;
  constructor(c:SyncConfig,catalog?:LiveCatalog,reuse:boolean=false,resume:boolean=false,nested:boolean=false,borrowed?:LifecycleLease,io:FsBoundary=new FsBoundary()){
    this.nested=nested;this.resume=resume;this.io=io;
    if(resume&&catalog===undefined){throw new Error("resume requires catalog");}
    this.reuse=reuse;
    this.catalog=catalog;this.borrowed=borrowed;
    if(borrowed!==undefined&&catalog===undefined){throw new Error('borrowed lease requires catalog');}
    if(c.folder===''||c.localDigest.length!==32||c.peerDigest.length!==32||hex(c.localDigest)===hex(c.peerDigest)||!Number.isInteger(c.port)||c.port<1||c.port>65535){throw new Error('invalid sync configuration');}
    this.config={address:c.address,port:c.port,folder:c.folder,localName:c.localName,peerName:c.peerName,ca:c.ca,clientCert:c.clientCert,clientKey:c.clientKey,localDigest:c.localDigest.slice(),peerDigest:c.peerDigest.slice()};
    this.ordinal=SyncSession.nextOrdinal++;
  }
  status():string{return this.state;}
  failedPhase():string{return this.failedAt;}
  // Admission remains held until the single async owner completes teardown.
  // Never start close/abort from the UI callback or interrupt a sealing commit.
  cancel(reason:string):boolean{
    if(this.cancellation!==undefined||this.finishing||this.state==='new'||this.state==='commit'||this.state==='committed'||this.state==='scanned'||this.state==='failed'||this.state==='cancelled'){return false;}
    this.cancellation=new SessionCancelledError(reason.substring(0,120));
    this.accepting=false;this.signal();return true;
  }
  private checkCancel():void{if(this.cancellation!==undefined){throw this.cancellation;}}
  private async cancelClose():Promise<void>{
    const s:socket.TLSSocket|undefined=this.sock;
    if(!this.helloComplete||this.nativeUncertain||this.failure!==''||s===undefined){return;}
    try{await this.native<void>('cancel-close',s.send(frame(7,closeBody('session cancelled')).buffer));}
    catch(e){if(this.nativeUncertain){this.secondaryFailure('cancel-close',e as Error);}}
  }
  static isQuarantined():boolean{return SyncSession.quarantined||FsBoundary.hasUncertain();}
  diagnostics():SessionDiagnostics{
    const report:IndexReport|undefined=this.indexReport;
    const unsupported:number=report===undefined?0:report.unsupportedEntries;
    const viewComplete:boolean=report!==undefined&&report.complete;
    return {restartRequired:this.restart||SyncSession.isQuarantined()||LifecycleLease.hasRetained()||(this.catalog!==undefined&&this.catalog.isUncertain()),issues:this.allIssues(),unsupportedEntries:unsupported,viewComplete:viewComplete};
  }
  private allIssues():SessionIssue[]{
    const out:SessionIssue[]=this.secondary.slice();
    const late:Error[]=FsBoundary.secondaryErrors();
    for(let i=0;i<late.length;i++){out.push({phase:'fs-close',error:late[i]});}
    return out;
  }
  private secondaryFailure(phase:string,e:Error):void{
    this.secondary.push({phase:phase,error:e});this.restart=true;
    SyncSession.quarantined=true;
    if(this.catalog!==undefined){this.catalog.quarantine();}
    CoreLog.error('H011B1_SECONDARY '+phase+' '+e.message);
  }
  // The outcome is decided before this function. Teardown must not throw
  // over the original result, nor may an uncertain release be retried.
  private async finishSession(cat:LiveCatalog|undefined,op:LifecycleLease|undefined,entered:boolean):Promise<void>{
    if(this.finishing){return;}this.finishing=true;
    try{
      try{await this.shutdown();}catch(e){this.secondaryFailure('shutdown',e as Error);}
      if(op!==undefined){
        if(cat!==undefined){
          let ended=true;
          if(entered){try{cat.endSession(op,SyncSession.isQuarantined());}catch(e){ended=false;this.secondaryFailure('session-end',e as Error);}}
          if(ended&&this.borrowed===undefined){
            this.prepareOperationLease(op);
            try{await cat.endOperation(op,SyncSession.isQuarantined());}
            catch(e){this.secondaryFailure('lease-release',e as Error);}
          }
        }else{
          this.prepareOperationLease(op);
          try{await op.finish(SyncSession.isQuarantined());}
          catch(e){this.secondaryFailure('lease-release',e as Error);}
        }
      }
    }finally{
      if(SyncSession.isQuarantined()||(cat!==undefined&&cat.isUncertain())){this.restart=true;}
      SyncSession.active=false;
      if(!this.terminalLogged){this.terminalLogged=true;CoreLog.info('H011A033_TERMINAL '+this.state+' phase='+this.failedAt+' restart='+this.restart.toString()+' session='+this.ordinal.toString()+' kind='+this.kind+' tx='+this.txName+' transfer='+this.transferId);}
    }
  }
  // Process-wide network admission, including uncataloged read-only scans.
  // Acquire synchronously before any await; release only after native teardown.
  private enterNetwork():void{
    // A retained lease means a catalog/lifecycle operation ended uncertain. A session without a catalog has no root of its own to be
    // refused by beginOperation, so it must be refused here: no new network admission until restart (A2-F4 PLAN).
    // Catalogued sessions keep their own, root-scoped refusal (beginOperation).
    if(SyncSession.isQuarantined()||(this.catalog===undefined&&LifecycleLease.hasRetained())){throw new SessionRejectedError('native session uncertain; restart required');}
    if(SyncSession.active){throw new SessionRejectedError('network session busy');}
    SyncSession.active=true;
  }
  protected async acquireStandaloneLease(root:string):Promise<LifecycleLease>{
    return await LifecycleLease.acquire(root);
  }
  protected prepareOperationLease(_op:LifecycleLease):void{}
  protected async onCheckpoint(_stage:string,_intent:CatalogIntent):Promise<void>{}
  protected async onAck(_label:string):Promise<void>{}
  private async mark(stage:string,t:CatalogIntent|undefined):Promise<void>{if(t!==undefined){await this.onCheckpoint(stage,t);}}
  // A timed-out NAPI operation may still run. Never start another native
  // session in the same process after an uncertain operation/close.
  private async native<T>(label:string,op:Promise<T>,limit:number=5000):Promise<T>{
    const deadline:Deadline=new Deadline(SyncSession.clock,limit);
    let expired:boolean=false;
    let timer:DeadlineTimer;
    const timeout:Promise<T>=new Promise<T>((_resolve,reject)=>{
      timer=new DeadlineTimer(deadline,()=>{expired=true;this.nativeUncertain=true;SyncSession.quarantined=true;this.accepting=false;reject(new Error('native timeout '+label));});
    });
    this.timers.add(timer!);timer!.start();
    try{
      // A late resolution/rejection is observed, never applied to session state.
      const observed:Promise<T>=op.then(async (value:T):Promise<T>=>{
        timer!.poke();
        if(!expired){await this.onAck(label);timer!.poke();}
        if(expired){CoreLog.info('H011A03_NATIVE_LATE '+label+' resolved');throw new Error('native timeout '+label);}
        return value;
      }).catch((e:Error):T=>{timer!.poke();if(expired){CoreLog.info('H011A03_NATIVE_LATE '+label+' rejected');throw new Error('native timeout '+label);}throw e;});
      const result:T=await Promise.race<T>([observed,timeout]);
      timer!.poke();if(expired){throw new Error('native timeout '+label);}
      CoreLog.info('H0111B_NATIVE '+label+' OK');if(label!=='close'&&label!=='cancel-close'){this.checkCancel();}return result;
    }finally{timer!.cancel();this.timers.delete(timer!);if(expired){CoreLog.error('H0111B_NATIVE '+label+' TIMEOUT');}}
  }
  private signal():void{this.timers.forEach((timer:DeadlineTimer):void=>{timer.poke();});const wake:(()=>void)|undefined=this.wake;if(wake!==undefined){wake();}}
  private waitInput(deadline:Deadline):Promise<void>{
    if(deadline.expired()){return Promise.reject(new Error('receive deadline'));}
    return new Promise<void>((resolve,reject)=>{
      const timer:DeadlineTimer=new DeadlineTimer(deadline,()=>{this.timers.delete(timer);this.wake=undefined;reject(new Error('receive deadline'));});
      this.timers.add(timer);
      this.wake=()=>{timer.poke();if(timer.isDone()){return;}timer.cancel();this.timers.delete(timer);this.wake=undefined;resolve();};
      timer.start();
    });
  }
  private check():void{this.checkCancel();if(this.failure!==''){throw new Error('transport: '+this.failure);}}
  private async send(type:number,data:Uint8Array):Promise<void>{
    this.check();const s:socket.TLSSocket|undefined=this.sock;if(s===undefined){throw new Error('no socket');}CoreLog.info('H0111B_SEND '+type.toString()+' begin');await this.native<void>('send-'+type.toString(),s.send(frame(type,data).buffer));this.check();
  }
  private async next(deadline?:Deadline):Promise<BepFrame>{
    const until:Deadline=deadline===undefined?new Deadline(SyncSession.clock,15000):deadline;
    while(!until.expired()){
      this.check();let f:BepFrame|null=null;
      try{f=this.stream.nextFrame();}
      catch(e){
        // The category of a refused frame belongs in the log, not only in the message.
        if(e instanceof FrameError){CoreLog.error('H0131B_FRAME_REJECTED category='+(e as FrameError).category+' reason='+(e as Error).message);}
        throw e as Error;
      }
      if(until.expired()){throw new Error('frame timeout');}
      if(f===null){await this.waitInput(until);continue;}
      // Ping and DownloadProgress may arrive at any time and carry nothing we use.
      if(f.messageType===6||f.messageType===5){continue;}
      if(f.messageType===7){throw new Error('peer close '+readClose(f.body));}
      return f;
    }
    throw new Error('frame timeout');
  }
  private async connect():Promise<FileIndex>{
    const c=this.config;this.state='connecting';
    const opts:socket.TLSSecureOptions={ca:c.ca,cert:c.clientCert,key:c.clientKey,protocols:[socket.Protocol.TLSv13],isBidirectionalAuthentication:true};
    const s:socket.TLSSocket=socket.constructTLSSocketInstance();this.sock=s;
    CoreLog.info('H0111B_STAGE bind');await this.native<void>('bind',s.bind({address:'0.0.0.0',port:0,family:1}));
    s.on('message',(m:socket.SocketMessageInfo)=>{if(!this.accepting){return;}try{this.stream.push(new Uint8Array(m.message));CoreLog.info('H0111B_RX '+m.message.byteLength.toString());}catch(e){this.failure=(e as Error).message;}this.signal();});
    // H017 X5: the native error event can arrive without a numeric code (a certificate that does not match the trust anchor was observed
    // to do so). Calling a method on the missing code then threw inside the native callback and ended the process. String() never throws on undefined.
    s.on('error',(e:BusinessError)=>{if(this.accepting){this.failure=String(e.code)+' '+String(e.message);this.signal();}});
    s.on('close',()=>{if(this.accepting){this.failure='peer socket closed';this.signal();}});
    CoreLog.info('H0111B_STAGE connect');await this.native<void>('connect',s.connect({address:{address:c.address,port:c.port,family:1},secureOptions:opts,ALPNProtocols:['bep/1.0'],skipRemoteValidation:false,timeout:5000}),7000);
    if(await this.native<string>('protocol',s.getProtocol())!=='TLSv1.3'){throw new PeerTlsRejectedError('TLS_VERSION');}
    const peer:cert.EncodingBlob=await this.native<cert.EncodingBlob>('certificate',s.getRemoteCertificate());
    const x=await cert.createX509Cert(peer);const der=await x.getEncoded();
    const md=cryptoFramework.createMd('SHA256');await md.update({data:der.data});const digest=await md.digest();
    if(hex(digest.data)!==hex(c.peerDigest)){throw new PeerTlsRejectedError('PIN_MISMATCH');}
    this.check();this.state='hello';
    const h:Hello={deviceName:c.localName,clientName:'harmony-sync-native',clientVersion:'0.0.1'};
    CoreLog.info('H0111B_STAGE hello');await this.native<void>('hello-send',s.send(helloFrame(h).buffer));
    const until:Deadline=new Deadline(SyncSession.clock,15000);let remote:Hello|null=null;
    while(remote===null&&!until.expired()){this.check();remote=this.stream.nextHello();if(until.expired()){throw new Error('Hello timeout');}if(remote===null){await this.waitInput(until);}}
    if(remote===null){throw new Error('Hello timeout');}
    this.stream.authorize();this.helloComplete=true;this.state='cluster';
    await this.send(0,clusterBody(c.localDigest,c.peerDigest,c.folder,c.localName,c.peerName,c.folder));
    CoreLog.info('H0111B_STAGE cluster waiting');const cfg=await this.next();CoreLog.info('H0111B_STAGE cluster received');if(cfg.messageType!==0){throw new Error('expected ClusterConfig');}
    verifyCluster(cfg.body,c.localDigest,c.peerDigest,c.folder);
    const ann=readAnnouncement(cfg.body,c.peerDigest,c.folder);
    CoreLog.info('H011A1_CC index_id='+ann.indexId+' max_sequence='+ann.maxSequence);
    this.state='index';CoreLog.info('H0111B_STAGE index');
    // H013.1b (§9.1 bod 3, I7): no unconditional empty Index any more. On the wire such a frame makes the
    // peer drop every record of this device in the folder (I7), and the peer does not need it: the live
    // record of 2026-12-01 shows both Syncthing versions sending ClusterConfig, their own Index and a
    // hash-verified Response to a client that never sent an Index. The Index of this device belongs to the
    // outbound publisher, which is not part of this session.
    // One absolute deadline for the whole initial index, not per message.
    const gather=new InitialIndex(c.folder,ann);const limit:Deadline=new Deadline(SyncSession.clock,15000);
    try{
      while(!gather.isComplete()){
        const m=await this.next(limit);
        if(m.messageType!==1&&m.messageType!==2){throw new Error('index invalid: unexpected message type '+m.messageType.toString());}
        gather.accept(m.messageType,m.body);
      }
    }catch(e){
      if(e instanceof SessionCancelledError){throw e as Error;}
      const msg=(e as Error).message;const r=gather.report();this.indexReport=r;
      CoreLog.info('H011A1_INDEX_FAIL messages='+r.messages.toString()+' entries='+r.entries.toString()+' last='+r.lastSequence+' max='+r.maxSequence+' '+msg);
      // Time/transport/peer-close failures mean the index was cut short; everything else is a protocol violation.
      const cut=msg==='receive deadline'||msg==='frame timeout'||msg.startsWith('peer close')||msg.startsWith('transport:');
      if(msg.startsWith('index ')){throw new Error(msg);}
      if(cut){throw new Error('index incomplete: '+msg+' (last sequence '+r.lastSequence+' of '+r.maxSequence+')');}
      throw new Error('index invalid: '+msg);
    }
    const done=gather.report();this.indexReport=done;
    CoreLog.info('H011A1_INDEX_COMPLETE messages='+done.messages.toString()+' entries='+done.entries.toString()+' last='+done.lastSequence+' max='+done.maxSequence+' unsupported='+done.unsupportedEntries.toString());
    CoreLog.info('H0111B_STAGE index received');
    return gather.result();
  }
  indexSummary():IndexReport|undefined{return this.indexReport;}
  async scan():Promise<FileIndex>{
    if(this.state!=='new'){throw new Error('session already used');}
    this.kind='scan';
    try{this.enterNetwork();}catch(e){this.state='failed';throw e as Error;}
    this.state='starting';let op:LifecycleLease|undefined=undefined;let entered=false;
    const cat=this.catalog;
    try{
      if(cat!==undefined){op=this.borrowed===undefined?await cat.beginOperation():this.borrowed;cat.startSession(op);entered=true;}
      this.checkCancel();const index=await this.connect();this.checkCancel();
      if(cat!==undefined){await cat.recordIndex(index,this.config.peerDigest,this.config.peerName,op);}
      this.checkCancel();this.state='scanned';
      try{await this.send(7,closeBody('H011.5 scan complete'));}catch(e){CoreLog.warn('scan close '+(e as Error).message);}
      return index;
    }catch(e){
      const prior=this.state;this.failedAt=prior;this.state=e instanceof SessionCancelledError?'cancelled':'failed';const m=(e as Error).message;
      if(e instanceof SessionCancelledError){await this.cancelClose();}
      if(prior==='index'&&m.startsWith('index ')){try{await this.send(7,closeBody(m.substring(0,120)));}catch(c){CoreLog.warn('scan close '+(c as Error).message);}}
      throw e as Error;
    }
    finally{await this.finishSession(cat,op,entered);}
  }
  async fetch(root:string,transaction:string,name:string,expected?:FileInfo):Promise<FetchTerminal>{
    const attempt=this.nextAttempt++;
    let admitted=false;let value:SyncResult|undefined=undefined;let cause:Error|undefined=undefined;
    let outcome:FetchOutcome=FetchOutcome.Failed;let phase='admission';
    let disk:CommitConfirmation=CommitConfirmation.NotConfirmed;let publication:CommitConfirmation=CommitConfirmation.NotConfirmed;
    let transfer='-';
    try{
      if(this.state!=='new'){throw new SessionRejectedError('session already used');}
      // No await between checking the instance and acquiring process admission.
      this.enterNetwork();admitted=true;this.state='starting';this.kind='fetch';
      // Encoding is inside the owned try/finally in fetchAccepted.
      value=await this.fetchAccepted(root,transaction,name,expected);
      outcome=FetchOutcome.Committed;
    }catch(e){
      cause=e as Error;
      outcome=e instanceof SessionRejectedError&&(!admitted||this.failedAt==='starting')?FetchOutcome.Rejected:e instanceof SessionCancelledError?FetchOutcome.Cancelled:FetchOutcome.Failed;
      if(admitted){phase=this.failedAt;}
      else if(this.state==='new'){this.state='failed';this.failedAt='admission';}
    }
    if(admitted){disk=this.diskCommit;publication=this.publication;transfer=this.transferId;}
    // fetchAccepted has completed all teardown. Rejected contenders own nothing.
    const diagnostics=this.diagnostics();
    const terminal:FetchTerminal={outcome:outcome,sessionId:this.ordinal,attemptId:attempt,transaction:transaction,name:name,transferId:transfer,
      result:value,cause:cause,phase:outcome===FetchOutcome.Committed?'':phase,diagnostics:diagnostics,restartRequired:diagnostics.restartRequired,
      diskCommitted:disk===CommitConfirmation.Confirmed,diskCommit:disk,publication:publication};
    CoreLog.info('H011F28_TERMINAL session='+this.ordinal.toString()+' attempt='+attempt.toString()+' outcome='+outcome+' transfer='+transfer+' restart='+terminal.restartRequired.toString());
    return terminal;
  }
  private async fetchAccepted(root:string,transaction:string,name:string,expected?:FileInfo):Promise<SyncResult>{
    this.state='starting';let op:LifecycleLease|undefined=undefined;let entered=false;
    let assembly:SandboxAssembly|undefined=undefined;let committed=false;
    const catalog:LiveCatalog|undefined=this.catalog;let intent:CatalogIntent|undefined=undefined;
    try{
      this.txName=encodeURIComponent(transaction);
      validPath(name);if(!this.nested&&(name.indexOf('/')>=0||name==='.partial')){throw new Error('leaf filename required');}
      safeFilePath(name);
      if(catalog!==undefined){op=this.borrowed===undefined?await catalog.beginOperation():this.borrowed;catalog.startSession(op);entered=true;}
      else{op=await this.acquireStandaloneLease(root);}
      this.checkCancel();const index=await this.connect();this.checkCancel();
      if(this.nested){planBatch(index);}
      let receipt=0;if(catalog!==undefined){receipt=await catalog.recordIndex(index,this.config.peerDigest,this.config.peerName,op);}
      let selected:FileInfo|undefined=undefined;
      for(let i=0;i<index.files.length;i++){if(index.files[i].name===name){selected=index.files[i];break;}}
      if(selected===undefined){throw new Error('file not indexed');}
      const f=selected;
      // AC-ENC: an encrypted entry is refused before anything is planned and before any source is opened.
      if(!transferable(f)){throw new Error('unsupported encrypted entry');}
      if(expected!==undefined){const a:FileIndex={folder:this.config.folder,files:[f]};const b:FileIndex={folder:this.config.folder,files:[expected]};if(hex(encodeIndex(a))!==hex(encodeIndex(b))){throw new Error("batch manifest changed");}}
      if(f.type!==0||f.deleted||f.invalid){throw new Error('file unavailable');}
      if(Number(f.size)>ASSEMBLY_MAX){throw new Error('assembly size limit');}
      let source:ReuseSource|undefined=undefined;
      if(this.reuse&&catalog!==undefined){source=await catalog.reuseSource(this.config.folder,f.name,this.config.peerDigest,op);}
      this.checkCancel();if(catalog!==undefined){intent=await catalog.plan(root,receipt,transaction,f,this.resume,op,this.io);this.transferId=intent.id.toString();}
      this.checkCancel();
      let partials:ResumeSource[]=[];
      if(this.resume&&catalog!==undefined&&intent!==undefined){partials=await catalog.resumeSources(intent,op,this.io);}
      await this.mark('planned',intent);this.checkCancel();
      const owner=catalog!==undefined&&intent!==undefined?await catalog.owner(intent,op):undefined;
      this.checkCancel();const a=await SandboxAssembly.create(root,transaction,this.config.folder,f,undefined,this.nested,owner,this.io);assembly=a;
      await this.mark('created',intent);this.checkCancel();
      if(catalog!==undefined&&intent!==undefined){await catalog.transferring(intent,op);}
      this.state='transfer';this.checkCancel();const pending=new VerifiedRequests(this.config.folder);this.requests=pending;
      let blocks=0;let networkBytes=0;let reusedBytes=0;let reusedBlocks=0;let resumedBytes=0;let resumedBlocks=0;
      for(let i=0;i<f.blocks.length;i++){
        this.checkCancel();
        if(f.blocks[i].size===0){continue;}
        let restored=false;
        if(catalog!==undefined&&intent!==undefined){
          for(let j=0;j<partials.length;j++){
            let block:VerifiedBlock|undefined=undefined;
            try{block=await readPartialBlock(root,this.config.folder,partials[j].relativePath,f,i,partials[j].owner,this.io);}
            catch(e){if(e instanceof FsUncertainError){throw e as Error;}CoreLog.info('H0114_REJECT_PARTIAL block='+i.toString()+' '+(e as Error).message);}
            if(block===undefined){continue;}
            this.check();await a.add(block);await catalog.resumed(intent,i,partials[j],op);
            restored=true;blocks++;resumedBlocks++;resumedBytes+=f.blocks[i].size;
            CoreLog.info('H0114_RESTORED block='+i.toString()+' source='+partials[j].id.toString()+' bytes='+f.blocks[i].size.toString());
            if(i===0){await this.mark('block_db',intent);}
            break;
          }
        }
        if(restored){continue;}
        if(source!==undefined&&catalog!==undefined&&intent!==undefined){
          let candidate:ReusedBlock|undefined=undefined;
          try{candidate=await readReusableBlock(root,this.config.folder,source,f,i,this.io);}
          catch(e){
            if(e instanceof FsUncertainError){throw e as Error;}
            CoreLog.info('H0113_FALLBACK block='+i.toString()+' '+(e as Error).message);
            await catalog.invalidateReuseSource(this.config.folder,f.name,source,op);
          }
          if(candidate!==undefined){
            this.check();await a.add(candidate.block);
            await catalog.reused(intent,i,source,candidate.sourceIndex,op);
            reusedBytes+=f.blocks[i].size;reusedBlocks++;blocks++;
            CoreLog.info('H0113_REUSED target='+i.toString()+' source='+candidate.sourceIndex.toString()+' bytes='+f.blocks[i].size.toString());
            continue;
          }
        }
        const q=pending.issue(f,i);if(catalog!==undefined&&intent!==undefined){await catalog.requested(intent,i,q.id,op);}
        // The Response we wait for is bounded by this request: the size of the block plus the frame overhead.
        this.stream.expectResponse(q.size+32);
        await this.send(3,encodeRequest(q));
        let msg:BepFrame;let live=0;
        // The bound of the Response is lifted on every exit of the wait, the failing ones included.
        try{
          msg=await this.next();
          // Live IndexUpdates after the snapshot cannot change the fixed manifest of this transfer.
          while(msg.messageType===2){if(++live>16){throw new Error('too many IndexUpdate during transfer');}msg=await this.next();}
        }finally{this.stream.expectNoResponse();}
        if(msg.messageType!==4){throw new Error('expected Response');}
        const b=await pending.accept(decodeResponse(msg.body));this.check();
        await a.add(b);if(i===0){await this.mark('block_disk',intent);}
        if(catalog!==undefined&&intent!==undefined){await catalog.written(intent,i,q.id,op);}
        if(i===0){await this.mark('block_db',intent);}
        this.check();blocks++;networkBytes+=q.size;
        if(this.reuse){CoreLog.info('H0113_NETWORK block='+i.toString()+' bytes='+q.size.toString());}
      }
      pending.close();this.check();this.state='commit';
      let path:string='';
      if(catalog!==undefined&&intent!==undefined){
        const ownedCatalog:LiveCatalog=catalog;const ownedIntent:CatalogIntent=intent;
        this.diskCommit=CommitConfirmation.Uncertain;
        path=await a.commit(async (hash:string)=>{await ownedCatalog.assembled(ownedIntent,hash,op);await this.mark('assembled',ownedIntent);});
        committed=true;this.diskCommit=CommitConfirmation.Confirmed;
        await this.mark('rename_disk',ownedIntent);
        await ownedCatalog.renamed(ownedIntent,op);
        await this.mark('renamed',ownedIntent);
        this.publication=CommitConfirmation.Uncertain;
        await ownedCatalog.publish(ownedIntent,op,this.io);
        this.publication=CommitConfirmation.Confirmed;
        try{await this.mark('committed',ownedIntent);}catch(e){this.secondaryFailure('committed-checkpoint',e as Error);}
      }else{this.diskCommit=CommitConfirmation.Uncertain;path=await a.commit();committed=true;this.diskCommit=CommitConfirmation.Confirmed;}
      const result:SyncResult={path:path,name:f.name,size:f.size,sha256:a.committedHash(),blocks:blocks,sequence:f.sequence,networkBytes:networkBytes,reusedBytes:reusedBytes,reusedBlocks:reusedBlocks,resumedBytes:resumedBytes,resumedBlocks:resumedBlocks};
      // A transport failure after a successful commit cannot undo published bytes.
      this.state='committed';
      try{await this.send(7,closeBody('H011.1b transfer complete'));}catch(e){if(this.nativeUncertain){this.secondaryFailure('post-commit-close',e as Error);}else{this.secondary.push({phase:'post-commit-close',error:e as Error});}CoreLog.warn('SyncSession post-commit close: '+(e as Error).message);}
      return result;
    }catch(e){
      const prior=this.state;this.failedAt=prior;const cancelled=e instanceof SessionCancelledError;this.state=cancelled?'cancelled':'failed';const err=e as Error;CoreLog.info('H0111B_STAGE failed '+prior+' '+err.message);
      if(e instanceof LeaseUncertainError){this.restart=true;SyncSession.quarantined=true;if(catalog!==undefined){catalog.quarantine();}}
      if(e instanceof FsUncertainError||(assembly!==undefined&&assembly.isUncertain())){if(catalog!==undefined){catalog.quarantine();}else{SyncSession.quarantined=true;}}
      if(catalog!==undefined&&catalog.isUncertain()){SyncSession.quarantined=true;}
      const safeCleanup=!SyncSession.isQuarantined()&&(catalog===undefined||!catalog.isUncertain());
      // Any confirmed pre-commit failure of a resume keeps its durable head.
      // Otherwise a failure between plan and transfer severs older valid sources.
      // Uncertain operations are still quarantined by safeCleanup.
      const keepResume=this.resume&&intent!==undefined&&prior!=='commit';
      if(safeCleanup&&assembly!==undefined&&!committed&&!(catalog!==undefined&&prior==='commit')&&!keepResume){
        try{await assembly.abort();}catch(clean){this.secondaryFailure('cleanup',clean as Error);throw err;}
      }
      if(safeCleanup&&catalog!==undefined&&intent!==undefined&&!committed&&prior!=='commit'&&!keepResume){try{await catalog.failed(intent,op);}catch(dbError){this.secondaryFailure('catalog-failure-record',dbError as Error);}}
      if(cancelled){await this.cancelClose();}
      if(prior==='index'&&(err.message==='file not indexed'||err.message.startsWith('index '))){try{await this.send(7,closeBody(err.message.substring(0,120)));}catch(e){CoreLog.warn('H0111B_CLOSE warning '+(e as Error).message);}}
      throw err;
    }finally{await this.finishSession(catalog,op,entered);}
  }
  private async shutdown():Promise<void>{
      if(this.requests!==undefined){this.requests.close();}
      this.accepting=false;
      const socketToClose:socket.TLSSocket|undefined=this.sock;
      if(socketToClose!==undefined){
        if(this.nativeUncertain){
          // Do not race a possibly outstanding native operation with another
          // operation on the same socket. Inert callbacks; retain until restart.
          SyncSession.retainedSockets.push(socketToClose);this.sock=undefined;
          CoreLog.error('H011A03_SOCKET_RETAINED');return;
        }
        try{
          socketToClose.off('message');socketToClose.off('error');socketToClose.off('close');
          CoreLog.info('H011A03_LISTENERS_OFF');
          CoreLog.info('H0111B_STAGE closing');
          await this.native<void>('close',socketToClose.close(),3000);
          CoreLog.info('H0111B_STAGE closed');
        }catch(e){SyncSession.retainedSockets.push(socketToClose);this.secondaryFailure('socket-close',e as Error);CoreLog.error('H0111B_CLOSE uncertain '+(e as Error).message);}
      }
      this.sock=undefined;
  }
}
