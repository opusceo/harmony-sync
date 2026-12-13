import { fileIo } from '@kit.CoreFileKit';
import { CoreLog } from './CoreLog';
import { ProcessOwner } from './ProcessOwner';
import { Deadline, DeadlineTimer, MonoClock } from './outbound/Deadline';
import { monotonicClock } from './outbound/MonoTime';
export class FsUncertainError extends Error {
  readonly stage:string;
  readonly cause:Error|undefined;
  constructor(stage:string,detail:string,cause?:Error){super('filesystem '+stage+' uncertain: '+detail);this.stage=stage;this.cause=cause;}
}
// F2-4 (Q-FSTIMEOUT). Expiry of a budget is NOT a confirmation that the native operation ended: it may still run, or may already have
// taken effect. H013.2 P1 (D9a): a budget is an absolute instant of the monotonic clock (Deadline), never a JS timer alone and never
// Date.now(). The timer is one wake source; any later event decides from the clock as well (every new operation and hasOverdue()
// poke every running deadline, and so does every completion: P1.1), and a native completion is compared with the clock first: a completion observed at or after the
// deadline is late, so it records OVERDUE exactly like an expired timer and never counts as on time. A clock fault ends the budget
// at once (fail-closed). Expiry therefore only records the process-wide OVERDUE state (before the error is delivered to anybody), rejects the
// caller with FsTimeoutError and refuses every later native operation of every boundary instance until the process restarts. Late
// settlement of the original promise is diagnostic only: it never changes a result, never lifts the state and never triggers cleanup.
export class FsTimeoutError extends FsUncertainError {
  readonly budgetMs:number;
  readonly elapsedMs:number;
  // Diagnostic only ('pending' | 'ok' | 'error'): written by the late settlement of the original promise, never read by decision logic.
  lateOutcome:string='pending';
  constructor(stage:string,budgetMs:number,elapsedMs:number){super(stage,'timeout after '+budgetMs.toString()+' ms; native outcome unknown');this.budgetMs=budgetMs;this.elapsedMs=elapsedMs;}
}
export class FsLimits {
  readonly metadataMs:number;readonly dataMs:number;readonly syncMs:number;
  constructor(metadataMs:number,dataMs:number,syncMs:number){this.metadataMs=metadataMs;this.dataMs=dataMs;this.syncMs=syncMs;}
}
export function defaultFsLimits():FsLimits{return new FsLimits(10000,30000,60000);}
export class FsBoundary {
  private static retained:fileIo.File[]=[];
  private static overdue:FsTimeoutError[]=[];
  private static uncertainMarks:string[]=[];
  private static limits:FsLimits=defaultFsLimits();
  private static secondary:Error[]=[];
  private static clock:MonoClock=monotonicClock();
  // Wake sources of the operations still running: any event re-decides them from the clock (D9a, TIMING-01).
  private static running:Set<DeadlineTimer>=new Set<DeadlineTimer>();
  private own:FsLimits|undefined=undefined;
  constructor(limits?:FsLimits){this.own=limits;}
  protected onStage(_stage:string,_after:boolean):void{}
  // Process-wide configurable defaults (stage classes: data = read/write, sync = fsync/directory-fsync, metadata = everything else).
  static configure(limits:FsLimits):void{
    if(!(limits.metadataMs>0&&limits.dataMs>0&&limits.syncMs>0)){throw new Error('invalid filesystem limits');}
    FsBoundary.limits=new FsLimits(limits.metadataMs,limits.dataMs,limits.syncMs);
  }
  static currentLimits():FsLimits{return new FsLimits(FsBoundary.limits.metadataMs,FsBoundary.limits.dataMs,FsBoundary.limits.syncMs);}
  // Host tests only (a fake monotonic clock). Production code never calls it (pytest contract test_fs_boundary_contract.py).
  static useClock(clock:MonoClock):void{FsBoundary.clock=clock;}
  // D9a: every running budget is decided from the clock now (an expired one records OVERDUE before anything else happens).
  private static pokeRunning():void{
    for(const t of Array.from(FsBoundary.running)){t.poke();}
  }
  // True once any budget expired in this process: native state unknown until restart (process-wide quarantine). Asking is an event:
  // a running budget whose instant has passed is decided now, even when its timer was never delivered (TIMING-01).
  static hasOverdue():boolean{FsBoundary.pokeRunning();return FsBoundary.overdue.length>0;}
  // Retained native handles are independently uncertain even when no deadline expired.
  static hasUncertain():boolean{return FsBoundary.hasOverdue()||FsBoundary.retained.length>0||FsBoundary.uncertainMarks.length>0;}
  static timeouts():FsTimeoutError[]{return FsBoundary.overdue.slice();}
  static retainedCount():number{return FsBoundary.retained.length;}
  static uncertainReasons():string[]{return FsBoundary.uncertainMarks.slice();}
  private static retain(fd:fileIo.File):void{FsBoundary.retained.push(fd);ProcessOwner.getInstance().quarantine();}
  // Records a genuine uncertainty that has neither a retained handle nor an expired budget: a native operation reported
  // success but its effect cannot be confirmed (e.g. a removal whose object is still present afterwards). It uses the one
  // shared quarantine (ProcessOwner.quarantine, D2-A), never a second authority, and makes hasUncertain() report true so
  // that every later file or catalog effect is refused until the process restarts.
  static markUncertain(reason:string):void{
    FsBoundary.uncertainMarks.push(reason);
    CoreLog.error('H011F24_FS_UNCERTAIN '+reason);
    ProcessOwner.getInstance().quarantine();
  }
  // Secondary close failures suppressed in favour of a primary error (diagnostics only).
  static secondaryErrors():Error[]{return FsBoundary.secondary.slice();}
  private budget(stage:string):number{
    const l:FsLimits=this.own!==undefined?this.own:FsBoundary.limits;
    if(stage==='read'||stage==='write'){return l.dataMs;}
    if(stage==='fsync'||stage==='directory-fsync'){return l.syncMs;}
    return l.metadataMs;
  }
  private guarded<T>(stage:string,action:()=>Promise<T>,onLate?:(value:T)=>void):Promise<T>{
    const budget:number=this.budget(stage);
    return new Promise<T>((resolve:(value:T)=>void,reject:(reason:Error)=>void):void=>{
      const clock:MonoClock=FsBoundary.clock;
      let started:number=NaN;
      try{started=clock.now();}catch(e){started=NaN;}
      const deadline:Deadline=new Deadline(clock,budget);
      let settled:boolean=false;
      let timeoutError:FsTimeoutError|undefined=undefined;
      let timer:DeadlineTimer|undefined=undefined;
      // The one place OVERDUE is recorded: quarantine first, then deliver the error. Runs at most once per operation.
      const expire=():void=>{
        if(settled){return;}
        settled=true;
        if(timer!==undefined){FsBoundary.running.delete(timer);timer.cancel();}
        let now:number=NaN;
        try{now=clock.now();}catch(e){now=NaN;}
        const err:FsTimeoutError=new FsTimeoutError(stage,budget,now-started);
        timeoutError=err;
        FsBoundary.overdue.push(err);
        ProcessOwner.getInstance().quarantine();
        CoreLog.error('H011F24_FS_OVERDUE stage='+stage+' budget='+budget.toString()+' why='+deadline.why());
        reject(err as Error);
      };
      // A budget that cannot be measured (clock fault) is over before the native operation starts: it is never started.
      if(deadline.expired()){expire();return;}
      timer=new DeadlineTimer(deadline,expire);
      let pending:Promise<T>;
      try{pending=action();}catch(e){settled=true;timer.cancel();reject(e as Error);return;}
      FsBoundary.running.add(timer);
      timer.start();
      const late=(outcome:string):void=>{
        if(timeoutError!==undefined){timeoutError.lateOutcome=outcome;}
        CoreLog.info('H011F24_FS_LATE stage='+stage+' '+outcome);
      };
      const handOver=(value:T):void=>{
        if(onLate!==undefined){try{onLate(value);}catch(e){CoreLog.error('H011F24_FS_LATE_HANDLER '+(e as Error).message);}}
      };
      pending.then((value:T):void=>{
        // D9a: the completion is compared with the clock first; at or after the deadline it is late, never on time. A completion is
        // an event: every running budget (concurrent or outer) is decided from the clock before this result goes anywhere (P1.1).
        if(!settled&&deadline.expired()){expire();}
        FsBoundary.pokeRunning();
        if(settled){late('ok');handOver(value);return;}
        settled=true;
        if(timer!==undefined){FsBoundary.running.delete(timer);timer.cancel();}
        if(FsBoundary.hasUncertain()){
          // on time itself, but the process is quarantined: never delivered as success; the value (a handle) stays owned
          CoreLog.warn('H011F24_FS_QUARANTINED stage='+stage);
          handOver(value);
          reject(new FsUncertainError(stage,'completed while the process is quarantined; restart required') as Error);
          return;
        }
        resolve(value);
      },(e:Error):void=>{
        if(!settled&&deadline.expired()){expire();}
        FsBoundary.pokeRunning();
        if(settled){late('error');return;}
        settled=true;
        if(timer!==undefined){FsBoundary.running.delete(timer);timer.cancel();}
        reject(e);
      });
    });
  }
  async run<T>(stage:string,action:()=>Promise<T>,onLate?:(value:T)=>void):Promise<T>{
    try{
      // After an expired budget no further native operation may start (the earlier one may still be running). Starting an operation
      // is an event: every running budget is decided from the clock first (D9a).
      if(FsBoundary.hasUncertain()){throw new FsUncertainError(stage,'refused: filesystem state uncertain; restart required');}
      this.onStage(stage,false);
      const value=await this.guarded<T>(stage,action,onLate);
      this.onStage(stage,true);
      return value;
    }catch(e){if(e instanceof FsUncertainError){throw e as Error;}throw new FsUncertainError(stage,(e as Error).message,e as Error);}
  }
  async open(path:string,mode:number):Promise<fileIo.File>{
    // Retain a successfully opened handle even when acknowledgment is lost, and one that arrives after the budget expired.
    let obtained:fileIo.File|undefined=undefined;
    try{return await this.run<fileIo.File>('open',async()=>{const f=await fileIo.open(path,mode);obtained=f;return f;},(late:fileIo.File):void=>{FsBoundary.retain(late);});}
    catch(e){if(obtained!==undefined&&FsBoundary.retained.indexOf(obtained)<0){FsBoundary.retain(obtained);}throw e as Error;}
  }
  // Close for a `finally` teardown. Preserve an existing primary error and record any close failure independently.
  // A failed or timed-out close retains its descriptor and leaves the process quarantined until restart.
  async closeAfter(fd:fileIo.File,primary:Error|undefined):Promise<void>{
    try{await this.close(fd);}
    catch(e){
      if(primary!==undefined){FsBoundary.secondary.push(e as Error);CoreLog.error('H011F24_CLOSE_SECONDARY '+(e as Error).message);return;}
      throw e as Error;
    }
  }
  async close(fd:fileIo.File):Promise<void>{
    // A resource of a timed-out process may still be used by a native operation: never close it, keep it owned, and do not throw
    // over the primary error of a `finally` teardown.
    if(FsBoundary.hasUncertain()){FsBoundary.retain(fd);CoreLog.warn('H011F24_CLOSE_SKIPPED handle retained');return;}
    try{await this.run<void>('close',()=>fileIo.close(fd));}
    catch(e){FsBoundary.retain(fd);throw e as Error;}
  }
  async write(fd:number,data:Uint8Array,offset:number):Promise<void>{
    await this.run<void>('write',async()=>{const bytes=data.slice();const n=await fileIo.write(fd,bytes.buffer,{offset:offset});if(n!==bytes.byteLength){throw new Error('short disk write');}});
  }
  async read(fd:number,data:ArrayBuffer,offset:number):Promise<number>{return await this.run<number>('read',()=>fileIo.read(fd,data,{offset:offset}));}
  async stat(fd:number):Promise<fileIo.Stat>{return await this.run<fileIo.Stat>('stat',()=>fileIo.stat(fd));}
  /** Metadata of a path, following a symbolic link in the final component. Only for paths the application itself supplies. */
  async statPath(path:string):Promise<fileIo.Stat>{return await this.run<fileIo.Stat>('stat',()=>fileIo.stat(path));}
  async lstat(path:string):Promise<fileIo.Stat>{return await this.run<fileIo.Stat>('lstat',()=>fileIo.lstat(path));}
  /** listNum (optional) bounds the native listing itself: a folder over a limit is never listed in full. */
  async list(path:string,listNum?:number):Promise<string[]>{
    if(listNum===undefined){return await this.run<string[]>('list',()=>fileIo.listFile(path));}
    const n:number=listNum;
    return await this.run<string[]>('list',()=>fileIo.listFile(path,{listNum:n}));
  }
  async access(path:string):Promise<boolean>{return await this.run<boolean>('access',()=>fileIo.access(path));}
  async sync(fd:number):Promise<void>{await this.run<void>('fsync',()=>fileIo.fsync(fd));}
  async mkdir(path:string):Promise<void>{await this.run<void>('mkdir',()=>fileIo.mkdir(path));}
  async rename(from:string,to:string):Promise<void>{await this.run<void>('rename',()=>fileIo.rename(from,to));}
  async unlink(path:string):Promise<void>{await this.run<void>('unlink',()=>fileIo.unlink(path));}
  async rmdir(path:string):Promise<void>{await this.run<void>('rmdir',()=>fileIo.rmdir(path));}
  async syncDirectory(path:string):Promise<void>{
    await this.run<void>('directory-fsync',async()=>{
      const f=await this.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.DIR|fileIo.OpenMode.NOFOLLOW);
      let closePrimary:Error|undefined=undefined;
      try{if(!(await this.stat(f.fd)).isDirectory()){throw new Error('not a directory');}
        // nested step of an outer operation: never continue after a timeout
        if(FsBoundary.hasUncertain()){throw new FsUncertainError('directory-fsync','refused: filesystem state uncertain; restart required');}
        await fileIo.fsync(f.fd);}
      catch(e){closePrimary=e as Error;throw e as Error;}
      finally{await this.closeAfter(f,closePrimary);}
    });
  }
}
