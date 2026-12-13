import { SessionRejectedError, LeaseUncertainError, LeaseReleaseError } from './SessionAdmission';
import { BusinessError } from '@kit.BasicServicesKit';
import { fileIo } from '@kit.CoreFileKit';
import { assertDirectory } from './SafeTree';
import { FsBoundary } from './FsBoundary';

// Private sandbox-wide lock. Never unlink the lock file: doing so could create
// a second inode while the first one is still locked.
export const LEASE_FILE:string='.hs-lifecycle.lock';
export class LifecycleLease {
  private static held:Set<string>=new Set<string>();
  private static retained:LifecycleLease[]=[];
  private root:string;
  private fd:fileIo.File;
  private active:boolean=true;
  protected constructor(root:string,fd:fileIo.File){this.root=root;this.fd=fd;}
  static async acquire(root:string):Promise<LifecycleLease>{
    return await LifecycleLease.acquireWith<LifecycleLease>(root,(r:string,fd:fileIo.File):LifecycleLease=>new LifecycleLease(r,fd));
  }
  protected static async acquireWith<T extends LifecycleLease>(root:string,factory:(r:string,fd:fileIo.File)=>T):Promise<T>{
    if(LifecycleLease.held.has(root)||FsBoundary.hasUncertain()){throw new SessionRejectedError('lifecycle busy or quarantined');}
    LifecycleLease.held.add(root);
    let fd:fileIo.File|undefined=undefined;let lockBusy:Error|undefined=undefined;
    try{
      await assertDirectory(root);
      if(FsBoundary.hasUncertain()){throw new SessionRejectedError('lifecycle quarantined');}
      fd=await fileIo.open(root+'/'+LEASE_FILE,fileIo.OpenMode.CREATE|fileIo.OpenMode.READ_WRITE|fileIo.OpenMode.NOFOLLOW);
      if(FsBoundary.hasUncertain()){throw new SessionRejectedError('lifecycle quarantined');}
      const st=await fileIo.stat(fd.fd);
      if(FsBoundary.hasUncertain()){throw new SessionRejectedError('lifecycle quarantined');}
      if(!st.isFile()||st.size!==0){throw new Error('unsafe lifecycle lock');}
      try{fd.tryLock(true);}
      catch(e){
        // SDK File.tryLock: 13900034 = Operation would block. Classify only
        // after confirmed close; a close failure is uncertainty, never busy.
        if((e as BusinessError).code===13900034){lockBusy=e as Error;}
        throw e as Error;
      }
      return factory(root,fd);
    }catch(e){
      if(fd!==undefined){
        if(FsBoundary.hasUncertain()){const unsafe=new LifecycleLease(root,fd);unsafe.active=false;LifecycleLease.retained.push(unsafe);throw new LeaseUncertainError(e as Error,new Error('filesystem quarantined'));}
        try{await fileIo.close(fd);}
        catch(close){const unsafe=new LifecycleLease(root,fd);unsafe.active=false;LifecycleLease.retained.push(unsafe);throw new LeaseUncertainError(e as Error,close as Error);}
      }
      if(FsBoundary.hasUncertain()){throw e as Error;}
      LifecycleLease.held.delete(root);
      if(lockBusy!==undefined){throw new SessionRejectedError('lifecycle busy',lockBusy);}
      throw e as Error;
    }
  }
  protected async onBeforeClose():Promise<void>{}
  async finish(uncertain:boolean=false):Promise<void>{
    if(!this.active){throw new Error('lifecycle lease already ended');}
    this.active=false;
    // an expired filesystem budget means the lock may still be in use by a native operation: never release it
    if(uncertain||FsBoundary.hasUncertain()){LifecycleLease.retained.push(this);return;}
    try{
      await this.onBeforeClose();
      // an expiry may have happened while onBeforeClose ran: the lock may still be used by a native operation, so do not close or release it
      if(FsBoundary.hasUncertain()){LifecycleLease.retained.push(this);return;}
      await fileIo.close(this.fd);
    }
    catch(e){LifecycleLease.retained.push(this);throw new LeaseReleaseError(e as Error);}
    if(FsBoundary.hasUncertain()){LifecycleLease.retained.push(this);return;}
    LifecycleLease.held.delete(this.root);
  }
  validFor(root:string):boolean{return this.active&&root===this.root;}
  // True once any lease was retained after an uncertain release/close: native state is unknown until restart.
  static retainedCount():number{return LifecycleLease.retained.length;}
  static hasRetained():boolean{return LifecycleLease.retained.length>0||FsBoundary.hasUncertain();}
}
