import { fileIo, fileShare } from '@kit.CoreFileKit';
import { FsBoundary } from '../FsBoundary';

export class SandboxAuthorizationError extends Error {
  readonly stage:string;
  constructor(stage:string,detail:string){
    super('sandbox authorization failed at '+stage+': '+detail);
    this.stage=stage;
  }
}

interface AuthorizedRoot {path:string;ino:string;}

/**
 * Lexical normalization of an absolute path. Empty and '.' components are dropped. A '..' component is
 * refused outright, so a requested location can never be moved upwards by its own text.
 */
export function normalizeAbsolutePath(path:string):string{
  if(path.indexOf('\u0000')>=0){throw new Error('invalid character in the location');}
  const parts:string[]=path.split('/');
  const out:string[]=[];
  for(const part of parts){
    if(part.length===0||part==='.'){continue;}
    if(part==='..'){throw new Error('a parent directory reference is not allowed');}
    out.push(part);
  }
  if(out.length===0){throw new Error('the filesystem root is not a source location');}
  return '/'+out.join('/');
}

function isScheme(value:string):boolean{
  if(value.length===0){return false;}
  const first:number=value.charCodeAt(0);
  if(!((first>=65&&first<=90)||(first>=97&&first<=122))){return false;}
  for(let i=1;i<value.length;i++){
    const code:number=value.charCodeAt(i);
    const ok:boolean=(code>=65&&code<=90)||(code>=97&&code<=122)||(code>=48&&code<=57)||
      code===43||code===46||code===45;
    if(!ok){return false;}
  }
  return true;
}

/** A location a URI grant may name: scheme://... without control characters and never a bare path. */
export function isUriLocation(value:string):boolean{
  if(typeof value!=='string'||value.length===0||value.length>4096){return false;}
  if(value.charAt(0)==='/'){return false;}
  for(let i=0;i<value.length;i++){
    const code:number=value.charCodeAt(i);
    if(code<32||code===127){return false;}
  }
  const at:number=value.indexOf('://');
  if(at<=0){return false;}
  return isScheme(value.substring(0,at));
}

/**
 * The directories the application authorizes for sandbox sources.
 *
 * The roots are supplied by the application itself (for example the ability context's own directory).
 * They are never taken from a source candidate, and no candidate field can widen them. The grant kind
 * 'sandbox' on a candidate authorizes nothing on its own: without a root that contains the location the
 * source is refused before any descriptor is opened and before any metadata is collected.
 *
 * A location is accepted only when, at the moment of the check,
 *   - it is an absolute path whose text contains no parent directory reference,
 *   - it lies inside an authorized root (compared component by component, never by string prefix alone),
 *   - every component below that root exists and is not a symbolic link,
 *   - the final component is a regular file,
 *   - and the authorized root still has the identity it had when it was first used.
 * Anything else is an unverifiable state and is refused.
 *
 * Trust boundary. The roots are the only trusted input of this class and they come from the application
 * itself (the ability context's own directories). No field of a source candidate, no URI, no manifest
 * entry and no progress observer can add, widen or replace a root: the constructor is the only place
 * where a root is accepted, and a location that is not below a root is refused before any metadata is
 * collected and before any descriptor is opened. The root itself and the directories above it are trusted
 * because they are application owned; only the components below a root are verified to be free of
 * symbolic links.
 *
 * Check and open. The check walks the path and the open happens later on the same canonical path, so the
 * check alone is not the guarantee. The reading path therefore opens read-only with O_NOFOLLOW and then
 * compares inode, size and modification time of the opened descriptor with the identity recorded at scan
 * time. A component that is swapped between the check and the open can therefore not deliver a different
 * file: the identity comparison on the descriptor refuses it.
 *
 * Platform limits that remain (documented with evidence in experiments/H013-1B/REVIEW-FINDINGS.md):
 *   - this SDK offers neither realpath nor readlink, so canonicalization is built on refusing parent
 *     references and symbolic links below the root, not on resolving a path;
 *   - there is no ctime and no device id, and mtime has whole seconds, so a content change that keeps
 *     inode, size and mtime is invisible to every metadata check and is only caught by the second read
 *     pass;
 *   - the platform offers no atomic snapshot of a set of files, so no check here can promise one.
 */
export class SandboxAuthorization {
  private io:FsBoundary;
  private roots:AuthorizedRoot[]=[];
  private configurationError:string='';
  private prepared:boolean=false;

  constructor(roots:string[],io?:FsBoundary){
    this.io=io!==undefined?io:new FsBoundary();
    if(!Array.isArray(roots)){this.configurationError='the authorized roots must be an array';return;}
    if(roots.length>64){this.configurationError='too many authorized roots';return;}
    for(const root of roots){
      if(typeof root!=='string'||root.length===0||root.charAt(0)!=='/'){
        this.configurationError='an authorized root must be an absolute path';return;
      }
      let normalized:string='';
      try{normalized=normalizeAbsolutePath(root);}
      catch(e){this.configurationError='an authorized root is not a usable path: '+(e as Error).message;return;}
      let known:boolean=false;
      for(const existing of this.roots){if(existing.path===normalized){known=true;}}
      if(!known){this.roots.push({path:normalized,ino:''});}
    }
  }

  /** True when no root is authorized, so every sandbox source is refused. */
  get isEmpty():boolean{return this.roots.length===0;}

  private rootFor(path:string):AuthorizedRoot|undefined{
    let best:AuthorizedRoot|undefined=undefined;
    for(const root of this.roots){
      if(path===root.path||path.startsWith(root.path+'/')){
        if(best===undefined||root.path.length>best.path.length){best=root;}
      }
    }
    return best;
  }

  private async prepare(stage:string,checkpoint?:()=>void):Promise<void>{
    if(this.configurationError.length>0){throw new SandboxAuthorizationError(stage,this.configurationError);}
    if(this.prepared){return;}
    for(const root of this.roots){if(checkpoint!==undefined){checkpoint();}await this.checkRoot(root,stage);if(checkpoint!==undefined){checkpoint();}}
    this.prepared=true;
  }

  private async checkRoot(root:AuthorizedRoot,stage:string):Promise<void>{
    let st:fileIo.Stat|undefined=undefined;
    try{st=await this.io.statPath(root.path);}
    catch(e){throw new SandboxAuthorizationError(stage,'an authorized root is not accessible: '+(e as Error).message);}
    if(st===undefined||!st.isDirectory()){
      throw new SandboxAuthorizationError(stage,'an authorized root is not a directory');
    }
    if(root.ino.length===0){root.ino=st.ino.toString();return;}
    if(root.ino!==st.ino.toString()){
      throw new SandboxAuthorizationError(stage,'an authorized root changed identity');
    }
  }

  private async walk(root:AuthorizedRoot,path:string,stage:string,requireFile:boolean,checkpoint?:()=>void):Promise<void>{
    const relative:string=path.substring(root.path.length+1);
    if(relative.length===0){
      throw new SandboxAuthorizationError(stage,requireFile?
        'the location is an authorized root, not a source file':
        'the owned directory must lie below an authorized root');
    }
    const parts:string[]=relative.split('/');
    let current:string=root.path;
    for(let i=0;i<parts.length;i++){
      if(checkpoint!==undefined){checkpoint();}
      current=current+'/'+parts[i];
      let st:fileIo.Stat|undefined=undefined;
      try{st=await this.io.lstat(current);}
      catch(e){throw new SandboxAuthorizationError(stage,'a path component is not accessible: '+(e as Error).message);}
      if(checkpoint!==undefined){checkpoint();}
      if(st===undefined){throw new SandboxAuthorizationError(stage,'a path component is not accessible');}
      if(st.isSymbolicLink()){
        throw new SandboxAuthorizationError(stage,'a symbolic link is not allowed in a source path');
      }
      const last:boolean=i===parts.length-1;
      if(!last){
        if(!st.isDirectory()){throw new SandboxAuthorizationError(stage,'a parent component is not a directory');}
      }else if(requireFile){
        if(!st.isFile()||st.isDirectory()){
          throw new SandboxAuthorizationError(stage,'the source is not a regular file');
        }
      }else if(!st.isDirectory()){
        throw new SandboxAuthorizationError(stage,'the owned location is not a directory');
      }
    }
  }

  private async check(location:string,stage:string,canonical:boolean,requireFile:boolean,checkpoint?:()=>void):Promise<string>{
    await this.prepare(stage,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    if(typeof location!=='string'||location.length===0||location.charAt(0)!=='/'){
      throw new SandboxAuthorizationError(stage,'the location is not an absolute path');
    }
    let normalized:string='';
    try{normalized=normalizeAbsolutePath(location);}
    catch(e){throw new SandboxAuthorizationError(stage,(e as Error).message);}
    if(canonical&&normalized!==location){
      throw new SandboxAuthorizationError(stage,'the location is not canonical');
    }
    const root:AuthorizedRoot|undefined=this.rootFor(normalized);
    if(root===undefined){
      throw new SandboxAuthorizationError(stage,'the location is outside every authorized root');
    }
    await this.checkRoot(root,stage);
    if(checkpoint!==undefined){checkpoint();}
    await this.walk(root,normalized,stage,requireFile,checkpoint);
    if(checkpoint!==undefined){checkpoint();}
    // The root is verified again after the walk: a root that was replaced while the components were
    // inspected must not authorize what the walk has just seen.
    await this.checkRoot(root,stage);
    if(checkpoint!==undefined){checkpoint();}
    return normalized;
  }

  /**
   * The single authorization point of the outbound path: the scanner calls it before it collects any
   * metadata of a source, and the read path calls it before every open and at every checkpoint. Returns
   * the location that may be opened afterwards.
   *
   * 'sandbox': the grant kind authorizes nothing by itself. The location must, at this very moment, lie
   * inside a root the application authorized, without a parent reference, without a symbolic link below
   * the root, with an unchanged root identity and with a regular file as its final component. A URI is
   * never accepted in this branch: the platform resolves URIs itself, so accepting one would authorize a
   * location this checker cannot verify.
   * 'uri': the location must be a URI and the platform must confirm a persistent read permission for
   * exactly that location, both before and after activation. The permission is therefore bound to the one
   * location that is opened afterwards.
   * An unsupported kind, a false answer, a thrown error, a malformed answer or any other state that cannot
   * be verified is a refusal, never an authorization.
   *
   * canonical=true additionally requires the location to be canonical already. The read path uses it to
   * re-verify the exact location the descriptor carries; the scan uses canonical=false because it still
   * has to normalize the requested text.
   */
  async assertGrant(kind:string,location:string,stage:string,canonical:boolean,checkpoint?:()=>void):Promise<string>{
    if(checkpoint!==undefined){checkpoint();}
    if(kind==='sandbox'){
      return await this.check(location,stage,canonical,true,checkpoint);
    }
    if(kind!=='uri'){
      throw new SandboxAuthorizationError(stage,'unsupported grant kind');
    }
    if(!isUriLocation(location)){
      throw new SandboxAuthorizationError(stage,'uri grant location is not a URI');
    }
    const policies:fileShare.PolicyInfo[]=[{uri:location,operationMode:fileShare.OperationMode.READ_MODE}];
    // P51-M04: each fileShare call inside an FsBoundary budget; an expired one quarantines the process (FsBoundary.hasOverdue)
    const grantIo:FsBoundary=new FsBoundary();
    let held:boolean[]=[];
    try{held=await grantIo.run<boolean[]>('grant-check',():Promise<boolean[]>=>fileShare.checkPersistentPermission(policies));}
    catch(e){throw new SandboxAuthorizationError(stage,'permission check failed: '+(e as Error).message);}
    if(checkpoint!==undefined){checkpoint();}
    // An answer that is not exactly one entry for the one policy is an unverifiable state, never a grant.
    if(!Array.isArray(held)||held.length!==1){
      throw new SandboxAuthorizationError(stage,'permission state could not be verified');
    }
    if(held[0]!==true){
      throw new SandboxAuthorizationError(stage,'persistent read permission not held');
    }
    try{await grantIo.run<void>('grant-activate',():Promise<void>=>fileShare.activatePermission(policies));}
    catch(e){throw new SandboxAuthorizationError(stage,'activation failed: '+(e as Error).message);}
    if(checkpoint!==undefined){checkpoint();}
    // The permission must still be held for exactly this location at the moment the descriptor is opened.
    let again:boolean[]=[];
    try{again=await grantIo.run<boolean[]>('grant-check',():Promise<boolean[]>=>fileShare.checkPersistentPermission(policies));}
    catch(e){throw new SandboxAuthorizationError(stage,'permission recheck failed: '+(e as Error).message);}
    if(checkpoint!==undefined){checkpoint();}
    if(!Array.isArray(again)||again.length!==1||again[0]!==true){
      throw new SandboxAuthorizationError(stage,'permission not held after activation');
    }
    return location;
  }

  /**
   * The same trust boundary for a directory this application owns, for example the staging root. The
   * location must lie below an authorized root, every component below that root must exist and must not be
   * a symbolic link, the final component must be a directory, and the authorized root must still have the
   * identity it had when it was first used. It is refused before anything is written into it.
   */
  async assertOwnedDirectory(location:string,stage:string,checkpoint?:()=>void):Promise<string>{
    return await this.check(location,stage,false,false,checkpoint);
  }
}
