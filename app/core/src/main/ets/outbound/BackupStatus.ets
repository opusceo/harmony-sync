/**
 * H013.2 P3 (design §6): the truthful status of one backup session, as FOUR SEPARATE claims. No claim is derived from another:
 *   1 published             the Index (manifest) was written to the peer             (Responder indexSent)
 *   2 handed                requested blocks were handed to the native layer          (requestsServed, bytesServed; NOT delivered)
 *   3 peerConfirmed         completeness confirmed by the peer                        BEP 1 does not report it: never claimed
 *   4 independentlyVerified an independently verified result                          does not exist in production: never claimed
 * There is no "backed up" / "done" state: served/IDLE is at best "offered, requested parts handed over, delivery not confirmed".
 *
 * P3-M03: a count of confirmed writes is not proof that nothing more left. The facts carry the attempts too: a claim is 'no' only
 * when the write was never attempted; an attempted write that did not settle is 'unknown', and handed counts are then a lower bound.
 * P3-M02: restartRequired of a restored outcome is history (restartRequiredAtIssue); the current process decides its own quarantine.
 * P3-M04: the decision tables and the texts are module-private; callers get copies, never the tables themselves.
 *
 * Pure: no I/O, no clock, no platform call. The caller (P4) stores the record that encode() returns (atomically, like the version
 * anchor) after every change; restoreAfterRestart() turns whatever a new process finds into a truthful status: an unfinished run is
 * 'interrupted', a corrupt record is never believed. A terminal outcome is issued once and is immutable (getters only); a late
 * completion, a late note or a second finish never changes it.
 */

export type BackupVerdict = 'offered_parts_handed_over' | 'offered_nothing_requested' | 'refused' | 'failed' | 'uncertain' |
  'partial_aborted' | 'interrupted';
export type ClaimValue = 'yes' | 'no' | 'unknown';
/** Claims 3 and 4 have exactly one value. A model that wanted to claim them would not compile. */
export type NotClaimed = 'not_claimed';
export type SessionOutcome = 'served' | 'refused' | 'failed' | 'uncertain' | 'partial_aborted';

const VERDICTS:BackupVerdict[]=['offered_parts_handed_over','offered_nothing_requested','refused','failed','uncertain',
  'partial_aborted','interrupted'];
/** A copy of the verdict list (P3-M04: a caller never holds the table the model decides with). */
export function backupVerdicts():BackupVerdict[] {return VERDICTS.slice();}
const SESSION_OUTCOMES:string[]=['served','refused','failed','uncertain','partial_aborted'];
export const CODE_STATE_INCONSISTENT:string='STATE_INCONSISTENT';
export const CODE_PROCESS_ENDED:string='PROCESS_ENDED';
export const CODE_RECORD_CORRUPT:string='RECORD_CORRUPT';
const NOT_CLAIMED:NotClaimed='not_claimed';
/** Format 2 (P3-M03 added exact|atleast to the handed line); a format-1 record is read as corrupt (lab only, never released). */
const MAGIC:string='harmony-sync-backup-status 2';
const EXACT:string='exact';
const AT_LEAST:string='atleast';

export class BackupStatusError extends Error {
  constructor(why:string){super('backup status: '+why);}
}

/** The facts of one finished session; the caller (P4) copies them from the ResponderResult field by field (ArkTS types are not structural). */
export interface SessionFacts {
  outcome:string;
  code:string;
  indexSent:boolean;
  /** P3-M03: the Index write was started (it may have left even when indexSent is false). */
  indexAttempted:boolean;
  requestsServed:number;
  bytesServed:number;
  /** P3-M03: Responses with data whose write was started (>= requestsServed). */
  responsesAttempted:number;
  restartRequired:boolean;
}

function isCount(n:number):boolean {return typeof n==='number'&&Number.isSafeInteger(n)&&n>=0;}
function isCode(c:string):boolean {return typeof c==='string'&&(c.length===0||/^[A-Z0-9_]{1,64}$/.test(c));}
export function isGenerationId(g:string):boolean {return typeof g==='string'&&/^[A-Za-z0-9._:-]{1,128}$/.test(g);}
export function isSessionId(s:string):boolean {return typeof s==='string'&&/^[0-9a-f]{32}$/.test(s);}

/** The one issued result. Every field is read-only at run time too (getters over private fields). */
export class BackupOutcome {
  private readonly gid:string;
  private readonly sid:string;
  private readonly v:BackupVerdict;
  private readonly c:string;
  private readonly pub:ClaimValue;
  private readonly hand:ClaimValue;
  private readonly blocks:number;
  private readonly bytes:number;
  private readonly exact:boolean;
  private readonly restart:boolean;
  private readonly fromRecord:boolean;

  constructor(gid:string,sid:string,v:BackupVerdict,c:string,pub:ClaimValue,hand:ClaimValue,blocks:number,bytes:number,
    exact:boolean,restart:boolean,fromRecord:boolean){
    this.gid=gid;this.sid=sid;this.v=v;this.c=c;this.pub=pub;this.hand=hand;this.blocks=blocks;this.bytes=bytes;
    this.exact=exact;this.restart=restart;this.fromRecord=fromRecord;
  }
  get generationId():string {return this.gid;}
  get sessionId():string {return this.sid;}
  get verdict():BackupVerdict {return this.v;}
  get code():string {return this.c;}
  /** claim 1 */
  get published():ClaimValue {return this.pub;}
  /** claim 2: handed to the native layer, never "delivered" */
  get handed():ClaimValue {return this.hand;}
  get handedBlocks():number {return this.blocks;}
  get handedBytes():number {return this.bytes;}
  /** false: handedBlocks/handedBytes are a lower bound (a Response write was started and did not settle, or the process ended) */
  get handedExact():boolean {return this.exact;}
  /** claim 3 */
  get peerConfirmed():NotClaimed {return NOT_CLAIMED;}
  /** claim 4 */
  get independentlyVerified():NotClaimed {return NOT_CLAIMED;}
  /**
   * P3-M02: whether THIS process must restart because of this outcome. A restored outcome never demands it: the restart happened;
   * the current quarantine is decided by the current process (the adapter), never by a record.
   */
  get restartRequired():boolean {return this.fromRecord?false:this.restart;}
  /** P3-M02: history: the restart the outcome demanded when it was issued (kept unchanged in the record). */
  get restartRequiredAtIssue():boolean {return this.restart;}
  /** true when this outcome was read back after a restart (restoreAfterRestart) */
  get restored():boolean {return this.fromRecord;}
}

function inconsistent(gid:string,sid:string):BackupOutcome {
  return new BackupOutcome(gid,sid,'uncertain',CODE_STATE_INCONSISTENT,'unknown','unknown',0,0,false,true,false);
}

/** One session of one generation, from begin to its one terminal outcome. */
export class BackupRun {
  private readonly gid:string;
  private readonly sid:string;
  private notedPublished:boolean=false;
  private notedBlocks:number=0;
  private notedBytes:number=0;
  private notesBroken:boolean=false;
  private issued:BackupOutcome|null=null;
  private late:number=0;

  private constructor(gid:string,sid:string){this.gid=gid;this.sid=sid;}

  /** A session has its own identity (32 lowercase hex, never the generation id); one generation may have several sessions. */
  static begin(generationId:string,sessionId:string):BackupRun {
    if(!isGenerationId(generationId)){throw new BackupStatusError('invalid generation id');}
    if(!isSessionId(sessionId)){throw new BackupStatusError('invalid session id');}
    if(sessionId===generationId){throw new BackupStatusError('the session id is the generation id');}
    return new BackupRun(generationId,sessionId);
  }

  /** Progress (for the record a restart reads): the Index was written. After the terminal outcome it is ignored. */
  notePublished():void {
    if(this.issued!==null){this.late++;return;}
    this.notedPublished=true;
  }

  /** Progress: cumulative blocks and bytes handed to the native layer. They never decrease and never precede the Index. */
  noteHandedOver(blocks:number,bytes:number):void {
    if(this.issued!==null){this.late++;return;}
    if(!this.notedPublished||!isCount(blocks)||!isCount(bytes)||blocks<this.notedBlocks||bytes<this.notedBytes||
      (blocks===0)!==(bytes===0)){
      this.notesBroken=true;return;
    }
    this.notedBlocks=blocks;this.notedBytes=bytes;
  }

  /** The one terminal outcome. A second call (a late completion) returns the outcome already issued, unchanged. */
  finish(f:SessionFacts):BackupOutcome {
    if(this.issued!==null){this.late++;return this.issued;}
    this.issued=this.decide(f);
    return this.issued;
  }

  outcome():BackupOutcome|null {return this.issued;}

  /** Events that arrived after the terminal outcome and were ignored. */
  lateIgnored():number {return this.late;}

  private decide(f:SessionFacts):BackupOutcome {
    if(f===undefined||f===null||SESSION_OUTCOMES.indexOf(f.outcome)<0||!isCode(f.code)||typeof f.indexSent!=='boolean'||
      typeof f.restartRequired!=='boolean'||!isCount(f.requestsServed)||!isCount(f.bytesServed)||
      typeof f.indexAttempted!=='boolean'||!isCount(f.responsesAttempted)){
      return inconsistent(this.gid,this.sid);
    }
    // the claims must agree with each other and with the progress already noted; otherwise nothing is claimed
    if(this.notesBroken||(f.requestsServed>0&&!f.indexSent)||(f.outcome==='served'&&!f.indexSent)||
      ((f.requestsServed===0)!==(f.bytesServed===0))||(this.notedPublished&&!f.indexSent)||
      this.notedBlocks>f.requestsServed||this.notedBytes>f.bytesServed||
      (f.indexSent&&!f.indexAttempted)||f.responsesAttempted<f.requestsServed||(f.responsesAttempted>0&&!f.indexSent)||
      (f.outcome==='served'&&f.responsesAttempted!==f.requestsServed)){
      return inconsistent(this.gid,this.sid);
    }
    let verdict:BackupVerdict;
    if(f.outcome==='served'){verdict=f.requestsServed>0?'offered_parts_handed_over':'offered_nothing_requested';}
    else if(f.outcome==='refused'){verdict='refused';}
    else if(f.outcome==='failed'){verdict='failed';}
    else if(f.outcome==='partial_aborted'){verdict='partial_aborted';}
    else{verdict='uncertain';}
    // P3-M03: 'no' only when the write was never started; a started write that did not settle proves nothing either way
    const pub:ClaimValue=f.indexSent?'yes':(f.indexAttempted?'unknown':'no');
    const hand:ClaimValue=f.requestsServed>0?'yes':(f.responsesAttempted>0?'unknown':'no');
    return new BackupOutcome(this.gid,this.sid,verdict,f.code,pub,hand,f.requestsServed,f.bytesServed,
      f.responsesAttempted===f.requestsServed,f.restartRequired||verdict==='uncertain',false);
  }

  /** The record of this run as it stands now (open or terminal), for the caller to store. */
  encode():string {
    const o:BackupOutcome|null=this.issued;
    let lines:string[];
    if(o===null){
      const pub:string=this.notedPublished&&!this.notesBroken?'yes':'unknown';
      const hand:string=this.notedBlocks>0&&!this.notesBroken?'yes':'unknown';
      const blocks:number=hand==='yes'?this.notedBlocks:0;
      const bytes:number=hand==='yes'?this.notedBytes:0;
      lines=['phase open','published '+pub,'handed '+hand+' '+blocks.toString()+' '+bytes.toString()+' '+AT_LEAST,'peer not_claimed',
        'verified not_claimed','verdict - -','restart 0'];
    }else{
      lines=['phase terminal','published '+o.published,'handed '+o.handed+' '+o.handedBlocks.toString()+' '+o.handedBytes.toString()+' '+
        (o.handedExact?EXACT:AT_LEAST),
        'peer '+o.peerConfirmed,'verified '+o.independentlyVerified,'verdict '+o.verdict+' '+(o.code.length>0?o.code:'-'),
        'restart '+(o.restartRequiredAtIssue?'1':'0')];
    }
    return MAGIC+'\ngeneration '+this.gid+'\nsession '+this.sid+'\n'+lines.join('\n')+'\nend\n';
  }
}

function corrupt():BackupOutcome {
  return new BackupOutcome('','','interrupted',CODE_RECORD_CORRUPT,'unknown','unknown',0,0,false,false,true);
}

/** The status of a record that exists but cannot be read as text (oversized, not UTF-8): never believed. */
export function corruptRecordOutcome():BackupOutcome {return corrupt();}

/**
 * The status a new process shows for the record it found: null when there is none; 'interrupted/PROCESS_ENDED' for an unfinished
 * run (only the progress it had recorded is claimed); the terminal outcome unchanged; 'interrupted/RECORD_CORRUPT' for anything that
 * does not parse exactly or contradicts itself. A restart never needs another restart, and nothing here is ever "backed up".
 */
export function restoreAfterRestart(text:string|undefined|null):BackupOutcome|null {
  // P3-M01: only a missing record (undefined/null) means "no previous run"; an existing empty record is corrupt
  if(text===undefined||text===null){return null;}
  if(typeof text!=='string'||text.length===0){return corrupt();}
  const l:string[]=text.split('\n');
  if(l.length!==12||l[0]!==MAGIC||l[10]!=='end'||l[11]!==''){return corrupt();}
  const field=(i:number,name:string):string[]|null=>{
    const p:string[]=l[i].split(' ');
    return p.length>=2&&p[0]===name?p.slice(1):null;
  };
  const g:string[]|null=field(1,'generation');const s:string[]|null=field(2,'session');const ph:string[]|null=field(3,'phase');
  const pu:string[]|null=field(4,'published');const ha:string[]|null=field(5,'handed');const pe:string[]|null=field(6,'peer');
  const ve:string[]|null=field(7,'verified');const vd:string[]|null=field(8,'verdict');const rs:string[]|null=field(9,'restart');
  if(g===null||s===null||ph===null||pu===null||ha===null||pe===null||ve===null||vd===null||rs===null){return corrupt();}
  if(g.length!==1||s.length!==1||ph.length!==1||pu.length!==1||ha.length!==4||pe.length!==1||ve.length!==1||vd.length!==2||
    rs.length!==1){return corrupt();}
  const gid:string=g[0];const sid:string=s[0];
  if(!isGenerationId(gid)||!isSessionId(sid)||sid===gid){return corrupt();}
  if(pe[0]!==NOT_CLAIMED||ve[0]!==NOT_CLAIMED){return corrupt();}
  if(!/^(0|[1-9][0-9]{0,15})$/.test(ha[1])||!/^(0|[1-9][0-9]{0,15})$/.test(ha[2])){return corrupt();}
  const blocks:number=Number(ha[1]);const bytes:number=Number(ha[2]);
  if(!isCount(blocks)||!isCount(bytes)||(blocks===0)!==(bytes===0)){return corrupt();}
  const pub:string=pu[0];const hand:string=ha[0];const ex:string=ha[3];
  if(ex!==EXACT&&ex!==AT_LEAST){return corrupt();}
  if(ph[0]==='open'){
    if((pub!=='yes'&&pub!=='unknown')||(hand!=='yes'&&hand!=='unknown')||vd[0]!=='-'||vd[1]!=='-'||rs[0]!=='0'||ex!==AT_LEAST){
      return corrupt();
    }
    if((hand==='yes')!==(blocks>0)||(hand==='yes'&&pub!=='yes')){return corrupt();}
    return new BackupOutcome(gid,sid,'interrupted',CODE_PROCESS_ENDED,pub==='yes'?'yes':'unknown',hand==='yes'?'yes':'unknown',
      blocks,bytes,false,false,true);
  }
  if(ph[0]!=='terminal'){return corrupt();}
  const verdict:string=vd[0];const code:string=vd[1]==='-'?'':vd[1];
  if(verdict==='interrupted'||VERDICTS.indexOf(verdict as BackupVerdict)<0||!isCode(code)||(rs[0]!=='0'&&rs[0]!=='1')){
    return corrupt();
  }
  const restart:boolean=rs[0]==='1';
  if(verdict==='uncertain'&&!restart){return corrupt();}
  if(code===CODE_STATE_INCONSISTENT){
    if(verdict!=='uncertain'||pub!=='unknown'||hand!=='unknown'||blocks!==0||ex!==AT_LEAST){return corrupt();}
  }else{
    // P3-M03: 'unknown' only for a started write that did not settle; handed 'unknown' has no confirmed parts and is a lower bound;
    // 'no' is exact; parts never precede a published Index
    if((pub!=='yes'&&pub!=='no'&&pub!=='unknown')||(hand!=='yes'&&hand!=='no'&&hand!=='unknown')||(hand==='yes')!==(blocks>0)||
      (hand==='yes'&&pub!=='yes')||(hand==='unknown'&&(pub!=='yes'||ex!==AT_LEAST))||(hand==='no'&&ex!==EXACT)){return corrupt();}
    if(verdict==='offered_parts_handed_over'&&(pub!=='yes'||hand!=='yes')){return corrupt();}
    if(verdict==='offered_nothing_requested'&&(pub!=='yes'||hand!=='no')){return corrupt();}
  }
  return new BackupOutcome(gid,sid,verdict as BackupVerdict,code,pub as ClaimValue,hand as ClaimValue,blocks,bytes,ex===EXACT,restart,true);
}

// ------------------------------------------------------------------------------------------------------------- texts (proposal)

/** Reviewed locales. zh-CN is registered as pending: it must be written and reviewed before a public release (design §6). */
const LOCALES:string[]=['en','cs'];
const LOCALES_PENDING:string[]=['zh-CN'];
/** Copies (P3-M04). */
export function backupTextLocales():string[] {return LOCALES.slice();}
export function backupTextLocalesPending():string[] {return LOCALES_PENDING.slice();}

const EN:Record<string,string>={
  'VERDICT_OFFERED_PARTS_HANDED_OVER':'File list offered to {device}. The requested parts were handed over for sending. Delivery is not confirmed.',
  'VERDICT_OFFERED_NOTHING_REQUESTED':'File list offered to {device}. It requested no parts. This does not confirm that {device} has the files.',
  'VERDICT_REFUSED':'Refused ({code}). Nothing more is sent.',
  'VERDICT_FAILED':'Failed ({code}). You can start a new attempt manually.',
  'VERDICT_UNCERTAIN':'Result uncertain ({code}). Restart the app before a new attempt.',
  'VERDICT_UNCERTAIN_PAST':'The result of the previous attempt is uncertain ({code}). Nothing is confirmed.',
  'VERDICT_PARTIAL_ABORTED':'Aborted ({code}). Delivery is not confirmed.',
  'VERDICT_INTERRUPTED':'The previous attempt ended without a result ({code}). Nothing is confirmed.',
  'CLAIM_PUBLISHED_YES':'File list offered: yes',
  'CLAIM_PUBLISHED_NO':'File list offered: no',
  'CLAIM_PUBLISHED_UNKNOWN':'File list offered: unknown',
  'CLAIM_HANDED_YES':'Parts handed over for sending: {n} ({bytes} bytes); sending not verified',
  'CLAIM_HANDED_AT_LEAST':'Parts handed over for sending: at least {n} ({bytes} bytes), possibly more; sending not verified',
  'CLAIM_HANDED_NO':'Parts handed over for sending: none',
  'CLAIM_HANDED_UNKNOWN':'Parts handed over for sending: unknown',
  'CLAIM_PEER_NOT_CLAIMED':'Completeness confirmed by {device}: not available',
  'CLAIM_VERIFIED_NOT_CLAIMED':'Independently verified result: not available',
  'RESTART_REQUIRED':'Restart required before the next attempt.',
};
const CS:Record<string,string>={
  'VERDICT_OFFERED_PARTS_HANDED_OVER':'Seznam souborů nabídnut zařízení {device}. Vyžádané části byly předány k odeslání. Doručení není potvrzeno.',
  'VERDICT_OFFERED_NOTHING_REQUESTED':'Seznam souborů nabídnut zařízení {device}. Nevyžádalo si žádné části. Neznamená to potvrzení, že {device} soubory má.',
  'VERDICT_REFUSED':'Odmítnuto ({code}). Nic dalšího se neodešle.',
  'VERDICT_FAILED':'Nezdařilo se ({code}). Nový pokus můžete spustit ručně.',
  'VERDICT_UNCERTAIN':'Výsledek je nejistý ({code}). Před dalším pokusem restartujte aplikaci.',
  'VERDICT_UNCERTAIN_PAST':'Výsledek předchozího pokusu je nejistý ({code}). Nic není potvrzeno.',
  'VERDICT_PARTIAL_ABORTED':'Přerušeno ({code}). Doručení není potvrzeno.',
  'VERDICT_INTERRUPTED':'Předchozí pokus skončil bez výsledku ({code}). Nic není potvrzeno.',
  'CLAIM_PUBLISHED_YES':'Seznam souborů nabídnut: ano',
  'CLAIM_PUBLISHED_NO':'Seznam souborů nabídnut: ne',
  'CLAIM_PUBLISHED_UNKNOWN':'Seznam souborů nabídnut: neznámo',
  'CLAIM_HANDED_YES':'Části předané k odeslání: {n} ({bytes} B); odeslání neověřeno',
  'CLAIM_HANDED_AT_LEAST':'Části předané k odeslání: nejméně {n} ({bytes} B), možná víc; odeslání neověřeno',
  'CLAIM_HANDED_NO':'Části předané k odeslání: žádné',
  'CLAIM_HANDED_UNKNOWN':'Části předané k odeslání: neznámo',
  'CLAIM_PEER_NOT_CLAIMED':'Úplnost potvrzená zařízením {device}: není k dispozici',
  'CLAIM_VERIFIED_NOT_CLAIMED':'Nezávisle ověřený výsledek: není k dispozici',
  'RESTART_REQUIRED':'Před dalším pokusem je nutný restart.',
};
function tableOf(locale:string):Record<string,string>|undefined {
  if(locale==='en'){return EN;}
  if(locale==='cs'){return CS;}
  return undefined;
}

/** The text keys (a copy, sorted). */
export function backupTextKeys():string[] {return Object.keys(EN).sort();}

/** One reviewed text (P3-M04: a copy of the string; the table itself is never handed out). Throws for an unreviewed locale or key. */
export function backupText(locale:string,key:string):string {
  const t:Record<string,string>|undefined=tableOf(locale);
  if(t===undefined||LOCALES.indexOf(locale)<0){throw new BackupStatusError('locale not reviewed');}
  if(Object.keys(t).indexOf(key)<0){throw new BackupStatusError('unknown text key');}
  return t[key];
}

export class OutcomeText {
  headline:string='';
  lines:string[]=[];
}

function fill(t:string,device:string,code:string,n:number,bytes:number):string {
  return t.split('{device}').join(device).split('{code}').join(code.length>0?code:'-').split('{n}').join(n.toString())
    .split('{bytes}').join(bytes.toString());
}

/** The four claims as text (design §6). Only reviewed locales are rendered. */
export function outcomeText(o:BackupOutcome,locale:string,deviceLabel:string):OutcomeText {
  if(LOCALES.indexOf(locale)<0){throw new BackupStatusError('locale not reviewed');}
  const out:OutcomeText=new OutcomeText();
  const f=(key:string):string=>fill(backupText(locale,key),deviceLabel,o.code,o.handedBlocks,o.handedBytes);
  // P3-M02: a restored uncertain outcome is history; it does not ask THIS process to restart
  out.headline=f('VERDICT_'+o.verdict.toUpperCase()+(o.verdict==='uncertain'&&o.restored?'_PAST':''));
  out.lines.push(f('CLAIM_PUBLISHED_'+o.published.toUpperCase()));
  out.lines.push(f(o.handed==='yes'&&!o.handedExact?'CLAIM_HANDED_AT_LEAST':'CLAIM_HANDED_'+o.handed.toUpperCase()));
  out.lines.push(f('CLAIM_PEER_NOT_CLAIMED'));
  out.lines.push(f('CLAIM_VERIFIED_NOT_CLAIMED'));
  if(o.restartRequired){out.lines.push(f('RESTART_REQUIRED'));}
  return out;
}
