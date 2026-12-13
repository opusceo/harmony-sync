/**
 * H013.2 P5 (design §4): the one user-selected backup folder and its persistent read grant.
 *
 * The user picks ONE folder with the system picker. Its URI grant is persisted with the platform and confirmed (the platform must answer
 * exactly [true]) before the folder becomes the current one; a grant that does not confirm never becomes current (GRANT_NOT_PERSISTED).
 * At every new start the grant is checked again, activated and checked once more; a lost, revoked or unverifiable grant is GRANT_REVOKED
 * and no generation is prepared. There is no fallback to another location and nothing is ever deleted.
 *
 * P5.1-M01, the lifecycle of persistent grants: the record (filesDir/backup-folder.grant, format 2) holds the current folder AND every
 * other folder URI this application may have persisted a grant for ('known' grants). A newly picked URI is written to the known list
 * BEFORE persistPermission runs, so a crash or a failed record write can never leave a persisted grant the application does not know
 * about. Changing the folder moves the previous one to the known list. Nothing is revoked automatically (revocation needs an owner
 * decision, P6 design); the known list is bounded (KNOWN_MAX) and a full list refuses a new choice before the picker opens. A known
 * URI the platform answers exactly [false] for holds no grant and is forgotten at the next choice (never on any other answer).
 *
 * P5.1-M03: choose() holds the same LifecycleLease as a backup session (ownership port), so a folder change and a backup never overlap.
 * P5.1-M02: listFolderEntries lists through FsBoundary (D9a budgets) with listNum bounding the native listing at limit + 1 names.
 *
 * P6 / P51-M01..M04:
 * - The record is checked against the reader before it is written: its UTF-8 size never exceeds BACKUP_RECORD_MAX_BYTES and it is
 *   well-formed (GRANT_RECORD_TOO_LARGE / FOLDER_INVALID), and a choice is refused before persistPermission when its final record
 *   would not fit.
 * - Every name of the listing is validated before it is used in a path or passed to lstat; the selected folder itself must be a
 *   directory and must not be a symbolic link (FOLDER_IS_LINK). Platform limits: ancestors of the folder and a folder replaced
 *   between its lstat and the listing are not detectable with this API (RESULT-P6).
 * - Every fileShare call runs inside an FsBoundary budget (BoundedGrantCalls). An expired budget is GRANT_UNCERTAIN (uncertain):
 *   the process is quarantined (FsBoundary.hasOverdue), so a late completion can never enable a further operation. The picker is
 *   an interactive user dialog without a deadline; the session lease is held while it is open.
 * - G1-G3 (owner decision 10. 12. 2026): forgetKnown / forgetCurrent revoke grants ONLY on an explicit, user-confirmed request,
 *   under the session lease; a URI leaves the record only when the platform then answers exactly [false]. Nothing is revoked or
 *   deleted automatically.
 *
 * The record is never logged and never shown; the UI shows stable codes only. NativeFolderGrant.ets is the system implementation.
 */
import { BackupRecordCorruptError, BackupRecordStore, BackupRecordWriteError, BackupRefusedError } from './BackupCoordinator';
import { FsBoundary, FsTimeoutError } from '../FsBoundary';
import { LifecycleLease } from '../LifecycleLease';
import { LeaseUncertainError } from '../SessionAdmission';
import { isUriLocation } from './SandboxAuthorization';
import { BACKUP_RECORD_MAX_BYTES, utf8Length } from './BackupRecordFile';
import { fileIo, fileShare } from '@kit.CoreFileKit';
import { OperationEnvelope, EnvelopeTicket, NativeTicket } from '../OperationEnvelope';
import { EffectKind, OwnerOperation } from '../ProcessOwner';

export const FOLDER_GRANT_RECORD_NAME: string = 'backup-folder.grant';
const MAGIC: string = 'harmony-sync-folder-grant 2';
/** At most this many known (not current) folder grants are tracked; a full list refuses a new choice. */
export const KNOWN_MAX: number = 16;

export const CODE_FOLDER_SELECTED: string = 'FOLDER_SELECTED';
export const CODE_PICK_CANCELLED: string = 'PICK_CANCELLED';
export const CODE_FOLDER_INVALID: string = 'FOLDER_INVALID';
export const CODE_FOLDER_NOT_SELECTED: string = 'FOLDER_NOT_SELECTED';
export const CODE_GRANT_NOT_PERSISTED: string = 'GRANT_NOT_PERSISTED';
export const CODE_GRANT_REVOKED: string = 'GRANT_REVOKED';
export const CODE_GRANT_RECORD_CORRUPT: string = 'GRANT_RECORD_CORRUPT';
export const CODE_GRANT_RECORD_UNREADABLE: string = 'GRANT_RECORD_UNREADABLE';
export const CODE_GRANT_RECORD_FAILED: string = 'GRANT_RECORD_FAILED';
export const CODE_GRANT_RECORD_UNCERTAIN: string = 'GRANT_RECORD_UNCERTAIN';
export const CODE_GRANT_BUSY: string = 'GRANT_BUSY';
export const CODE_GRANT_HISTORY_FULL: string = 'GRANT_HISTORY_FULL';
export const CODE_GRANT_OWNERSHIP_UNCERTAIN: string = 'GRANT_OWNERSHIP_UNCERTAIN';
export const CODE_LIMIT_FILES: string = 'LIMIT_FILES';
export const CODE_FOLDER_UNREADABLE: string = 'FOLDER_UNREADABLE';
export const CODE_FOLDER_UNSUPPORTED_ENTRY: string = 'FOLDER_UNSUPPORTED_ENTRY';
export const CODE_FOLDER_IS_LINK: string = 'FOLDER_IS_LINK';
export const CODE_GRANT_RECORD_TOO_LARGE: string = 'GRANT_RECORD_TOO_LARGE';
export const CODE_GRANT_UNCERTAIN: string = 'GRANT_UNCERTAIN';
export const CODE_USER_CONFIRMATION_REQUIRED: string = 'USER_CONFIRMATION_REQUIRED';
export const CODE_GRANTS_FORGOTTEN: string = 'GRANTS_FORGOTTEN';
export const CODE_FOLDER_FORGOTTEN: string = 'FOLDER_FORGOTTEN';
export const CODE_GRANT_FORGET_INCOMPLETE: string = 'GRANT_FORGET_INCOMPLETE';

/** One entry of the selected folder as the platform lists it. kind: 'file', 'directory' or 'other'. */
export interface FolderEntry {
  name: string;
  kind: string;
}

/** The system side (NativeFolderGrant.ets); the laboratory replaces it. Every method may throw: a throw is never a grant. */
export interface FolderGrantPlatform {
  /** The system folder picker. null or '' when the user cancelled. */
  pickFolder(): Promise<string | null>;
  persist(uri: string): Promise<void>;
  /** The platform answer for exactly one READ policy on uri. */
  check(uri: string): Promise<boolean[]>;
  activate(uri: string): Promise<void>;
  /** Gives up the persisted READ grant of uri (G1/G3 only: an explicit, user-confirmed request). */
  revoke(uri: string): Promise<void>;
  /** The entries directly inside the folder (after activation), at most limit + 1 of them (listFolderEntries). */
  list(uri: string, limit: number): Promise<FolderEntry[]>;
}

/** A refusal with its stable code. uncertain: the filesystem state is unknown (the caller quarantines). */
export class FolderRefusedError extends BackupRefusedError {
  constructor(code: string, uncertain: boolean = false) {
    super(code, uncertain);
  }
}

/** The folder whose grant was confirmed for THIS start. Valid only for the start that verified it. */
export class VerifiedFolder {
  readonly uri: string;
  readonly grantId: string;
  constructor(uri: string, grantId: string) { this.uri = uri; this.grantId = grantId; }
}

/** The whole record: the current folder (or none) and the other folder URIs that may hold a persisted grant of this application. */
export class FolderGrantState {
  readonly current: VerifiedFolder | null;
  readonly known: string[];
  constructor(current: VerifiedFolder | null, known: string[]) { this.current = current; this.known = known.slice(); }
}

export interface FolderChoice {
  code: string;
  grantId: string;
}

/** What the Backup screen shows about the folder: a stable code and counts, never a URI. */
export class FolderStatus {
  code: string;
  knownCount: number;
  historyFull: boolean;
  constructor(code: string, knownCount: number) { this.code = code; this.knownCount = knownCount; this.historyFull = knownCount >= KNOWN_MAX; }
}

/** The result of G1/G3: a stable code and how many earlier grants are still recorded. */
export interface ForgetResult {
  code: string;
  remaining: number;
}

function readPolicy(uri: string): fileShare.PolicyInfo[] {
  const p: fileShare.PolicyInfo[] = [{ uri: uri, operationMode: fileShare.OperationMode.READ_MODE }];
  return p;
}

/**
 * P51-M04: the fileShare calls of exactly one READ policy, each inside an FsBoundary budget (metadata class, D9a: an absolute
 * deadline on the monotonic clock). An expired budget throws FsTimeoutError and quarantines the process (FsBoundary.hasOverdue):
 * FsBoundary refuses every later native call, so a late completion cannot be followed by another operation. Any other failure is
 * passed on (wrapped by FsBoundary as FsUncertainError, which is NOT itself an uncertainty: see isUncertain).
 */
export class BoundedGrantCalls {
  private io: FsBoundary;
  constructor(io?: FsBoundary) { this.io = io === undefined ? new FsBoundary() : io; }
  async persist(uri: string): Promise<void> {
    await this.io.run<void>('grant-persist', (): Promise<void> => fileShare.persistPermission(readPolicy(uri)));
  }
  async check(uri: string): Promise<boolean[]> {
    return await this.io.run<boolean[]>('grant-check', (): Promise<boolean[]> => fileShare.checkPersistentPermission(readPolicy(uri)));
  }
  async activate(uri: string): Promise<void> {
    await this.io.run<void>('grant-activate', (): Promise<void> => fileShare.activatePermission(readPolicy(uri)));
  }
  async revoke(uri: string): Promise<void> {
    await this.io.run<void>('grant-revoke', (): Promise<void> => fileShare.revokePermission(readPolicy(uri)));
  }
}

/** An expired budget or a process already quarantined: the outcome of a native call is unknown. */
function isUncertain(e: Object): boolean {
  return (e instanceof FolderRefusedError && (e as FolderRefusedError).uncertain) || e instanceof FsTimeoutError || FsBoundary.hasUncertain();
}

/** The refusal for a failed platform call: uncertain (GRANT_UNCERTAIN) after an expired budget, otherwise the given code. */
function grantFailure(e: Object, code: string): FolderRefusedError {
  if (e instanceof FolderRefusedError) { return e as FolderRefusedError; }
  if (isUncertain(e)) { return new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
  return new FolderRefusedError(code);
}

/** A safe single path component (P51-M02): checked before it is joined to a path or passed to any native call. */
export function plainName(name: string): boolean {
  if (typeof name !== 'string' || name.length === 0 || name.length > 255 || name === '.' || name === '..') { return false; }
  for (let i = 0; i < name.length; i++) {
    const c: number = name.charCodeAt(i);
    if (c < 32 || c === 127 || c === 47 || c === 92) { return false; }
  }
  return utf8Length(name) > 0;
}

function isGrantId(v: string): boolean { return /^[0-9a-f]{32}$/.test(v); }

/**
 * A folder URI the core can extend with one encoded file name: a URI without query, fragment or trailing slash (P5.1-M05). The
 * picker's answer is taken as it is; anything else is FOLDER_INVALID, never repaired.
 */
export function isFolderUri(uri: string): boolean {
  if (!isUriLocation(uri) || utf8Length(uri) < 0) { return false; }
  if (uri.indexOf('?') >= 0 || uri.indexOf('#') >= 0 || uri.endsWith('/')) { return false; }
  return uri.indexOf('://') + 3 < uri.length;
}

export function encodeFolderGrant(state: FolderGrantState): string {
  let text: string = MAGIC + '\n';
  if (state.current !== null) {
    if (!isGrantId(state.current.grantId) || !isFolderUri(state.current.uri)) { throw new FolderRefusedError(CODE_FOLDER_INVALID); }
    text += 'grant ' + state.current.grantId + '\nuri ' + state.current.uri + '\n';
  }
  if (state.known.length > KNOWN_MAX) { throw new FolderRefusedError(CODE_GRANT_HISTORY_FULL); }
  for (const k of state.known) {
    if (!isFolderUri(k)) { throw new FolderRefusedError(CODE_FOLDER_INVALID); }
    text += 'known ' + k + '\n';
  }
  // P51-M01: never a record the reader (BackupRecordFile.read, parseFolderGrant) would refuse
  const size: number = utf8Length(text);
  if (size < 0) { throw new FolderRefusedError(CODE_FOLDER_INVALID); }
  if (size > BACKUP_RECORD_MAX_BYTES) { throw new FolderRefusedError(CODE_GRANT_RECORD_TOO_LARGE); }
  return text;
}

/** Strict: exactly what encodeFolderGrant writes (unique known URIs, none equal to the current one). Anything else is null. */
export function parseFolderGrant(text: string): FolderGrantState | null {
  if (typeof text !== 'string' || text.length === 0) { return null; }
  const size: number = utf8Length(text);
  if (size <= 0 || size > BACKUP_RECORD_MAX_BYTES) { return null; }
  const lines: string[] = text.split('\n');
  if (lines.length < 2 || lines[0] !== MAGIC || lines[lines.length - 1] !== '') { return null; }
  let i: number = 1;
  let current: VerifiedFolder | null = null;
  if (lines[i].startsWith('grant ')) {
    if (i + 1 >= lines.length - 1 || !lines[i + 1].startsWith('uri ')) { return null; }
    const grantId: string = lines[i].substring(6);
    const uri: string = lines[i + 1].substring(4);
    if (!isGrantId(grantId) || !isFolderUri(uri)) { return null; }
    current = new VerifiedFolder(uri, grantId);
    i += 2;
  }
  const known: string[] = [];
  for (; i < lines.length - 1; i++) {
    if (!lines[i].startsWith('known ')) { return null; }
    const k: string = lines[i].substring(6);
    if (!isFolderUri(k) || known.indexOf(k) >= 0 || (current !== null && k === current.uri)) { return null; }
    known.push(k);
  }
  if (known.length > KNOWN_MAX) { return null; }
  return new FolderGrantState(current, known);
}

/** Exactly one entry and it is true: any other answer is not a grant. */
function heldExactly(answer: boolean[]): boolean {
  return Array.isArray(answer) && answer.length === 1 && answer[0] === true;
}

/**
 * P5.1-M02: the entries directly inside path, through FsBoundary (each native call has its D9a budget). The native listing itself is
 * bounded by listNum = limit + 1: a folder over the limit is LIMIT_FILES without a single lstat. The walk stops at the first entry that
 * is not a regular file (the whole folder is refused by the caller), so no more native calls are made than the decision needs.
 * A symbolic link is never followed (lstat). An expired budget is uncertain.
 */
export async function listFolderEntries(io: FsBoundary, path: string, limit: number): Promise<FolderEntry[]> {
  // P51-M03: the selected folder itself must be a real directory, never a symbolic link to one
  const self: fileIo.Stat = await io.lstat(path);
  if (self.isSymbolicLink()) { throw new FolderRefusedError(CODE_FOLDER_IS_LINK); }
  if (!self.isDirectory()) { throw new FolderRefusedError(CODE_FOLDER_UNREADABLE); }
  const names: string[] = await io.list(path, limit + 1);
  if (!Array.isArray(names)) { throw new FolderRefusedError(CODE_FOLDER_UNREADABLE); }
  if (names.length > limit) { throw new FolderRefusedError(CODE_LIMIT_FILES); }
  const out: FolderEntry[] = [];
  for (const name of names) {
    // P51-M02: a name is validated before it becomes part of a path or reaches lstat
    if (!plainName(name)) { throw new FolderRefusedError(CODE_FOLDER_UNSUPPORTED_ENTRY); }
    const st: fileIo.Stat = await io.lstat(path + '/' + name);
    const kind: string = st.isSymbolicLink() ? 'other' : (st.isDirectory() ? 'directory' : (st.isFile() ? 'file' : 'other'));
    const e: FolderEntry = { name: name, kind: kind };
    out.push(e);
    if (kind !== 'file') { break; }
  }
  return out;
}

export interface ChoiceConfirmation { readonly choiceConfirmation: string; }
class ChoiceHandle implements ChoiceConfirmation { readonly choiceConfirmation: string = 'choice'; }
export class FolderGrantKeeper {
  private platform: FolderGrantPlatform;
  private store: BackupRecordStore;
  private newGrantId: () => Promise<string>;
  private ownership: () => Promise<LifecycleLease>;
  private busy: boolean = false;
  private envelope: OperationEnvelope | undefined;
  private leaseRoot: string | undefined;
  private ticket: EnvelopeTicket | undefined;
  private explicitChoice: boolean = false;
  private choiceCancelled: boolean = false;
  private choice: ChoiceConfirmation | undefined;
  private choiceResolve: ((accepted: boolean) => void) | undefined;

  pendingChoice(): ChoiceConfirmation | undefined {
    return this.ticket !== undefined && this.envelope !== undefined && this.envelope.pickerForeground(this.ticket) ? this.choice : undefined;
  }
  confirmChoice(choice: ChoiceConfirmation, accepted: boolean): boolean {
    if (choice === undefined || choice !== this.choice || this.ticket === undefined || this.envelope === undefined || !this.envelope.pickerPending(this.ticket)) { return false; }
    if (accepted && !this.envelope.confirmExplicitPicker(this.ticket)) { return false; }
    this.resolveChoice(accepted);
    return true;
  }
  private resolveChoice(accepted: boolean): void {
    const resolve = this.choiceResolve; this.choiceResolve = undefined; this.choice = undefined;
    if (resolve !== undefined) { resolve(accepted); }
  }
  cancelChoice(): boolean {
    if (!this.explicitChoice || this.ticket === undefined) { return false; }
    this.choiceCancelled = true;
    this.resolveChoice(false);
    return true;
  }
  async chooseConfirmed(): Promise<FolderChoice> {
    if (this.envelope === undefined || this.ticket !== undefined || this.explicitChoice) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
    this.explicitChoice = true; this.choiceCancelled = false;
    try { return await this.choose(); } finally { this.explicitChoice = false; this.choiceCancelled = false; this.resolveChoice(false); }
  }

  /** ownership: the lease a backup session also takes (LifecycleLease.acquire(filesDir) in production). */
  constructor(platform: FolderGrantPlatform, store: BackupRecordStore, newGrantId: () => Promise<string>,
    ownership: () => Promise<LifecycleLease>, envelope?: OperationEnvelope, leaseRoot?: string) {
    this.platform = platform;
    this.store = store;
    this.newGrantId = newGrantId;
    this.ownership = ownership;
    this.envelope = envelope;
    this.leaseRoot = leaseRoot;
  }

  /**
   * The user's choice, under the session lease (P5.1-M03): never while a backup runs, and no backup while it runs. Throws
   * FolderRefusedError; returns FOLDER_SELECTED only when the grant confirmed AND the record is durable.
   */
  async choose(): Promise<FolderChoice> {
    if (this.envelope !== undefined && !this.explicitChoice) { return await this.chooseConfirmed(); }
    return await this.guarded<FolderChoice>('CHOOSE', (): Promise<FolderChoice> => this.owned<FolderChoice>((): Promise<FolderChoice> => this.chooseOnce()));
  }

  /** G1: revokes the grants of every earlier folder. Only on an explicit request the user confirmed; never automatic. */
  async forgetKnown(confirmedByUser: boolean): Promise<ForgetResult> {
    if (confirmedByUser !== true) { throw new FolderRefusedError(CODE_USER_CONFIRMATION_REQUIRED); }
    return await this.guarded<ForgetResult>('FORGET_KNOWN', (): Promise<ForgetResult> => this.owned<ForgetResult>((): Promise<ForgetResult> => this.forgetKnownOnce()));
  }

  /** G3: revokes the grant of the current folder and stops backing it up. Only on an explicit request the user confirmed. */
  async forgetCurrent(confirmedByUser: boolean): Promise<ForgetResult> {
    if (confirmedByUser !== true) { throw new FolderRefusedError(CODE_USER_CONFIRMATION_REQUIRED); }
    return await this.guarded<ForgetResult>('FORGET_CURRENT', (): Promise<ForgetResult> => this.owned<ForgetResult>((): Promise<ForgetResult> => this.forgetCurrentOnce()));
  }

  private checkpoint(kind: EffectKind): void {
    if (this.envelope !== undefined && (this.ticket === undefined || !this.envelope.authorized(this.ticket, kind))) {
      throw new FolderRefusedError(CODE_GRANT_BUSY);
    }
  }
  private async effect<T>(kind: EffectKind, work: () => Promise<T>, picker: boolean = false): Promise<T> {
    if (this.envelope === undefined) { return await work(); }
    const env: OperationEnvelope = this.envelope;
    const ticket: EnvelopeTicket | undefined = this.ticket;
    if (ticket === undefined) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
    const call: NativeTicket | undefined = env.beginNative(ticket, kind);
    if (call === undefined) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
    let value: T;
    try { value = await work(); }
    catch (e) {
      // These record errors explicitly prove no live native work and no uncertain record replacement.
      const certain: boolean = !FsBoundary.hasUncertain() && ((kind === 'READ_STATUS' && e instanceof BackupRecordCorruptError) ||
        (kind === 'WRITE_TRACKED' && e instanceof BackupRecordWriteError));
      if (!env.nativeFinished(ticket, call, certain ? 'CERTAIN' : 'UNCERTAIN') || !certain) {
        env.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true);
      }
      this.checkpoint(kind);
      throw e as Error;
    }
    if (!env.nativeFinished(ticket, call, 'CERTAIN')) { env.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
    if (FsBoundary.hasUncertain() || LifecycleLease.hasRetained()) { env.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
    if (picker && this.explicitChoice) {
      if (this.choiceCancelled) { throw new FolderRefusedError(CODE_PICK_CANCELLED); }
      if (value === null || value === undefined || value === '') { throw new FolderRefusedError(CODE_PICK_CANCELLED); }
      // The selected URI remains in this invocation; the one-shot handle authorizes only this result.
      if (!env.pickerPending(ticket)) { throw new FolderRefusedError(CODE_PICK_CANCELLED); }
      const accepted = await new Promise<boolean>((resolve: (v: boolean) => void): void => {
        this.choice = new ChoiceHandle(); this.choiceResolve = resolve;
      });
      if (!accepted) { throw new FolderRefusedError(CODE_PICK_CANCELLED); }
    } else if (picker && !env.authorized(ticket, kind)) { env.resumePicker(ticket); }
    this.checkpoint(kind);
    return value;
  }
  private async guarded<T>(kind: OwnerOperation, work: () => Promise<T>): Promise<T> {
    if (this.envelope === undefined) { return await work(); }
    const env: OperationEnvelope = this.envelope;
    if (FsBoundary.hasUncertain() || LifecycleLease.hasRetained()) { env.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
    const started = env.begin(kind, (): void => { this.resolveChoice(false); }, [this]);
    if (started.ticket === undefined) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
    const ticket: EnvelopeTicket = started.ticket;
    this.ticket = ticket;
    try {
      const result: T = await work();
      if (FsBoundary.hasUncertain() || LifecycleLease.hasRetained()) { env.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
      const last: EffectKind = kind === 'CHOOSE' ? 'SELECT_FOLDER' : kind === 'FORGET_KNOWN' || kind === 'FORGET_CURRENT' ? 'REVOKE' : kind === 'VERIFY_GRANT' ? 'ACTIVATE' : 'READ_STATUS';
      if (!env.authorized(ticket, last)) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
      return result;
    }
    catch (e) { if (e instanceof FolderRefusedError && (e as FolderRefusedError).uncertain) { env.quarantine(); } throw e as Error; }
    finally {
      this.ticket = undefined;
      if (!env.finish(ticket, 'CERTAIN')) { env.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
    }
  }
  /** Uses the backup's existing ticket; the caller retains ownership. */
  async verifyBorrowed(ticket: EnvelopeTicket, lease: LifecycleLease, leaseRoot: string): Promise<VerifiedFolder> {
    if (!(lease instanceof LifecycleLease) || this.leaseRoot === undefined || leaseRoot !== this.leaseRoot || !lease.validFor(this.leaseRoot) || this.envelope === undefined || !this.envelope.authorized(ticket, 'ACTIVATE') || this.ticket !== undefined) {
      throw new FolderRefusedError(CODE_GRANT_BUSY);
    }
    if (FsBoundary.hasUncertain() || LifecycleLease.hasRetained()) { this.envelope.quarantine(); throw new FolderRefusedError(CODE_GRANT_UNCERTAIN, true); }
    this.ticket = ticket;
    try { const folder: VerifiedFolder = await this.verifyOnce(); this.checkpoint('ACTIVATE'); return folder; } finally { this.ticket = undefined; }
  }

  /** Compatibility for a caller already holding the matching lease; guarded callers must also borrow the owner ticket. */
  async verifyExistingLease(lease: LifecycleLease, root: string): Promise<VerifiedFolder> {
    if (this.envelope !== undefined || !(lease instanceof LifecycleLease) || this.leaseRoot === undefined || root !== this.leaseRoot || !lease.validFor(this.leaseRoot)) {
      throw new FolderRefusedError(CODE_GRANT_BUSY);
    }
    return await this.verifyOnce();
  }

  /** One grant operation under the session lease (P5.1-M03); an uncertain one retains the lease (process quarantine). */
  private async owned<T>(work: () => Promise<T>): Promise<T> {
    if (this.busy) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
    this.busy = true;
    try {
      let lease: LifecycleLease;
      try {
        lease = await this.ownership();
      } catch (e) {
        // a retained lease anywhere in the process is a quarantine, never 'busy'
        if (e instanceof LeaseUncertainError || e instanceof FsTimeoutError || LifecycleLease.hasRetained()) {
          throw new FolderRefusedError(CODE_GRANT_OWNERSHIP_UNCERTAIN, true);
        }
        throw new FolderRefusedError(CODE_GRANT_BUSY);
      }
      if (this.envelope !== undefined && (this.ticket === undefined || !this.envelope.retain(this.ticket, lease))) {
        this.envelope.quarantine();
        try { await lease.finish(true); } catch (_e) { }
        throw new FolderRefusedError(CODE_GRANT_OWNERSHIP_UNCERTAIN, true);
      }
      let result: T | null = null;
      let failure: FolderRefusedError | null = null;
      try {
        result = await work();
      } catch (e) {
        failure = e instanceof FolderRefusedError ? e as FolderRefusedError : new FolderRefusedError(CODE_GRANT_RECORD_UNCERTAIN, true);
      }
      const uncertain: boolean = failure !== null && failure.uncertain;
      const released: boolean = await this.endOwnership(lease, uncertain);
      if (!released && !uncertain) { throw new FolderRefusedError(CODE_GRANT_OWNERSHIP_UNCERTAIN, true); }
      if (failure !== null) { throw failure; }
      return result as T;
    } finally {
      this.busy = false;
    }
  }

  /** Hands the lease back; an uncertain choice retains it (process quarantine). true only when it really closed. */
  private async endOwnership(lease: LifecycleLease, uncertain: boolean): Promise<boolean> {
    if (uncertain) {
      try { await lease.finish(true); } catch (e) { }
      return false;
    }
    const before: number = LifecycleLease.retainedCount();
    try { await lease.finish(false); } catch (e) { return false; }
    return LifecycleLease.retainedCount() === before;
  }

  private async write(state: FolderGrantState): Promise<void> {
    const text: string = encodeFolderGrant(state);
    try {
      await this.effect<void>('WRITE_TRACKED', (): Promise<void> => this.store.write(text));
    } catch (e) {
      if (e instanceof FolderRefusedError) { throw e as FolderRefusedError; }
      // P4-M03 applies: only a failure before the rename leaves the previous record certainly unchanged
      if (e instanceof BackupRecordWriteError) { throw new FolderRefusedError(CODE_GRANT_RECORD_FAILED); }
      throw new FolderRefusedError(CODE_GRANT_RECORD_UNCERTAIN, true);
    }
  }

  private async chooseOnce(): Promise<FolderChoice> {
    const before: FolderGrantState = await this.pruned(await this.stateOnce());
    // a choice that could overflow the known list is refused before any grant can be persisted
    if (before.known.length >= KNOWN_MAX) { throw new FolderRefusedError(CODE_GRANT_HISTORY_FULL); }
    let uri: string | null = null;
    try { uri = await this.effect<string | null>('SELECT_FOLDER', (): Promise<string | null> => this.platform.pickFolder(), true); } catch (e) { if (e instanceof FolderRefusedError) { throw e as FolderRefusedError; } throw new FolderRefusedError(CODE_PICK_CANCELLED); }
    if (uri === null || uri === undefined || uri === '') { throw new FolderRefusedError(CODE_PICK_CANCELLED); }
    if (!isFolderUri(uri)) { throw new FolderRefusedError(CODE_FOLDER_INVALID); }
    const same: boolean = before.current !== null && before.current.uri === uri;
    // P51-M01: both records this choice may write must fit before any grant can be persisted (a placeholder id has the real size)
    const finalKnown: string[] = [];
    for (const k of before.known) { if (k !== uri) { finalKnown.push(k); } }
    if (before.current !== null && !same) { finalKnown.push(before.current.uri); }
    encodeFolderGrant(new FolderGrantState(new VerifiedFolder(uri, '0'.repeat(32)), finalKnown));
    // 1. a new URI is known BEFORE it can hold a persisted grant (a crash after persist never loses track of it)
    let tracked: FolderGrantState = before;
    if (!same && before.known.indexOf(uri) < 0) {
      const known: string[] = before.known.slice();
      known.push(uri);
      tracked = new FolderGrantState(before.current, known);
      await this.write(tracked);
    }
    // 2. persist and confirm; a resolved persistPermission is not a grant (H004.3: without DEC it is a silent no-op)
    try { await this.effect<void>('PERSIST', (): Promise<void> => this.platform.persist(uri as string)); } catch (e) { throw grantFailure(e as Object, CODE_GRANT_NOT_PERSISTED); }
    let answer: boolean[] = [];
    try { answer = await this.effect<boolean[]>('CHECK_GRANT', (): Promise<boolean[]> => this.platform.check(uri as string)); } catch (e) { throw grantFailure(e as Object, CODE_GRANT_NOT_PERSISTED); }
    if (!heldExactly(answer)) { throw new FolderRefusedError(CODE_GRANT_NOT_PERSISTED); }
    // 3. the confirmed folder becomes current; the previous current one stays known (never revoked here)
    let grantId: string = '';
    if (same && before.current !== null) {
      grantId = before.current.grantId;
    } else {
      try { grantId = await this.effect<string>('WRITE_TRACKED', (): Promise<string> => this.newGrantId()); } catch (e) { if (e instanceof FolderRefusedError) { throw e as FolderRefusedError; } throw new FolderRefusedError(CODE_GRANT_RECORD_FAILED); }
    }
    const known: string[] = [];
    for (const k of tracked.known) { if (k !== uri) { known.push(k); } }
    if (before.current !== null && !same) { known.push(before.current.uri); }
    await this.write(new FolderGrantState(new VerifiedFolder(uri, grantId), known));
    const c: FolderChoice = { code: CODE_FOLDER_SELECTED, grantId: grantId };
    return c;
  }

  /**
   * Forgets the known URIs the platform answers exactly [false] for: the application holds no persisted grant there, so nothing is
   * left to clean up. Any other answer (true, malformed, a throw) keeps the URI. Never revokes anything.
   */
  private async pruned(s: FolderGrantState): Promise<FolderGrantState> {
    const keep: string[] = [];
    for (const k of s.known) {
      let answer: boolean[] = [];
      try { answer = await this.effect<boolean[]>('CHECK_GRANT', (): Promise<boolean[]> => this.platform.check(k)); } catch (e) { if (isUncertain(e as Object)) { throw grantFailure(e as Object, ''); } keep.push(k); continue; }
      const gone: boolean = Array.isArray(answer) && answer.length === 1 && answer[0] === false;
      if (!gone) { keep.push(k); }
    }
    if (keep.length === s.known.length) { return s; }
    const next: FolderGrantState = new FolderGrantState(s.current, keep);
    await this.write(next);
    return next;
  }

  /** What the Backup screen shows (no lease, no activation, no write): the record and one check of the current grant. */
  async status(): Promise<FolderStatus> { return await this.guarded<FolderStatus>('STATUS', (): Promise<FolderStatus> => this.statusOnce()); }
  private async statusOnce(): Promise<FolderStatus> {
    if (FsBoundary.hasUncertain() || LifecycleLease.hasRetained()) { return new FolderStatus(CODE_GRANT_UNCERTAIN, 0); }
    let s: FolderGrantState;
    try { s = await this.stateOnce(); } catch (e) {
      return new FolderStatus(e instanceof FolderRefusedError ? (e as FolderRefusedError).code : CODE_GRANT_RECORD_UNREADABLE, 0);
    }
    if (s.current === null) { return new FolderStatus(CODE_FOLDER_NOT_SELECTED, s.known.length); }
    let answer: boolean[] = [];
    try { answer = await this.effect<boolean[]>('CHECK_GRANT', (): Promise<boolean[]> => this.platform.check(s.current!.uri)); } catch (e) {
      return new FolderStatus(isUncertain(e as Object) ? CODE_GRANT_UNCERTAIN : CODE_GRANT_REVOKED, s.known.length);
    }
    return new FolderStatus(heldExactly(answer) ? CODE_FOLDER_SELECTED : CODE_GRANT_REVOKED, s.known.length);
  }

  /** Revokes uri and confirms: true only when the platform then answers exactly [false]. An expired budget throws (uncertain). */
  private async revokeConfirmed(uri: string): Promise<boolean> {
    try { await this.effect<void>('REVOKE', (): Promise<void> => this.platform.revoke(uri)); } catch (e) { if (isUncertain(e as Object)) { throw grantFailure(e as Object, ''); } return false; }
    let answer: boolean[] = [];
    try { answer = await this.effect<boolean[]>('CHECK_GRANT', (): Promise<boolean[]> => this.platform.check(uri as string)); } catch (e) { if (isUncertain(e as Object)) { throw grantFailure(e as Object, ''); } return false; }
    return Array.isArray(answer) && answer.length === 1 && answer[0] === false;
  }

  private async forgetKnownOnce(): Promise<ForgetResult> {
    const s: FolderGrantState = await this.stateOnce();
    const keep: string[] = [];
    for (const k of s.known) {
      if (!(await this.revokeConfirmed(k))) { keep.push(k); }
    }
    if (keep.length !== s.known.length) { await this.write(new FolderGrantState(s.current, keep)); }
    const r: ForgetResult = { code: keep.length === 0 ? CODE_GRANTS_FORGOTTEN : CODE_GRANT_FORGET_INCOMPLETE, remaining: keep.length };
    return r;
  }

  private async forgetCurrentOnce(): Promise<ForgetResult> {
    const s: FolderGrantState = await this.stateOnce();
    if (s.current === null) { throw new FolderRefusedError(CODE_FOLDER_NOT_SELECTED); }
    if (!(await this.revokeConfirmed(s.current.uri))) {
      const kept: ForgetResult = { code: CODE_GRANT_FORGET_INCOMPLETE, remaining: s.known.length };
      return kept;
    }
    await this.write(new FolderGrantState(null, s.known));
    const r: ForgetResult = { code: CODE_FOLDER_FORGOTTEN, remaining: s.known.length };
    return r;
  }

  /** The record without touching the platform (for display: codes and counts only, never a URI). */
  async state(): Promise<FolderGrantState> { return await this.guarded<FolderGrantState>('STATUS', (): Promise<FolderGrantState> => this.stateOnce()); }
  async stateBorrowed(ticket: EnvelopeTicket): Promise<FolderGrantState> {
    if (this.envelope === undefined || !this.envelope.authorized(ticket, 'READ_STATUS') || this.ticket !== undefined) { throw new FolderRefusedError(CODE_GRANT_BUSY); }
    this.ticket = ticket;
    try { return await this.stateOnce(); } finally { this.ticket = undefined; }
  }
  private async stateOnce(): Promise<FolderGrantState> {
    let text: string | null = null;
    try {
      text = await this.effect<string | null>('READ_STATUS', (): Promise<string | null> => this.store.read());
    } catch (e) {
      if (e instanceof FolderRefusedError) { throw e as FolderRefusedError; }
      if (e instanceof BackupRecordCorruptError) { throw new FolderRefusedError(CODE_GRANT_RECORD_CORRUPT); }
      if (e instanceof FsTimeoutError || FsBoundary.hasUncertain()) { throw new FolderRefusedError(CODE_GRANT_RECORD_UNCERTAIN, true); }
      throw new FolderRefusedError(CODE_GRANT_RECORD_UNREADABLE);
    }
    if (text === null) { return new FolderGrantState(null, []); }
    const s: FolderGrantState | null = parseFolderGrant(text);
    if (s === null) { throw new FolderRefusedError(CODE_GRANT_RECORD_CORRUPT); }
    return s;
  }

  /** The current folder as recorded (no platform call). */
  async recorded(): Promise<VerifiedFolder | null> {
    return await this.guarded<VerifiedFolder | null>('STATUS', async (): Promise<VerifiedFolder | null> => (await this.stateOnce()).current);
  }

  /**
   * At every new start (design §4 point 3): the recorded grant must be held, activated, and held again. Anything else refuses
   * the start with a stable code before any generation work.
   */
  async verify(): Promise<VerifiedFolder> { return await this.guarded<VerifiedFolder>('VERIFY_GRANT', (): Promise<VerifiedFolder> => this.owned<VerifiedFolder>((): Promise<VerifiedFolder> => this.verifyOnce())); }
  private async verifyOnce(): Promise<VerifiedFolder> {
    const f: VerifiedFolder | null = (await this.stateOnce()).current;
    if (f === null) { throw new FolderRefusedError(CODE_FOLDER_NOT_SELECTED); }
    let answer: boolean[] = [];
    try { answer = await this.effect<boolean[]>('CHECK_GRANT', (): Promise<boolean[]> => this.platform.check(f.uri)); } catch (e) { throw grantFailure(e as Object, CODE_GRANT_REVOKED); }
    if (!heldExactly(answer)) { throw new FolderRefusedError(CODE_GRANT_REVOKED); }
    try { await this.effect<void>('ACTIVATE', (): Promise<void> => this.platform.activate(f.uri)); } catch (e) { throw grantFailure(e as Object, CODE_GRANT_REVOKED); }
    let again: boolean[] = [];
    try { again = await this.effect<boolean[]>('CHECK_GRANT', (): Promise<boolean[]> => this.platform.check(f.uri)); } catch (e) { throw grantFailure(e as Object, CODE_GRANT_REVOKED); }
    if (!heldExactly(again)) { throw new FolderRefusedError(CODE_GRANT_REVOKED); }
    return f;
  }
}
