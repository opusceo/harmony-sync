/**
 * P6.1-A: pure process-local admission state. This module does not perform I/O or release a LifecycleLease. Callers must
 * retain the operation until native work and its teardown have actually reached a certain end. Integration is a later stage.
 * Object identity, not a caller-supplied number, authenticates every token.
 */
export type OwnerState = 'CHECKING' | 'READY' | 'BUSY' | 'CLOSING' | 'QUARANTINED';
export type OwnerOperation = 'INITIALIZE' | 'IDENTITY_READ' | 'IDENTITY_WRITE' | 'PEER_READ' | 'PAIR' | 'ENROLL' | 'REMOVE_PEER' | 'SCAN' | 'BACKUP' | 'CHOOSE' | 'FORGET_KNOWN' | 'FORGET_CURRENT' | 'STATUS' | 'VERIFY_GRANT';
export type EffectKind = 'READ_STATUS' | 'OPEN_CATALOG' | 'READ_HISTORY' | 'READ_CONFIG' | 'READ_IDENTITY' | 'VERIFY_IDENTITY' | 'DIGEST_IDENTITY' | 'GENERATE_IDENTITY' | 'DELETE_IDENTITY' | 'CHECK_GRANT' | 'SELECT_FOLDER' | 'WRITE_TRACKED' | 'PERSIST' | 'ACTIVATE' | 'REVOKE' | 'WRITE_IDENTITY' | 'WRITE_PEER' | 'DELETE_PEER' | 'CONNECT' | 'PUBLISH';
export type OwnerEnd = 'CERTAIN' | 'UNCERTAIN';
export type OwnerBackground = 'PICKER' | 'LEFT' | 'UNKNOWN';
export interface AbilityToken { readonly abilityToken: string; }
export interface OperationToken { readonly operationToken: string; }
export interface VerificationToken { readonly verificationToken: string; }
export interface ClosingToken { readonly closingToken: string; }
export interface OwnerSnapshot { state: OwnerState; operationActive: boolean; cancellationRequested: boolean; }
export interface OwnerAdmission { token: OperationToken | undefined; code: string; }

class AbilityHandle implements AbilityToken { readonly abilityToken: string = 'ability'; }
class VerificationHandle implements VerificationToken { readonly verificationToken: string = 'verification'; }
class ClosingHandle implements ClosingToken { readonly closingToken: string = 'closing'; }
class OperationHandle implements OperationToken { readonly operationToken: string = 'operation'; }

/** Explicit deny-by-default effect matrix. Teardown is not an effect authorized by this matrix. */
function effectAllowed(kind: OwnerOperation, effect: EffectKind): boolean {
  switch (kind) {
    case 'INITIALIZE': return effect === 'READ_HISTORY' || effect === 'OPEN_CATALOG' || effect === 'READ_STATUS' || effect === 'READ_IDENTITY' ||
      effect === 'VERIFY_IDENTITY' || effect === 'DIGEST_IDENTITY' || effect === 'READ_CONFIG';
    case 'PEER_READ': return effect === 'READ_CONFIG' || effect === 'DIGEST_IDENTITY';
    case 'VERIFY_GRANT': return effect === 'READ_STATUS' || effect === 'CHECK_GRANT' || effect === 'ACTIVATE';
    case 'STATUS': return effect === 'READ_STATUS' || effect === 'CHECK_GRANT';
    case 'IDENTITY_READ': return effect === 'READ_IDENTITY' || effect === 'VERIFY_IDENTITY' || effect === 'DIGEST_IDENTITY';
    case 'IDENTITY_WRITE': return effect === 'READ_CONFIG' || effect === 'READ_IDENTITY' || effect === 'VERIFY_IDENTITY' ||
      effect === 'DIGEST_IDENTITY' || effect === 'GENERATE_IDENTITY' || effect === 'WRITE_IDENTITY' || effect === 'DELETE_IDENTITY';
    case 'PAIR': case 'ENROLL': return effect === 'READ_CONFIG' || effect === 'READ_IDENTITY' || effect === 'VERIFY_IDENTITY' ||
      effect === 'DIGEST_IDENTITY' || effect === 'CONNECT' || effect === 'WRITE_PEER';
    case 'REMOVE_PEER': return effect === 'DELETE_PEER';
    case 'SCAN': return effect === 'READ_CONFIG' || effect === 'READ_IDENTITY' || effect === 'VERIFY_IDENTITY' ||
      effect === 'DIGEST_IDENTITY' || effect === 'CONNECT';
    case 'BACKUP': return effect === 'READ_CONFIG' || effect === 'READ_IDENTITY' || effect === 'VERIFY_IDENTITY' ||
      effect === 'DIGEST_IDENTITY' || effect === 'READ_STATUS' || effect === 'CHECK_GRANT' ||
      effect === 'ACTIVATE' || effect === 'CONNECT' || effect === 'PUBLISH';
    case 'CHOOSE': return effect === 'READ_STATUS' || effect === 'CHECK_GRANT' || effect === 'SELECT_FOLDER' ||
      effect === 'WRITE_TRACKED' || effect === 'PERSIST';
    case 'FORGET_KNOWN': case 'FORGET_CURRENT': return effect === 'READ_STATUS' || effect === 'CHECK_GRANT' ||
      effect === 'REVOKE' || effect === 'WRITE_TRACKED';
    default: return false;
  }
}
function knownOperation(kind: OwnerOperation): boolean {
  switch (kind) {
    case 'INITIALIZE': case 'IDENTITY_READ': case 'IDENTITY_WRITE': case 'PEER_READ': case 'PAIR': case 'ENROLL': case 'REMOVE_PEER': case 'SCAN':
    case 'BACKUP': case 'CHOOSE': case 'FORGET_KNOWN': case 'FORGET_CURRENT': case 'STATUS': case 'VERIFY_GRANT': return true;
    default: return false;
  }
}
function mutatesState(kind: OwnerOperation): boolean {
  return kind === 'IDENTITY_WRITE' || kind === 'PAIR' || kind === 'ENROLL' || kind === 'REMOVE_PEER' ||
    kind === 'CHOOSE' || kind === 'FORGET_KNOWN' || kind === 'FORGET_CURRENT';
}

export class ProcessOwner {
  private static readonly instance: ProcessOwner = new ProcessOwner();
  static getInstance(): ProcessOwner { return ProcessOwner.instance; }
  private constructor() {}
  private closeComplete: boolean = true;
  private closing: ClosingToken | undefined = undefined;
  private verification: VerificationToken | undefined = undefined;
  private state: OwnerState = 'CLOSING';
  private activeAbility: AbilityToken | undefined = undefined;
  private closingAbility: AbilityToken | undefined = undefined;
  private waiting: AbilityToken[] = [];
  private operation: OperationToken | undefined = undefined;
  private operationKind: OwnerOperation | undefined = undefined;
  private cancelled: boolean = false;
  private cancelHook: (() => void) | undefined = undefined;
  private foreground: boolean = true;
  private pickerConfirmation: boolean = false;
  private pickerAmbiguous: boolean = false;
  private needsChecking: boolean = false;
  private quarantined: boolean = false;

  /** A waiting Ability has no admission until the preceding generation has completed teardown. */
  attachAbility(): AbilityToken {
    const token: AbilityToken = new AbilityHandle();
    if (this.closeComplete && this.activeAbility === undefined && this.state === 'CLOSING' && !this.quarantined) {
      this.closeComplete = false;
      this.activeAbility = token;
      this.foreground = true;
      this.state = 'CHECKING';
    } else {
      this.waiting.push(token);
    }
    return token;
  }

  detachAbility(token: AbilityToken): ClosingToken | undefined {
    if (token !== undefined && token === this.activeAbility) {
      this.activeAbility = undefined;
      this.closingAbility = token;
      this.verification = undefined;
      this.foreground = false;
      this.pickerConfirmation = false;
      this.pickerAmbiguous = false;
      if (this.operation !== undefined) { this.cancelled = true; this.signalCancellation(); }
      if (!this.quarantined) {
        this.state = 'CLOSING';
        this.closing = new ClosingHandle();
        return this.closing;
      }
      return undefined;
    }
    const i: number = this.waiting.indexOf(token);
    if (i >= 0) { this.waiting.splice(i, 1); }
    return undefined;
  }

  /** Only the matching teardown generation can confirm closure; native teardown itself is the caller's responsibility. */
  finishClosing(token: ClosingToken): boolean {
    if (token === undefined || token !== this.closing || this.quarantined || this.state !== 'CLOSING' || this.operation !== undefined) { return false; }
    this.closing = undefined;
    this.closingAbility = undefined;
    this.closeComplete = true;
    if (this.waiting.length > 0) {
      this.activeAbility = this.waiting.shift();
      this.closeComplete = false;
      this.foreground = true;
      this.state = 'CHECKING';
    }
    return true;
  }

  ownsAbility(token: AbilityToken): boolean { return token !== undefined && (token === this.activeAbility || token === this.closingAbility); }

  snapshot(): OwnerSnapshot {
    return { state: this.state, operationActive: this.operation !== undefined, cancellationRequested: this.cancelled };
  }

  /** A verification is tied to one Ability and one uninterrupted checking epoch. */
  beginVerification(token: AbilityToken): VerificationToken | undefined {
    if (this.quarantined || token === undefined || token !== this.activeAbility || !this.foreground ||
      this.state !== 'CHECKING' || this.operation !== undefined) { return undefined; }
    this.verification = new VerificationHandle();
    return this.verification;
  }

  checked(token: VerificationToken): boolean {
    if (token === undefined || token !== this.verification || this.quarantined || this.activeAbility === undefined ||
      !this.foreground || this.state !== 'CHECKING' || this.operation !== undefined) { return false; }
    this.verification = undefined;
    this.state = 'READY';
    this.needsChecking = false;
    return true;
  }

  tryBegin(ability: AbilityToken, kind: OwnerOperation, cancelHook?: () => void): OwnerAdmission {
    if (this.quarantined) { return { token: undefined, code: 'QUARANTINED' }; }
    if (ability !== this.activeAbility || ability === undefined) { return { token: undefined, code: 'ABILITY_INACTIVE' }; }
    const checkingWork: boolean = this.state === 'CHECKING' && (kind === 'INITIALIZE' || kind === 'STATUS' || kind === 'IDENTITY_READ');
    if (this.state !== 'READY' && !checkingWork) { return { token: undefined, code: this.state }; }
    if (!this.foreground) { return { token: undefined, code: 'BACKGROUND' }; }
    if (!knownOperation(kind)) { return { token: undefined, code: 'INVALID_OPERATION' }; }
    const token: OperationToken = new OperationHandle();
    this.operation = token;
    this.operationKind = kind;
    this.cancelHook = cancelHook;
    this.cancelled = false;
    this.pickerConfirmation = false;
    this.pickerAmbiguous = false;
    this.verification = undefined;
    this.needsChecking = checkingWork || mutatesState(kind);
    this.state = 'BUSY';
    return { token: token, code: '' };
  }

  operationIs(token: OperationToken, kind: OwnerOperation): boolean { return token !== undefined && token === this.operation && this.operationKind === kind; }

  /** Permission for a new effect; never use this to prevent the owner's necessary teardown. */
  check(token: OperationToken, effect: EffectKind): boolean {
    return token !== undefined && token === this.operation && !this.quarantined && this.state === 'BUSY' &&
      this.activeAbility !== undefined && this.foreground && !this.cancelled && !this.pickerConfirmation && !this.pickerAmbiguous && this.operationKind !== undefined && effectAllowed(this.operationKind, effect);
  }

  requestCancel(token: OperationToken): boolean {
    if (token === undefined || token !== this.operation || this.cancelled) { return false; }
    this.cancelled = true;
    this.signalCancellation();
    return true;
  }

  private signalCancellation(): void {
    try { if (this.cancelHook !== undefined) { this.cancelHook(); } } catch (_e) { this.quarantine(); }
  }

  /** Invalidating admission does not invalidate this one completion of the already-owned operation. */
  end(token: OperationToken, result: OwnerEnd): boolean {
    if (token === undefined || token !== this.operation || (result !== 'CERTAIN' && result !== 'UNCERTAIN')) { return false; }
    if (result === 'UNCERTAIN') { this.quarantined = true; }
    this.operation = undefined;
    this.operationKind = undefined;
    this.cancelHook = undefined;
    this.cancelled = false;
    this.pickerConfirmation = false;
    this.pickerAmbiguous = false;
    if (this.quarantined) { this.state = 'QUARANTINED'; }
    else if (this.activeAbility === undefined || this.state === 'CLOSING') { this.state = 'CLOSING'; }
    else { this.state = this.needsChecking ? 'CHECKING' : 'READY'; }
    return true;
  }

  quarantine(): boolean {
    if (this.quarantined) { return false; }
    this.quarantined = true;
    this.verification = undefined;
    this.state = 'QUARANTINED';
    if (this.operation !== undefined) { this.cancelled = true; this.signalCancellation(); }
    return true;
  }

  onBackground(token: AbilityToken, reason: OwnerBackground): boolean {
    if (token === undefined || token !== this.activeAbility || this.quarantined) { return false; }
    this.foreground = false;
    this.verification = undefined;
    this.needsChecking = true;
    if (this.operation !== undefined) {
      if (reason === 'PICKER' && this.operationKind === 'CHOOSE') { this.pickerConfirmation = true; }
      else if (reason === 'UNKNOWN' && this.operationKind === 'CHOOSE') { this.pickerAmbiguous = true; }
      else { this.cancelled = true; this.signalCancellation(); }
    } else { this.state = 'CHECKING'; }
    return true;
  }

  onForeground(token: AbilityToken): boolean {
    if (token === undefined || token !== this.activeAbility || this.quarantined) { return false; }
    this.foreground = true;
    this.verification = undefined;
    this.needsChecking = true;
    if (this.operation === undefined) { this.state = 'CHECKING'; }
    return true;
  }

  /** Only a trusted lifecycle adapter may call this after the user confirmed the pending picker in the foreground. */
  pickerForeground(token: OperationToken): boolean {
    return this.pickerPending(token) && this.foreground;
  }
  pickerPending(token: OperationToken): boolean {
    return token !== undefined && token === this.operation && this.operationKind === 'CHOOSE' && this.activeAbility !== undefined &&
      !this.cancelled && !this.quarantined && this.state === 'BUSY';
  }
  confirmExplicitPicker(token: OperationToken): boolean {
    if (!this.pickerForeground(token)) { return false; }
    this.pickerAmbiguous = false; this.pickerConfirmation = false;
    return true;
  }
  confirmPicker(token: OperationToken): boolean {
    if (token === undefined || token !== this.operation || this.operationKind !== 'CHOOSE' || !this.pickerConfirmation ||
      !this.foreground || this.cancelled || this.pickerAmbiguous || this.quarantined || this.state !== 'BUSY') { return false; }
    this.pickerConfirmation = false;
    return true;
  }
}

export function getOrCreateProcessOwner(): ProcessOwner { return ProcessOwner.getInstance(); }
