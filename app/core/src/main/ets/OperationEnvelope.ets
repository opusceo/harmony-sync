import { AbilityToken, EffectKind, OperationToken, OwnerOperation, ProcessOwner } from './ProcessOwner';

/** B0 bookkeeping over ProcessOwner, not a second admission authority. No promise is evidence of native completion. */
export interface EnvelopeTicket { readonly envelopeTicket: string; }
export interface NativeTicket { readonly nativeTicket: string; }
export interface EnvelopeStart { ticket: EnvelopeTicket | undefined; code: string; }
export type CompletionEvidence = 'CERTAIN' | 'UNCERTAIN';
class EntryToken implements EnvelopeTicket { readonly envelopeTicket: string = 'entry'; }
class CallToken implements NativeTicket { readonly nativeTicket: string = 'native'; }

export class OperationEnvelope {
  private owner: ProcessOwner;
  private ability: AbilityToken;
  private token: OperationToken | undefined = undefined;
  private ticket: EnvelopeTicket | undefined = undefined;
  private calls: NativeTicket[] = [];
  private cancel: (() => void) | undefined = undefined;
  private references: Object[] = [];
  private uncertain: boolean = false;
  private draining: boolean = false;
  private waiter: ((certain: boolean) => void) | undefined = undefined;
  private notify: () => void;

  constructor(owner: ProcessOwner, ability: AbilityToken, notify: () => void) {
    this.owner = owner; this.ability = ability; this.notify = notify;
  }
  /** Synchronous reservation precedes every effect. References remain strongly held during uncertainty. */
  begin(kind: OwnerOperation, cancel: () => void, references: Object[]): EnvelopeStart {
    if (this.draining) { return { ticket: undefined, code: 'CLOSING' }; }
    let cancelSent: boolean = false;
    const signal: () => void = (): void => { if (!cancelSent) { cancelSent = true; cancel(); } };
    const r = this.owner.tryBegin(this.ability, kind, signal);
    if (r.token === undefined) { return { ticket: undefined, code: r.code }; }
    this.token = r.token;
    this.ticket = new EntryToken();
    this.cancel = signal;
    this.references = references.slice();
    return { ticket: this.ticket, code: '' };
  }
  /** Recheck after await and before any further effect; never grants teardown authority. */
  authorized(ticket: EnvelopeTicket, effect: EffectKind): boolean {
    return ticket !== undefined && ticket === this.ticket && this.token !== undefined && !this.draining && !this.uncertain &&
      this.owner.check(this.token, effect);
  }
  authorizedFor(ticket: EnvelopeTicket, kind: OwnerOperation, effect: EffectKind): boolean {
    return this.token !== undefined && this.owner.operationIs(this.token, kind) && this.authorized(ticket, effect);
  }
  /** Request cancellation without releasing the owned operation. */
  requestCancel(ticket: EnvelopeTicket): boolean {
    return ticket !== undefined && ticket === this.ticket && this.token !== undefined && this.owner.requestCancel(this.token);
  }
  /** Only a lifecycle-classified picker return in the actual foreground can clear picker suspension. */
  resumePicker(ticket: EnvelopeTicket): boolean {
    return ticket !== undefined && ticket === this.ticket && this.token !== undefined && !this.draining && !this.uncertain &&
      this.owner.confirmPicker(this.token);
  }
  pickerForeground(ticket: EnvelopeTicket): boolean {
    return ticket === this.ticket && this.token !== undefined && !this.draining && !this.uncertain && this.owner.pickerForeground(this.token);
  }
  pickerPending(ticket: EnvelopeTicket): boolean {
    return ticket === this.ticket && this.token !== undefined && !this.draining && !this.uncertain && this.owner.pickerPending(this.token);
  }
  confirmExplicitPicker(ticket: EnvelopeTicket): boolean {
    return ticket === this.ticket && this.token !== undefined && !this.draining && !this.uncertain && this.owner.confirmExplicitPicker(this.token);
  }
  /** Retain native resources until certain completion or process restart. */
  retain(ticket: EnvelopeTicket, reference: Object): boolean {
    if (ticket === undefined || ticket !== this.ticket || this.token === undefined) { return false; }
    this.references.push(reference); return true;
  }
  /** Call before the actual effect; callers cannot start an untracked native operation through this interface. */
  beginNative(ticket: EnvelopeTicket, effect: EffectKind): NativeTicket | undefined {
    if (ticket === undefined || ticket !== this.ticket || this.token === undefined || this.draining || this.uncertain ||
      !this.owner.check(this.token, effect)) { return undefined; }
    const call: NativeTicket = new CallToken();
    this.calls.push(call);
    return call;
  }
  /** Only a real native completion or documented certain no-start may supply CERTAIN; a JS timeout never may. */
  nativeFinished(ticket: EnvelopeTicket, call: NativeTicket, evidence: CompletionEvidence): boolean {
    if (ticket === undefined || ticket !== this.ticket || call === undefined ||
      (evidence !== 'CERTAIN' && evidence !== 'UNCERTAIN')) { return false; }
    const i: number = this.calls.indexOf(call);
    if (i < 0) { return false; }
    if (evidence === 'UNCERTAIN') { this.markUncertain(); return true; }
    this.calls.splice(i, 1);
    return true;
  }
  /** Called by the owner after actual teardown, never by Promise.finally alone. */
  finish(ticket: EnvelopeTicket, evidence: CompletionEvidence): boolean {
    if (ticket === undefined || ticket !== this.ticket || this.token === undefined ||
      (evidence !== 'CERTAIN' && evidence !== 'UNCERTAIN')) { return false; }
    if (evidence === 'UNCERTAIN') { this.markUncertain(); return true; }
    if (this.owner.snapshot().state === 'QUARANTINED') { this.markUncertain(); return false; }
    if (this.uncertain || this.calls.length > 0) { return false; }
    const ended: boolean = this.owner.end(this.token, 'CERTAIN');
    if (!ended) { this.markUncertain(); return false; }
    this.token = undefined; this.ticket = undefined; this.cancel = undefined; this.references = [];
    const w: ((certain: boolean) => void) | undefined = this.waiter;
    this.waiter = undefined;
    try { this.notify(); } catch (_e) { this.markUncertain(); }
    if (w !== undefined) { w(!this.uncertain); }
    return !this.uncertain;
  }
  /** Called after AbilityLifecycle has invalidated the generation; this object never detaches an Ability. */
  drain(): Promise<boolean> {
    if (this.draining) { return Promise.resolve(false); }
    const state: string = this.owner.snapshot().state;
    if (state !== 'CLOSING' && state !== 'QUARANTINED') { return Promise.resolve(false); }
    this.draining = true;
    if (this.uncertain || state === 'QUARANTINED') { return Promise.resolve(false); }
    if (this.ticket === undefined) { return Promise.resolve(true); }
    const waiting: Promise<boolean> = new Promise<boolean>((resolve: (v: boolean) => void): void => { this.waiter = resolve; });
    try { if (this.cancel !== undefined) { this.cancel(); } } catch (_e) { this.markUncertain(); }
    return waiting;
  }
  /** Fail closed when a caller cannot confirm a required completion. */
  quarantine(): void {
    if (this.ticket === undefined && this.calls.length === 0 && !this.owner.ownsAbility(this.ability)) { return; }
    this.markUncertain();
  }
  pendingNative(): number { return this.calls.length; }
  retainedCount(): number { return this.references.length; }
  private markUncertain(): void {
    this.uncertain = true;
    this.owner.quarantine();
    if (this.waiter !== undefined) { const w = this.waiter; this.waiter = undefined; w(false); }
  }
}

/** Adapter snapshot calls its global quarantine checks; Promise<void> completion alone is never sufficient. */
export interface ShutdownCatalogSnapshot { uncertain: boolean; retainedLeases: number; fsOverdue: boolean; }
export interface ShutdownSnapshot { state: string; restartRequired: boolean; busy: boolean; catalog: ShutdownCatalogSnapshot; }
export interface ShutdownAdapter { shutdown(): Promise<void>; snapshot(): ShutdownSnapshot; }
export async function shutdownAdapterCertain(adapter: ShutdownAdapter): Promise<boolean> {
  try {
    await adapter.shutdown();
    const s: ShutdownSnapshot = adapter.snapshot();
    return s.state === 'CLOSED' && s.restartRequired === false && s.busy === false && s.catalog.uncertain === false &&
      s.catalog.fsOverdue === false && s.catalog.retainedLeases === 0;
  } catch (_e) { return false; }
}
