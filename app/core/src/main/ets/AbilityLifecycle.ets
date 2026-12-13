import { AbilityToken, ClosingToken, ProcessOwner, getOrCreateProcessOwner } from './ProcessOwner';
import { EnvelopeTicket, OperationEnvelope } from './OperationEnvelope';
import { IdentityAdmissionError } from './IdentityStore';

/** B1 lifecycle seam. A service must report certainty only after every service it exposes has stopped. */
export interface LifecycleCheck { ok: boolean; uncertain: boolean; }
export interface LifecycleServices {
  readonly windowServices?: Object;
  initialize: (ticket: EnvelopeTicket) => Promise<LifecycleCheck>;
  shutdown: () => Promise<boolean>;
}
export interface LifecycleClient {
  create: (envelope: OperationEnvelope) => LifecycleServices;
  ready: (services: LifecycleServices) => void;
}
export interface LifecycleAttachment { readonly attachment: string; }
class Attachment implements LifecycleAttachment { readonly attachment: string = 'attachment'; }
class ClientState {
  token: LifecycleAttachment = new Attachment();
  client: LifecycleClient;
  foreground: boolean = false;
  stage: boolean = false;
  destroyed: boolean = false;
  failed: boolean = false;
  constructor(client: LifecycleClient) { this.client = client; }
}

/** One per loaded module. Platform-level module identity remains a qualification requirement. */
export class AbilityLifecycle {
  private static readonly instance: AbilityLifecycle = new AbilityLifecycle();
  static getInstance(): AbilityLifecycle { return AbilityLifecycle.instance; }
  private constructor() {}
  private owner: ProcessOwner = getOrCreateProcessOwner();
  private clients: ClientState[] = [];
  private current: ClientState | undefined = undefined;
  private ability: AbilityToken | undefined = undefined;
  private closing: ClosingToken | undefined = undefined;
  private services: LifecycleServices | undefined = undefined;
  private envelope: OperationEnvelope | undefined = undefined;
  private pending: boolean = false;
  private retained: LifecycleServices[] = [];
  private retainedEnvelopes: OperationEnvelope[] = [];

  attach(client: LifecycleClient): LifecycleAttachment {
    const c: ClientState = new ClientState(client);
    this.clients.push(c);
    return c.token;
  }
  private find(token: LifecycleAttachment): ClientState | undefined {
    for (const c of this.clients) { if (c.token === token) { return c; } }
    return undefined;
  }
  foreground(token: LifecycleAttachment): void {
    const c: ClientState | undefined = this.find(token);
    if (c === undefined || c.destroyed) { return; }
    c.foreground = true;
    c.failed = false;
    if (c === this.current && this.ability !== undefined) { this.owner.onForeground(this.ability); }
    this.kick();
  }
  background(token: LifecycleAttachment): void {
    const c: ClientState | undefined = this.find(token);
    if (c === undefined || c.destroyed) { return; }
    c.foreground = false;
    if (c === this.current && this.ability !== undefined) { this.owner.onBackground(this.ability, 'UNKNOWN'); }
  }
  stageLost(token: LifecycleAttachment): void {
    const c: ClientState | undefined = this.find(token);
    if (c !== undefined && !c.destroyed) { c.stage = false; }
  }
  stageReady(token: LifecycleAttachment): void {
    const c: ClientState | undefined = this.find(token);
    if (c === undefined || c.destroyed) { return; }
    c.stage = true;
    this.kick();
  }
  detach(token: LifecycleAttachment): void {
    const c: ClientState | undefined = this.find(token);
    if (c === undefined || c.destroyed) { return; }
    c.destroyed = true;
    if (c !== this.current) { this.removeClient(c); }
    if (c === this.current && this.ability !== undefined) { this.closing = this.owner.detachAbility(this.ability); }
    this.kick();
  }
  state(): string { return this.owner.snapshot().state; }
  stateFor(token: LifecycleAttachment): string {
    if (this.owner.snapshot().state === 'QUARANTINED') { return 'QUARANTINED'; }
    const c = this.find(token);
    return c === this.current && c !== undefined && !c.destroyed ? this.state() : 'CLOSING';
  }
  requestCheck(token: LifecycleAttachment): boolean {
    const c = this.find(token);
    if (c === undefined || c !== this.current || c.destroyed || !c.foreground || !c.stage || this.ability === undefined ||
      this.owner.snapshot().operationActive || this.owner.snapshot().state === 'QUARANTINED') { return false; }
    c.failed = false;
    this.owner.onForeground(this.ability);
    this.kick();
    return true;
  }
  servicesFor(token: LifecycleAttachment): LifecycleServices | undefined {
    const c: ClientState | undefined = this.find(token);
    if (c === undefined || c !== this.current || c.destroyed || this.owner.snapshot().state !== 'READY') { return undefined; }
    return this.services;
  }
  clientCount(): number { return this.clients.length; }
  retainedCount(): number { return this.retained.length; }
  /** Called after an operation reaches CHECKING so the active foreground client can be rechecked. */
  operationEnded(): void { this.kick(); }
  private removeClient(client: ClientState): void {
    const i: number = this.clients.indexOf(client);
    if (i >= 0) { this.clients.splice(i, 1); }
  }
  private kick(): void {
    if (this.pending) { return; }
    if (this.current !== undefined && this.current.destroyed) {
      this.pending = true; this.close().then((): void => { this.pending = false; this.kick(); }); return;
    }
    if (this.owner.snapshot().state === 'QUARANTINED') { return; }
    if (this.current !== undefined) {
      if (this.current.foreground && this.current.stage && !this.current.failed && this.owner.snapshot().state === 'CHECKING') {
        this.pending = true; this.start(this.current).then((): void => { this.pending = false; this.kick(); });
      }
      return;
    }
    for (const c of this.clients) {
      if (!c.destroyed && c.foreground && c.stage) {
        this.current = c;
        this.pending = true;
        this.start(c).then((): void => { this.pending = false; this.kick(); });
        return;
      }
    }
  }
  private async start(c: ClientState): Promise<void> {
    let ticket: EnvelopeTicket | undefined = undefined;
    try {
      if (this.ability === undefined) { this.ability = this.owner.attachAbility(); }
      if (this.envelope === undefined) { this.envelope = new OperationEnvelope(this.owner, this.ability, (): void => this.operationEnded()); }
      const envelope: OperationEnvelope = this.envelope;
      ticket = envelope.begin('INITIALIZE', (): void => {}, []).ticket;
      if (ticket === undefined) { this.owner.quarantine(); return; }
      if (this.services === undefined) { this.services = c.client.create(envelope); }
      if (!envelope.retain(ticket, this.services)) { throw new Error('initialization retention failed'); }
      const checked: LifecycleCheck = await this.services.initialize(ticket);
      if (checked.uncertain) { this.owner.quarantine(); }
      if (!checked.ok) { c.failed = true; }
      const allowed: boolean = checked.ok && !checked.uncertain && !c.destroyed && c.foreground && c.stage && envelope.authorized(ticket, 'READ_STATUS');
      if (!envelope.finish(ticket, checked.uncertain ? 'UNCERTAIN' : 'CERTAIN')) { this.owner.quarantine(); }
      ticket = undefined;
      if (allowed && this.ability !== undefined) {
        const v = this.owner.beginVerification(this.ability);
        if (v !== undefined && this.owner.checked(v)) { c.client.ready(this.services); }
      }
    } catch (e) {
      if (e instanceof IdentityAdmissionError && this.owner.snapshot().cancellationRequested && ticket !== undefined &&
        this.envelope !== undefined && this.envelope.pendingNative() === 0 && this.owner.snapshot().state !== 'QUARANTINED') {
        if (!this.envelope.finish(ticket, 'CERTAIN')) { this.owner.quarantine(); }
      } else {
        this.owner.quarantine();
        if (ticket !== undefined && this.envelope !== undefined) { this.envelope.finish(ticket, 'UNCERTAIN'); }
      }
    }
  }
  private async close(): Promise<void> {
    try {
      if (this.envelope !== undefined && !(await this.envelope.drain())) { this.owner.quarantine(); }
      if (this.services !== undefined && !(await this.services.shutdown())) { this.owner.quarantine(); }
      if (this.owner.snapshot().state !== 'QUARANTINED' && this.closing !== undefined) {
        if (!this.owner.finishClosing(this.closing)) { this.owner.quarantine(); }
      }
    } catch (_e) { this.owner.quarantine(); }
    if (this.services !== undefined && this.owner.snapshot().state === 'QUARANTINED') { this.retained.push(this.services); }
    if (this.envelope !== undefined && this.owner.snapshot().state === 'QUARANTINED') { this.retainedEnvelopes.push(this.envelope); }
    if (this.current !== undefined) { this.removeClient(this.current); }
    this.services = undefined;
    this.envelope = undefined;
    this.ability = undefined;
    this.closing = undefined;
    this.current = undefined;
  }
}
export function processAbilityLifecycle(): AbilityLifecycle { return AbilityLifecycle.getInstance(); }
