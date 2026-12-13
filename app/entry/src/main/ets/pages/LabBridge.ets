import { common } from '@kit.AbilityKit';
import { relationalStore } from '@kit.ArkData';
import { fileIo } from '@kit.CoreFileKit';
import {
  CatalogIntent, CatalogStore, FsBoundary, FsLimits, LifecycleLease,
  LiveCatalog, SyncConfig, SyncSession, TransactionDriver, runCatalogTransaction
} from '@harmonysync/core';

export type FsFaultHook = (stage: string, after: boolean) => void;
export type CatalogFaultHook = (operation: string, after: boolean) => void;

export class LabFsBoundary extends FsBoundary {
  private hook: FsFaultHook | undefined;
  constructor(hook?: FsFaultHook, limits?: FsLimits) {
    super(limits);
    this.hook = hook;
  }
  protected onStage(stage: string, after: boolean): void {
    if (this.hook !== undefined) {
      this.hook(stage, after);
    }
  }
}

export class LabLifecycleLease extends LifecycleLease {
  private beforeCloseHook: (() => Promise<void>) | undefined = undefined;
  protected constructor(root: string, fd: fileIo.File) {
    super(root, fd);
  }
  static async acquireLab(root: string): Promise<LabLifecycleLease> {
    return await LifecycleLease.acquireWith<LabLifecycleLease>(
      root,
      (r: string, fd: fileIo.File): LabLifecycleLease => new LabLifecycleLease(r, fd)
    );
  }
  setBeforeCloseHook(hook: (() => Promise<void>) | undefined): void {
    this.beforeCloseHook = hook;
  }
  protected async onBeforeClose(): Promise<void> {
    if (this.beforeCloseHook !== undefined) {
      await this.beforeCloseHook();
    }
  }
}

export class LabTransactionDriver implements TransactionDriver {
  private start: () => Promise<relationalStore.Transaction>;
  private commitHook: ((after: boolean) => void) | undefined;
  constructor(start: () => Promise<relationalStore.Transaction>, commitHook?: (after: boolean) => void) {
    this.start = start;
    this.commitHook = commitHook;
  }
  async open(): Promise<relationalStore.Transaction> {
    return await this.start();
  }
  async commit(tx: relationalStore.Transaction): Promise<void> {
    if (this.commitHook !== undefined) {
      this.commitHook(false);
    }
    await tx.commit();
    if (this.commitHook !== undefined) {
      this.commitHook(true);
    }
  }
  async rollback(tx: relationalStore.Transaction): Promise<void> {
    await tx.rollback();
  }
}

export class LabCatalogStore extends CatalogStore {
  protected constructor(db: relationalStore.RdbStore) {
    super(db);
  }
  static async open(ctx: common.UIAbilityContext, name: string, borrowed?: LifecycleLease): Promise<LabCatalogStore> {
    return await CatalogStore.openWithFactory<LabCatalogStore>(
      ctx,
      name,
      (db: relationalStore.RdbStore): LabCatalogStore => new LabCatalogStore(db),
      borrowed
    );
  }
  async transaction<T>(body: (tx: relationalStore.Transaction) => Promise<T>, commitHook?: (after: boolean) => void): Promise<T> {
    if (commitHook === undefined) {
      return await super.transaction<T>(body);
    }
    this.check();
    return await runCatalogTransaction<T>(
      new LabTransactionDriver(() => this.begin(), commitHook),
      body,
      () => { this.quarantine(); }
    );
  }
  async scalar(sql: string, args: relationalStore.ValueType[] = []): Promise<string> {
    this.check();
    const rows = await this.db.querySql(sql, args);
    try {
      if (!rows.goToFirstRow()) {
        throw new Error('no scalar result');
      }
      return rows.getString(0);
    } finally {
      rows.close();
    }
  }
  async begin(): Promise<relationalStore.Transaction> {
    return await this.openTx();
  }
}

export class LabLiveCatalog extends LiveCatalog {
  private faultHook: CatalogFaultHook | undefined;
  protected constructor(db: CatalogStore, root: string, faultHook?: CatalogFaultHook) {
    super(db, root);
    this.faultHook = faultHook;
  }
  static async open(ctx: common.UIAbilityContext, name: string, faultHook?: CatalogFaultHook): Promise<LabLiveCatalog> {
    return await LiveCatalog.openWithFactory<LabLiveCatalog>(
      ctx,
      name,
      (db: CatalogStore, root: string): LabLiveCatalog => new LabLiveCatalog(db, root, faultHook),
      (c: common.UIAbilityContext, n: string, startup: LifecycleLease): Promise<CatalogStore> => LabCatalogStore.open(c, n, startup)
    );
  }
  protected async acquireLease(): Promise<LifecycleLease> {
    return await LabLifecycleLease.acquireLab(this.root);
  }
  protected async runTx<T>(fn: (tx: relationalStore.Transaction) => Promise<T>, label: string): Promise<T> {
    const hook = this.faultHook;
    if (hook !== undefined && label !== '') {
      const store = this.db as LabCatalogStore;
      return await store.transaction<T>(fn, (after: boolean) => hook(label, after));
    }
    return await super.runTx<T>(fn, label);
  }
  async endOperation(op: LifecycleLease, uncertain: boolean = false, beforeClose?: () => Promise<void>): Promise<void> {
    if (beforeClose !== undefined && op instanceof LabLifecycleLease) {
      op.setBeforeCloseHook(beforeClose);
    }
    await super.endOperation(op, uncertain);
  }
  async inspect(sql: string, args: relationalStore.ValueType[] = []): Promise<string> {
    const store = this.db as LabCatalogStore;
    return await store.scalar(sql, args);
  }
}

export class LabSyncSession extends SyncSession {
  private checkpointHook: ((stage: string, intent: CatalogIntent) => Promise<void>) | undefined;
  private ackHook: ((label: string) => Promise<void>) | undefined;
  private releaseHook: (() => Promise<void>) | undefined;
  constructor(
    c: SyncConfig,
    catalog?: LiveCatalog,
    reuse: boolean = false,
    checkpoint?: (stage: string, intent: CatalogIntent) => Promise<void>,
    resume: boolean = false,
    nested: boolean = false,
    borrowed?: LifecycleLease,
    ackHook?: (label: string) => Promise<void>,
    releaseHook?: () => Promise<void>,
    io: FsBoundary = new FsBoundary()
  ) {
    super(c, catalog, reuse, resume, nested, borrowed, io);
    this.checkpointHook = checkpoint;
    this.ackHook = ackHook;
    this.releaseHook = releaseHook;
  }
  protected async acquireStandaloneLease(root: string): Promise<LifecycleLease> {
    return await LabLifecycleLease.acquireLab(root);
  }
  protected prepareOperationLease(op: LifecycleLease): void {
    if (this.releaseHook !== undefined && op instanceof LabLifecycleLease) {
      op.setBeforeCloseHook(this.releaseHook);
    }
  }
  protected async onCheckpoint(stage: string, intent: CatalogIntent): Promise<void> {
    if (this.checkpointHook !== undefined) {
      await this.checkpointHook(stage, intent);
    }
  }
  protected async onAck(label: string): Promise<void> {
    if (this.ackHook !== undefined) {
      await this.ackHook(label);
    }
  }
}
