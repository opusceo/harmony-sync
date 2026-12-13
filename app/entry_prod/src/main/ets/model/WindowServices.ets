import { FolderGrantKeeper, IdentityStore, OperationEnvelope, PeerStore, TrustedSyncAdapter } from '@harmonysync/core';

/** Window capabilities, kept by AbilityLifecycle and never placed in LocalStorage. */
export interface WindowServices {
  adapter: TrustedSyncAdapter;
  identities: IdentityStore;
  peers: PeerStore;
  keeper: FolderGrantKeeper;
  envelope: OperationEnvelope;
}
