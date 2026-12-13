# Architecture

The production entry point is [entry_prod](../app/entry_prod/src/main/ets). The [shared ArkTS core](../app/core/src/main/ets) implements the protocol and owns the transfer lifecycle. The separate [entry](../app/entry) product contains laboratory probes.

1. **Pairing.** Passive UDP announcements can suggest an endpoint. The user checks the full device ID independently. The transport verifies the SHA-256 digest of the peer certificate before the BEP Hello. A changed identity stops the operation.
2. **Selection.** The system picker grants access to one folder. The client checks access again at backup start. It stages regular files and records the generation in the [catalog](../app/core/src/main/ets/outbound/SendCatalog.ets).
3. **Transfer.** The [outbound modules](../app/core/src/main/ets/outbound) bound frame decoding, authorize block requests and enforce monotonic deadlines. Encrypted entries are excluded by the shared transfer predicate.
4. **Completion.** A socket write does not prove remote persistence. Verify the destination independently. Uncertain local operations can quarantine the process and require restart.

The catalog uses the vendored [SQLite amalgamation](../app/core/src/main/cpp). Its build file records provenance. Host tests substitute platform APIs. They cannot establish native permission persistence, storage protection or recovery after power loss.
