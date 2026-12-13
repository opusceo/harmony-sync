# Harmony Sync

Read [status](docs/STATUS.md), [plan](docs/PLAN-DEPENDENCIES.md), [architecture](docs/ARCHITECTURE.md) and [contributor instructions](CONTRIBUTING.md). Communicate with the owner in Czech. Use English for source comments and commit subjects. Follow the language of each document.

- Preserve fail-closed handling. Uncertain filesystem, lease, catalog or native completion requires quarantine and restart. Use monotonic Deadline checks. Never rely solely on timers.
- Preserve the single bounded frame decoder, IndexCodec.transferable() and SHA-256 DER certificate pinning before Hello. Never silently replace identity. Guard native event fields.
- Never log keys, paths, addresses or raw errors in production. Keep lab probes and signing material out of prod. Do not self-approve a regenerated source manifest.
- Rebuild after core changes. Separate host, emulator and physical-device evidence. Only Syncthing 1.27.2 and 2.1.2 are in beta scope.
- For shared emulator work use flock /tmp/harmony-sync-live.lock and the isolated org.harmonysync.h017lab bundle only. Never change other bundles or uninstall without explicit approval.
- Review staged files before pushing. Require owner instructions to push, sign or distribute. Commit footer follows the project convention.

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>
