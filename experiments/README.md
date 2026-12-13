# Test scope

Run host suites with the [contributor instructions](../CONTRIBUTING.md). H013 covers transport, catalog and responses. H017 covers identity and pairing. P1 through P61 exercise backup, permissions, lifecycle and the production UI boundary. R018 contains protocol fixtures.

The live E-E runner and its probes are retained for isolation checks and specialist use. Running them requires a separate laboratory, including H017_SCRATCH outside this checkout, an isolated h017lab profile, probe-config with local signing configuration, a dedicated emulator and matching Syncthing binaries. Do not use personal devices or data. No signing material, native runtime or historical experiment database is distributed.
