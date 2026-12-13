# Contributing

Use a dedicated branch and synthetic data. Report security issues [privately](SECURITY.md). Include the exact command, platform and result with a change. Keep host, emulator and hardware evidence separate.

## Host checks

Use Linux with Python 3.11 or later, pytest, OpenSSL 3 and Node.js 24.22.3. From the repository root run

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install pytest
bash tools/check-host.sh
```

The Python checks cover source contracts and packaging. Node tests use platform substitutes. Protocol samples under experiments/R018-interop are synthetic lab fixtures. Native runners need an isolated lab and are outside this command.

## Build the unsigned phone candidate

Install JDK 21, the Harmony command-line tools and OpenHarmony API 23 including the native SDK. Set JAVA_HOME to the JDK, HARMONY_TOOL_HOME to the directory containing bin/hvigorw and OHOS_BASE_SDK_HOME to the directory containing 23/. Run from the repository root

```sh
export DEVECO_SDK_HOME="$HARMONY_TOOL_HOME/sdk"
export PATH="$HARMONY_TOOL_HOME/tool/node/bin:$HARMONY_TOOL_HOME/bin:$PATH"
(
  cd app
  ohpm install
  hvigorw assembleApp --mode project -p product=prod -p buildMode=release --no-daemon
)
python3 tools/release_preflight.py --project app --expected-bundle org.harmonysync.app \
  --hap app/entry_prod/build/prod/outputs/default/entry_prod-default-unsigned.hap
```

The APP is under app/build/outputs/prod. The default product is a separate lab application. Keep credentials, SDK paths, databases, logs and build outputs outside commits. Never install a lab build over a personal installation.

## Review

Preserve pinning, encrypted-entry checks, monotonic deadlines, allocation limits and quarantine on uncertainty. Rebuild after core changes. Changes to reviewed sources will block preflight. Submit the candidate diff from tools/generate_reviewed_manifest.py for independent review. A passing preflight alone does not authorize distribution.
