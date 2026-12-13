#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL_HOME="${HARMONY_TOOL_HOME:-$HOME/harmonyos-sdk/command-line-tools}"
export DEVECO_SDK_HOME="$TOOL_HOME/sdk"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
export PATH="$TOOL_HOME/tool/node/bin:$TOOL_HOME/bin:$TOOL_HOME/sdk/default/openharmony/toolchains:$PATH"
cd "$ROOT/app"
hvigorw assembleHap --mode module -p product=default -p buildMode=debug --no-daemon
