#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL_HOME="${HARMONY_TOOL_HOME:-$HOME/harmonyos-sdk/command-line-tools}"
export DEVECO_SDK_HOME="$TOOL_HOME/sdk"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
export PATH="$TOOL_HOME/tool/node/bin:$TOOL_HOME/bin:$PATH"
cd "$ROOT/app"
hvigorw --mode module -p module=entry@default -p product=default -p pageType=page -p compileResInc=true -p requiredDeviceType=phone -p previewMode=true -p buildRoot=.preview PreviewBuild --no-daemon
