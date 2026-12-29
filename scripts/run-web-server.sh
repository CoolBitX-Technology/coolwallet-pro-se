#!/bin/bash
# Simple runner for SimHttpServer (jCardSim-backed, no real card) on port 9527
#
# Usage: run-web-server.sh [--build-only] [--no-debug]
#   --build-only  Compile the applet and the simulator, then exit without
#                 starting the server (used by the Dockerfile).
#   --no-debug    Compile the applet without debug information (used by the
#                 Dockerfile).

set -e

BUILD_ONLY=false
BUILD_ARGS="--sim"
for arg in "$@"; do
  [ "$arg" = "--build-only" ] && BUILD_ONLY=true
  [ "$arg" = "--no-debug" ] && BUILD_ARGS="$BUILD_ARGS --no-debug"
done

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIM_SRC_DIR="$PROJECT_ROOT/host-sim"
SIM_BIN="$PROJECT_ROOT/host-sim/bin"

# Everything the simulator needs is version-controlled under lib/ and
# host-sim/; the NXP libraries in local_lib/ are not used.
PUBLIC_LIB_DIR="$PROJECT_ROOT/lib"

# Verified working against JDK 8/11/17 — jcardsim/SimHttpServer has no
# actual Java 8 requirement, so any JDK on JAVA_HOME/PATH works.
if [ -n "${JAVA_HOME:-}" ]; then
  JAVAC8="$JAVA_HOME/bin/javac"
  JAVA8="$JAVA_HOME/bin/java"
else
  JAVAC8="javac"
  JAVA8="java"
fi

JCARDSIM_JAR="$(ls "$PUBLIC_LIB_DIR"/jcardsim-*.jar 2>/dev/null | head -1 || true)"
# BouncyCastle provider jar (for host-side crypto)
BC_JAR="$PUBLIC_LIB_DIR/bcprov-jdk15on-1.70.jar"

if [ -z "$JCARDSIM_JAR" ] || [ ! -f "$BC_JAR" ]; then
  echo "ERROR: jcardsim-*.jar or bcprov-jdk15on-1.70.jar not found in $PUBLIC_LIB_DIR."
  exit 1
fi

echo "=== Step 1: Compile sources ==="
"$PROJECT_ROOT/scripts/build.sh" $BUILD_ARGS
echo

mkdir -p "$SIM_BIN"

echo "=== Compile host-sim sources (including SymmetricCipherImpl shadow) ==="
# Also include src/coolbitx/sim/ — excluded from the JavaCard build but needed here
SIM_SOURCES=$(find "$SIM_SRC_DIR" -name '*.java'; find "$PROJECT_ROOT/src/coolbitx/sim" -name '*.java')
"$JAVAC8" -cp "$PROJECT_ROOT/bin:$JCARDSIM_JAR:$BC_JAR" -d "$SIM_BIN" $SIM_SOURCES

if [ "$BUILD_ONLY" = true ]; then
  echo "Simulator built (--build-only): not starting the server."
  exit 0
fi

echo "=== Start HTTP server on port 9527 ==="
echo "Try: curl http://localhost:9527/ping"
echo "     curl -X POST http://localhost:9527/apdu -d '80A4040009'  (raw hex, for coolwallet3-se-test)"
echo '     curl -X POST http://localhost:9527/card/sendAPDUCommand -H "Content-Type: application/json" -d '"'"'{"cla":128,"ins":84,"p1":0,"p2":0,"data":""}'"'"'  (jcvm compat)'

# cd to project root so the simulator always runs from there, regardless of where this script is invoked from
cd "$PROJECT_ROOT"
"$JAVA8" -cp "$SIM_BIN:$PROJECT_ROOT/bin:$JCARDSIM_JAR:$BC_JAR" SimHttpServer
