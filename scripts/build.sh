#!/bin/bash
# Simple build script for the JavaCard project
#
# Usage: build.sh [--sim [--no-debug]]
#   --sim  Build for the host simulator. Needs only what is in version control
#          (lib/ and host-sim/): the JavaCard API comes from the jcardsim jar
#          and the NXP JCOPx classes from the stand-ins in host-sim/, so no
#          local_lib/ is required. Without --sim the build uses the NXP
#          libraries in local_lib/, which is what a CAP must be built from.
#   --no-debug  With --sim: compile the applet without debug information
#          (line numbers, local variable names). Used for the Docker image.

set -e

SIM_MODE=false
SIM_DEBUG="-g"
for arg in "$@"; do
  [ "$arg" = "--sim" ] && SIM_MODE=true
  [ "$arg" = "--no-debug" ] && SIM_DEBUG="-g:none"
done

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$PROJECT_ROOT/src"
BIN_DIR="$PROJECT_ROOT/bin"
JC_LIB_DIR="$PROJECT_ROOT/local_lib/javacard-libs"

# ECJ (see below) compiles to -source/-target 1.5 regardless of which JVM
# runs it, so any JDK on JAVA_HOME/PATH works — no pinned JDK 8 needed.
if [ -n "${JAVA_HOME:-}" ]; then
  JAVA8="$JAVA_HOME/bin/java"
  JAVAC="$JAVA_HOME/bin/javac"
else
  JAVA8="java"
  JAVAC="javac"
fi

# Prefer ECJ over javac — ECJ generates bytecode compatible with JavaCard converter 3.0.5
# for classes with large static initializers (e.g. Ed25519 curve constants), and unlike
# javac, its support for -source/-target 1.5 doesn't depend on which JDK runs it.
ECJ_JAR="$(ls "$PROJECT_ROOT/lib"/ecj-*.jar 2>/dev/null | head -1 || true)"

echo "=== Build JavaCard project ==="
echo "Project root : $PROJECT_ROOT"

API_JAR="$JC_LIB_DIR/api_classic.jar"
JCOPX_JAR="$JC_LIB_DIR/JCOPx_API-R1.1.4.jar"

if [ "$SIM_MODE" = true ]; then
  SIM_SRC_DIR="$PROJECT_ROOT/host-sim"
  SIM_BIN="$SIM_SRC_DIR/bin"
  JCARDSIM_JAR="$(ls "$PROJECT_ROOT/lib"/jcardsim-*.jar 2>/dev/null | head -1 || true)"
  BC_JAR="$PROJECT_ROOT/lib/bcprov-jdk15on-1.70.jar"
  if [ -z "$JCARDSIM_JAR" ] || [ ! -f "$BC_JAR" ]; then
    echo "ERROR: jcardsim-*.jar or bcprov-jdk15on-1.70.jar not found in $PROJECT_ROOT/lib."
    exit 1
  fi
  # The stand-ins come first so that they hide the jcardsim classes they replace.
  CLASSPATH="$SIM_BIN:$JCARDSIM_JAR:$BC_JAR"
else
  if [ ! -d "$JC_LIB_DIR" ]; then
    echo "ERROR: $JC_LIB_DIR not found."
    echo "Please run: scripts/setup-libs.sh"
    exit 1
  fi
  if [ ! -f "$API_JAR" ] || [ ! -f "$JCOPX_JAR" ]; then
    echo "ERROR: Required JavaCard jars not found in $JC_LIB_DIR."
    echo "Make sure scripts/setup-libs.sh ran successfully."
    exit 1
  fi
fi

CRYPTO_DIR="$PROJECT_ROOT/coolwallet-pro-se-crypto"

echo "[1/3] Check crypto source links..."
if [ ! -f "$CRYPTO_DIR/Installation.java" ]; then
  echo "ERROR: $CRYPTO_DIR is empty or missing."
  echo "Run: git submodule update --init"
  exit 1
fi
# Installation.java links every file in the submodule's src/ into src/coolbitx/.
# A submodule update that adds a file leaves it unlinked, which shows up as
# "cannot be resolved" compile errors, so link whatever is missing. Only
# missing or dangling entries are touched: a regular file (e.g. a local copy
# being edited) is never replaced, unlike re-running Installation.java.
LINKED=""
for f in "$CRYPTO_DIR"/src/*.java; do
  [ -f "$f" ] || continue
  name="$(basename "$f")"
  dest="$SRC_DIR/coolbitx/$name"
  [ -e "$dest" ] && continue
  # A dangling symlink fails -e but still exists as a link
  [ -L "$dest" ] && rm "$dest"
  ln -s "../../coolwallet-pro-se-crypto/src/$name" "$dest"
  LINKED="$LINKED $name"
done
if [ -n "$LINKED" ]; then
  echo "  Linked:$LINKED"
else
  echo "  All crypto sources are linked."
fi

echo "[2/3] Clean bin directory..."
rm -rf "$BIN_DIR"
mkdir -p "$BIN_DIR"

if [ "$SIM_MODE" = true ]; then
  echo "       (sim mode: compile the JavaCard / JCOPx stand-ins from host-sim)"
  # Everything in host-sim that replaces a library class. The rest of
  # host-sim depends on the applet and is compiled by run-web-server.sh.
  rm -rf "$SIM_BIN"
  mkdir -p "$SIM_BIN"
  STANDIN_FILES=$(find "$SIM_SRC_DIR/com" "$SIM_SRC_DIR/javacard" "$SIM_SRC_DIR/javacardx" -name "*.java")
  "$JAVAC" -nowarn -cp "$JCARDSIM_JAR:$BC_JAR" -d "$SIM_BIN" $STANDIN_FILES
fi

echo "[3/3] Compile sources with Java 8 (JavaCard-compatible bytecode)..."
# Exclude coolbitx/sim/ — simulation-only code, mirrors .classpath excluding="coolbitx/sim/"
SRC_FILES=$(find "$SRC_DIR" -name "*.java" -not -path "*/coolbitx/sim/*")
if [ -n "$ECJ_JAR" ]; then
  echo "  (using ECJ: $ECJ_JAR)"
  if [ "$SIM_MODE" = true ]; then
    echo "       (sim mode: -bootclasspath skipped)"
    "$JAVA8" -jar "$ECJ_JAR" -cp "$CLASSPATH" -source 1.5 -target 1.5 $SIM_DEBUG -nowarn \
      -d "$BIN_DIR" $SRC_FILES
  else
    "$JAVA8" -jar "$ECJ_JAR" -bootclasspath "$API_JAR:$JCOPX_JAR" -source 1.5 -target 1.5 -g -nowarn \
      -d "$BIN_DIR" $SRC_FILES
  fi
else
  echo "  (ECJ not found in lib/, falling back to javac)"
  if [ "$SIM_MODE" = true ]; then
    echo "       (sim mode: -bootclasspath skipped)"
    "$JAVAC" -cp "$CLASSPATH" -source 1.5 -target 1.5 $SIM_DEBUG -Xlint:-options -d "$BIN_DIR" $SRC_FILES
  else
    # Use -bootclasspath so the compiler sees JavaCard types as boot classes (not standard rt.jar).
    # This produces cleaner type information that the JavaCard converter can process without errors.
    "$JAVAC" -bootclasspath "$API_JAR:$JCOPX_JAR" -source 1.5 -target 1.5 -g -Xlint:-options \
      -d "$BIN_DIR" $SRC_FILES
  fi
fi

echo
echo "Build finished. Classes output to:"
echo "  $BIN_DIR"


