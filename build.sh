#!/bin/bash
# BurpBridge build script — uses Burp's bundled JDK 26 javac from WSL
# Windows javac.exe needs Windows-style paths, so we convert with wslpath

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
JAVAC="/mnt/c/Users/Narmi45/AppData/Local/Programs/BurpSuite/jre/bin/javac.exe"
JAR_TOOL="/mnt/c/Users/Narmi45/AppData/Local/Programs/BurpSuite/jre/bin/jar.exe"

# WSL paths (for bash operations)
MONTOYA_JAR="$SCRIPT_DIR/extension/lib/montoya-api-2026.7.jar"
SRC_DIR="$SCRIPT_DIR/extension/src"
OUT_DIR="$SCRIPT_DIR/extension/build"
JAR_OUT="$SCRIPT_DIR/extension/BurpBridge.jar"

# Windows paths (for javac.exe)
WIN_MONTOYA_JAR="$(wslpath -w "$MONTOYA_JAR")"
WIN_SRC_DIR="$(wslpath -w "$SRC_DIR")"
WIN_OUT_DIR="$(wslpath -w "$OUT_DIR")"
WIN_JAR_OUT="$(wslpath -w "$JAR_OUT")"

echo "=== BurpBridge Build ==="
echo "javac: $JAVAC"

# Clean
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

# Find sources and convert to Windows paths
SOURCES=""
while IFS= read -r f; do
    SOURCES="$SOURCES $(wslpath -w "$f")"
done < <(find "$SRC_DIR" -name "*.java")
echo "Compiling sources..."

# Compile
"$JAVAC" \
    --release 21 \
    -cp "$WIN_MONTOYA_JAR" \
    -d "$WIN_OUT_DIR" \
    $SOURCES

echo "Compilation successful"

# Package JAR (Burp's JRE doesn't include jar tool, use zip)
cd "$OUT_DIR"
rm -f "$JAR_OUT"
zip -r "$JAR_OUT" . -q
cd "$SCRIPT_DIR"
echo "JAR created: $JAR_OUT"
echo "Size: $(du -h "$JAR_OUT" | cut -f1)"
echo ""
echo "Load in Burp: Extensions > Installed > Add"
echo "  Extension type: Java"
echo "  Extension file: $(wslpath -w "$JAR_OUT")"
