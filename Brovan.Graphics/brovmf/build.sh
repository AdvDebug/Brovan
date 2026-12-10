#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
CXX="${CXX:-x86_64-w64-mingw32-g++}"
CXX32="${CXX32:-i686-w64-mingw32-g++}"

if ! command -v "$CXX" >/dev/null 2>&1 || ! command -v "$CXX32" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        if [ "$(id -u)" -eq 0 ]; then
            apt-get update
            apt-get install -y mingw-w64
        elif command -v sudo >/dev/null 2>&1; then
            sudo apt-get update
            sudo apt-get install -y mingw-w64
        else
            echo "error: '$CXX' or '$CXX32' not found and sudo is unavailable to install mingw-w64." >&2
            exit 1
        fi
    fi
fi

for compiler in "$CXX" "$CXX32"; do
    if ! command -v "$compiler" >/dev/null 2>&1; then
        echo "error: MinGW-w64 compiler '$compiler' not found on PATH. Install mingw-w64 or set CXX and CXX32." >&2
        exit 1
    fi
done

build_one() {
    mkdir -p "$2"
    "$1" -O2 -shared -Wall \
        -o "$2/brovmf.dll" \
        "$SCRIPT_DIR/brovmf.cpp" "$SCRIPT_DIR/brovmf.def" \
        -static -static-libgcc -static-libstdc++ $3 \
        -lmfplat -lole32 -luuid -lkernel32
}

build_one "$CXX" "$SCRIPT_DIR/bin" ""
# The .def names the undecorated stdcall exports.
build_one "$CXX32" "$SCRIPT_DIR/bin/x86" -Wl,--enable-stdcall-fixup

echo "Deploying brovmf.dll:"

if [ -d "$REPO/Brovan/bin" ]; then
    find "$REPO/Brovan/bin" -type f \( -name Brovan -o -name Brovan.exe \) 2>/dev/null | while read -r exe; do
        vfs="$(dirname "$exe")/VirtualFS/C/Windows"
        mkdir -p "$vfs/System32" "$vfs/SysWOW64"
        cp -f "$SCRIPT_DIR/bin/brovmf.dll" "$vfs/System32/brovmf.dll"
        cp -f "$SCRIPT_DIR/bin/x86/brovmf.dll" "$vfs/SysWOW64/brovmf.dll"
        echo "  deployed -> $vfs/System32 and SysWOW64"
    done
fi
