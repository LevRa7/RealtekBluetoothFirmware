#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_PATH="$(xcrun --show-sdk-path --sdk macosx)"
SDK_VERSION="$(xcrun --show-sdk-version --sdk macosx)"

BUILD_DIR="${SCRIPT_DIR}/build"
OBJ_FILE="${BUILD_DIR}/RealtekBluetoothFirmware.o"
KEXT_BUNDLE="${SCRIPT_DIR}/RealtekBluetoothFirmware.kext"
KEXT_CONTENTS="${KEXT_BUNDLE}/Contents"
KEXT_MACOS="${KEXT_CONTENTS}/MacOS"
KEXT_BINARY="${KEXT_MACOS}/RealtekBluetoothFirmware"

rm -rf "${BUILD_DIR}" "${KEXT_BUNDLE}"
mkdir -p "${BUILD_DIR}" "${KEXT_MACOS}"

echo "==> Compiling RealtekBluetoothFirmware.cpp (SDK ${SDK_VERSION})..."
clang++ \
    -arch x86_64 \
    -mkernel \
    -mmacosx-version-min="${SDK_VERSION}" \
    -O2 \
    -DKERNEL \
    -DAPPLE \
    -DKERNEL_PRIVATE \
    -DDRIVER_PRIVATE \
    -nostdlib \
    -fno-builtin \
    -fno-exceptions \
    -fno-rtti \
    -Wall \
    -Wextra \
    -Werror \
    -Wno-deprecated-declarations \
    -isystem "${SDK_PATH}/System/Library/Frameworks/Kernel.framework/Headers" \
    -I"${SCRIPT_DIR}" \
    -c "${SCRIPT_DIR}/RealtekBluetoothFirmware.cpp" \
    -o "${OBJ_FILE}"

echo "==> Linking kext binary..."
clang++ \
    -arch x86_64 \
    -mkernel \
    -mmacosx-version-min="${SDK_VERSION}" \
    -Xlinker -kext \
    -nostdlib \
    -lkmodc++ \
    -lkmod \
    "${OBJ_FILE}" \
    -o "${KEXT_BINARY}"

echo "==> Bundling RealtekBluetoothFirmware.kext..."
cp "${SCRIPT_DIR}/Info.plist" "${KEXT_CONTENTS}/Info.plist"
chmod 644 "${KEXT_CONTENTS}/Info.plist"
chmod 755 "${KEXT_BINARY}"

echo "==> Validating Info.plist..."
plutil -lint "${KEXT_CONTENTS}/Info.plist"

echo "==> Checking Mach-O binary format..."
file "${KEXT_BINARY}"

echo "==> Checking undefined symbols (nm -u)..."
UNDEF_SYMS="$(nm -u "${KEXT_BINARY}")"
echo "${UNDEF_SYMS}" | sed 's/^/    /'

FORBIDDEN_REGEX='(___cxa_|___gxx_|^_malloc$|^_calloc$|^_realloc$|^_free$|^_printf$|^_fprintf$|^_sprintf$|^_abort$|^_exit$|^__Znwm$|^__Znam$|^__ZdlPv$|^__ZdaPv$|^___stderrp$|^___assert_rtn$|^__ZNSt)'
BAD_SYMS="$(printf '%s\n' "${UNDEF_SYMS}" | grep -E "${FORBIDDEN_REGEX}" || true)"
if [[ -n "${BAD_SYMS}" ]]; then
    echo "ERROR: Forbidden userspace/libc/libstdc++ undefined symbols detected:" >&2
    printf '%s\n' "${BAD_SYMS}" >&2
    exit 1
fi

echo "==> Build succeeded cleanly: ${KEXT_BUNDLE}"
