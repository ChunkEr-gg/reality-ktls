#!/usr/bin/env bash
# Builds a User-Mode Linux kernel with CONFIG_TLS=y, for testing kernel TLS on
# a machine whose own kernel has none and that has no KVM or root.
#   UML_DIR  work directory (default ${XDG_CACHE_HOME:-$HOME/.cache}/reality-ktls/uml)
#   KVER     kernel version (default 6.18.71)
#   KERNEL_SHA256  optional digest for a custom version
# Needs gcc, make, bc, curl, flock. flex and bison are unpacked locally from .deb
# files when missing, so no root is needed.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/uml/environment.sh
source "$HERE/environment.sh"
mkdir -p -- "$UML_DIR"
lock_cache --exclusive
cd "$UML_DIR"
stage=$(mktemp -d -- "$UML_DIR/.linux-XXXXXXXX")
trap 'rm -rf -- "${stage:?}"' EXIT
if ! command -v flex >/dev/null || ! command -v bison >/dev/null; then
  T=$stage/tools
  mkdir "$stage/debs" "$T"
  (cd "$stage/debs" && apt-get download flex bison libfl2 libbison-dev m4)
  for d in "$stage"/debs/*.deb; do dpkg -x "$d" "$T"; done
  export PATH=$T/usr/bin:$PATH LD_LIBRARY_PATH=$T/usr/lib/x86_64-linux-gnu BISON_PKGDATADIR=$T/usr/share/bison M4=$T/usr/bin/m4
fi
if [ ! -d "linux-$KVER" ]; then
  curl --disable -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o "$stage/linux.tar.xz" \
    "https://cdn.kernel.org/pub/linux/kernel/v${KVER%%.*}.x/linux-$KVER.tar.xz"
  if [ "$KVER" = 6.18.71 ]; then
    KERNEL_SHA256=d11c81147c62c5e79497a5b21c53e157cc76ffca768b677f52d8433664896536
  fi
  if [ -n "${KERNEL_SHA256:-}" ]; then
    (cd "$stage" && echo "$KERNEL_SHA256  linux.tar.xz" | sha256sum -c -)
  fi
  mkdir "$stage/source"
  tar xf "$stage/linux.tar.xz" -C "$stage/source" --strip-components=1
  mv -T -- "$stage/source" "linux-$KVER"
fi
check_private_path "linux-$KVER"
cd "linux-$KVER"
make ARCH=um defconfig
scripts/config --enable TLS --enable CRYPTO_AES --enable CRYPTO_GCM --enable CRYPTO_CHACHA20POLY1305 \
  --enable HOSTFS --enable PROC_FS --enable SYSFS --enable TMPFS --enable DEVTMPFS \
  --disable DEBUG_INFO --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT --disable KASAN
make ARCH=um olddefconfig
make ARCH=um -j"$(nproc)" linux
echo "kernel: $UML_DIR/linux-$KVER/linux"
