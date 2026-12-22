#!/usr/bin/env bash
# Builds a User-Mode Linux kernel with CONFIG_TLS=y, for testing kernel TLS on
# a machine whose own kernel has none and that has no KVM or root.
#   UML_DIR  work directory (default ${XDG_CACHE_HOME:-$HOME/.cache}/reality-ktls/uml)
#   KVER     kernel version (default 6.8.12)
#   KERNEL_SHA256  optional digest for a custom version
# Needs gcc, make, bc, curl. flex and bison are unpacked locally from .deb
# files when missing, so no root is needed.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/uml/environment.sh
source "$HERE/environment.sh"
mkdir -p -- "$UML_DIR"
check_private_path "$UML_DIR"
cd "$UML_DIR"
if ! command -v flex >/dev/null || ! command -v bison >/dev/null; then
  mkdir -p debs tools/root; (cd debs && apt-get download flex bison libfl2 libbison-dev m4)
  for d in debs/*.deb; do dpkg -x "$d" tools/root; done
  T=$UML_DIR/tools/root
  export PATH=$T/usr/bin:$PATH LD_LIBRARY_PATH=$T/usr/lib/x86_64-linux-gnu BISON_PKGDATADIR=$T/usr/share/bison M4=$T/usr/bin/m4
fi
if [ ! -d "linux-$KVER" ]; then
  source_dir=$(mktemp -d -- "$UML_DIR/.linux-XXXXXXXX")
  trap 'rm -rf -- "${source_dir:?}"' EXIT
  curl -fsSL --retry 3 -o linux.tar.xz "https://cdn.kernel.org/pub/linux/kernel/v${KVER%%.*}.x/linux-$KVER.tar.xz"
  if [ "$KVER" = 6.8.12 ]; then
    KERNEL_SHA256=19b31956d229b5b9ca5671fa1c74320179682a3d8d00fc86794114b21da86039
  fi
  if [ -n "${KERNEL_SHA256:-}" ]; then
    echo "$KERNEL_SHA256  linux.tar.xz" | sha256sum -c -
  fi
  tar xf linux.tar.xz -C "$source_dir" --strip-components=1
  mv -T -- "$source_dir" "linux-$KVER"
  trap - EXIT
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
