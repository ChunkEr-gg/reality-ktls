#!/usr/bin/env bash
# Builds a User-Mode Linux kernel with CONFIG_TLS=y, for testing kernel TLS on
# a machine whose own kernel has none and that has no KVM or root.
#   UML_DIR  work directory (default /tmp/rk-uml)
#   KVER     kernel version (default 6.8.12)
# Needs gcc, make, bc, curl. flex and bison are unpacked locally from .deb
# files when missing, so no root is needed.
set -euo pipefail
UML_DIR=${UML_DIR:-/tmp/rk-uml}; KVER=${KVER:-6.8.12}
mkdir -p "$UML_DIR"; cd "$UML_DIR"
if ! command -v flex >/dev/null || ! command -v bison >/dev/null; then
  mkdir -p debs tools/root; (cd debs && apt-get download flex bison libfl2 libbison-dev m4)
  for d in debs/*.deb; do dpkg -x "$d" tools/root; done
  T=$UML_DIR/tools/root
  export PATH=$T/usr/bin:$PATH LD_LIBRARY_PATH=$T/usr/lib/x86_64-linux-gnu BISON_PKGDATADIR=$T/usr/share/bison M4=$T/usr/bin/m4
fi
[ -d linux-$KVER ] || { curl -fsS -o linux.tar.xz https://cdn.kernel.org/pub/linux/kernel/v${KVER%%.*}.x/linux-$KVER.tar.xz && tar xf linux.tar.xz; }
cd linux-$KVER
make ARCH=um defconfig
scripts/config --enable TLS --enable CRYPTO_AES --enable CRYPTO_GCM --enable CRYPTO_CHACHA20POLY1305 \
  --enable HOSTFS --enable PROC_FS --enable SYSFS --enable TMPFS --enable DEVTMPFS \
  --disable DEBUG_INFO --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT --disable KASAN
make ARCH=um olddefconfig
make ARCH=um -j"$(nproc)" linux
echo "kernel: $UML_DIR/linux-$KVER/linux"
