# Shared by the kernel builder and guest runner.
# shellcheck shell=bash
umask 077
UML_DIR=${UML_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/reality-ktls/uml}
KVER=${KVER:-6.18.71}
case "$UML_DIR" in /*) ;; *) UML_DIR="$PWD/$UML_DIR" ;; esac
[[ "$KVER" =~ ^[0-9]+(\.[0-9]+)+[a-zA-Z0-9_.+-]*$ ]] || { echo "invalid KVER" >&2; exit 2; }

# The kernel is executed as the current user. Check the cache as well as
# the binary so another user cannot substitute a different executable.
check_private_path() {
  local mode
  if [[ -L "$1" || ! -O "$1" ]] || ! mode=$(stat -c %a -- "$1") || (( 8#$mode & 022 )); then
    echo "refusing $1: expected a path owned by $(id -un) and writable only by its owner" >&2
    exit 2
  fi
}

# Builders update the source tree and executable in place. Multiple guests
# may share the finished kernel, but a build needs the cache to itself.
lock_cache() {
  check_private_path "$UML_DIR"
  exec 9<"$UML_DIR"
  flock --nonblock "$1" 9 || { echo "UML cache in use: $UML_DIR" >&2; exit 2; }
}
