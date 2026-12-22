# shellcheck shell=bash
# Verify the size before passing it through a kernel command line or
# requesting a file from head. The byte count must fit a signed integer.
fixture_bytes() {
  local mb=$1
  if ! [[ $mb =~ ^[1-9][0-9]*$ ]] || (( ${#mb} > 13 || mb > 8796093022207 )); then
    echo "BIG_MB must be a positive integer in MiB" >&2
    return 2
  fi
  echo "$((mb * 1048576))"
}
