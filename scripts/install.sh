#!/bin/sh
# Install or update reality-ktls from GitHub Releases.
#
# Usage (public repo, zero extra dependencies):
#   curl -fsSL https://raw.githubusercontent.com/ChunkEr-gg/reality-ktls/main/scripts/install.sh | sh
#
# Usage (private repo, using GitHub CLI):
#   gh api repos/ChunkEr-gg/reality-ktls/contents/scripts/install.sh \
#     -H "Accept: application/vnd.github.raw" | sh
#
# Options (pass via `sh -s -- ...`):
#   --version TAG   Install a specific release tag (default: latest release)
#   --dir PATH      Install directory (default: /opt/homebrew/bin, /usr/local/bin, or ~/.local/bin)
#   --server        Install the Linux server-only binary instead of the client
#   -h, --help      Show this help text

set -eu

REPO="${REALITY_KTLS_REPO:-ChunkEr-gg/reality-ktls}"
API_BASE="${REALITY_KTLS_API_BASE:-https://api.github.com}"
DL_BASE="${REALITY_KTLS_DL_BASE:-https://github.com}"
TAG="${VERSION:-}"
DEST="${INSTALL_DIR:-}"
SERVER=0
TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"

usage() {
  cat <<'EOF'
Install or update reality-ktls from GitHub Releases.

Usage:
  install.sh [--version TAG] [--dir PATH] [--server]

Environment overrides:
  VERSION       Release tag to install (default: newest published release)
  INSTALL_DIR   Destination directory (default: /opt/homebrew/bin on macOS if
                writable, else /usr/local/bin if writable, else ~/.local/bin)
  GITHUB_TOKEN  Optional GitHub token (for private repos or higher API limits)
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version requires a release tag"
      TAG="$2"
      shift 2
      ;;
    --version=*)
      TAG="${1#--version=}"
      shift
      ;;
    --dir)
      [ "$#" -ge 2 ] || die "--dir requires a directory path"
      DEST="$2"
      shift 2
      ;;
    --dir=*)
      DEST="${1#--dir=}"
      shift
      ;;
    --server)
      SERVER=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (try --help)"
      ;;
  esac
done

OS=$(uname -s)
ARCH=$(uname -m)

case "$OS:$ARCH:$SERVER" in
  Darwin:arm64:0)
    ARCHIVE="reality-ktls-client-macos-arm64.tar.gz"
    ;;
  Darwin:arm64:1)
    die "the server binary is Linux-only; omit --server on macOS"
    ;;
  Darwin:*)
    die "unsupported macOS architecture: $ARCH (only Apple silicon arm64 is supported)"
    ;;
  Linux:x86_64:0|Linux:amd64:0)
    ARCHIVE="reality-ktls-client-linux-x86_64.tar.gz"
    ;;
  Linux:x86_64:1|Linux:amd64:1)
    ARCHIVE="reality-ktls-linux-x86_64.tar.gz"
    ;;
  *)
    die "unsupported platform: $OS/$ARCH (supported: macOS arm64, Linux x86_64)"
    ;;
esac

HAS_GH=0
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  HAS_GH=1
fi

if [ "$HAS_GH" -eq 0 ] && ! command -v curl >/dev/null 2>&1; then
  die "curl (or an authenticated gh CLI) is required"
fi

# curl with the token, if there is one. It comes on standard input, because
# every user of the machine can see the arguments of a program.
fetch() {
  if [ -n "$TOKEN" ]; then
    printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl -fsSL --config - "$@"
  else
    curl -fsSL "$@"
  fi
}

# Fetch GitHub API JSON. Prefer curl (zero auth needed for public repos);
# fall back to authenticated gh CLI if curl fails (e.g. private repo).
api_get() {
  path="$1"
  if command -v curl >/dev/null 2>&1; then
    if fetch -H "Accept: application/vnd.github+json" "$API_BASE/$path" 2>/dev/null; then
      return 0
    fi
  fi
  if [ "$HAS_GH" -eq 1 ]; then
    gh api "$path"
    return 0
  fi
  die "could not reach GitHub API for $REPO (if the repo is private, set GITHUB_TOKEN or sign in with gh auth login)"
}

# The newest published version. GitHub sorts the releases of one day by name,
# which puts alpha.10 after alpha.9, so the versions themselves decide.
parse_newest_tag() {
  tr '\n\r' '  ' | awk '
    function is_number(word) { return word ~ /^[0-9]+$/ }

    # As SemVer says: numbers count as numbers and are less than words, and a
    # version comes after everything that led to it.
    function is_newer(a, b,    x, y, n, m, i) {
      n = split(substr(a, 2), x, /[.-]/)
      m = split(substr(b, 2), y, /[.-]/)
      for (i = 1; i <= n && i <= m; i++) {
        if (x[i] "" == y[i] "") continue
        if (is_number(x[i]) && is_number(y[i])) return x[i] + 0 > y[i] + 0
        if (is_number(x[i]) || is_number(y[i])) return is_number(y[i])
        return x[i] "" > y[i] ""
      }
      if (n == 3 || m == 3) return n < m
      return n > m
    }

    {
      s = $0
      while (match(s, /"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
        rest = substr(s, RSTART + RLENGTH)
        tag = substr(s, RSTART, RLENGTH)
        sub(/^"tag_name"[[:space:]]*:[[:space:]]*"/, "", tag)
        sub(/"$/, "", tag)
        next_pos = index(rest, "\"tag_name\"")
        chunk = (next_pos > 0) ? substr(rest, 1, next_pos - 1) : rest
        if (tag ~ /^v[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.]+)?$/ &&
            chunk !~ /"draft"[[:space:]]*:[[:space:]]*true/ &&
            (newest == "" || is_newer(tag, newest))) {
          newest = tag
        }
        s = rest
      }
    }
    END { if (newest != "") print newest }
  '
}

parse_commit_sha() {
  tr '\n\r' '  ' | awk '
    {
      if (match($0, /"sha"[[:space:]]*:[[:space:]]*"[0-9a-f]+"/)) {
        s = substr($0, RSTART, RLENGTH)
        sub(/^"sha"[[:space:]]*:[[:space:]]*"/, "", s)
        sub(/"$/, "", s)
        if (length(s) == 40) {
          print s
          exit
        }
      }
    }
  '
}

# Extract the sha256 digest of a named asset from a GitHub release JSON object,
# regardless of key order or nested objects (such as "uploader").
parse_asset_sha256() {
  target="$1"
  tr '\n\r' '  ' | awk -v target="$target" '
    function check_obj(obj,    d) {
      gsub(/"name"[[:space:]]*:[[:space:]]*"/, "\"name\":\"", obj)
      gsub(/"digest"[[:space:]]*:[[:space:]]*"/, "\"digest\":\"", obj)
      if (index(obj, "\"name\":\"" target "\"") == 0) return 0
      if (match(obj, /"digest":"sha256:[0-9a-f]+"/)) {
        d = substr(obj, RSTART, RLENGTH)
        sub(/^"digest":"sha256:/, "", d)
        sub(/"$/, "", d)
        if (length(d) == 64) {
          print d
          return 1
        }
      }
      return 0
    }
    {
      s = $0
      apos = match(s, /"assets"[[:space:]]*:[[:space:]]*\[/)
      if (apos == 0) exit
      i = apos + RLENGTH
      n = length(s)
      depth = 0
      in_str = 0
      esc = 0
      obj = ""
      for (; i <= n; i++) {
        c = substr(s, i, 1)
        if (in_str) {
          if (depth == 1) obj = obj c
          if (esc) { esc = 0 }
          else if (c == "\\") { esc = 1 }
          else if (c == "\"") { in_str = 0 }
          continue
        }
        if (c == "\"") {
          in_str = 1
          if (depth == 1) obj = obj c
        } else if (c == "{") {
          depth++
          if (depth == 1) obj = "{"
        } else if (c == "}") {
          if (depth == 1) {
            obj = obj "}"
            if (check_obj(obj)) exit
            obj = ""
          }
          if (depth > 0) depth--
        } else if (c == "]" && depth == 0) {
          break
        } else if (depth == 1) {
          obj = obj c
        }
      }
    }
  '
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "neither sha256sum nor shasum is available to verify the download"
  fi
}

if [ -z "$TAG" ]; then
  RELEASES_JSON=$(api_get "repos/$REPO/releases?per_page=30")
  TAG=$(printf '%s' "$RELEASES_JSON" | parse_newest_tag)
  [ -n "$TAG" ] || die "could not find a published release in $REPO"
fi

case "$TAG" in
  *[!A-Za-z0-9._-]*|"")
    die "invalid release tag: $TAG"
    ;;
esac

RELEASE_JSON=$(api_get "repos/$REPO/releases/tags/$TAG")
EXPECTED_SHA=$(printf '%s' "$RELEASE_JSON" | parse_asset_sha256 "$ARCHIVE")

if [ -z "$DEST" ]; then
  if [ "$OS" = "Darwin" ] && [ -d /opt/homebrew/bin ] && [ -w /opt/homebrew/bin ]; then
    DEST="/opt/homebrew/bin"
  elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    DEST="/usr/local/bin"
  else
    [ -n "${HOME:-}" ] || die "HOME is not set; pass --dir PATH"
    DEST="$HOME/.local/bin"
  fi
fi

OLD_UMASK=$(umask)
umask 077
TMP=$(mktemp -d "${TMPDIR:-/tmp}/reality-ktls-install.XXXXXX")
cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

download_file() {
  name="$1"
  out="$TMP/$name"
  curl_err="$TMP/curl.err"
  : > "$curl_err"
  if command -v curl >/dev/null 2>&1; then
    if fetch "$DL_BASE/$REPO/releases/download/$TAG/$name" -o "$out" 2>"$curl_err"; then
      return 0
    fi
  fi
  if [ "$HAS_GH" -eq 1 ]; then
    gh release download "$TAG" --repo "$REPO" --dir "$TMP" --pattern "$name"
    return 0
  fi
  if [ -s "$curl_err" ]; then
    cat "$curl_err" >&2
  fi
  die "failed to download $name from release $TAG"
}

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$TAG"
download_file "$ARCHIVE"

if [ -n "$EXPECTED_SHA" ]; then
  ACTUAL_SHA=$(sha256_file "$TMP/$ARCHIVE")
  [ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || \
    die "SHA-256 mismatch for $ARCHIVE (expected $EXPECTED_SHA, got $ACTUAL_SHA)"
  printf 'Verified SHA-256 checksum.\n'
fi

if [ "$HAS_GH" -eq 1 ]; then
  COMMIT=$(api_get "repos/$REPO/commits/$TAG" | parse_commit_sha)
  [ -n "$COMMIT" ] || die "could not resolve commit SHA for tag $TAG"
  download_file "provenance.sigstore.json"
  printf 'Verifying Sigstore provenance...\n'
  gh attestation verify "$TMP/$ARCHIVE" \
    --bundle "$TMP/provenance.sigstore.json" \
    --repo "$REPO" \
    --source-ref "refs/heads/main" \
    --source-digest "$COMMIT" \
    --signer-workflow "$REPO/.github/workflows/server.yml" \
    --deny-self-hosted-runners >/dev/null
  printf 'Verified Sigstore provenance.\n'
elif [ -z "$EXPECTED_SHA" ]; then
  die "could not verify $ARCHIVE: no SHA-256 digest in release metadata and gh is not signed in"
fi

LISTING=$(tar -tzf "$TMP/$ARCHIVE")
[ "$LISTING" = "reality-ktls" ] || die "unexpected archive contents: $LISTING"

mkdir -p "$TMP/out"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP/out"
[ -f "$TMP/out/reality-ktls" ] && [ ! -L "$TMP/out/reality-ktls" ] || die "extracted file is not a regular executable"

umask "$OLD_UMASK"
mkdir -p "$DEST"

if [ "$SERVER" -eq 1 ]; then
  BIN_NAME="reality-ktls"
  CMD_NAME="reality-ktls"
elif [ "$OS" = "Darwin" ]; then
  BIN_NAME="northstar-client"
  CMD_NAME="northstar-client"
else
  BIN_NAME="reality-ktls"
  CMD_NAME="northstar-client"
fi

STAGE="$DEST/.$BIN_NAME.tmp.$$"
cp "$TMP/out/reality-ktls" "$STAGE"
chmod 0755 "$STAGE"
if [ "$OS" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$STAGE" 2>/dev/null || true
fi
mv -f "$STAGE" "$DEST/$BIN_NAME"

if [ "$SERVER" -eq 0 ] && [ "$OS" != "Darwin" ]; then
  WRAP="$DEST/.northstar-client.tmp.$$"
  printf '%s\n' \
    '#!/bin/sh' \
    'bin="$(dirname "$0")/reality-ktls"' \
    'case "${1:-}" in' \
    '  version|--version) exec "$bin" version ;;' \
    '  client) shift; exec "$bin" client "$@" ;;' \
    '  *) exec "$bin" client "$@" ;;' \
    'esac' > "$WRAP"
  chmod 0755 "$WRAP"
  mv -f "$WRAP" "$DEST/northstar-client"
fi

INSTALLED_VERSION=$("$DEST/$CMD_NAME" version)
printf 'Installed %s -> %s/%s\n' "$INSTALLED_VERSION" "$DEST" "$CMD_NAME"

case ":${PATH:-}:" in
  *":$DEST:"*)
    printf 'Run: %s\n' "$CMD_NAME"
    ;;
  *)
    printf '\nAdd %s to your PATH, then run %s:\n' "$DEST" "$CMD_NAME"
    if [ "$OS" = "Darwin" ]; then
      printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.zshrc && exec zsh\n' "$DEST"
    else
      printf '  export PATH="%s:$PATH"\n' "$DEST"
    fi
    printf 'Or run directly now: %s/%s\n' "$DEST" "$CMD_NAME"
    ;;
esac
