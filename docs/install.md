# Install and update

- [The installer](#the-installer)
- [Update](#update)
- [Manual download](#manual-download)
- [Verify a build](#verify-a-build)

## The installer

```sh
curl -fsSL https://raw.githubusercontent.com/ChunkEr-gg/reality-ktls/main/scripts/install.sh | sh
```

It downloads the newest release for your platform, compares its SHA-256 with the digest
GitHub gives for it, and installs `northstar-client`. If the GitHub CLI (`gh`) is signed
in, it also [verifies the provenance](#verify-a-build). Run it again to update.

Options go after `sh -s --`:

| Option | Meaning |
|---|---|
| `--server` | the server alone, as `reality-ktls` (Linux) |
| `--version TAG` | a given release, such as `v2.0.0-alpha.11` |
| `--dir PATH` | where to install |

Without `--dir` it takes `/opt/homebrew/bin` on a Mac if you may write there, else
`/usr/local/bin`, else `~/.local/bin`. For a server, run it as root
(`… | sudo sh -s -- --server`), so that the program ends up where `sudo` finds it.

## Update

```sh
northstar-client update --check   # only look
northstar-client update           # install the newest release
# on a server; the check stops a restart with a config the new release refuses
sudo reality-ktls update && sudo reality-ktls check && sudo systemctl restart reality-ktls
```

`update` replaces the program it is called with. It downloads the archive for the same
platform and variant over HTTPS, checks its SHA-256, starts the new program once to see
that it runs here, and swaps the files in one step. The old program stays next to it,
with `.bak` at the end of its name: rename it back to undo the update.

- Nothing updates by itself, and nothing that is running is restarted.
- `--version TAG` installs a given release, also an older one.
- Prereleases are only offered to those who run one.
- `update` does not verify the provenance, unlike the installer with `gh`.

In the terminal UI, `u` does the same. It says in the title when there is a newer release.

## Manual download

Each [release](https://github.com/ChunkEr-gg/reality-ktls/releases) has one archive for
each platform, with a single executable, `reality-ktls`:

| Archive | Contents | Needs |
|---|---|---|
| `reality-ktls-linux-x86_64.tar.gz` | the server | Linux x86-64, glibc 2.39 |
| `reality-ktls-client-linux-x86_64.tar.gz` | client and server | Linux x86-64, glibc 2.39 |
| `reality-ktls-client-macos-arm64.tar.gz` | the client | Apple silicon, macOS 11 |

Ubuntu 24.04 and Debian 13 have glibc 2.39 or newer. The macOS build is tested on
macOS 15.

Browsers mark what they download, and macOS then blocks the program, because Apple has
not notarized it. After [verifying](#verify-a-build) the archive, remove the mark:

```sh
xattr -d com.apple.quarantine ./reality-ktls
```

`No such xattr` means that there was none, as after `curl` or `gh release download`.

Start the client with `./reality-ktls client`. On a Mac, `./reality-ktls` is enough.

## Verify a build

CI signs what it builds from `main`. The release has the signature for all of its archives
in `provenance.sigstore.json`. Download it next to the archive, then:

```sh
tag=v2.0.0-alpha.11                             # the release you downloaded from
archive=reality-ktls-client-macos-arm64.tar.gz  # and the archive
repo=ChunkEr-gg/reality-ktls
commit=$(gh api repos/$repo/commits/$tag --jq .sha) &&
gh attestation verify "$archive" --bundle provenance.sigstore.json \
  --repo $repo --source-ref refs/heads/main --source-digest "${commit:?}" \
  --signer-workflow $repo/.github/workflows/server.yml --deny-self-hosted-runners &&
  tar -xzf "$archive"
```

This proves that the archive was built by this repository's workflow from the commit of
that release. For a build from another CI run on `main`, take the archive and the bundle
from that run, and its full commit hash.
