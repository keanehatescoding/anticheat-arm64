# Releasing

## Versioning

One version number, tracked in two places that must move together:

- `dkms.conf`'s `PACKAGE_VERSION` — this is not cosmetic. It's the literal
  path component DKMS uses for the staged source
  (`/usr/src/anticheat-$PACKAGE_VERSION`) and the built module
  (`/var/lib/dkms/anticheat/$PACKAGE_VERSION/...`); `scripts/dkms-install.sh`
  already reads it dynamically rather than hardcoding it, so that script
  itself needs no edit on a bump.
- `MODULE_VERSION("...")` at the bottom of `src/anticheat_module.c` —
  shows up in `modinfo anticheat.ko`.

Both should always read the same value. Use plain `MAJOR.MINOR.PATCH`,
bumped by judgment rather than a mechanical rule, since this project is a
kernel module + userspace CLI pair, not a library with a formal public
API:

- **MAJOR** — an incompatible change to the ioctl wire protocol between
  the daemon and the module (see next paragraph), or a change that
  removes/renames a CLI subcommand or its documented behavior.
- **MINOR** — a new detection feature, CLI subcommand, or flag, backward
  compatible with existing usage.
- **PATCH** — bug fixes, hardening, doc/CI changes with no new user-facing
  surface.

**`AC_IOCTL_VERSION` (`src/anticheat.h`) is a different number and moves
on a different, much rarer trigger.** It's the actual wire-protocol
version for the `/dev/anticheat` ioctl ABI (reported by `anticheat
status`), not the package version — bump it only when the ioctl struct
layout itself changes in an incompatible way (a daemon and module built
at different `AC_IOCTL_VERSION`s are the actual "these two don't speak
the same protocol" case this guards against), independent of whatever
`PACKAGE_VERSION`/`MODULE_VERSION` bump is happening in the same release.

## Release checklist

1. Confirm `master` is green (`.github/workflows/ci.yml` passing) and
   skim `git log v<LAST>..HEAD` for anything that changes the version
   bump above (does anything touch the ioctl ABI? a new subcommand? just
   fixes?).
2. Bump `dkms.conf`'s `PACKAGE_VERSION` and `MODULE_VERSION(...)` in
   `src/anticheat_module.c` to the new version, together, in one commit.
   Bump `AC_IOCTL_VERSION` in `src/anticheat.h` too, but only if this
   release actually changes the ioctl struct layout.
   In the same commit, also move the in-repo packaging to the new version:
   `pkgver` in `packaging/aur/PKGBUILD` and `packaging/aur/.SRCINFO` (with
   `pkgrel` back to 1, plus
   the version in `.SRCINFO`'s `source =` line), the top entry of
   `packaging/debian/changelog`, and `Version:` plus a `%changelog` entry
   in `packaging/fedora/hypranticheat.spec` (the commands are listed under
   step 9; run them here, once, not again after tagging).
   Leave `sha256sums=('SKIP')` in both AUR files — and reset it to `SKIP`
   if the previous release pinned a real checksum — because the tagged
   commit cannot contain its own tarball's checksum (step 7 pins it
   afterwards). `make ci-aur-check` fails if any of these disagree with
   `dkms.conf`.
3. Open that as a normal PR (same flow as every other change in this
   repo — see recent merged PRs), get it through CI, merge it.
4. Tag the merged commit and push the tag:

   ```sh
   git checkout master && git pull --ff-only
   git tag -a v<VERSION> -m "v<VERSION>"
   git push origin v<VERSION>
   ```

5. The tag push triggers `.github/workflows/release.yml`, which builds
   the userspace daemon for ARM64 (packaged as a permission-preserving
   `anticheat-<tag>-aarch64.tar.gz` — a bare binary asset doesn't reliably
   keep its executable bit through a GitHub Release download) and
   creates a Release at that tag with both attached — this is the actual
   point of tagging a version: CI-built artifacts from a plain push are
   ephemeral (expire, aren't a stable download link); a Release's
   attached assets are permanent.

   **The kernel module is deliberately not published as a raw `.ko`
   asset.** The workflow still builds it (same `linux-6.12`-headers
   compile-smoke-test build `ci.yml` does on every push, gating the
   Release on it actually compiling) but doesn't attach it — a `.ko`
   linked against a synthesized `Module.symvers` to satisfy modpost is
   not the same thing as a module verified to load on any real running
   kernel (vermagic and, on a target with `CONFIG_MODVERSIONS`, symbol
   CRC checks would plausibly reject it against a real distro kernel).
   Publishing it as a generic downloadable "linux 6.12 module" would
   overstate what was actually verified. `make module`,
   `scripts/dkms-install.sh`, or the AUR package build a real one
   against the installing machine's own kernel instead.
6. Sanity-check the published Release before announcing anything:
   download each daemon archive, `tar -xzf` it, confirm the extracted
   binary is executable without a manual `chmod`, and run its `--help`/
   `status` against the userspace mock (`make test-mock`-style, doesn't
   need root). This is **not** a substitute for real load-time testing of
   the kernel module on a live kernel — see point 5 above — just a check
   that the assets actually shipped aren't obviously broken.
7. Pin the release tarball's checksum in **this** repo's AUR working
   copy. The tagged commit cannot contain the checksum of its own
   tarball, so `packaging/aur/PKGBUILD` necessarily still says
   `sha256sums=('SKIP')` at the tag. Once the Release assets exist,
   fetch the immutable tarball and commit the real checksum here —
   otherwise `make ci` fails on every later CI run: `ci.yml` checks out
   with `fetch-depth: 0`, so `ci-aur-check` sees the `v<VERSION>` tag
   with SKIP still present and reports the mismatch.

   ```sh
   set -euo pipefail          # a failed download must not yield an empty checksum
   ver=<VERSION>
   tarball="/tmp/hypranticheat-$ver.tar.gz"
   curl -fL -o "$tarball" \
     "https://github.com/keanehatescoding/anticheat-arm64/archive/refs/tags/v$ver.tar.gz"
   sum="$(sha256sum "$tarball" | cut -d' ' -f1)"
   [ "${#sum}" -eq 64 ] || { echo "bad checksum: '$sum'" >&2; exit 1; }
   git checkout master          # separate commands: a failure of either must stop the script
   git pull --ff-only
   git checkout -b "release/pin-v$ver-checksum"
   sed -i "s/^sha256sums=.*/sha256sums=('$sum')/" packaging/aur/PKGBUILD
   sed -i "s/^\tsha256sums = .*/\tsha256sums = $sum/" packaging/aur/.SRCINFO
   git add packaging/aur/PKGBUILD packaging/aur/.SRCINFO   # only these two files
   # Scope the commit to those paths too: `git add` does not unstage other
   # files that were already staged, and a plain `git commit` would carry
   # them into this release commit.
   git commit -S -m "release: pin v$ver tarball checksum in in-repo AUR copy" -- \
     packaging/aur/PKGBUILD packaging/aur/.SRCINFO
   git push -u origin "release/pin-v$ver-checksum"
   # then open a PR into master and merge it once required checks pass
   ```

   `master` is protected by the `protect-master` ruleset (pull request
   required, required status checks, signed commits, linear history), so
   this lands through a pull request like any other change, never a direct
   push. Sign the commit (`-S` above) and confirm GitHub shows it as
   **Verified** before merging: GitHub's docs say unsigned commits on a PR
   branch can block the merge even when the final commit is signed.
   **Squash-merge** it so GitHub creates (and signs) the commit on
   `master`; a rebase merge keeps your original commit as-is. Do this
   before merging any other PR, because every PR's CI fails on the SKIP
   guard until it lands.

   This is deliberately a separate commit *after* the tag — the tag
   itself stays exactly as tagged. Never point `source=` at a local or
   alternate URL just to make the check pass.

8. Publish the AUR package from its own repository. Once step 7's PR is
   merged, copy the files from this repo, so that changes to the recipe or
   the install script are published too:

   ```sh
   # from this repo's root, on an up-to-date master:
   AUR=<path-to-aur-checkout>
   cp packaging/aur/PKGBUILD packaging/aur/.SRCINFO \
      packaging/aur/hypranticheat-dkms.install "$AUR/" &&
   git -C "$AUR" add PKGBUILD .SRCINFO hypranticheat-dkms.install &&
   git -C "$AUR" commit -m "Update to v<VERSION>" &&
   git -C "$AUR" push
   ```

   (These already have the version from step 2 and the checksum from
   step 7. `pkgrel` only bumps on its own, without a
   `pkgver` change, if the *packaging* changes but upstream didn't —
   e.g. a PKGBUILD fix.)

9. Reference for step 2 — the Debian and Fedora bump commands. Run them
   **once, before tagging**, as part of step 2's commit; do not repeat them
   after the tag. (Neither package is published anywhere automatically — no
   PPA/COPR is wired up — this just keeps `packaging/` buildable at the new
   version for anyone building locally, same as AUR's `pkgrel` note above):

   ```sh
   # packaging/debian/changelog -- new entry at the top, e.g. via dch:
   cd packaging/debian && dch -v <VERSION>-1 "New upstream release." && cd -

   # packaging/fedora/hypranticheat.spec -- bump Version: and add a
   # matching %changelog entry (rpmdev-bumpspec does both, if installed):
   rpmdev-bumpspec -n <VERSION> -c "New upstream release." packaging/fedora/hypranticheat.spec
   ```

There is no separate "-dev"/pre-release version between releases — the
next bump happens at step 2 of the *next* release, not right after this
one ships.
