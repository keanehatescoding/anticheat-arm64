# AUR packaging

`PKGBUILD` + `hypranticheat-dkms.install` here are a working copy kept in
this repo for review/CI purposes; the actual AUR package is maintained in
its own separate git repo (`ssh://aur@aur.archlinux.org/hypranticheat.git`),
which AUR requires — pushing to *this* repo does not publish anything to
AUR. See `RELEASING.md` at the repo root for the update procedure.

## Split package

- **`hypranticheat`** — the userspace daemon/CLI (`anticheat`), docs,
  the `anticheat.service` systemd unit (installed but not enabled: run
  `systemctl enable --now anticheat` after the module is in place), a
  logrotate snippet, and the `/var/lib/anticheat/baselines` state
  directory.
- **`hypranticheat-dkms`** — the kernel module source, registered with
  DKMS by the pacman hooks in `hypranticheat-dkms.install`. The build and
  Secure Boot enrollment steps are in `scripts/dkms-helper.sh`, shared with
  the other packages and `scripts/dkms-install.sh`. pacman runs hooks
  without a terminal, so they print the enrollment command instead of
  prompting.
- **`hypranticheat-server`** — the ban-pipeline report server, only needed
  on the machine that collects reports. See "Deployment" in the main README.

Split so each can be reinstalled or rebuilt independently — the
normal reason kernel-module AUR packages are structured this way.

## `source=` references a release tarball that doesn't exist yet

`PKGBUILD`'s `source=` points at the GitHub release archive for
`v${pkgver}` in the `anticheat-arm64` repo — an immutable tag-pinned
tarball, not a mutable VCS ref, so `sha256sums` is a real, checkable
checksum rather than the `SKIP` a `git+#tag=` source would force. This
only resolves once that version is actually tagged (see `RELEASING.md`);
`sha256sums` is a placeholder until then. Step 7 of `RELEASING.md` pins
the real checksum in this working copy *after* the tag (the tagged
commit cannot contain its own tarball's checksum); `make ci`'s
`ci-aur-check` enforces that once the tag is visible. To test
mechanically before a real tag exists: build a local tarball with the
same layout GitHub's archive produces,
from the root of the repository —

```sh
git archive --format=tar --prefix=anticheat-arm64-<pkgver>/ HEAD \
    | gzip > hypranticheat-<pkgver>.tar.gz
```

— and point `source=` at it with a `file://` URL (the tarball's absolute path).
Delete `packaging/aur/hypranticheat-<pkgver>.tar.gz` if an earlier build left
it there, as makepkg would use that one instead. It would also use one from
`SRCDEST`, so set that to an empty directory. Then, in `packaging/aur`:

```sh
export SRCDEST="$(mktemp -d)"
updpkgsums      # the local file's real checksum, as for a release tarball
makepkg -Cf     # -C removes the source tree an earlier build extracted,
                # -f replaces its packages
unset SRCDEST
```

Revert both `source=`/`sha256sums` before committing — do not commit anything
pointing anywhere other than the real upstream release tarball.

The files in `packaging/` on `master` belong to the next release: between
releases they can need sources that the last tagged tarball doesn't have
(v0.9.0 has no `scripts/dkms-helper.sh`), and then only the local tarball
above builds.

## Testing

`scripts/packaging-smoke.sh arch` builds, lints, installs, exercises and
removes these packages in a throwaway container (the command is at the top
of the script). `.github/workflows/packaging.yml` runs it on every pull
request. DKMS really builds the module there, against Arch Linux ARM's
`linux-aarch64-headers`. It isn't signed: that kernel is built without module
signing.

Not covered, because a container can't: loading the module, enrolling a
key in real Secure Boot firmware (a stand-in `mokutil` checks when it is
called), and running the report server under systemd.
