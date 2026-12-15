# Changelog

## 0.1.0

First release.

- Offline staged-root audit of `/etc/fstab` and systemd `.mount`/`.automount` units with
  directory precedence (`/etc` > `/run` > `/usr/local/lib` > `/usr/lib`), masks via empty
  files or `/dev/null`, unit-name escaping, and merge by normalized mountpoint.
- Root-confined `SafeRoot` resolution: absolute symlinks resolve inside the image root,
  `..` is clamped, symlink loops stop after 40 hops, nothing outside the root is read.
- Commands `audit` (default), `list` and `explain TARGET`; global `--root`, `--json`,
  `--no-color`, `--fail-on findings|never` accepted before or after the command.
- Checks for duplicate targets, network mounts without `_netdev`, missing `nofail`,
  missing mountpoints (error for local, warning for network), symlink loops, root passno,
  malformed/invalid fstab lines and fields, malformed units, missing unit source/type,
  invalid `Where=` and dangling automounts.
- Stable JSON output, exit codes 0/1/2, generated synthetic demo root
  (`examples/demo-root`, `tools/make_demo.py --check`) and README drift check.
- 117 unit tests; MIT licensed.
