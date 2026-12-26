# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- CI calls BalrogsGate v0.8.0 (was v0.7.0).

## [0.5.0] - 2026-12-26

**Run it again over the hosts you have.** Records were missing or wrong for ordinary hosts:
commands in the audit log, accounts and sudoers rules in unusual but valid forms, network
settings given more than once, and every login on a 64-bit ARM host. And one file could end
the run, or keep the files of another host from being looked at.

### Added

- **The login records of 64-bit ARM hosts.** They are 400 bytes long there, not 384. Of a
  `wtmp` with 20 logins one came out, dated 1970, and nothing said so. The file itself tells
  which it is; one that is neither is an error.
- **Fuzz tests**, 27 of them: for every parser, the reading of property lists, the live collection
  and the file name made of an image's identity. Each says what holds for any input: the parser
  ends, what it writes stays in proportion to its input, the same input gives the same records, and
  the records say what the file says. What they found, and what came up beside them, is under
  *Fixed*.
- `gounit` records `OnActiveSec` and `OnUnitInactiveSec` of a timer, the first being what
  `systemd-run --on-active` writes, and `ExecStopPre` of a socket.
- **The practices of the [OpenSSF](https://openssf.org/).** Its Scorecard runs every
  week and shows what it finds under *Security, Code scanning*. `SECURITY.md` says by
  when a report is answered, and GitHub's form for a private report is switched on. The
  scan reads a clone, because GitHub's archive of this repository leaves out `.github/`.

### Changed

- **A run is `partial` (exit 3) when any file of it could not be read**, as the README says. It
  said `ok` and exited 0 when every file of one parser failed.
- **An image of which gomount cannot read every artefact is not given up.** The parsers run on
  the rest, `failures` names the image, and the run is `partial`.
- gopinfo is v0.8.1 (was v0.7.1). CI calls BalrogsGate v0.7.0 (was v0.5.0).

### Fixed

- **Two images or files whose names fold to one hid each other.** `a b.E01` and `a_b.E01` were
  one host, and `com evil.plist` kept `com_evil.plist` from being read: the second counted as
  done. Each has a hash behind its name now, the same one when `IMAGE` selects it alone.
- A host name of any length went onto every record: an `/etc/hostname` of 60 KB made 116 MB out
  of 68 KB of log. It has 255 bytes at most there.

Files that crashed the tool, kept it busy without end or filled its memory or the disk:

- A binary property list of 41 bytes crashed `golaunchd`, `gomachost` and `gomacusers`, and with
  them the whole run: its offset table lay beyond any file. It is an error now, for that file
  alone.
- A property list of 371 bytes that refers to one string from many places unfolded to 154 MB in
  the records. One that unfolds more than 1 MiB beyond 32 times its size is an error.
- `gojournal`: a journal of 1.3 KB whose entry array names itself as the next one gave two million
  records. An array has to lie behind the one before, as systemd demands. One entry could take 1 GB
  of memory from a journal of 17 KB: an entry's values now end at 16 MiB and those of all entries
  at 1,024 times the file, and an entry that was cut says `Truncated`.
- `goauditd`: an `EXECVE` record with a large `argc` never ended, and one event of long lines, some
  400 KB as a gzip file, took 1.9 GB of memory.
- `gofsevents` read a log into memory whole: a gzip file of 600 KB took 1.4 GB. It is read as a
  stream.
- `gounit`, `gousers` and `gonetwork`: reading a line continued over many others, or a sudoers line
  with many tags, took time by the square of its length, half an hour for a megabyte of tags.
- `gonetwork` and `gousers` repeated a section, a table or a `Match` line of any length in
  everything below it: a `.network` file of 68 KB took 850 MB of memory.
- The live collection waited for ever on a FIFO in the place of a history or another collected
  file.
- A disk serial of more than 249 characters in an image lost all its Layer 2 records: no file can
  have such a name. A long one is cut and ends in a hash.

Evidence that did not show, or showed wrong:

- **The live collection staged a file under the first of its names only.** After
  `ln -s passwd /etc/aaa` the accounts were missing from the result, and an enabled unit was found
  under `*.wants/` and not where it lies. A file is staged under each of its names.
- The live collection followed a home directory that is a link out of `LIVE_ROOT`, and `gotrash`
  and `gohost` a link in the evidence, to files of the machine the tool runs on.
- `goauditd` dropped every argument of a command that the kernel writes in pieces, and all behind
  the first record of a long command line. An argument of one blank came out as `20`.
- `gousers` skipped a `passwd`, `shadow` or `group` line with fewer fields than usual, or with a
  colon in the last, and the lines `+` and `+@group`. The C library takes them: `x::0:0` is an
  account.
- `gousers` lost a sudoers rule at the end of the file with a backslash behind it, one below a
  comment that ends in a backslash, and rules for a user id (`#1000`), which it took for comments.
- `gousers` knew an `sshd_config` keyword only with a blank behind it, not with a tab, a `=` or in
  quotes, and lost the line below a comment that ends in a backslash.
- `gousers` lost an `authorized_keys` line with an escaped quote in its options.
- `gounit` lost the rest of a command behind a comment within a continued line, a directive at the
  end of the file with a backslash behind it, the line below one that ends in an escaped backslash,
  and the `Exec*` lines of sockets.
- `gonetwork` kept only the last value of an option set more than once, such as `post-up` or
  `Address`: `Fields` has all of them, one on a line. It reads continued lines in `interfaces` and
  in systemd-networkd files, a tab in `resolv.conf` and `nsswitch.conf` lines without a colon.
- `goctl` took a comment behind a library in `ld.so.preload`, or behind a path in `ld.so.conf`, for
  part of it, and an `include` with a tab for a path. It reads continued lines in `modprobe.d`.
- `gocron` found `at` jobs of queue `a` only, not those of `batch` or `at -q`, wrote the owner of a
  crontab in lower case, and could repeat the user in the command.
- `gotrash` took the last `Path` and `DeletionDate` of a file. The first counts, says the XDG
  specification.
- `gojournal` said nothing when the entry arrays list fewer entries than the header counts, or when
  an entry has more fields than it reads.
- `gofsevents` gave nothing for a log whose gzip file was cut short. It gives the records in front
  of the cut.
- A time beyond the year 9999 came out as `292277026596-12-04T15:30:07.000000Z`, which no reader of
  the records' time layout takes. Such an `EventTime` is left out.

## [0.4.3] - 2026-12-26

### Added

- **MIT licence.** `LICENSE` (MIT, Copyright (c) 2026 Get-Sybers), the same text as gopinfo's and
  gomount's. BalrogsGate's lint tier requires the file.

### Changed

- **CI is a caller of BalrogsGate.** `.github/workflows/ci.yml` calls BalrogsGate's reusable
  workflows at a pinned release: the lint and docs tiers, the Go gate (structure, gofmt, vet, tidy,
  golangci-lint, build and test on two platforms, a build for `darwin/arm64`, the `go generate`
  check, govulncheck), the verdict behind `all_green` and the release of a raised version. The
  release job reads the newest version section of this file, so `scripts/release.sh` is gone. `make
  conform` stays as the gate on a developer's machine. The configuration the lint and docs tiers
  read is new under `.github/`.
- **A weekly "Update pins" workflow.** `.github/workflows/update.yml` calls BalrogsGate's update
  workflow every Monday: the hook revisions in `.github/.pre-commit-config.yaml` move to the newest
  release at least seven days old and the `go` directive to the newest Go, in one signed pull
  request that the gate then judges.
- gopinfo is v0.7.1 (was v0.5.1). Nothing godaemonhunter uses of it changed.
- CI calls BalrogsGate v0.5.0, which holds this repository to BalrogsGate's latest release.
  Dependabot takes that release the next day, and the modules of Get-Sybers without its
  seven days of waiting.

### Fixed

- **`scripts/go-conform.sh` could skip the `go generate` drift check.** It tested for a directive
  with a pipe that ended in `grep -q`, which under `pipefail` is a race: a module with a directive
  could be taken for one without. The files are listed first now and the list is tested.
  `scripts/structlint.sh` reads `go.mod`'s JSON from a here-string for the same reason. shellcheck
  0.12 reports both, and the weekly pin raise brings that version.

### Security

- **The `go` directive is 1.27.5.** Go 1.27.1's `encoding/json` carries GO-2026-7038 (excessive
  memory use while decoding), which `users`, `launchd` and `livecollect` reach. Go 1.27.5 has the
  fix. The vulnerability job that was here ran on the newest Go whatever `go.mod` named, so it never
  saw this. BalrogsGate's Go gate checks with the Go that `go.mod` names.

## [0.4.2] - 2026-12-22

### Fixed

- A crafted binary property list of a few hundred bytes no longer hangs `golaunchd`, `gomachost` and
  `gomacusers`: [`gopinfo`](https://github.com/Get-Sybers/gopinfo) goes from v0.3.0 to **v0.5.1**,
  whose decoder bounds what shared arrays and dicts unfold to, and reports such a file as an error.

### Changed

- Dependencies: `github.com/klauspost/compress` v1.20.3 to v1.20.5 and `github.com/pierrec/lz4/v4`
  v4.1.33 to v4.1.34.
- CI releases a new version by itself: once every check has passed on `main`, a version at the top of
  this file that has no tag yet gets its tag and its GitHub release (`scripts/release.sh`).

## [0.4.1] - 2026-10-20

### Changed

- **Flat Layer-2 lane output — one record file per (sub-tool, evidence asset).**
  Every Layer-2 record run — the hunt sweep (disk images and UAC collections),
  the single-sub-tool image/live runs and the plain batch run — now writes
  `<OUT_DIR>/<subtool>/<asset-id>.jsonl` instead of the runtime's
  `<subtool>/<image>/<item>/<subtool>.jsonl` tree: no per-artefact directory and
  no duplicated `<subtool>.jsonl` leaf. The asset id is the strongest gomount
  stage-manifest identifier (`disk_serial` → `volume_guid` → `image_sha256`),
  falling back to the item name (loose/live: the host dir name); the per-artefact
  source path is each row's `Origin.Path`, so the collapse loses no provenance.
  Two acquisitions of one disk share an asset id and **merge by appending** within
  a run (byakugan dedupes rows at load); a re-run rebuilds. The **Layer-1
  knowledge store** (`<OUT_DIR>/knowledge/…`) is an internal enrichment tree and
  keeps its per-item layout in **every** mode — including a standalone Layer-1
  sub-tool run, so the loose-host lane's gohost/gousers/gonetwork into one
  OUT_DIR do not collide on a single flat file. A non-JSONL (`<SUBTOOL>_FORMAT=csv`) run is not
  flattened — those per-item/per-table files are preserved verbatim. gopinfo is
  unchanged: it writes its per-item tree into a private temp dir the engine then
  merges (`flatten.go`, `assetid.go`).

## [0.4.0] - 2026-10-19

### Added

- `gofsevents`: the macOS `fseventsd` log parser, in the `file` stream.

### Changed

- **Evidence-asset identity on every record.** Bumped the shared
  [`gopinfo`](https://github.com/Get-Sybers/gopinfo) runtime to **v0.3.0**,
  which widens the record `Origin` with the frozen gopinfo↔gomount
  asset-identity contract (all `omitempty`): the image-scoped `DiskSerial`
  (drive/container serial — an EWF header `sn`, a VM container id) and
  `DiskID` (GPT disk GUID or MBR signature), and the volume-scoped
  `VolumeGUID`, `PartGUID` and `PartOffset`, joined from the
  `materialise.jsonl` manifest that [gomount](https://github.com/Get-Sybers/gomount)
  **v0.4.0** now writes (image-level keys on the path-less metadata row, the
  volume-scoped keys on every file row). The host's own machine id already
  rode `Host.MachineID`. The join is one shared site in gopinfo's batch
  runtime, so all sixteen daemon parsers inherit the fields with **no
  per-parser change** — a disk image, a UAC collection or a staged tree all
  come out keyed to a resolvable evidence asset, beside the unchanged
  `Image`/`Volume`/`FSUUID`/`Label`/`Path`/`Inode`. Honest nulls stand: a
  field absent for a format or layout is omitted, never synthesised
  (raw/dd/QCOW2 carry no `DiskSerial`; an unpartitioned volume no `PartGUID`;
  a UAC collection's synthetic `[root]` no disk or volume GUID; macOS has no
  machine-id source). `Origin.ImageSHA256` (the acquisition bytes' sha256) is
  part of the same contract and is stamped too: the hunt now pulls the image
  with gomount's `materialise --hash`, so every record carries it. That is one
  extra sequential read of the container per hunt, paid once on the primary
  pull — the Mac System-volume second pass inherits the digest as the
  manifest's metadata default rather than re-hashing the image a second time.

### Fixed

- `goauditd` decodes hex by field and quoting instead of guessing from the value, keeps numeric
  fields verbatim, and drops the trailer that enriched records carry.

## [0.3.0] - 2026-10-14

### Added

- **UAC collections are hosts.** The archive the Unix-like Artifacts
  Collector ([tclahr/uac](https://github.com/tclahr/uac)) writes —
  `uac-<hostname>-<os>-<timestamp>.tar.gz`, `.tar` or `.zip`, the host's
  files under `[root]/` — is hunted **on** like a disk image: the baked-in
  gomount (≥ the release carrying its `uac` package) reads the archive as an
  image whose root volume is the `[root]/` tree, `materialise --set
  linux-core` stages the daemon parsers' surface out of it, and the layered
  run goes over that stage with the knowledge store at
  `<KNOWLEDGE_DIR>/<archive>/`, the records under
  `<OUT_DIR>/<subtool>/<archive>/`, every record's `Origin` naming the
  archive and `[root]`. `GODAEMONHUNTER_IMAGE` (and a sub-tool's
  `<SUBTOOL>_IMAGE`) may name a collection; without `IMAGE`, every archive
  directly under the input root that `gomount identify` confirms as a
  collection (a volume of fstype `uac`) is hunted beside the disk images,
  a zip or tar of anything else reported and skipped. The summary line
  lists them under `collections` (and, as hosts, under `images`). Every
  gomount run — `identify` as much as `materialise` — gets `TMPDIR` = the
  work dir, so the spool of a gzip'd collection lands on the disk-backed
  `/work`, never the container's tmpfs (nor a `FROM scratch` image's
  missing `/tmp`); a candidate gomount cannot read is skipped with
  gomount's own reason on stderr, and a named collection gets no Mac
  second-pass identify (one host's root tree is never a Data/System pair).
  An archive is a candidate by name (`.tar.gz`, `.tgz`, `.tar`, `.zip`; the
  acquisition-log sidecar is never one) and an item by content. The
  `live_response/` snapshot of a live-host collection is not read yet (#8).
- **gohost reads `etc/lsb-release`** into the `os_release` row shape
  (`DISTRIB_ID` → `Name`/`ID`, `DISTRIB_RELEASE` → `VersionID`,
  `DISTRIB_DESCRIPTION` → `PrettyName`, every key under `Fields`): the
  fallback identity when the staged tree has no os-release identity —
  `etc/os-release` a symlink into `/usr/lib` whose target the evidence
  lacks, staged as its link text (a UAC collection copies `/etc` alone, so
  on Ubuntu/Debian the knowledge store's `OS` was empty where the image
  path had it). Beside a readable os-release the row is recorded as
  `lsb_release` instead: the knowledge store keeps the first `os_release`
  row in path order, and `etc_lsb-release` sorts before `etc_os-release`,
  so the LSB description would otherwise outrank `PRETTY_NAME` on every
  Ubuntu host.
- The conformance gate of the get-sybers standard (DX_DFIR
  `docs/reference/build-and-test.md`): `make conform` (gofmt, vet, build,
  shuffled tests with coverage, `go mod tidy -diff`, a macOS cross-compile, a
  `go:generate` drift check and `scripts/structlint.sh`), `make lint`
  (golangci-lint v2, `.golangci.yml`) and `make vuln` (govulncheck), run by the
  `CI` workflow on pull requests and `main` with `all_green` as the one
  required status check.
- Repository hygiene: `.editorconfig`, `.gitattributes`, `.shellcheckrc`,
  Dependabot (actions and Go modules, weekly, grouped), `CODEOWNERS`, a
  security policy and a pull-request template.

### Fixed

- The findings the new lint gate surfaced: gofmt and import grouping on five
  files, unchecked best-effort writes made explicit, and two local names that
  shadowed the `real` and `max` builtins renamed.

## [0.2.1] - 2026-10-03

The last release before this changelog was started; see the git history for
this and the earlier tags.

## [0.2.0] - 2026-10-03

## [0.1.0] - 2026-09-28

[Unreleased]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/godaemonhunter/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Get-Sybers/godaemonhunter/releases/tag/v0.1.0
