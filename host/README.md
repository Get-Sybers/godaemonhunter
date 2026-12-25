# `godaemonhunter gohost` — host identity and storage mapping

Part of the Linux matrix ([docs/linux](https://github.com/Get-Sybers/GoDFIR-toolz/blob/main/docs/linux/README.md)), built on
the shared [`pinfo`](https://github.com/Get-Sybers/gopinfo) module: batch runtime, record envelope and
rule-2 provenance stamping come from the module, not a copied `batch.go`.

Extracts the facts that anchor every other record:

- **Who the host is** — `etc/os-release` (Name/ID/VersionID/PrettyName +
  every other key), `etc/hostname`, `etc/machine-id` (32-hex, joins
  gojournal's `MachineID`), `etc/timezone` and a staged `etc/localtime`
  (the TZif v2+ trailing POSIX rule; the symlink's zone *name* is lost in
  staging and honestly absent), `locale.conf`/`default/locale`.
- **How volumes map to names** — the role a drive serial plays on Windows:
  `etc/fstab` rows tie a durable volume identity (`UUID=`, `LABEL=`,
  `PARTUUID=`, `/dev/disk/by-uuid/…`, split into `SpecType` + `UUID`/
  `Label`) to its `MountPoint`, type and options; `etc/crypttab` rows tie
  an encrypted backing device to its `MapperName` and key source.

Extraction only (docs/linux §4.1, the rules): *applying* the timezone to
naive log timestamps, and *joining* a UUID to a volume (`Origin.FSUUID`
from the access layer's manifest) or to a mapper name, is byakugan's.

Records carry the pinfo envelope (`Tool`, `ToolVersion`, `RecordType`,
`SourceFilename`, `SourceModified`, `EventTime` UTC, `TimeKind`, and
`Origin`/`Snapshot`/`Residue` when a stage manifest resolves them). The
declared record fields are in [`contract.yml`](../contract.yml).

As `godaemonhunter gohost` with nothing further, the [one binary](../README.md) runs this parser's container-framework batch mode: it
reads the `GOHOST_*` environment, finds every recognised host-config file
under the input tree, writes one output folder per file and prints exactly
one JSON summary line on stdout.

## Input

The evidence tree at `GOHOST_INPUT_DIR` (default `/input`), mounted
read-only. A `materialise.jsonl` manifest at the input root, when present,
is joined onto every record as `Origin`/`Snapshot`/`Residue`.

## Env

| Variable | Default | Meaning |
| --- | --- | --- |
| `GOHOST_INPUT_DIR` | `/input` | the evidence tree, recursed |
| `GOHOST_OUT_DIR` | `/output` | output root, one folder per input file |
| `GOHOST_KNOWLEDGE_DIR` | `/knowledge` | the Layer-1 knowledge store (optional ro mount); absent = no enrichment |
| `GOHOST_WORK_DIR` | `/work` | scratch (writable tmpfs); gohost needs none but honours it |
| `GOHOST_FORCE` | `0` | `1/true/yes/on`: rerun items that already have valid output |
| `GOHOST_LOG_LEVEL` | `info` | `error\|warn\|info\|debug`, stderr only |

## Output

`<OUT_DIR>/<item>/gohost.jsonl`, one folder per input file; `RecordType`
is `os_release`, `hostname`, `machine_id`, `timezone`, `locale`,
`fstab_entry`, `crypttab_entry` or `lsb_release`. An `etc/lsb-release`
(Debian, Ubuntu) is parsed into the `os_release` shape, its `DISTRIB_*`
keys lifted the same way (`DISTRIB_ID` → `Name` and a lower-cased `ID`,
`DISTRIB_RELEASE` → `VersionID`, `DISTRIB_DESCRIPTION` → `PrettyName`).
It is the `os_release` row only when the staged tree has no os-release
identity — `etc/os-release` a symlink into `/usr/lib` whose target the
evidence does not hold, staged as its link text (a UAC collection that
copied `/etc` alone) — and an `lsb_release` row otherwise, so the
knowledge store's `OS` stays `PRETTY_NAME` where os-release is readable.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success — work done, or already up-to-date and not forced |
| 1 | nothing produced — no host-config files found, or every item failed |
| 2 | config error — bad variable, missing input, unwritable output |
| 3 | partial — at least one item processed, at least one failed |

## Run

```sh
go install github.com/Get-Sybers/godaemonhunter@latest   # -> $(go env GOPATH)/bin/godaemonhunter

# env-driven — set the variables from the Env table above (point the
# *_DIR paths at local directories), then run the sub-tool:
GOHOST_INPUT_DIR=./in GOHOST_OUT_DIR=./out godaemonhunter gohost
```

## argv pass-through (debug only, `godaemonhunter gohost <args>`)

`-f FILE | -d DIR`, `-q`; records stream to stdout. Exit 0 ok / 1 usage or
fatal / 2 at least one file failed. `--version` prints the version;
`--print-contract` prints `contract.yml`.
