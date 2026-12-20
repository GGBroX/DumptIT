# DUMP-READABLE-01-A — Codec contract

Status: isolated prototype, not wired to Export / Import / Diff / Compression UI.

## Wire format

The complete archive is UTF-8 bytes and begins with `DUMPIT-READABLE/1\n`.
Control records are ASCII terminated by LF. The manifest consists of `FILES N`
and exactly N `@FILE` JSON control records containing `id`, `path`, `bytes`,
`sha256`, and `ref` (null or a backward reference to a prior identical file).

After the manifest, for each listed file, the archive contains either:

- `@DATA ID N\n`, exactly N raw UTF-8 source bytes, a framing LF, then
  `@END ID\n`;
- `@REF ID TARGET\n`, if its content is byte-identical to a prior file.

The archive terminates with `@DONE\n` and no trailing data. The framing LF
following a `@DATA` payload is not part of the source file; the length in bytes
unambiguously delimits even source code containing `@END`, `@DONE` or `@FILE`.

The archive does not normalize whitespace, line endings, BOM or content. Paths
are relative POSIX-style paths. Entries must be UTF-8 decodable, with an
optional UTF-8 BOM; files with incompatible encodings must fail explicitly.

Deterministic output order: Unicode code-point sort of relative paths.
Duplicate content is represented by a backward reference, but file names and
hashes remain explicit in the manifest.

## Security and fidelity

- SHA-256 verified for each decoded file, including references.
- Case-insensitive path duplicates, parent traversal, Windows device names,
  absolute paths and invalid Windows components refused.
- Bounded number of files, individual file sizes and total original bytes.
- No filesystem writes during decoding. `restore_readable` validates the whole
  archive first, then writes into an empty directory only; it is an optional
  helper, not connected to the existing Import implementation.
- No compression, chunk-level deduplication, source minification or Base64.

## Integration deferred

`DUMP-READABLE-01-B/C` must address export pipeline integration, Import/Diff,
compression menu value `dump`, profile persistence, and correct output extension.
The current standalone module must not be interpreted as a feature available in
DumpIt's UI. Benchmarks and wider acceptance are deferred to `01-D`.
