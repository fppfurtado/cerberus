# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). The contract each version builds is
[`specs/sensitive-database-source.spec.md`](specs/sensitive-database-source.spec.md).

## [0.3.0] - 2026-12-22

Builds Spec v1.9.

### Added

- `cerberus hook antigravity`: the hook's rules for Antigravity (`agy`) sessions, reading agy's pre-tool
  event and answering in its format (#33).
- `doctor`: where agy is in use, reports the Antigravity hook's registration in
  `~/.gemini/config/hooks.json` under `antigravity_hook` (#33).

## [0.2.0] - 2026-12-12

Builds Spec v1.8 (v1.6, v1.7 and v1.8 since 0.1.0).

### Changed

- Configuration: an unknown key in `connections.toml` (top level, connection or `policy`) is refused as
  `config.invalid`, naming it; a misspelled policy key no longer turns the policy off (#15).
  `client_encoding` `SQL_ASCII` or `auto` is refused, and so is a connection that is not a table or a file
  that is not UTF-8. The `passfile`/`deny_paths` messages now say a bare `~` is
  accepted, as it always was.
- Hook: an event it cannot read, or a failure inside it, is denied for a tool it serves and answers
  nothing otherwise, never with a traceback; a `Read`/`Edit` whose path is not a string was let through
  before (#16).
- Hook: a denial says what matched, the connection's host or the `hook_match` string, or the protected
  path the command names (#19).
- Configuration: a `connections.toml` that cannot be read (a directory, no read permission) is refused as
  `config.invalid`, naming the error class, instead of `internal.error`; `doctor` now says what is wrong.
  With no configuration directory (`XDG_CONFIG_HOME` unset or empty and no home directory — no `HOME`, no
  passwd entry — or a `XDG_CONFIG_HOME` starting with a `~` that cannot be expanded), a command refuses
  with `config.missing` saying why; with no home directory, a `~` path in a declaration is `config.invalid` (#27).
- Hook: a process with no home directory no longer denies every call; it protects what it can still
  locate (#27).
- Hook: with a connections file that parses but holds an invalid declaration, the hook also takes the
  strings of connection tables inside a `[[connection.NAME]]` or `connection` array; 0.1.0 skipped them.
- `psycopg` pinned to 3.3.10, which decodes `json`/`jsonb` in the connection's encoding
  (psycopg/psycopg#1504, #7). cerberus keeps returning a value of either type as the server's text, now a
  stated choice (Spec v1.6) with its own test; the output does not change.

### Added

- `doctor` lists bare `hook_match` names of a path the hook already protects
  (`hook_match_naming_protected_paths`), which deny every command that merely mentions the name (#19).

## [0.1.0] - 2026-11-19

The first release: the first build of the `sensitive-database-source` Spec (v1.5), deployed and replayed
on its case study (fppfurtado/iris#34).

### Added

- `cerberus query`: one guarded `SELECT` on a read connection, in a read-only transaction, with the write
  guarantee established on the server (`server-enforced` on a standby, `client-requested` on a primary)
  and stated on every result and refusal; a connection weaker than declared is refused before any
  statement of the query is sent.
- Statement gate on PostgreSQL's own grammar (`pglast`), and a function and operator allowlist: built-ins
  pass unless denylisted; anything defined outside `pg_catalog` needs `allow_functions`.
- Read-surface policy: `deny_relations` and per-table column lists, applied to what the query names, to
  the dependency closure of every view it names and to the relations its plan scans.
- Server-side time bound (`statement_timeout`, `lock_timeout`), and the declared client encoding and search
  path, per connection.
- `cerberus run-script`: a script on a `writable` connection, always rolled back; `--commit` only after a
  confirmation typed on a terminal, recorded in `commits.jsonl` before the commit; `--encoding` for
  scripts not in UTF-8.
- `cerberus connections` and `cerberus doctor` (credential custody, other holders of a custody password,
  the hook's registration).
- `cerberus hook claude-code`: refuses a direct database client aimed at a declared connection, and an
  agent's file read, search or shell command that names a holder of a connection's password.
- `cerberus --version`.

### Known residual risks

Listed in the README and, in full, in the Spec's Cross-cutting section.

[0.3.0]: https://github.com/fppfurtado/cerberus/releases/tag/v0.3.0
[0.2.0]: https://github.com/fppfurtado/cerberus/releases/tag/v0.2.0
[0.1.0]: https://github.com/fppfurtado/cerberus/releases/tag/v0.1.0
