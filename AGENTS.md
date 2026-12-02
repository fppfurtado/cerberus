# AGENTS.md — cerberus

## What cerberus is

**cerberus** is a small Python CLI that sits between AI agents and confidential PostgreSQL databases. It
is the only holder of the database credentials and the only path an agent's SQL takes to a declared
connection: reads run in a read-only transaction with a stated write guarantee, a column-level read
policy and a server-side time bound; scripts on a writable test database run only inside a transaction
that is rolled back. The contract is `specs/sensitive-database-source.spec.md`; the problem and
requirements live in fppfurtado/iris (`briefs/`, `prds/`, item iris#34).

## Language

Project language is **English** — code, comments, CLI help, docs and commit messages.

## Instance data never enters this repository

No host, database, schema, table or column name of a real instance appears in code, tests, fixtures,
docs or commit messages. Tests run against the synthetic primary and standby the fixture starts
(`tests/conftest.py`). The connection declarations live only in the configuration directory (`$XDG_CONFIG_HOME/cerberus/`, `~/.config/cerberus/` by default).

## Building against a deployed artifact

When code recognizes or checks something that already exists deployed (a hook registration in the
operator's settings, a connections file rendered by the dotfiles), read the deployed form first and put
it, verbatim with only its paths substituted, among the test cases. The v1.3 `doctor` was specified and
tested from the plain `cerberus hook claude-code` form and missed the guarded form the deployment uses
(fixed in Spec v1.4). A recognizer also needs its negative cases tested: a widening that accepts the
deployed form can accept a form that never runs (v1.4's first blind read).
