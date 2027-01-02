# haproxy-schema

[![License](https://img.shields.io/github/license/Exymat/haproxy-schema)](LICENSE)

Python package that builds HAProxy schemas, language data, and TextMate grammars from `configuration.txt` and `haproxy -dKall` keyword dumps.

| Extension                | Community versions                              | HAProxy Enterprise                       |
| ------------------------ | ----------------------------------------------- | ---------------------------------------- |
| `haproxy-vscode`         | 2.6, 2.8, 3.0, 3.2, 3.4                         | 2.6r1, 2.8r1, 3.0r1, 3.2r1, 3.4r1        |
| `haproxy-extra-versions` | 2.4, 2.5, 2.7, 2.9, 3.1, 3.3, 3.5, 3.6-dev      | 2.4r1, 2.5r1, 2.7r1, 2.9r1, 3.1r1, 3.3r1 |

`haproxy_schema/versions.py` is the source of truth for this table. Release notes are in [CHANGELOG.md](CHANGELOG.md). The package requires Python **3.14**.

CI pins every supported Community release in [`haproxy-releases.json`](haproxy-releases.json):
**2.4.36**, **2.5.14**, **2.6.39**, **2.7.12**, **2.8.35**, **2.9.15**,
**3.0.35**, **3.1.17**, **3.2.31**, **3.3.21**, **3.4.11**, **3.5.2**, and
**3.6-dev2**. Core documentation and keyword dumps were refreshed on **2026-12-25**.
The official HAPEE manuals for **2.4r1**, **2.5r1**, **2.6r1**, **2.7r1**,
**2.8r1**, **2.9r1**, **3.0r1**, **3.1r1**, **3.2r1**, **3.3r1**, and **3.4r1**
are checksum-pinned. Regenerated artifacts use these manuals and the matching
OSS documentation; no historical documentation copies are added.

## What it produces

For each HAProxy release, the `build` command merges two upstream sources:

1. **`configuration.txt`** — section structure, keyword descriptions, argument shapes, ACL/sample references, and rule-action matrices.
2. **`haproxy -dKall`** — the complete keyword inventory emitted by a DEBUG-enabled binary.

## Relationship to haproxy-dconv

`haproxy-schema` **does reuse parts of haproxy-dconv parsing logic**, but it does so by
**vendoring selected rules into this repository** instead of importing `haproxy-dconv`
at runtime.

Upstream reference: [cbonte/haproxy-dconv](https://github.com/cbonte/haproxy-dconv)

- **What is reused:** keyword-line matching/parsing behavior aligned with dconv (see
  `haproxy_schema/dconv_bridge.py`).
- **Why not import dconv directly:** we want deterministic builds with no external
  runtime dependency, and we avoid Python module-name conflicts from dconv's historical
  `parser` package naming.
- **Practical effect:** schema generation still runs only from local `configuration.txt`
  and `dkall` inputs for each version, while keeping behavior compatible with dconv's
  keyword parsing model.

The CLI still exposes `--dconv-path` for compatibility, but this is currently
reserved because the active rules are vendored in-tree.

Outputs (written by `scripts/build-artifacts.sh`, the extension generate scripts, or directly via the CLI):

| Artifact                      | Purpose                                                                                                                                                                                                                                                                                   |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `haproxy-X.Y.schema.json`     | Section/keyword model, statement rules, argument signatures, **`line_layout`** (prefix families, tcp phases, stats socket levels), **`options_with_value`**, enriched **`argument_model.slots.value_kind`**, **`fixed_slots.address_policy`**, sample **`max_args`** — drives diagnostics |
| `haproxy-X.Y.language.json`   | Completion and hover payloads for the VS Code extension                                                                                                                                                                                                                                   |
| `haproxy-X.Y.tmLanguage.json` | Fully generated TextMate grammar for syntax highlighting                                                                                                                                                                                                                                  |
| `coverage-X.Y.json`           | Doc vs dkall gap report (keywords missing from either side)                                                                                                                                                                                                                               |

Sample fetches and converters expose `min_args` and `max_args`. The generator reads
the optional suffix in `-dKall` and accounts for implicit arguments such as the
current backend in `nbsrv`. For Enterprise-only functions it uses the manual's
signature. The `fetch_min_args` and `converter_min_args` validation maps contain
the positive minimums for existing consumers. HAProxy prints converter types in
`output => input` order, so `length: sint => str` becomes `in_type: str` and
`out_type: sint` in the schema.

`semantic_groups.sample_checkpoints` names the columns of
`sample_fetches.*.contexts` in dump order. The generator verifies the legend
against the checkpoint enum in `sample-t.h` and the names in `sample.c`.
Missing metadata or an empty flag list means availability is unknown.
`symbols.sample_fetch_references` and `symbols.sample_converter_references`
describe literal symbol arguments separately, with zero-based argument indexes,
scope, optional proxy capability and qualification (`backend/server` or
`peers/table`). An omitted argument creates no explicit reference.

`validation_rules.action_arguments` describes actions with
unambiguous signatures. Each entry gives the signature, ordered slots,
`min_args`, `max_args` and `supports_condition`. Counts exclude the action
itself, its `parenthesized` argument (as in `set-var(txn.id)`) and a trailing
condition. Consume required slots before looking for `if` or `unless`.
For example, `set-header X-Flag if` uses `if` as the header value.
An optional keyword with `requires_value` takes the following slot with it.
Actions with branching or free-form syntax can have documentation without a
structured model.

Directive and action slots use `value_kind` to distinguish values such as
durations, sizes, header names, sample expressions and log formats. Numeric
`minimum` and `maximum` bounds are inclusive and can differ by release.

### Same-line option constraints

The optional `validation_rules.option_constraints` map contains rules for
`cookie`, `server` and `server-template`. Each rule has a `kind`, ordered
`options`, `severity` and `message`. For `requires_any`, `requires_all` and
`conflicts_with`, the first option requires at least one, requires all or
excludes each of the remaining options, respectively. A `mutually_exclusive`
group allows at most one distinct member.

Read options in order, skipping their arguments. For `cookie`, each modifier
in `value_options` consumes one value. Apply `resets` such as `no-check`
disabling `check`, and clear an option when its value matches `inactive_values`.
Evaluate the resulting set once per statement. For example, `preserve` requires
`insert` or `indirect` in either order. From 3.2, `track` conflicts with
`init-state` except for `none`. When `inherits_from` is
present, seed server options from the applicable `default-server` declarations
before applying options on the server itself. Later declarations affect only
subsequent servers. Skip these checks when a profile omits the map.

### Structured argument grammars

The optional `validation_rules.argument_grammars` map describes branching
directive arguments. Each value is a tagged node with a `type` of `sequence`,
`choice`, `optional`, `repeat`, `literal`, `value`, `unordered` or `condition`.
`sequence` consumes children in order. `choice` selects one branch.
`optional` skips or consumes a whole group. `repeat` repeats a consuming child
between inclusive `min` and optional `max`. `literal` matches one config word.
`value` consumes one word and may carry `value_kind` plus a suggestion `role`.
`unordered` allows independent groups in any supported order. `condition` is
valid only at a terminal boundary and hands `if`/`unless` to the ACL machinery.

Production profiles currently attach grammars for `http-check send` and
`http-check expect` when the parent directive exists and `src/tcpcheck.c`
contains the matching parser. Send is a free-order repeat of `meth`, `uri`,
`uri-lf`, `ver`, `hdr`, `body`, `body-lf` and `comment`. Expect requires exactly
one matcher and allows modifiers before or after it. Other `http-check` and
`tcp-check` subcommands keep the flattened `argument_model` fallback. The
printed send signature still contains a stray `>` after the URI group; that
token is ignored.

### Health-check dependencies

`validation_rules.check_dependencies` describes the protocol selected by
`option` in `defaults`, `listen` and `backend` sections. The active selector
is inherited. The pending warnings are local to the concrete proxy. Replay
declarations in order. A rule in `requires` with a different active selector
sets a pending warning for its protocol. Ignore the flags in `excluded`.
Selecting the matching protocol clears the warning. With `clear_pending` set
to `all`, a protocol switch also clears the other pending warning. From 3.4
the flags are separate (`matching`). An unresolved defaults chain or uncertain
conditional selection cannot establish a definite conflict.

The optional `forbidden_modifiers` list names modifiers that HAProxy rejects
on check selectors, including in disabled sections. An invalid declaration
does not select a protocol.

Evaluate `option_constraints.effective_rules` only after merging the applicable
`default-server` settings with each server or template in declaration order.
For `agent-check`, an explicit `agent-port` takes precedence over the check
`port` even if it is zero. The resulting port must be nonzero. The service
address port does not satisfy this requirement. A later `no-agent-check`
disables the requirement for that server.

### List arguments

A slot with `comma_list: true` consumes one configuration word. An optional
`element_kind` defines the case-sensitive alternatives. `enum` accepts the
listed names, while `ip` and `integer` also allow IP literals or bounded
integers. `exclusive_values` must appear alone. The optional `max_items`,
`max_ip_literals`, `ignore_empty` and `allow_trailing_comma` constraints
follow the individual HAProxy parsers. For example, `init-addr libc,,none`
is accepted while `resolve-opts allow-dup-ip,,ignore-weight` is invalid.

The generated profiles use the default 64-bit threaded build limits for
`bind ... shards`. Custom builds may have a different `MAX_THREADS`. Named
certificate verification errors come from the release's `src/ssl_utils.c`
table and availability can also depend on the linked TLS library.

### Keyword lifecycle and profile comparisons

`validation_rules.lifecycle` is an optional map keyed by syntax group and
name. For example, look up `keywords["bind-process"]` separately from
`bind_options["process"]`. The current profile supplies `deprecated` and
`required_flags`. Confirmed release dates use `introduced_since`,
`deprecated_since`, `removed_since`, `experimental_since` and `stable_since`.
Respect `sections` when present. Only apply a replacement automatically when
`replacement.preserve_arguments` is true. Messages can include migration
advice that requires manual review.

`first_seen` records the earliest continuous observation in our Community
profiles. It cannot establish an introduction or removal date.
`enterprise_only` compares the matching Community and Enterprise editions
of one release. An Enterprise backport can precede a Community introduction.

Compare generated profiles from the two sibling extension checkouts with

```sh
uv run haproxy-schema diff --from 3.2 --to 3.4
uv run haproxy-schema diff --from 3.4 --to 3.4r1 --json --out edition.json
```

Use `--root` to specify the parent of both checkouts. An `absent` result
means the target profile lacks the entry. Only explicit removal metadata
establishes that HAProxy removed it.

After updating the pinned sources, build all profiles, run
`uv run python -m haproxy_schema.lifecycle_catalog`, review the catalog
changes and rebuild the profiles. CI checks the committed catalog with
`--check`. Building a single profile uses the committed copy.

### Compact extension artifacts

`build`, `build-hapee` and `emit-grammar` accept `--compact`. Without it,
JSON remains readable and complete. A standalone compact schema keeps every
field. A compact build with `--language-data-out` produces a matched pair
with `artifact_format` set to `3` in both files. Use version pack API 3 for
these pairs. The TextMate grammar changes only in whitespace and UTF-8 escaping.

In each keyword variant, a missing field from `SCHEMA_VARIANT_FIELDS` or
`LANGUAGE_VARIANT_FIELDS` in `metadata_contract.py` inherits the keyword's
value. Explicit nulls, empty arrays and empty strings override the parent.
The Python schema reader and the editor expand variants on load. When a
sample fetch or converter has no schema description, read it from the
matching language group by name. Keep the two files from the same build.

The extension build scripts select compact output. Run
`uv run python -m haproxy_schema.artifact_sizes --check` from this checkout
after building all profiles. CI checks installed bytes and an estimate of
per-file ZIP compression against each extension's budget. Update the budgets
when changing the set of supported releases.

Versions up to **2.8** use the legacy `configuration.txt` layout: rule actions are listed inline under each proxy keyword in §4.2 rather than in the separate §4.3/§4.4 reference used from 2.9 onward. The parser detects this automatically (`doc_layout.py`, `legacy_action_parser.py`).

## Repository layout

```
haproxy-schema/
  .github/workflows/     # GitHub Actions (build + test per HAProxy release)
  .python-version        # pinned Python for uv and CI (3.14)
  CHANGELOG.md           # release notes
  haproxy-releases.json  # pinned upstream HAProxy tags
  uv.lock                # locked dev dependencies (pytest, pytest-cov)
  haproxy_schema/        # importable package (CLI: uv run haproxy-schema)
    versions.py          # supported Community and Enterprise releases
    lifecycle_catalog.json
    curated_metadata/    # per-release curated schema metadata
    dkall-*.txt          # checked-in -dKall dumps for every Community release
    coverage-*.json      # doc vs dkall gap reports (written by build / build-hapee)
    hapee-module-keywords-3.4r1.json  # overlay fixture for 3.4r1 module keywords
    doc-parse-audit-*.json       # checked-in doc-parse audit snapshots
    schema-fidelity-audit-*.json # checked-in schema-fidelity audit snapshots
    tests/
      _paths.py          # SUPPORTED_VERSIONS and monorepo path helpers
  scripts/               # dkall generation, optional binary install, test runner
```

Dependencies and the virtual environment are managed with [uv](https://docs.astral.sh/uv/). Install uv and Python 3.14, then from the repository root:

```bash
cd haproxy-schema
uv sync --locked --dev
uv run haproxy-schema build --help
uv run pytest
```

`uv run pytest` writes a terminal summary plus HTML (`htmlcov/index.html`) and XML (`coverage.xml`) reports. Current coverage is about **96%**; thresholds are not enforced in CI yet.

## Testing

### Upstream configuration checks

From a source checkout, run `uv run python -m haproxy_schema.validate_corpus`
to check the five core Community releases. Add `--all` for all 13 releases
or repeat `--version 3.2 --version 3.4` to select releases. CI uses `--all`.
The check reads each extension's generated schema and requires both
`tests/conf` and `examples` in the matching sibling HAProxy source tree.
Missing inputs fail the check. It reports unexpected keywords, including
those in examples that also contain known optional or obsolete directives.
Some upstream tests deliberately contain invalid arguments. Run the
extension's `npm run compare:haproxy:matrix` for diagnostic comparisons
with the actual HAProxy binaries.

The suite covers parsing, schema merge, grammar emission, CLI commands, and audit snapshots. Many integration tests are parametrized over every community release listed in `haproxy_schema/versions.py`.

`haproxy_schema/tests/test_per_version.py` runs end-to-end checks for every release: doc parsing, layout detection, schema merge, language data, coverage reports, schema invariants, audit artifacts, and JSON round-trip.

Full runs expect a **monorepo-style sibling layout** under the same parent directory:

| Path                                                                  | Purpose                                                        |
| --------------------------------------------------------------------- | -------------------------------------------------------------- |
| `../haproxy_git/haproxy-<version>/`                                   | upstream `configuration.txt` per release                       |
| `../haproxy-vscode/schemas/haproxy-<version>.schema.json`             | core schema artifacts consumed by grammar and validator tests  |
| `../haproxy-extra-versions/schemas/haproxy-<version>.schema.json`     | Extra Versions schema artifacts for the same tests             |

Tests skip gracefully when a source tree or schema file is missing. To run everything locally, clone [haproxy-vscode](https://github.com/Exymat/haproxy-vscode), [haproxy-extra-versions](https://github.com/Exymat/haproxy-extra-versions), and the HAProxy version repos as siblings (see below), build schemas, then run `uv run pytest`.

From a parent directory that contains these repos, `scripts/test-all.ps1` runs pytest with coverage and, when the sibling extensions are present, grammar checks plus each extension's npm test suite.

## Continuous integration

GitHub Actions workflow [`.github/workflows/test.yml`](.github/workflows/test.yml) runs on every push and pull request (markdown changes are ignored):

| Job                                         | What it does                                                                                                      |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| **Build** (matrix: all 13 Community releases) | Clones the pinned HAProxy source, builds Community and Enterprise artifacts, runs `check-grammar`, and uploads the version artifacts |
| **Tests**                                   | Restores the matrix artifacts, checks the corpus, lifecycle catalog, and artifact budgets, then runs pytest with coverage and pytest-xdist |

CI uses [actions/setup-python](https://github.com/actions/setup-python) with `.python-version`, [astral-sh/setup-uv](https://github.com/astral-sh/setup-uv) (uv **0.13.6**, locked sync, cache enabled), and uploads `coverage.xml` to Codecov. Upstream HAProxy sources are fetched from `git.haproxy.org` at the release tags in [`haproxy-releases.json`](haproxy-releases.json), so snapshot tests use reproducible inputs instead of moving branch heads. Update these tags and review regenerated audit snapshots together when upgrading upstream documentation. The runner writes artifacts under `../haproxy_git/`, `../haproxy-vscode/schemas/`, `../haproxy-vscode/syntaxes/`, `../haproxy-extra-versions/schemas/`, and `../haproxy-extra-versions/syntaxes/`.

## CLI

| Command                 | Description                                                                                                                   |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `build`                 | Merge `configuration.txt` + dkall dump into schema JSON; optionally emit language data, grammar, and coverage report          |
| `build-hapee`           | Parse official HAPEE HTML docs and write schema/language artifacts (`haproxy-X.Yr1.schema.json`) for every supported Enterprise release |
| `emit-grammar`          | Regenerate a fully generated TextMate grammar from an existing schema JSON                                                    |
| `diff`                  | Compare syntax, arguments and lifecycle across two generated release or edition profiles                                       |
| `check-grammar`         | Verify an emitted grammar covers all schema directives (prefix conflicts, missing cache keywords, stale hyphen forms)         |
| `audit-docs`            | Report bind/server/proxy options missing hover documentation                                                                  |
| `doc-parse-audit`       | Audit `configuration.txt` extraction quality for docs, signatures, hover payloads, and action references                      |
| `schema-fidelity-audit` | Audit how completely keyword arguments, nested options, sample functions, and value-taking options are modeled in schema JSON |

The grammar generator is self-contained: it does not fetch or patch any upstream tmLanguage template at build time. Generated grammars point `$schema` to a local sidecar file, `./tmlanguage.schema.json`, which is emitted beside each `haproxy-X.Y.tmLanguage.json`.

Example — build schema for 3.2 (paths assume sibling `haproxy_git/` trees):

```bash
uv run haproxy-schema build --compact \
  --doc ../haproxy_git/haproxy-3.2/doc/configuration.txt \
  --dkall haproxy_schema/dkall-3.2.txt \
  --out ../haproxy-vscode/schemas/haproxy-3.2.schema.json \
  --language-data-out ../haproxy-vscode/schemas/haproxy-3.2.language.json \
  --grammar-out ../haproxy-vscode/syntaxes/haproxy-3.2.tmLanguage.json \
  --coverage-out haproxy_schema/coverage-3.2.json \
  --version 3.2
```

Each supported HAPEE release is built as a complete OSS-base overlay: community keywords/actions/sample functions are preserved, the Enterprise **core** manual overrides or extends them, and optional-module syntax that cannot appear in the OSS `-dkall` dump is applied from a versioned overlay. That overlay covers WAF and response-body injection in every supported release, UDP from 2.8r1, SAML/Captcha/Bot Management from 3.0r1, OIDC/RHI/OpenTelemetry from 3.2r1, and 3.4r1 additions such as programmable UDP, WAF `iwe`/`crs` directives, Captcha 3.3/3.4 options, and `crt-store` `update`. Completeness stops at the core manual plus that overlay: generation does not run `hapee-lb -dKall`, and it does not fully ingest optional module reference pages. The VS Code extensions load `haproxy-X.Yr1` schema, language, and grammar files when `haproxy.edition` is `hapee`. `--grammar-out` should target `haproxy-X.Yr1.tmLanguage.json`, never the community `haproxy-X.Y.tmLanguage.json` files. HAProxy **3.5** and **3.6-dev** have no Enterprise edition.

| HAPEE | OSS base | Ships in                 | Schema / language / grammar files                                                           | Docs                                                                        |
| ----- | -------- | ------------------------ | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| 2.4r1 | 2.4      | `haproxy-extra-versions` | `haproxy-2.4r1.schema.json`, `haproxy-2.4r1.language.json`, `haproxy-2.4r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/2-4r1/` |
| 2.5r1 | 2.5      | `haproxy-extra-versions` | `haproxy-2.5r1.schema.json`, `haproxy-2.5r1.language.json`, `haproxy-2.5r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/2-5r1/` |
| 2.6r1 | 2.6      | `haproxy-vscode`         | `haproxy-2.6r1.schema.json`, `haproxy-2.6r1.language.json`, `haproxy-2.6r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/2-6r1/` |
| 2.7r1 | 2.7      | `haproxy-extra-versions` | `haproxy-2.7r1.schema.json`, `haproxy-2.7r1.language.json`, `haproxy-2.7r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/2-7r1/` |
| 2.8r1 | 2.8      | `haproxy-vscode`         | `haproxy-2.8r1.schema.json`, `haproxy-2.8r1.language.json`, `haproxy-2.8r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/2-8r1/` |
| 2.9r1 | 2.9      | `haproxy-extra-versions` | `haproxy-2.9r1.schema.json`, `haproxy-2.9r1.language.json`, `haproxy-2.9r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/2-9r1/` |
| 3.0r1 | 3.0      | `haproxy-vscode`         | `haproxy-3.0r1.schema.json`, `haproxy-3.0r1.language.json`, `haproxy-3.0r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/3-0r1/` |
| 3.1r1 | 3.1      | `haproxy-extra-versions` | `haproxy-3.1r1.schema.json`, `haproxy-3.1r1.language.json`, `haproxy-3.1r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/3-1r1/` |
| 3.2r1 | 3.2      | `haproxy-vscode`         | `haproxy-3.2r1.schema.json`, `haproxy-3.2r1.language.json`, `haproxy-3.2r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/3-2r1/` |
| 3.3r1 | 3.3      | `haproxy-extra-versions` | `haproxy-3.3r1.schema.json`, `haproxy-3.3r1.language.json`, `haproxy-3.3r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/3-3r1/` |
| 3.4r1 | 3.4      | `haproxy-vscode`         | `haproxy-3.4r1.schema.json`, `haproxy-3.4r1.language.json`, `haproxy-3.4r1.tmLanguage.json` | `https://www.haproxy.com/documentation/haproxy-configuration-manual/3-4r1/` |

```bash
uv run haproxy-schema build-hapee --compact \
  --hapee-version 3.2r1 \
  --fetch \
  --dkall haproxy_schema/dkall-3.2.txt \
  --out ../haproxy-vscode/schemas/haproxy-3.2r1.schema.json \
  --language-data-out ../haproxy-vscode/schemas/haproxy-3.2r1.language.json \
  --grammar-out ../haproxy-vscode/syntaxes/haproxy-3.2r1.tmLanguage.json \
  --coverage-out haproxy_schema/coverage-3.2r1.json
```

`--fetch` downloads the HAPEE configuration manual HTML (old dconv renderer, not `/new/`). Its SHA-256 is pinned per release, so an upstream edit fails the build until reviewed; `--allow-unpinned-html` exists only for custom fixtures and parser development. Full HTML is cached locally and not committed. From **haproxy-vscode**, `npm run generate:schema:hapee` rebuilds the five core HAPEE schema, language, and grammar files through the locked `uv` environment. From **haproxy-extra-versions**, `npm run generate` rebuilds that pack, including its Enterprise profiles.

```bash
uv run haproxy-schema doc-parse-audit \
  --doc ../haproxy_git/haproxy-3.2/doc/configuration.txt \
  --dkall haproxy_schema/dkall-3.2.txt \
  --version 3.2 \
  --out haproxy_schema/doc-parse-audit-3.2.json

uv run haproxy-schema schema-fidelity-audit \
  --doc ../haproxy_git/haproxy-3.2/doc/configuration.txt \
  --dkall haproxy_schema/dkall-3.2.txt \
  --version 3.2 \
  --out haproxy_schema/schema-fidelity-audit-3.2.json
```

## Regenerate dkall dumps

Requires a DEBUG-enabled `haproxy` binary (Debian/Ubuntu packages usually work, or `scripts/install-haproxy-binary.sh`).

```bash
./scripts/generate-dkall.sh 2.6
./scripts/generate-dkall.sh 3.2
./scripts/generate-dkall.sh 3.4
```

Pass any Community version from `haproxy_schema/versions.py`, including the Extra Versions releases. On Windows, the same script runs inside WSL via `scripts/generate-dkall.ps1` (used by `npm run generate:dkall:*` in **haproxy-vscode**).

**HAProxy 3.4** must be built with OpenSSL so `server`/`bind` TLS keywords appear in the dkall dump (Debian packages for 3.0/3.2 are fine as-is):

```bash
./scripts/build-haproxy-3.4.sh   # USE_OPENSSL=1 → haproxy_schema/bin/haproxy-3.4
./scripts/generate-dkall.sh 3.4
```

For older releases, build or install matching binaries from `haproxy_git/haproxy-<version>/` (or use a system package of the correct release).

If a parent directory also contains `haproxy_git/haproxy-<version>/`, the script uses that tree’s `tests/conf/basic-check.cfg` when it produces a dump; otherwise it falls back to `/dev/null` (non-zero exit is normal). Version-specific binaries in `haproxy_schema/bin/haproxy-<ver>` are used when present (`install-haproxy-binary.sh` for 3.0/3.2; `build-haproxy-3.4.sh` for 3.4).

### Extra versions

`scripts/build-haproxy.sh <version> <source-dir>` builds a suitable DEBUG binary for any version. HAProxy 2.4 and 2.5 have no `-dK` option, so apply the matching patch from [`scripts/patches`](scripts/patches/README.md) first. `scripts/build-artifacts.sh <version>` then clones the pinned source if needed and writes the artifacts, including the Enterprise ones, into the extension that ships them.

## VS Code extension

The **haproxy-vscode** and **haproxy-extra-versions** extensions consume generated `schema.json`, `language.json`, and grammar files. Clone the repositories as siblings under the same parent directory:

```
parent/
  haproxy-schema/
  haproxy-vscode/
  haproxy-extra-versions/  # optional
  haproxy_git/             # haproxy-2.4/, haproxy-2.6/, haproxy-3.0/, … for doc sources and integration tests
```

Schema build and full test instructions live in the [haproxy-vscode README](https://github.com/Exymat/haproxy-vscode). From the parent directory:

```powershell
.\haproxy-schema\scripts\test-all.ps1
```

This runs `uv run pytest` (with coverage), then `check-grammar` for each built schema in the sibling extensions, then `npm test` in **haproxy-vscode** and **haproxy-extra-versions** when those checkouts are present.

---

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party attributions.

## Data sources

Build outputs combine factual keyword inventories and documentation excerpts from upstream HAProxy releases:

| Source               | Origin                                                                                    | Upstream license |
| -------------------- | ----------------------------------------------------------------------------------------- | ---------------- |
| `configuration.txt`  | Official HAProxy configuration reference per release                                      | GPL-2.0-or-later |
| `haproxy -dKall`     | Keyword dump from a DEBUG-enabled HAProxy binary                                          | GPL-2.0-or-later |
| Keyword-line parsing | Adapted from [haproxy-dconv](https://github.com/cbonte/haproxy-dconv) (`dconv_bridge.py`) | Apache-2.0       |

This tooling is independent of the HAProxy program itself; it does not link to or embed HAProxy binaries in its source tree.
