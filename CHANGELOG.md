# Changelog

All notable changes to **haproxy-schema**.

## 1.5.0

- Added optional `validation_rules.argument_grammars` for structured directive syntax. Each entry is a tagged recursive node (`sequence`, `choice`, `optional`, `repeat`, `literal`, `value`, `unordered`, `condition`) keyed by the canonical multiword directive.
- Production grammars cover `http-check send` and `http-check expect` when the release parser supports those forms. Flattened `argument_model` slots stay in place for older consumers. Pack API and `artifact_format` remain 3.
- Suggestion roles such as `http-method`, `uri` and `status-list` live on `role`. Existing `ArgumentValueKind` values are unchanged.

## 1.4.2

- Added `check_dependencies.forbidden_modifiers` for check selectors that reject `no` and `default`.
- Added `option_constraints.effective_rules` for checks that require inherited settings. Both `server` and `server-template` now describe the port requirement for `agent-check` and the `no-agent-check` reset.
- Regenerated source provenance for all 13 Community releases.

## 1.4.1

- Added `validation_rules.check_dependencies` for HTTP and TCP check activation. It records protocol selectors, excluded flags and how each release clears pending warnings.
- Server and server-template rules now identify `default-server` as the source of inherited options.

## 1.4.0

- Added optional `validation_rules.option_constraints` metadata for `cookie`, `server` and `server-template`. It describes same-line requirements, conflicts, mutually exclusive groups and overrides derived from the release's parser.
- Corrected `track` to take one server reference, including a qualified `backend/server` target. Consumers can now recognize options that follow the target.

## 1.3.2

- Added `validate_corpus` to check upstream `tests/conf` and `examples` against the generated extension schemas. CI runs the check for all 13 Community releases.
- Missing sibling HAProxy source trees fail the check. Unexpected keywords are reported, including those in examples that also contain known optional or obsolete directives.

## 1.3.1

- Modeled comma-separated list arguments with `comma_list`, `element_kind`, exclusive values, item limits, IP literal limits, empty items and trailing commas. `init-addr libc,,none` is accepted; `resolve-opts allow-dup-ip,,ignore-weight` is invalid.
- Generated profiles use the default 64-bit threaded build limits for `bind ... shards`. Named TLS verification errors come from each release's `src/ssl_utils.c` table.

## 1.3.0

- Added `validation_rules.lifecycle` with deprecation, required flags, confirmed release dates, replacements and migration advice. `first_seen` records the earliest continuous observation in the Community profiles. `enterprise_only` compares the matching Community and Enterprise editions of one release.
- Added the `diff` command to compare syntax, arguments and lifecycle across two generated release or edition profiles.
- CI checks the committed lifecycle catalog. Building a single profile uses that catalog.

## 1.2.1

- `build`, `build-hapee` and `emit-grammar` accept `--compact`. A compact schema and language pair uses `artifact_format` 3 and version pack API 3.
- Added artifact size checks for installed bytes and estimated ZIP compression against each extension's budget.

## 1.2.0

- Added `validation_rules.action_arguments` for actions with unambiguous signatures, including ordered slots, `min_args`, `max_args` and `supports_condition`.
- Directive and action slots use `value_kind` for durations, sizes, header names, sample expressions and log formats. Numeric `minimum` and `maximum` bounds are inclusive and can differ by release.

## 1.1.0

- Added `semantic_groups.sample_checkpoints` for the columns of `sample_fetches.*.contexts`. The generator verifies the legend against `sample-t.h` and `sample.c`.
- Added `symbols.sample_fetch_references` and `symbols.sample_converter_references` for literal symbol arguments, including scope and qualification.

## 1.0.9

- Sample fetches and converters expose `min_args` and `max_args`. The generator reads the optional `-dKall` suffix and accounts for implicit arguments such as the current backend in `nbsrv`.
- Added `fetch_min_args` and `converter_min_args`. Converter types are stored as input and output, so `length: sint => str` becomes `in_type: str` and `out_type: sint`.

## 1.0.8

- Parse dotted predefined ACLs such as `HTTP_1.0`. Keep HAPEE HTML chapter boundaries and See-also prose. Record TCP action columns that omit the TCP prefix.
- Filter unregistered OSS `wurfl-*` keywords. Emit grammar `mode` values from `runtime_modes`. Include `cache`, `resolvers` and HAPEE module sections in `named_sections`.

## 1.0.7

- `filter-config` and `filter-sequence` argument models support variadic parameter lists and order expressions.
- Literal legacy log format strings are excluded from alias parsing.

## 1.0.6

- Added Community and Enterprise profiles for 2.4, 2.5, 2.7, 2.9, 3.1, 3.3, 3.5 and 3.6-dev, plus HAPEE 2.4r1, 2.5r1, 2.7r1, 2.9r1, 3.1r1 and 3.3r1.
- Added build scripts for those extra versions, including `-dK` patches for HAProxy 2.4 and 2.5.

## 1.0.5

- Refreshed Community documentation and keyword dumps from **2.6.39**, **2.8.35**, **3.0.35**, **3.2.31** and **3.4.11**.
- Expanded Enterprise overlays for OpenTelemetry, 51Degrees, WAF, Captcha and 3.4r1 additions such as programmable UDP, WAF `iwe`/`crs` directives and `crt-store` `update`.
- `build-hapee` writes coverage reports for the HAPEE profiles.

## 1.0.4

- Tightened TextMate grammar comment and filename matching so whole-line comments stay efficient and filenames match more accurately.

## 1.0.3

- Refreshed Community documentation and keyword dumps from **2.6.37**, **2.8.33**, **3.0.32**, **3.2.28** and **3.4.9**.
- Covered 51Degrees keywords, HTTPClient tuning documentation, and unregistered compile-time keywords.

## 1.0.2

- Refreshed Community documentation and keyword dumps from **2.6.35**, **2.8.31**, **3.0.30**, **3.2.26** and **3.4.7**. HAPEE manuals were fetched again and checked against their pinned checksums.
- CI pins those HAProxy release tags. The project requires Python 3.14. Version 1.0.1 was skipped.

## 1.0.0

- First stable release. Builds Community schemas, language data and grammars for 2.6, 2.8, 3.0, 3.2 and 3.4, and HAPEE artifacts for 2.6r1 through 3.4r1.
- HAPEE generation parses the official HTML manuals, with checksum-pinned `--fetch`. HTML parsing keeps keyword signatures, usage tables and sample descriptions.
- Added the TypeScript schema contract used by the VS Code extension.

## 0.1.0

- First packaged release. The `uv` project builds HAProxy 2.6, 2.8, 3.0, 3.2 and 3.4 schemas, language data and TextMate grammars from `configuration.txt` and `haproxy -dKall`.
