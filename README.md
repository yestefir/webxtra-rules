# Webxtra WAF rules

Detection rules and vulnerability data for
[Webxtra WAF](https://github.com/yestefir/webxtra).

> **Status: draft.** By default, install updates with `waf --update-rules`.
> Engines that support `rule_updates` can be configured to check for updates
> or install them automatically.

## Contents

| Path | Content | Maintained |
|---|---|---|
| `rules/commons/` | SQL injection, other request and response signatures, and User-Agent patterns | By hand |
| `rules/commons/brute-force/wordpress/` | WordPress login and XML-RPC credential-abuse playbooks | By hand |
| `rules/<framework>/advisories.json` | Published vulnerabilities and affected versions, from the [GitHub Advisory Database](https://github.com/advisories) (CC BY 4.0) | `scripts/sync_advisories.py` |
| `rules/<framework>/protections.yaml` | Which advisories the WAF mitigates, how far, with example requests | By hand |
| `rules/<framework>/info/info.yml` | How the framework and its version are recognised, and which package its advisories come from. Read by the engine through `frameworks_dir` | By hand |
| `rules/<framework>/playbooks/<id>/*.wxs` | Attack playbooks: an attack described as ordered stages, followed per visitor (see the engine's `docs/playbooks.md`). One folder per CVE, or per GHSA id when there is no CVE; `hardening/` holds checks tied to no advisory. Loaded by the engine through `frameworks_dir`; the signed bundle carries it too | By hand |
| `manifest.yaml` | Format version, common rule order, playbook destinations and frameworks | By hand |

Frameworks so far: `nextjs` and `wordpress`. WordPress core has no published advisories, so its folder
holds attack-chain playbooks only (sensitive files, web shells, XML-RPC and login abuse, enumeration, and a
chain that follows password guessing into admin actions) and a `tests.yaml` that `scripts/test_engine.py` replays.
To add one, name it under `frameworks` in the
manifest, write its `info/info.yml`, run the sync script and write its
`protections.yaml`. The signed
bundle carries the general rules and, for each framework, `info.yml`, `advisories.json`
and the playbooks (`protections.yaml` stays in this repository). The engine checks the
framework files before installing them into `<rules_dir>/frameworks`, so set
`frameworks_dir` to that folder when you use `rule_updates`. Engines that predate the
field install only the general rules.

For local development, run `python scripts/rule_sources.py dist/local-rules`
with an empty destination. Use that directory as `rules_dir` and its
`frameworks/` child as `frameworks_dir`. This produces the same layout as a
signed release, including the WordPress playbooks sourced from `commons`.

An advisory is **not covered** unless it is listed under `protections`. Those
under `unmitigated` were reviewed and have no WAF answer; the rest are not yet
reviewed. Even a covered one is a reason to upgrade the application.

## Principles

- Data only. Nothing in this repository is executed by the WAF, and the engine
  ships no framework checks of its own: every protection lives here as a rule
  or a playbook.
- No working exploits. Examples are the smallest harmless request that shows
  what a check matches.
- If the application version is unknown, a protection applies.
- A protection is listed only when the advisory text supports it.

## Testing

CI builds the engine and replays `tests/requests.yaml` and the examples in each
`protections.yaml` against it; a release is signed only if that passes. Locally:

```sh
python scripts/test_engine.py path/to/waf
```

The test server also sends harmless responses containing fabricated secrets or
error messages and checks that the WAF withholds them. Run just those checks
with `python scripts/test_engine.py path/to/waf --responses-only`.

## Releasing

For a stable release, push a whole-number tag such as `v5` on a commit of
`main`. For an optional hot update, tag a policy change with the next revision
of the current stable version, such as `v4.1`, `v4.2`, or `v4.103`. Hot
releases are marked as prereleases. A new stable version starts its own
sequence at revision 1.

GitHub Actions tests, waits for approval, signs `bundle.json` with the Ed25519 key kept in the
`release` environment and publishes it. `signing.pub` is the public half; the
engine has it built in. Anyone who can push a tag here can publish rules, so
protect the account accordingly.

Only engines that support hot packages and have
`WAF_HOT_RULES_SET_ENABLED=true` follow the hot channel automatically.
Stable bundles retain format 1. Hot bundles use format 2 with a numeric
`version` and `revision` in the signed payload.

## Contributing

```sh
python scripts/validate.py          # needs PyYAML
python scripts/sync_advisories.py   # needs an authenticated gh
```

The validation checks structure and references. It does not run the examples
against the engine.

## License

Webxtra Rules is licensed under the [MIT License](LICENSE). Upstream advisory
data is licensed under CC BY 4.0.
