"""Write dist/bundle.json for the release given as the only argument.

The bundle carries the general rules in `files` and, for each framework in the
manifest, what the engine reads from `frameworks_dir` in `frameworks`:
info/info.yml, advisories.json and every playbook. `protections.yaml` is for
this repository's own checks and stays out. Engines that predate the
`frameworks` field ignore it and keep installing the general rules.
"""
import json
import pathlib
import re
import sys

import yaml
from rule_sources import common_rules, framework_files

root = pathlib.Path(__file__).resolve().parent.parent
manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8"))

match = re.fullmatch(r"([1-9][0-9]*)(?:\.([1-9][0-9]*))?", sys.argv[1])
if not match or any(int(part) >= 1 << 64 for part in match.groups() if part):
    sys.exit("rules version must be N or N.R with positive integer components")
version, revision = match.groups()
bundle = {
    "format": manifest["format"] if revision is None else manifest["hot_format"],
    "version": int(version),
    "files": {
        name: yaml.safe_dump(document, allow_unicode=True, sort_keys=False)
        for name, document in common_rules(manifest)
    },
    "frameworks": dict(framework_files(manifest)),
}
if revision is not None:
    bundle["revision"] = int(revision)
(root / "dist").mkdir(exist_ok=True)
text = json.dumps(bundle, ensure_ascii=False)
if len(text.encode("utf-8")) > 4 << 20:
    sys.exit("bundle.json is over the 4 MiB the engine accepts")
(root / "dist" / "bundle.json").write_text(text, encoding="utf-8", newline="\n")
