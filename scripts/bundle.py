"""Write dist/bundle.json for the release given as the only argument.

The bundle carries the general rules in `files` and, for each framework in the
manifest, what the engine reads from `frameworks_dir` in `frameworks`:
info/info.yml, advisories.json and every playbook. `protections.yaml` is for
this repository's own checks and stays out. Engines that predate the
`frameworks` field ignore it and keep installing the general rules.
"""
import json
import pathlib
import sys

import yaml

root = pathlib.Path(__file__).resolve().parent.parent
manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8"))

frameworks = {}
for name in manifest.get("frameworks", []):
    folder = root / "rules" / name
    paths = [folder / "info" / "info.yml", folder / "advisories.json", *sorted(folder.glob("playbooks/*/*.wxs"))]
    for path in paths:
        frameworks[path.relative_to(root / "rules").as_posix()] = path.read_text(encoding="utf-8")

bundle = {
    "format": manifest["format"],
    "version": int(sys.argv[1]),
    "files": {pathlib.Path(p).name: (root / p).read_text(encoding="utf-8") for p in manifest["general"]},
    "frameworks": frameworks,
}
(root / "dist").mkdir(exist_ok=True)
text = json.dumps(bundle, ensure_ascii=False)
if len(text.encode("utf-8")) > 4 << 20:
    sys.exit("bundle.json is over the 4 MiB the engine accepts")
(root / "dist" / "bundle.json").write_text(text, encoding="utf-8", newline="\n")
