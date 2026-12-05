"""Write dist/bundle.json for the release given as the only argument."""
import json
import pathlib
import sys

import yaml

root = pathlib.Path(__file__).resolve().parent.parent
manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8"))
bundle = {
    "format": manifest["format"],
    "version": int(sys.argv[1]),
    "files": {pathlib.Path(p).name: (root / p).read_text(encoding="utf-8") for p in manifest["general"]},
}
(root / "dist").mkdir(exist_ok=True)
(root / "dist" / "bundle.json").write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8", newline="\n")
