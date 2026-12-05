"""Rebuild rules/<framework>/advisories.json from the GitHub Advisory Database (needs `gh`)."""
import json
import pathlib
import subprocess

import yaml

root = pathlib.Path(__file__).resolve().parent.parent
manifest = yaml.safe_load((root / "manifest.yaml").read_text(encoding="utf-8"))


def sync(framework, ecosystem, package):
    out = subprocess.run(
        ["gh", "api", "--paginate", "--slurp",
         f"advisories?ecosystem={ecosystem}&affects={package}&per_page=100"],
        check=True, capture_output=True, encoding="utf-8",
    ).stdout
    items = []
    for advisory in (a for page in json.loads(out) for a in page):
        if advisory["withdrawn_at"]:
            continue
        affected = [
            {"range": v["vulnerable_version_range"], "fixed": v["first_patched_version"]}
            for v in advisory["vulnerabilities"] if v["package"]["name"] == package
        ]
        items.append({
            "id": advisory["ghsa_id"],
            "cve": advisory["cve_id"],
            "severity": advisory["severity"],
            "published": advisory["published_at"][:10],
            "summary": advisory["summary"].strip(),
            "url": advisory["html_url"],
            "affected": affected,
        })
    items.sort(key=lambda a: (a["published"], a["id"]), reverse=True)
    document = {"package": package, "ecosystem": ecosystem, "advisories": items}
    target = root / "rules" / framework / "advisories.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{framework}: {len(items)} advisories")


for name, spec in manifest["frameworks"].items():
    sync(name, spec["ecosystem"], spec["package"])
