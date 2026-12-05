"""Rebuild advisories/nextjs.json from the GitHub Advisory Database (needs `gh`)."""
import json
import pathlib
import subprocess

PACKAGE = "next"
out = subprocess.run(
    ["gh", "api", "--paginate", "--slurp", f"advisories?ecosystem=npm&affects={PACKAGE}&per_page=100"],
    check=True, capture_output=True, encoding="utf-8",
).stdout
items = []
for advisory in (a for page in json.loads(out) for a in page):
    if advisory["withdrawn_at"]:
        continue
    affected = [
        {"range": v["vulnerable_version_range"], "fixed": v["first_patched_version"]}
        for v in advisory["vulnerabilities"] if v["package"]["name"] == PACKAGE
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
target = pathlib.Path(__file__).resolve().parent.parent / "advisories" / "nextjs.json"
target.write_text(
    json.dumps({"package": PACKAGE, "ecosystem": "npm", "advisories": items}, indent=2) + "\n",
    encoding="utf-8", newline="\n",
)
print(f"{len(items)} advisories")
