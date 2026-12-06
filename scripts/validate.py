"""Structural checks. Engine behaviour is not exercised here."""
import json
import pathlib
import sys

import yaml

root = pathlib.Path(__file__).resolve().parent.parent
errors = []


def load(name):
    text = (root / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else yaml.safe_load(text)


manifest = load("manifest.yaml")
seen = set()
for name in manifest["general"]:
    doc = load(name)
    if doc.get("version") != 1 or doc.get("kind") not in {"request", "response", "user_agents"}:
        errors.append(f"{name}: bad version or kind")
    for rule in doc.get("patterns") or []:
        missing = [k for k in ("name", "category", "severity", "pattern") if not rule.get(k)]
        if missing:
            errors.append(f"{name}: {rule.get('name')}: missing {missing}")
        if rule.get("name") in seen:
            errors.append(f"{name}: duplicate rule {rule['name']}")
        seen.add(rule.get("name"))

total = 0
for framework in manifest["frameworks"]:
    known = set()
    name = f"rules/{framework}/advisories.json"
    for item in load(name)["advisories"]:
        known.add(item["id"])
        if not item["affected"]:
            errors.append(f"{name}: {item['id']}: no affected range")
    total += len(known)

    name = f"rules/{framework}/protections.yaml"
    doc = load(name)
    for entry in doc["protections"]:
        label = f"{name}: {entry['advisory']}"
        if entry["advisory"] not in known:
            errors.append(f"{label}: unknown advisory")
        if entry["coverage"] not in {"full", "partial"}:
            errors.append(f"{label}: bad coverage")
        if not entry["checks"] or set(entry["checks"]) - set(doc["engine_checks"]):
            errors.append(f"{label}: unknown check")
        if not (entry.get("tests", {}).get("block") and entry["tests"].get("allow")):
            errors.append(f"{label}: needs block and allow examples")
    spec = manifest["frameworks"][framework]
    for path in spec.get("playbooks", []):
        source = (root / "rules" / framework / path)
        if not source.is_file():
            errors.append(f"{framework}: playbook {path} is missing")
    protected = {entry["advisory"] for entry in doc["protections"]}
    for entry in doc.get("unmitigated") or []:
        label = f"{name}: {entry['advisory']}"
        if entry["advisory"] not in known or entry["advisory"] in protected:
            errors.append(f"{label}: unknown or also listed as protected")
        if not entry.get("reason"):
            errors.append(f"{label}: needs a reason")

print("\n".join(errors) or f"ok: {len(seen)} rules, {total} advisories")
sys.exit(bool(errors))
