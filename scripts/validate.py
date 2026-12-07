"""Structural checks. Engine behaviour is not exercised here."""
import json
import pathlib
import re
import sys

import yaml
from rule_sources import common_rules, framework_playbooks

root = pathlib.Path(__file__).resolve().parent.parent
errors = []


def load(name):
    text = (root / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else yaml.safe_load(text)


manifest = load("manifest.yaml")
seen = set()
for destination in manifest["commons"].get("playbooks", {}):
    if destination.split("/", 1)[0] not in manifest["frameworks"]:
        errors.append(f"{destination}: unknown framework")
for name, doc in common_rules(manifest):
    for rule in doc.get("patterns") or []:
        missing = [k for k in ("name", "category", "severity", "pattern") if not rule.get(k)]
        if missing:
            errors.append(f"{name}: {rule.get('name')}: missing {missing}")
        if rule.get("name") in seen:
            errors.append(f"{name}: duplicate rule {rule['name']}")
        detector = rule.get("detector")
        if detector is not None and (
            doc["kind"] != "request" or detector not in ("regex", "libinjection", "xss_entities", "ssrf_urls")
        ):
            errors.append(f"{name}: {rule.get('name')}: unsupported detector {detector}")
        seen.add(rule.get("name"))

total = 0
for framework in manifest["frameworks"]:
    base = f"rules/{framework}"
    info = load(f"{base}/info/info.yml")
    label = f"{base}/info/info.yml"
    if info.get("name") != framework:
        errors.append(f"{label}: name must be {framework}")
    if not (info.get("package") or {}).get("name") or not info["package"].get("ecosystem"):
        errors.append(f"{label}: package needs ecosystem and name")
    detect = info.get("detect") or {}
    signals = detect.get("signals") or []
    if not signals or not 1 <= detect.get("threshold", 0) <= len(signals):
        errors.append(f"{label}: detect needs signals and a threshold within their count")
    for signal in signals:
        if signal.get("in") not in {"request_path", "request_header", "response_header", "response_body"}:
            errors.append(f"{label}: bad signal {signal}")

    known, cves = set(), set()
    name = f"{base}/advisories.json"
    advisories = load(name)
    if advisories["package"] != info["package"]["name"]:
        errors.append(f"{name}: package differs from info.yml")
    for item in advisories["advisories"]:
        known.add(item["id"])
        cves.add(item["cve"])
        if not item["affected"]:
            errors.append(f"{name}: {item['id']}: no affected range")
    total += len(known)

    name = f"{base}/protections.yaml"
    doc = load(name)
    # A check names data in this repository: `rule:<name>` is a general rule,
    # `playbook:<name>[.<stage>]` a playbook of the framework.
    checks = {f"rule:{rule_name}" for rule_name in seen}
    # playbooks/<CVE or GHSA id>/*.wxs; `hardening` holds checks tied to no advisory.
    playbook_names = {}
    for destination, source in sorted(framework_playbooks(manifest, framework).items()):
        where = source.relative_to(root).as_posix()
        layout = pathlib.PurePosixPath(destination)
        folder = layout.parent.name
        if layout.parent.parent.name != "playbooks":
            errors.append(f"{where}: must sit directly in playbooks/<id>/")
        elif folder != "hardening" and folder not in cves and folder not in known:
            errors.append(f"{where}: folder {folder} is neither a CVE nor an advisory id")
        text = source.read_text(encoding="utf-8")
        for playbook in re.finditer(r"^playbook\s+(\w+)\s*\{(.*?)^\}", text, re.M | re.S):
            if playbook[1] in playbook_names:
                errors.append(f"{where}: duplicate playbook {playbook[1]} (also {playbook_names[playbook[1]]})")
            playbook_names[playbook[1]] = where
            declared = re.search(r'^\s*cve\s+"([^"]+)"', playbook[2], re.M)
            if declared and declared[1] != folder:
                errors.append(f"{where}: cve {declared[1]} does not match folder {folder}")
            checks.add(f"playbook:{playbook[1]}")
            checks.update(
                f"playbook:{playbook[1]}.{stage}"
                for stage in re.findall(r"^\s*stage\s+(\w+)", playbook[2], re.M)
            )
    for entry in doc["protections"]:
        label = f"{name}: {entry['advisory']}"
        if entry["advisory"] not in known:
            errors.append(f"{label}: unknown advisory")
        if entry["coverage"] not in {"full", "partial"}:
            errors.append(f"{label}: bad coverage")
        if not entry["checks"]:
            errors.append(f"{label}: needs checks")
        for check in entry["checks"]:
            if check not in checks:
                errors.append(f"{label}: unknown check {check}")
        if not (entry.get("tests", {}).get("block") and entry["tests"].get("allow")):
            errors.append(f"{label}: needs block and allow examples")
    protected = {entry["advisory"] for entry in doc["protections"]}
    for entry in doc.get("unmitigated") or []:
        label = f"{name}: {entry['advisory']}"
        if entry["advisory"] not in known or entry["advisory"] in protected:
            errors.append(f"{label}: unknown or also listed as protected")
        if not entry.get("reason"):
            errors.append(f"{label}: needs a reason")

print("\n".join(errors) or f"ok: {len(seen)} rules, {total} advisories")
sys.exit(bool(errors))
