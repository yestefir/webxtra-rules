"""Assemble policy sources in the layout consumed by Webxtra."""
import argparse
import pathlib
import re

import yaml


ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(path):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


def common_rules(manifest):
    kinds = {"request.yaml": "request", "response.yaml": "response", "user-agents.yaml": "user_agents"}
    for output, kind in kinds.items():
        patterns = []
        for path in manifest["commons"][output]:
            source = load(path)
            if source.get("version") != 1 or source.get("kind") != kind:
                raise ValueError(f"{path}: expected version 1 and kind {kind}")
            patterns.extend(source["patterns"])
        yield output, {"version": 1, "kind": kind, "patterns": patterns}


def framework_playbooks(manifest, framework):
    folder = ROOT / "rules" / framework / "playbooks"
    sources = {
        path.relative_to(ROOT / "rules").as_posix(): path
        for path in sorted(folder.rglob("*.wxs"))
    }
    for destination, source in manifest["commons"].get("playbooks", {}).items():
        if not destination.startswith(f"{framework}/"):
            continue
        relative = pathlib.PurePosixPath(destination)
        if (
            len(relative.parts) != 4
            or relative.parts[1] != "playbooks"
            or any(not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", part) for part in destination.split("/"))
            or relative.as_posix() != destination
            or relative.suffix != ".wxs"
        ):
            raise ValueError(f"invalid playbook destination: {destination}")
        if destination in sources:
            raise ValueError(f"duplicate playbook destination: {destination}")
        sources[destination] = ROOT / source
    return sources


def framework_files(manifest):
    for name in manifest["frameworks"]:
        for relative in [f"{name}/info/info.yml", f"{name}/advisories.json"]:
            yield relative, (ROOT / "rules" / relative).read_text(encoding="utf-8")
        for destination, source in framework_playbooks(manifest, name).items():
            yield destination, source.read_text(encoding="utf-8")


def materialize(manifest, target):
    for relative, document in common_rules(manifest):
        target.mkdir(parents=True, exist_ok=True)
        (target / relative).write_text(yaml.safe_dump(document, allow_unicode=True, sort_keys=False), encoding="utf-8")
    for relative, contents in framework_files(manifest):
        output = target / "frameworks" / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(contents, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path, help="empty output directory")
    target = parser.parse_args().directory
    if target.exists() and any(target.iterdir()):
        parser.error("output directory must be empty")
    materialize(load("manifest.yaml"), target)
