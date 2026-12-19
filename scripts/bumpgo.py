#!/usr/bin/env python3
"""Interactively update Go and Alpine for ssl_exporter."""

import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent.parent
RELEASES_URL = "https://go.dev/dl/?mode=json&include=all"
TOKEN_URL = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/{image}:pull"
ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
))
ALPINE_IMAGE = re.compile(r"^FROM alpine:(\d+\.\d+)(?:@(sha256:[0-9a-f]{64}))? AS build$", re.MULTILINE)
GO_VERSION = re.compile(r"^go (\d+\.\d+\.\d+)$", re.MULTILINE)
GO_IMAGE = re.compile(
    r"^FROM golang:(\d+\.\d+\.\d+)-alpine@sha256:[0-9a-f]{64} AS build$",
    re.MULTILINE,
)


def version_tuple(value):
    return tuple(map(int, value.split(".")))


def single_match(pattern, content, label):
    matches = list(pattern.finditer(content))
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {label}, found {len(matches)}")
    return matches[0]


def current_versions(root):
    module = single_match(GO_VERSION, (root / "go.mod").read_text(), "go directive")
    builder = single_match(GO_IMAGE, (root / "Dockerfile.local").read_text(), "pinned Go builder in Dockerfile.local")
    alpine = single_match(ALPINE_IMAGE, (root / "Dockerfile").read_text(), "Alpine builder in Dockerfile")
    return module.group(1), builder.group(1), alpine.groups()


def fetch_json(url, token=None):
    headers = {"User-Agent": "ssl-exporter-bumpgo/1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urlopen(Request(url, headers=headers), timeout=20) as response:
        return json.load(response)


def alpine_updates(current, pinned):
    token = fetch_json(TOKEN_URL.format(image="alpine"))["token"]
    tags = fetch_json("https://registry-1.docker.io/v2/library/alpine/tags/list", token)["tags"]
    newer = [tag for tag in tags if re.fullmatch(r"\d+\.\d+", tag) and version_tuple(tag) > version_tuple(current)]
    updates = []
    for tag in sorted(newer, key=version_tuple, reverse=True)[:3] + [current]:
        digest = image_digest("alpine", tag, token)
        if digest and (tag != current or digest != pinned):
            updates.append((tag, digest))
    return updates


def stable_versions(module, builder):
    floor = max(version_tuple(module), version_tuple(builder))
    versions = set()
    for release in fetch_json(RELEASES_URL):
        if not release.get("stable", False):
            continue
        match = re.fullmatch(r"go(\d+\.\d+\.\d+)", release.get("version", ""))
        if match:
            version = match.group(1)
            if version_tuple(version) >= floor and not (module == builder == version):
                versions.add(version)
    return sorted(versions, key=version_tuple, reverse=True)


def image_digest(image, tag, token):
    request = Request(
        f"https://registry-1.docker.io/v2/library/{image}/manifests/{tag}",
        method="HEAD",
        headers={"Authorization": f"Bearer {token}", "Accept": ACCEPT},
    )
    try:
        with urlopen(request, timeout=20) as response:
            digest = response.headers.get("Docker-Content-Digest", "")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError(f"registry returned no valid digest for {image}:{tag}")
            return digest
    except HTTPError as error:
        if error.code == 404:
            return None
        raise


def available_updates(module, builder):
    releases = stable_versions(module, builder)
    if not releases:
        return []
    token = fetch_json(TOKEN_URL.format(image="golang"))["token"]
    updates = []
    for version in releases:
        digest = image_digest("golang", f"{version}-alpine", token)
        if digest:
            updates.append((version, digest))
        if len(updates) == 3:
            break
    return updates


def choose_update(name, options):
    if not options:
        print(f"No {name} updates available.")
        return None
    for number, option in enumerate(options, 1):
        print(f"{number}) {option}")
    while True:
        answer = input(f"Choose {name} 1-{len(options)} (Enter = 1, s = skip, q = cancel all): ").strip().lower()
        if answer in ("q", "0"):
            raise EOFError
        if answer == "s":
            return None
        if not answer:
            return 0
        if answer.isdecimal() and 1 <= int(answer) <= len(options):
            return int(answer) - 1
        print("Invalid choice.")


def planned_files(root, current, go, alpine):
    if current_versions(root) != current:
        raise ValueError("Versions changed while preparing the update")
    changes = {}
    if alpine:
        path = root / "Dockerfile"
        tag, digest = alpine
        changes[path] = ALPINE_IMAGE.sub(f"FROM alpine:{tag}@{digest} AS build", path.read_text())
    if go:
        version, digest = go
        path = root / "Dockerfile.local"
        content = GO_IMAGE.sub(f"FROM golang:{version}-alpine@{digest} AS build", path.read_text())
        changes[path] = re.sub(
            r"^# Go \d+\.\d+\.\d+; update with make bumpgo\.$",
            f"# Go {version}; update with make bumpgo.", content, flags=re.MULTILINE,
        )
        mod = root / "go.mod"
        changes[mod] = GO_VERSION.sub(f"go {version}", mod.read_text())
    return changes


def apply_update(root, current, go, alpine):
    changes = planned_files(root, current, go, alpine)
    originals = {path: path.read_bytes() for path in changes}
    if go:
        sum_path = root / "go.sum"
        originals[sum_path] = sum_path.read_bytes() if sum_path.exists() else None
    try:
        for path, content in changes.items():
            path.write_text(content)
        if go:
            subprocess.run(["go", "mod", "tidy"], cwd=root, check=True)
            if current_versions(root)[:2] != (go[0], go[0]):
                raise ValueError("go mod tidy changed the selected Go version")
    except (OSError, ValueError, KeyboardInterrupt, subprocess.CalledProcessError):
        for path, content in originals.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
        raise


def main():
    try:
        current = current_versions(ROOT)
        module, builder, alpine = current
        print(f"go.mod: {module}, Dockerfile.local: Go {builder}, Dockerfile: Alpine {alpine[0]}")
        updates = available_updates(module, builder)
        index = choose_update("Go", [f"golang:{v}-alpine@{d[:19]}…" for v, d in updates])
        go = updates[index] if index is not None else None
        tags = alpine_updates(*alpine)
        index = choose_update("Alpine", [f"alpine:{v}@{d[:19]}…" for v, d in tags])
        tag = tags[index] if index is not None else None
        if not go and not tag:
            print("No files changed.")
            return 0
        apply_update(ROOT, current, go, tag)
        if go:
            print(f"Updated go.mod and Dockerfile.local to Go {go[0]}.")
        if tag:
            print(f"Updated Dockerfile to alpine:{tag[0]}@{tag[1]}.")
        return 0
    except EOFError:
        print("No files changed.")
        return 0
    except (ValueError, KeyError, OSError, URLError, subprocess.CalledProcessError) as error:
        print(f"bumpgo: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
