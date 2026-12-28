#!/usr/bin/env python3
"""Verify every pinned base-image digest is still pullable, and flag floating tags.

`registry.redhat.io/*` and `registry.access.redhat.com/*` are Red Hat product registries: stable and
long-lived. All images from there, also the bases of the must-gather image, are pinned by digest, and
this script fails if any float back to a tag. `VOLATILE_PREFIXES` below names a development registry
that deletes old digests; none of our images builds on it any more.

Requires `skopeo`. Skips the reachability check when unauthenticated or offline
so the guard never produces a false failure in a sandboxed runner -- but the
floating-tag check always runs, since it needs no network.

It also looks at the age of each image. Older than MAX_AGE_DAYS is a warning. With --release it is an
error for the images that we build, so that no release ships with old packages.

Usage:
    python3 scripts/ci/validate-base-image-pins.py [--release]
Exit: 0 clean (or skipped), 1 violation.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

SCAN = ("Dockerfile.gate", "Dockerfile.gate-exporter", "must-gather/Dockerfile",
        "tekton/bsod-gate-pipeline.yaml", "tekton/bsod-gate-task.yaml",
        "tekton/bsod-mtv-hook.yaml", "dashboards/grafana.yaml")

PINNED_RE = re.compile(r"(?:FROM|image:)\s+([\w./-]+)@(sha256:[a-f0-9]{64})")
# A floating tag on a Red Hat registry. Our own quay.io/jburck images are
# release-tagged (v0.16.0) and governed by validate-doc-counts.py instead.
FLOATING_RE = re.compile(r"(?:FROM|image:)\s+((?:registry\.redhat\.io|registry\.access\.redhat\.com)[\w./-]+):(\w[\w.-]*)")

# Registries whose digests are known to be garbage-collected. A dead pin here
# is expected eventually and is reported as an actionable refresh, not a bug.
VOLATILE_PREFIXES = ("quay.io/pg.next/",)


def _strip_comment(line: str) -> str:
    return line.split("#", 1)[0]


# N18 (v0.16.0 #18): pulled out into its own function so a regression in the
# soft-skip classification (e.g. losing the 403/forbidden case again) has a
# direct unit test instead of only being reachable through a live skopeo call.
def _is_soft_skip_error(err: str) -> bool:
    """True if `err` looks like 'we could not verify this from here'
    (unauthenticated/under-scoped), not a genuine unreachable-digest finding.

    Some registries return 403 Forbidden (not 401 Unauthorized) for an
    unauthenticated or under-scoped pull -- treating only "unauthorized"/
    "authentication" as soft-skip conditions missed that real-world case.
    """
    err_lower = err.lower()
    return ("unauthorized" in err_lower or "authentication" in err_lower
            or "403" in err_lower or "forbidden" in err_lower)


MAX_AGE_DAYS = 60


def age_problem(rel: str, repo: str, created: str, now: datetime) -> "str | None":
    """A message if the image was built more than MAX_AGE_DAYS ago."""
    built = datetime.strptime(created[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    days = (now - built).days
    if days <= MAX_AGE_DAYS:
        return None
    return (f"{rel}: the pinned {repo} is {days} days old, so its packages are outdated. Pin the newest one:\n"
            f"      skopeo inspect docker://{repo}:latest --format '{{{{.Digest}}}}'")


def main() -> int:
    release = "--release" in sys.argv[1:]
    errors: list[str] = []
    warnings: list[str] = []
    pins: list[tuple[str, str, str]] = []

    for rel in SCAN:
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        for lineno, raw in enumerate(path.read_text().splitlines(), start=1):
            line = _strip_comment(raw)
            for m in PINNED_RE.finditer(line):
                pins.append((rel, m.group(1), m.group(2)))
            for m in FLOATING_RE.finditer(line):
                errors.append(
                    f"{rel}:{lineno}: Red Hat product image floats on "
                    f"':{m.group(2)}' -- pin by digest:\n"
                    f"      skopeo inspect docker://{m.group(1)}:{m.group(2)} "
                    f"--format '{{{{.Digest}}}}'"
                )

    print(f"Found {len(pins)} digest-pinned base image(s); "
          f"{len(errors)} floating Red Hat tag(s)")

    if shutil.which("skopeo") is None:
        print("SKIP: skopeo not installed -- digest reachability not verified")
    else:
        for rel, repo, digest in pins:
            ref = f"docker://{repo}@{digest}"
            try:
                r = subprocess.run(["skopeo", "inspect", "--override-os", "linux", "--override-arch", "amd64", ref],
                                   capture_output=True, text=True, timeout=120)
            except subprocess.TimeoutExpired:
                warnings.append(f"{rel}: timed out inspecting {repo} -- not verified")
                continue
            if r.returncode == 0:
                print(f"  OK   {repo}@{digest[:19]}...")
                old = age_problem(rel, repo, json.loads(r.stdout)["Created"], datetime.now(timezone.utc))
                if old:
                    # Only the images that we build are in our release.
                    (errors if release and "Dockerfile" in rel else warnings).append(old)
                continue
            err = (r.stderr or "").strip().splitlines()[-1] if r.stderr else "unknown"
            if _is_soft_skip_error(err):
                warnings.append(f"{rel}: not authenticated for {repo} -- skipped ({err})")
            elif any(repo.startswith(p) for p in VOLATILE_PREFIXES):
                errors.append(
                    f"{rel}: pinned digest for {repo} is NO LONGER PULLABLE.\n"
                    f"      {err}\n"
                    f"      This registry garbage-collects digests; refresh the pin:\n"
                    f"        skopeo inspect docker://{repo}:latest --format '{{{{.Digest}}}}'\n"
                    f"      (Expected periodically -- see the accepted-risk note in "
                    f"must-gather/Dockerfile.)"
                )
            else:
                errors.append(f"{rel}: {repo}@{digest[:19]}... unreachable: {err}")

    for w in warnings:
        print(f"  WARN {w}")

    if errors:
        print("\nFAIL: base-image pin problems:")
        for e in errors:
            print(f"  {e}")
        return 1

    print("\nOK: all pinned digests reachable (or skipped); no floating Red Hat tags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
