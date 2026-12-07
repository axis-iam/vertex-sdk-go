#!/usr/bin/env python3
"""Stage normal Go module archives, then exercise existing framework adapters."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "build/resource-m2m"
VERSION = "v0.1.2-resource-m2m.20261206"
MODULE = "github.com/axis-iam/vertex-sdk-go"
ENV = dict(os.environ, GOWORK="off", GOMAXPROCS="2", GOFLAGS="-p=2")
ENV.update({key: "http://127.0.0.1:7897" for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")})
ENV.update(NO_PROXY="localhost,127.0.0.1,::1", no_proxy="localhost,127.0.0.1,::1")
if "RESOURCE_M2M_FIXTURE" not in ENV:
    raise ValueError("Explicit task-owned RESOURCE_M2M_FIXTURE is required")
ENV["RESOURCE_M2M_FIXTURE"] = str(Path(ENV["RESOURCE_M2M_FIXTURE"]).resolve())


def run(args, cwd=ROOT):
    subprocess.run([str(arg) for arg in args], cwd=cwd, env=ENV, check=True)


def executable_contents(archive):
    with zipfile.ZipFile(archive) as package:
        return {name: package.read(name) for name in package.namelist()
                if not name.endswith("/README.md")}


def main():
    json.loads(Path(ENV["RESOURCE_M2M_FIXTURE"]).read_text())
    proxy = WORK / "proxy"
    proxy.mkdir(parents=True, exist_ok=True)
    previous_result = WORK / "result.json"
    previous = json.loads(previous_result.read_text()) if previous_result.exists() else {}
    previous_contents = {}
    if previous.get("status") == "PASS":
        for name, expected in previous["artifacts"].items():
            archive = proxy / name / "@v" / (VERSION + ".zip")
            if archive.exists() and hashlib.sha256(archive.read_bytes()).hexdigest() == expected:
                previous_contents[name] = executable_contents(archive)
    artifacts = {}
    prior_consumer = WORK / "consumer/main.go"
    code_unchanged = (len(previous_contents) == 4 and prior_consumer.exists()
                      and prior_consumer.read_bytes() == (ROOT / "testdata/resource-m2m-consumer.go").read_bytes())
    for suffix in ("", "/chi", "/gin", "/echo"):
        module_root = ROOT / suffix.lstrip("/")
        name = MODULE + suffix
        output = proxy / name / "@v"
        output.mkdir(parents=True, exist_ok=True)
        archive = output / (VERSION + ".zip")
        files = []
        for path in module_root.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(module_root)
            if any(part.startswith(".") or part in {"build", "vendor", "examples", "scripts", "docs"} for part in relative.parts):
                continue
            if not suffix and relative.parts[0] in {"chi", "gin", "echo"}:
                continue
            if path.suffix != ".go" and path.name not in {"go.mod", "go.sum", "LICENSE", "README.md"} and relative.as_posix() != "websession/testdata/wire-records.json":
                continue
            files.append(path)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as package:
            for path in sorted(files):
                info = zipfile.ZipInfo(name + "@" + VERSION + "/" + path.relative_to(module_root).as_posix(), (2026, 12, 6, 0, 0, 0))
                info.external_attr = 0o100644 << 16
                package.writestr(info, path.read_bytes())
        (output / (VERSION + ".mod")).write_bytes((module_root / "go.mod").read_bytes())
        (output / (VERSION + ".info")).write_text(json.dumps({"Version": VERSION, "Time": "2026-12-06T00:00:00Z"}))
        (output / "list").write_text(VERSION + "\n")
        artifacts[name] = hashlib.sha256(archive.read_bytes()).hexdigest()
        code_unchanged = code_unchanged and previous_contents.get(name) == executable_contents(archive)
    if not code_unchanged:
        run(["go", "test", "./", "./jwt", "./authz", "./middleware",
             "-run=^(TestOpaqueStrictState|TestResourceM2mTokenTransport|TestResourceM2mClaims|TestResourceM2mContextAndScope|TestVerify_Valid|TestVerify_BadIssuer|TestNewVerifier_RequiresAudience|TestContextRoundTrip|TestUserHelpers|TestMustPermission|TestHasPermission|TestAuth_MissingHeader|TestAuth_BadToken|TestAuth_Valid|TestRequirePerm)$", "-count=1"])
    consumer = WORK / "consumer"
    if consumer.exists():
        shutil.rmtree(consumer)
    consumer.mkdir()
    (consumer / "go.mod").write_text("module resource-m2m-consumer\n\ngo 1.23\n\nrequire (\n" +
        "".join(f"\t{MODULE}{suffix} {VERSION}\n" for suffix in ("", "/chi", "/gin", "/echo")) + ")\n")
    shutil.copyfile(ROOT / "testdata/resource-m2m-consumer.go", consumer / "main.go")
    candidate_hash = hashlib.sha256(json.dumps(artifacts, sort_keys=True).encode()).hexdigest()
    module_cache = WORK / ("module-cache-" + candidate_hash[:16])
    ENV.update(GOPROXY=proxy.as_uri() + ",https://proxy.golang.org", GONOSUMDB=MODULE + "*",
               GOMODCACHE=str(module_cache), GOPRIVATE="", GONOPROXY="")
    run(["go", "mod", "tidy"], consumer)
    metadata = subprocess.check_output(["go", "list", "-m", "-json", "all"], cwd=consumer, env=ENV, text=True)
    decoder = json.JSONDecoder()
    rest = metadata.strip()
    dependencies = []
    while rest:
        value, end = decoder.raw_decode(rest)
        rest = rest[end:].lstrip()
        if value["Path"].startswith(MODULE):
            assert "Replace" not in value and value["Version"] == VERSION
            assert Path(value["Dir"]).is_relative_to(module_cache)
            dependencies.append({key: value[key] for key in ("Path", "Version", "Dir")})
    assert len(dependencies) == 4
    run(["go", "run", "."], consumer)
    paths = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT).split(b"\0")
    source = hashlib.sha256()
    for path in sorted(filter(None, paths)):
        source.update(path + b"\0" + (ROOT / os.fsdecode(path)).read_bytes() + b"\0")
    result = {"status": "PASS", "sourceSha256": source.hexdigest(), "artifacts": artifacts, "dependencies": dependencies,
              "consumer": "GOWORK=off, fresh module cache, standard module proxy; no replace",
              "requests": "net/http, chi, gin, echo actual Server tokens 200/401/403/503"}
    result["behaviorEvidence"] = ({
        "reusedFromSource": previous["sourceSha256"],
        "reason": "All four verified module archives have identical non-README bytes; refresh package installation and dependency origins only",
        "reusedEvidence": previous.get("behaviorEvidence"),
    } if code_unchanged else {"executed": "named Go tests and real Server framework consumer"})
    (WORK / "result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
