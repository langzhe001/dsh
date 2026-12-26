#!/usr/bin/env python3
"""Parse gate: every config file in the repo must parse with its real parser.

Born from two shipped breakages a code analyzer cannot see: a double hyphen
inside an AndroidManifest XML comment (manifest merge failed in CI) and a
mis-indented overlay YAML row (engine died at startup on device). Run in CI
before the runtime build; also runnable locally:

    python3 tooling/check_config_parse.py

Checks, fail-closed (any failure exits 1 with the file and parser error):
  1. Whole-tree scan: .xml/.svg/.plist via ElementTree, .yml/.yaml via
     PyYAML compose (custom tags like !!js are data, not errors), .json via
     json, .toml via tomllib. Skips .git, node_modules and build/cache dirs.
  2. Generated overlay: rtbuild.overlay_entries(...) for every flag
     combination that emits etc/dsh-app/dsh-web.patch.yml, parsed as YAML.
  3. Manifest permission allowlist: declared uses-permission set must match
     exactly (tools:node="remove" guards excluded), no location foreground
     service type or location uses-feature (minimum-permission decision).
  4. Duplicated-tree drift: files present in both runtime/agent-host/lib and
     runtime/bridge/dsh-go-bridge/lib must stay byte-identical, except the
     allowlisted pair that intentionally differs per host.
"""
import importlib.util
import json
import os
import sys
import tomllib
import xml.etree.ElementTree as ET

try:
    import yaml
except ImportError:
    sys.exit("check_config_parse: PyYAML missing; install pyyaml==6.0.2")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "node_modules", ".cache", "build", ".dart_tool", "__pycache__"}
# Intentionally malformed parser-test inputs, not shipped config.
SKIP_PREFIXES = ("app/test/ui_config/fixtures/",)
DRIFT_ALLOW = {"agents/dsh-ask.js", "agents/routes.js"}  # per-host variants


def parse_yaml(text, where):
    # compose() builds the node tree without constructing objects, so
    # project tags (!!js) pass while syntax/indentation errors still fail.
    yaml.compose(text)


def scan_tree():
    counts = {"xml": 0, "yaml": 0, "json": 0, "toml": 0}
    errors = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, ROOT)
            if rel.startswith(SKIP_PREFIXES):
                continue
            ext = os.path.splitext(name)[1].lower()
            try:
                if ext in (".xml", ".svg", ".plist"):
                    ET.parse(path)
                    counts["xml"] += 1
                elif ext in (".yml", ".yaml"):
                    with open(path, encoding="utf-8") as f:
                        parse_yaml(f.read(), rel)
                    counts["yaml"] += 1
                elif ext == ".json":
                    with open(path, encoding="utf-8") as f:
                        json.load(f)
                    counts["json"] += 1
                elif ext == ".toml":
                    with open(path, "rb") as f:
                        tomllib.load(f)
                    counts["toml"] += 1
            except Exception as e:  # parser error: report and keep scanning
                errors.append("%s: %s" % (rel, e))
    return counts, errors


def check_generated_overlay():
    spec = importlib.util.spec_from_file_location(
        "rtbuild", os.path.join(ROOT, "runtime", "lib", "rtbuild.py"))
    rtbuild = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rtbuild)
    errors = []
    for with_pnpm, with_bridge in ((True, True), (True, False), (False, True)):
        entries = rtbuild.overlay_entries({}, with_pnpm=with_pnpm, with_bridge=with_bridge)
        patch = entries["etc/dsh-app/dsh-web.patch.yml"].data.decode()
        try:
            node = yaml.compose(patch)
            if node is None or not isinstance(node, yaml.SequenceNode):
                errors.append("overlay pnpm=%s bridge=%s: not a YAML list" % (with_pnpm, with_bridge))
        except Exception as e:
            errors.append("overlay pnpm=%s bridge=%s: %s" % (with_pnpm, with_bridge, e))
    return errors


EXPECTED_PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.POST_PROMOTED_NOTIFICATIONS",
    "android.permission.WAKE_LOCK",
    "android.permission.VIBRATE",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
}
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
TOOLS_NS = "{http://schemas.android.com/tools}"


def check_manifest_permissions():
    path = os.path.join(ROOT, "app", "android", "app", "src", "main", "AndroidManifest.xml")
    root = ET.parse(path).getroot()
    declared = {
        el.get(ANDROID_NS + "name")
        for el in root.iter("uses-permission")
        if el.get(TOOLS_NS + "node") != "remove"
    }
    errors = []
    if declared != EXPECTED_PERMISSIONS:
        errors.append(
            "manifest permissions drift: unexpected=%s missing=%s"
            % (sorted(declared - EXPECTED_PERMISSIONS), sorted(EXPECTED_PERMISSIONS - declared)))
    for el in root.iter():
        fgs = el.get(ANDROID_NS + "foregroundServiceType") or ""
        if "location" in fgs.split("|"):
            errors.append("manifest: location foregroundServiceType on %s" % el.get(ANDROID_NS + "name"))
    for el in root.iter("uses-feature"):
        if (el.get(ANDROID_NS + "name") or "").startswith("android.hardware.location"):
            errors.append("manifest: location uses-feature %s" % el.get(ANDROID_NS + "name"))
    return errors


def check_drift():
    a = os.path.join(ROOT, "runtime", "agent-host", "lib")
    b = os.path.join(ROOT, "runtime", "bridge", "dsh-go-bridge", "lib")
    errors = []
    compared = 0
    for dirpath, dirnames, filenames in os.walk(a):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), a)
            other = os.path.join(b, rel)
            if not os.path.isfile(other) or rel in DRIFT_ALLOW:
                continue
            compared += 1
            with open(os.path.join(dirpath, name), "rb") as f:
                mine = f.read()
            with open(other, "rb") as f:
                theirs = f.read()
            if mine != theirs:
                errors.append("drift: %s differs between agent-host and bridge copies" % rel)
    return compared, errors


def main():
    counts, errors = scan_tree()
    errors += check_generated_overlay()
    errors += check_manifest_permissions()
    compared, drift = check_drift()
    errors += drift
    print("config parse: %(xml)d xml, %(yaml)d yaml, %(json)d json, %(toml)d toml; "
          "generated overlay 3 combos; drift compared %(compared)d shared files"
          % {**counts, "compared": compared})
    if errors:
        for e in errors:
            print("::error::%s" % e if os.environ.get("GITHUB_ACTIONS") else "FAIL %s" % e)
        return 1
    print("config parse: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
