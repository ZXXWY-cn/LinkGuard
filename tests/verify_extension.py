#!/usr/bin/env python3
"""
Verify LinkGuard Chrome/Edge Manifest V3 extension integrity:
1. Validate manifest.json structure and verify every referenced file exists.
2. Validate PNG icon headers and exact dimensions (16/48/128).
3. Validate blocklist.json schema.
4. Syntax-check every .js file in extension/ and worker/ using macOS jsc.
5. Execute unit tests in tests/run_tests.js using jsc -m.
"""

import json
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT_DIR = os.path.join(ROOT, "extension")
JSC_BIN = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"

MODULE_JS_FILES = {
    os.path.join(EXT_DIR, "src", "core", "url-utils.js"),
    os.path.join(EXT_DIR, "src", "core", "rules.js"),
    os.path.join(EXT_DIR, "src", "core", "analyzer.js"),
    os.path.join(EXT_DIR, "src", "core", "feed-sync.js"),
    os.path.join(EXT_DIR, "src", "core", "threat-api.js"),
    os.path.join(EXT_DIR, "src", "core", "storage.js"),
    os.path.join(EXT_DIR, "src", "background", "service-worker.js"),
    os.path.join(EXT_DIR, "src", "pages", "popup.js"),
    os.path.join(EXT_DIR, "src", "pages", "options.js"),
    os.path.join(ROOT, "worker", "shortlink-resolver.js"),
}


def check_manifest() -> None:
    manifest_path = os.path.join(EXT_DIR, "manifest.json")
    assert os.path.isfile(manifest_path), f"Missing {manifest_path}"
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    assert manifest.get("manifest_version") == 3, "manifest_version must be 3"

    referenced = []
    for icon_path in manifest.get("icons", {}).values():
        referenced.append(icon_path)
    action_icon = manifest.get("action", {}).get("default_icon", {})
    if isinstance(action_icon, dict):
        referenced.extend(action_icon.values())
    if manifest.get("action", {}).get("default_popup"):
        referenced.append(manifest["action"]["default_popup"])
    if manifest.get("options_page"):
        referenced.append(manifest["options_page"])
    if manifest.get("background", {}).get("service_worker"):
        referenced.append(manifest["background"]["service_worker"])
    for cs in manifest.get("content_scripts", []):
        referenced.extend(cs.get("js", []))
    for war in manifest.get("web_accessible_resources", []):
        referenced.extend(war.get("resources", []))

    for rel in referenced:
        full = os.path.join(EXT_DIR, rel)
        assert os.path.isfile(full), f"Manifest references missing file: {rel}"

    print(f"[OK] manifest.json valid ({len(referenced)} referenced files verified)")


def check_icons() -> None:
    for size in (16, 48, 128):
        p = os.path.join(EXT_DIR, "assets", "icons", f"icon{size}.png")
        assert os.path.isfile(p), f"Missing icon: {p}"
        with open(p, "rb") as f:
            header = f.read(24)
        assert header[:8] == b"\x89PNG\r\n\x1a\n", f"Invalid PNG signature: {p}"
        w, h = struct.unpack(">II", header[16:24])
        assert (w, h) == (size, size), f"Icon {p} size {w}x{h} != {size}x{size}"
    print("[OK] PNG icons verified (16x16, 48x48, 128x128)")


def check_blocklist() -> None:
    p = os.path.join(EXT_DIR, "src", "data", "blocklist.json")
    assert os.path.isfile(p), f"Missing {p}"
    with open(p, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert isinstance(data.get("domains"), list) and len(data["domains"]) > 0, "blocklist.json domains invalid"
    assert isinstance(data.get("urlPatterns"), list), "blocklist.json urlPatterns invalid"
    print(f"[OK] blocklist.json valid ({len(data['domains'])} domains)")


def check_js_syntax() -> None:
    assert os.path.isfile(JSC_BIN), f"Missing jsc binary at {JSC_BIN}"

    js_files = []
    for base in (EXT_DIR, os.path.join(ROOT, "worker"), os.path.join(ROOT, "userscript")):
        for dirpath, _, filenames in os.walk(base):
            for name in filenames:
                if name.endswith(".js"):
                    js_files.append(os.path.join(dirpath, name))

    # Verify classic scripts & userscript have no import/export
    classic_scripts = [
        os.path.join(EXT_DIR, "src", "content", "link-guard.js"),
        os.path.join(EXT_DIR, "src", "content", "clickfix-main-hook.js"),
        os.path.join(ROOT, "userscript", "linkguard.user.js"),
    ]
    for cs_path in classic_scripts:
        with open(cs_path, "r", encoding="utf-8") as f:
            cs_src = f.read()
        assert "export " not in cs_src and "\nimport " not in cs_src, f"{cs_path} must not use import/export"

    for path in sorted(js_files):
        is_mod = path in MODULE_JS_FILES
        # Check syntax using jsc --strict-file or -m parse check; wait: jsc executes code if run directly,
        # so wrap parse-only check via Function constructor for non-modules or check compilation safely.
        with open(path, "r", encoding="utf-8") as f:
            source = f.read()

        if is_mod:
            import re
            # Strip static ES module import/export syntax for Function()-based parse verification
            check_src = re.sub(
                r"(?ms)^\s*import\s+(?:[\s\S]*?\s+from\s+)?['\"][^'\"]+['\"];?",
                "",
                source,
            )
            check_src = re.sub(
                r"(?m)^(\s*)export\s+default\s+",
                r"\1const __default_export = ",
                check_src,
            )
            check_src = re.sub(
                r"(?m)^(\s*)export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)",
                r"\1",
                check_src,
            )
        else:
            check_src = source

        # Use jsc with stdin or -e to compile check without executing body
        probe = f"new Function({json.dumps(check_src)});"
        res = subprocess.run([JSC_BIN, "-e", probe], capture_output=True, text=True)
        if res.returncode != 0:
            raise AssertionError(f"Syntax error in {path}:\n{res.stdout}\n{res.stderr}")

    print(f"[OK] Syntax-checked {len(js_files)} JS files via jsc")


def run_unit_tests() -> None:
    res = subprocess.run([JSC_BIN, "-m", "tests/run_tests.js"], cwd=ROOT, capture_output=True, text=True)
    print(res.stdout.strip())
    if res.stderr.strip():
        print(res.stderr.strip(), file=sys.stderr)
    assert res.returncode == 0, f"Unit tests failed with exit code {res.returncode}"
    print("[OK] All JS unit tests passed")


def main() -> None:
    check_manifest()
    check_icons()
    check_blocklist()
    check_js_syntax()
    run_unit_tests()
    print("ALL VERIFICATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
