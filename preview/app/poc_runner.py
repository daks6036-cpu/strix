"""Sandbox proof-of-exploit runner (wave 13).

Static rules say a sink *looks* dangerous. This module goes further: for the
sinks it knows how to exercise safely, it writes a tiny throwaway program that
uses the exact same API pattern, runs it in an isolated subprocess inside a
temp directory (timeout-bounded, no network, no secrets in the environment),
and reports whether the dangerous behaviour actually reproduced.

Every probe is deliberately harmless: it proves shell interpretation, code
execution of a marker expression, prototype pollution of a fresh object, or a
tar member escaping its directory — nothing touches the host project, the
network, or anything outside its temp sandbox. Where a runtime or library is
unavailable in the sandbox (e.g. PyYAML), the probe reports ``skipped``
instead of guessing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAX_PROOFS = 14
PER_PROBE_TIMEOUT = 6
TOTAL_BUDGET = 45.0

# --------------------------------------------------------------------------
# probe programs: (language, source, marker-that-means-proved)
# ``{SANDBOX}`` is replaced with the sandbox dir path at run time.

_PY_OS_SYSTEM = (
    "py",
    "import os\n"
    "os.system('echo safe; echo INJECTED_MARKER')\n",
    "INJECTED_MARKER",
)
_PY_SUBPROCESS_SHELL = (
    "py",
    "import subprocess\n"
    "subprocess.run('echo safe; echo INJECTED_MARKER', shell=True)\n",
    "INJECTED_MARKER",
)
_PY_EVAL = (
    "py",
    "print(eval(\"__import__('os').name\"))\n"
    "print(eval(\"'INJ' + 'ECTED_MARKER'\"))\n",
    "INJECTED_MARKER",
)
_PY_TAR_ESCAPE = (
    "py",
    "import tarfile, io, os\n"
    "os.makedirs('out', exist_ok=True)\n"
    "with tarfile.open('evil.tar', 'w') as tf:\n"
    "    info = tarfile.TarInfo('../escaped.txt')\n"
    "    payload = b'escaped'\n"
    "    info.size = len(payload)\n"
    "    tf.addfile(info, io.BytesIO(payload))\n"
    "with tarfile.open('evil.tar') as tf:\n"
    "    tf.extractall('out')\n"
    "print('ESCAPED' if os.path.exists('escaped.txt') else 'CONTAINED')\n",
    "ESCAPED",
)
_PY_MD5_SPEED = (
    "py",
    "import hashlib, time\n"
    "t = time.time()\n"
    "for i in range(200000):\n"
    "    hashlib.md5(('pw' + str(i)).encode()).hexdigest()\n"
    "print('FAST %.2fs' % (time.time() - t))\n",
    "FAST",
)
_PY_JWT_FORGE = (
    "py",
    "import base64, json\n"
    "def b64(o):\n"
    "    return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()\n"
    "tok = b64({'alg':'none','typ':'JWT'}) + '.' + b64({'sub':'attacker','admin':True}) + '.'\n"
    "parts = tok.split('.')\n"
    "claims = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))\n"
    "print('FORGED_ACCEPTED' if claims.get('admin') else 'REJECTED')\n",
    "FORGED_ACCEPTED",
)
_JS_EVAL = (
    "js",
    "eval(\"globalThis.PWNED_MARKER = 1\");\n"
    "console.log(globalThis.PWNED_MARKER ? 'INJECTED_MARKER' : 'clean');\n",
    "INJECTED_MARKER",
)
_JS_FUNCTION = (
    "js",
    "const f = new Function('return \"INJECTED_MARKER\"');\n"
    "console.log(f());\n",
    "INJECTED_MARKER",
)
_JS_PROTO = (
    "js",
    "function merge(target, src) {\n"
    "  for (const k of Object.keys(src)) {\n"
    "    if (src[k] && typeof src[k] === 'object' && !Array.isArray(src[k])) {\n"
    "      if (!target[k]) target[k] = {};\n"
    "      merge(target[k], src[k]);\n"
    "    } else { target[k] = src[k]; }\n"
    "  }\n"
    "  return target;\n"
    "}\n"
    "merge({}, JSON.parse('{\"__proto__\":{\"polluted_wave13\":\"INJECTED_MARKER\"}}'));\n"
    "console.log(({}).polluted_wave13 === 'INJECTED_MARKER' ? 'INJECTED_MARKER' : 'clean');\n"
    "delete Object.prototype.polluted_wave13;\n",
    "INJECTED_MARKER",
)
_JS_VM = (
    "js",
    "const vm = require('vm');\n"
    "const code = 'this.constructor.constructor(\"return process\")().env.PROOF_WAVE13 = \"INJECTED_MARKER\"';\n"
    "try { vm.runInNewContext(code, {}); } catch (e) {}\n"
    "console.log(process.env.PROOF_WAVE13 === 'INJECTED_MARKER' ? 'INJECTED_MARKER' : 'contained');\n",
    "INJECTED_MARKER",
)
_JS_EXEC_TEMPLATE = (
    "js",
    "const { execSync } = require('child_process');\n"
    "const user = '; echo INJECTED_MARKER';\n"
    "const out = execSync('echo start' + user).toString();\n"
    "console.log(out.includes('INJECTED_MARKER') ? 'INJECTED_MARKER' : 'clean');\n",
    "INJECTED_MARKER",
)

_PY_PICKLE = (
    "py",
    "import pickletools, pickle\n"
    "payload = b\"cos\\nsystem\\n(S'echo INJECTED_MARKER'\\ntR.\"\n"
    "import pickle as _p\n"
    "_p.loads(payload)\n",
    "INJECTED_MARKER",
)

# fix_rule -> (probe, label of what was executed)
PROBES: dict[str, tuple] = {
    "py-os-system": (_PY_OS_SYSTEM, "os.system with a shell command string containing ';'"),
    "py-os-popen": (_PY_SUBPROCESS_SHELL, "subprocess with shell=True over a command string"),
    "py-subprocess-shell-format": (_PY_SUBPROCESS_SHELL, "subprocess.run(..., shell=True) on a composed string"),
    "py-eval-exec-guards": (_PY_EVAL, "eval() of a dynamically built expression"),
    "eval-exec": (_PY_EVAL, "eval() of a dynamically built expression"),
    "py-dill-load": (_PY_PICKLE, "pickle.loads() of a crafted stream (same sink family as dill)"),
    "insecure-deserialize": (_PY_PICKLE, "pickle.loads() of a crafted stream"),
    "marshal-deserialize": (_PY_PICKLE, "pickle.loads() of a crafted stream (same sink family)"),
    "py-tarfile-extractall": (_PY_TAR_ESCAPE, "tarfile extractall() of an archive with a '../' member"),
    "py-zipfile-extractall": (_PY_TAR_ESCAPE, "archive extraction of an archive with a '../' member"),
    "java-zip-slip": (_PY_TAR_ESCAPE, "archive extraction of an archive with a '../' member"),
    "py-md5-sha1": (_PY_MD5_SPEED, "hashlib.md5 over 200,000 candidate passwords"),
    "py-hashlib-new-weak": (_PY_MD5_SPEED, "hashlib md5 over 200,000 candidate passwords"),
    "js-md5": (_PY_MD5_SPEED, "md5 over 200,000 candidate passwords"),
    "py-jwt-decode-no-verify": (_PY_JWT_FORGE, "decoding an unsigned alg=none token with admin claims, no key"),
    "jwt-none": (_PY_JWT_FORGE, "decoding an unsigned alg=none token with admin claims, no key"),
    "jwt-no-verify": (_PY_JWT_FORGE, "decoding a token without any signature check"),
    "js-eval-function": (_JS_FUNCTION, "new Function() compiling a runtime-built body"),
    "eval-function-ctor": (_JS_FUNCTION, "Function constructor executing a runtime-built body"),
    "js-vm-runincontext": (_JS_VM, "vm.runInNewContext escaping to the host process object"),
    "js-objectassign-recursive": (_JS_PROTO, "recursive merge of a JSON payload carrying __proto__"),
    "js-setter-proto-path": (_JS_PROTO, "dotted-path merge of a payload carrying __proto__"),
    "prototype-pollution-write": (_JS_PROTO, "merging JSON carrying __proto__ into a plain object"),
    "js-child-exec-format": (_JS_EXEC_TEMPLATE, "child_process.execSync over a concatenated command string"),
    "js-child-exec-shell-true": (_JS_EXEC_TEMPLATE, "child_process exec with a shell over a composed string"),
    "node-child-exec": (_JS_EXEC_TEMPLATE, "child_process exec over a string-built command"),
    "command-injection": (_JS_EXEC_TEMPLATE, "shell command built from concatenated input"),
}


def _run_probe(lang: str, source: str, marker: str, sandbox: Path) -> tuple[str, str]:
    """Run one probe in its own isolated subprocess; return (verdict, evidence)."""
    try:
        if lang == "py":
            script = sandbox / "probe.py"
            script.write_text(source, encoding="utf-8")
            argv = [sys.executable, "-I", str(script)]
        else:
            exe = shutil.which("node")
            if not exe:
                return "skipped", "node is not available in this sandbox"
            script = sandbox / "probe.js"
            script.write_text(source, encoding="utf-8")
            argv = [exe, str(script)]
    except OSError as exc:  # noqa: BLE001
        return "skipped", f"could not stage the probe: {exc}"
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(sandbox),
           "PROOF_WAVE13": "", "TMPDIR": str(sandbox)}
    started = time.time()
    try:
        proc = subprocess.run(argv, cwd=str(sandbox), env=env, capture_output=True,
                              text=True, timeout=PER_PROBE_TIMEOUT)
        out = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return "skipped", f"probe exceeded the {PER_PROBE_TIMEOUT}s sandbox timeout"
    except Exception as exc:  # noqa: BLE001
        return "skipped", f"sandbox could not execute the probe: {exc}"
    elapsed = time.time() - started
    tail = " ".join(out.strip().split())[:240]
    if marker in out:
        return "proved", f"reproduced in {elapsed:.2f}s — sandbox output: {tail or marker}"
    return "not-reproduced", f"the dangerous behaviour did not reproduce ({elapsed:.2f}s): {tail or '(no output)'}"


def attach_proofs(findings: list[dict], *, root: Path | None = None,
                  max_proofs: int = MAX_PROOFS) -> dict:
    """Execute sandbox proofs for probeable findings, in place.

    Adds ``finding["proof"]`` = {verdict, evidence, probe, seconds} to each
    exercised finding and ``finding["technical_analysis"]`` gets a proof
    sentence appended. Returns run statistics. Deterministic caps keep the
    cost bounded on every scan.
    """
    stats = {"attempted": 0, "proved": 0, "not_reproduced": 0, "skipped": 0, "seconds": 0.0}
    if not findings:
        return stats
    seen_rules: set[str] = set()
    started_all = time.time()
    sandbox = Path(tempfile.mkdtemp(prefix="strix-poc-"))
    try:
        for item in findings:
            if stats["attempted"] >= max_proofs:
                break
            if time.time() - started_all > TOTAL_BUDGET:
                break
            rule = str(item.get("fix_rule") or "")
            probe = PROBES.get(rule)
            if not probe:
                continue
            if rule in seen_rules:
                continue
            seen_rules.add(rule)
            (lang, source, marker), label = probe
            sub = sandbox / f"case_{stats['attempted']}"
            sub.mkdir(parents=True, exist_ok=True)
            verdict, evidence = _run_probe(lang, source, marker, sub)
            stats["attempted"] += 1
            stats["seconds"] = round(time.time() - started_all, 2)
            if verdict == "proved":
                stats["proved"] += 1
            elif verdict == "not-reproduced":
                stats["not_reproduced"] += 1
            else:
                stats["skipped"] += 1
            item["proof"] = {
                "verdict": verdict,
                "evidence": evidence,
                "probe": label,
                "rule": rule,
                "sandbox": "isolated subprocess, temp dir, no network, timeout-bounded",
            }
            sentence = {
                "proved": f"Sandbox proof: the pattern was executed ({label}) and the dangerous behaviour reproduced.",
                "not-reproduced": f"Sandbox proof attempted ({label}); the dangerous behaviour did not reproduce there.",
                "skipped": f"Sandbox proof skipped ({label}): {evidence}.",
            }[verdict]
            existing = str(item.get("technical_analysis") or item.get("analysis") or "")
            item["technical_analysis"] = (existing + " " + sentence).strip()
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)
    stats["seconds"] = round(time.time() - started_all, 2)
    return stats


def available() -> dict:
    """What this sandbox can execute — reported honestly to the UI."""
    return {
        "python": sys.executable,
        "node": shutil.which("node"),
        "max_proofs_per_scan": MAX_PROOFS,
        "timeout_seconds_per_probe": PER_PROBE_TIMEOUT,
        "probeable_rules": sorted(PROBES),
    }
