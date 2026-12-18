"""Rule-based checks. Each returns findings; none of them runs package code."""
from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import popular
from .registry import PackageInfo

SEVERITIES = ["info", "low", "medium", "high", "critical"]
MAX_SOURCE_BYTES = 2 * 1024 * 1024
NON_SHIPPED_DIRS = {"tests", "test", "testing", "docs", "doc", "examples", "example", "benchmarks"}
COMMENT_LINE = re.compile(r"^\s*(#|//|\*|/\*)")


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    file: str | None = None
    line: int | None = None
    snippet: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _snippet(lines: list[str], line: int | None) -> str | None:
    if not line or line > len(lines):
        return None
    return lines[line - 1].strip()[:300]


# --- patterns shared by Python and JavaScript ----------------------------

SENSITIVE_PATHS = re.compile(
    r"\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials"
    r"|/etc/passwd|/etc/shadow|Login Data|Cookies\b.*(Chrome|Firefox)|(Chrome|Firefox).*Cookies"
    r"|wallet\.dat|\.kube[/\\]config|\.docker[/\\]config\.json|keychain",
    re.I,
)
SUSPICIOUS_URLS = [
    (re.compile(r"discord(app)?\.com/api/webhooks/", re.I), "a Discord webhook", "high"),
    (re.compile(r"api\.telegram\.org/bot", re.I), "the Telegram bot API", "high"),
    (re.compile(r"https?://(\d{1,3}\.){3}\d{1,3}(?!\d)"), "a raw IP address", "medium"),
    (
        re.compile(
            r"pastebin\.com|paste\.ee|transfer\.sh|ngrok\.(io|app)|requestbin|webhook\.site"
            r"|pipedream\.net|burpcollaborator|oast\.(fun|live|site|pro)|interact\.sh",
            re.I,
        ),
        "a paste or tunnel service often used to move stolen data",
        "medium",
    ),
]
LOCAL_IP = re.compile(r"https?://(127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)")
ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/=]{800,}|(?:\\x[0-9a-fA-F]{2}){200,}|[0-9a-fA-F]{1200,}")


def _text_findings(rel: str, lines: list[str], demote: bool) -> tuple[list[Finding], set[str]]:
    """Checks on raw text that apply to any language."""
    findings: list[Finding] = []
    caps: set[str] = set()
    seen: set[str] = set()

    def add(rule: str, severity: str, title: str, detail: str, line: int) -> None:
        if rule in seen:  # one finding per rule per file is enough
            return
        seen.add(rule)
        findings.append(
            Finding(rule, "info" if demote else severity, title, detail, rel, line, _snippet(lines, line))
        )

    for number, text in enumerate(lines, 1):
        if COMMENT_LINE.match(text):
            continue
        if SENSITIVE_PATHS.search(text):
            caps.add("secrets")
            add(
                "sensitive-path",
                "low",
                "Refers to credential or key files",
                "The code names files that hold passwords, keys or browser data.",
                number,
            )
        for pattern, what, severity in SUSPICIOUS_URLS:
            if pattern.search(text) and not LOCAL_IP.search(text):
                caps.add("network")
                add(
                    "suspicious-url",
                    severity,
                    f"Hard-coded address: {what}",
                    "Legitimate packages rarely hard-code this kind of address.",
                    number,
                )
        if ENCODED_BLOB.search(text):
            caps.add("encoded")
            add(
                "encoded-blob",
                "medium",
                "Large encoded block",
                "A long encoded string can hide code or data from review.",
                number,
            )
    return findings, caps


# --- Python ---------------------------------------------------------------

PY_PROCESS = re.compile(
    r"^(subprocess\.(run|Popen|call|check_output|check_call|getoutput|getstatusoutput)"
    r"|os\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?|startfile)|pty\.spawn|commands\.getoutput)$"
)
PY_NETWORK = re.compile(
    r"^(urllib\.request\.(urlopen|urlretrieve|Request)|urllib2\.urlopen"
    r"|requests\.(get|post|put|patch|delete|request|Session)|httpx\.\w+|aiohttp\.ClientSession"
    r"|socket\.(socket|create_connection)|http\.client\.HTTPS?Connection|ftplib\.FTP|smtplib\.SMTP\w*"
    r"|urllib3\.PoolManager)$"
)
PY_SERIALISERS = re.compile(
    r"^(json\.dumps?|pickle\.dumps?|str|repr|urllib\.parse\.urlencode|base64\.\w+"
    r"|requests\.\w+|httpx\.\w+|urllib\.request\.\w+|yaml\.dump)$"
)
PY_DECODERS = re.compile(
    r"b64decode|b32decode|b16decode|a85decode|fromhex|unhexlify|decompress|marshal\.loads"
    r"|urlopen|requests\.|rot13|codecs\.decode"
)


class _PyVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.hits: list[tuple[str, int, str]] = []  # (kind, line, name)
        self.install_kinds: set[str] = set()  # kinds seen outside "if sys.argv ..." blocks
        self._argv_guard = 0

    def visit_If(self, node: ast.If) -> None:
        # setup.py files often keep maintainer shortcuts such as
        # `if sys.argv[-1] == "publish": os.system(...)`. Those do not run on install.
        guarded = "sys.argv" in ast.unparse(node.test)
        self._argv_guard += guarded
        for child in node.body:
            self.visit(child)
        self._argv_guard -= guarded
        for child in node.orelse:
            self.visit(child)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name.split(".")[0]] = (
                alias.name if alias.asname else alias.name.split(".")[0]
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = f"{node.module or ''}.{alias.name}"

    def _resolve(self, func: ast.expr) -> str:
        try:
            dotted = ast.unparse(func)
        except Exception:
            return ""
        head, _, rest = dotted.partition(".")
        head = self.aliases.get(head, head)
        return f"{head}.{rest}" if rest else head

    def visit_Call(self, node: ast.Call) -> None:
        before = len(self.hits)
        self._visit_call(node)
        if not self._argv_guard:
            self.install_kinds |= {kind for kind, _, _ in self.hits[before:]}
        self.generic_visit(node)

    def _visit_call(self, node: ast.Call) -> None:
        name = self._resolve(node.func)
        if name in ("exec", "eval", "builtins.exec", "builtins.eval"):
            args = " ".join(ast.unparse(a) for a in node.args)
            literal = bool(node.args) and isinstance(node.args[0], ast.Constant)
            if PY_DECODERS.search(args):
                self.hits.append(("exec-decoded", node.lineno, name))
            elif not literal:
                self.hits.append(("exec", node.lineno, name))
        elif name in ("__import__", "importlib.import_module") and node.args:
            if not isinstance(node.args[0], ast.Constant):
                self.hits.append(("exec", node.lineno, name))
        elif PY_PROCESS.match(name):
            self.hits.append(("process", node.lineno, name))
        elif PY_NETWORK.match(name):
            self.hits.append(("network", node.lineno, name))
        # Turning the whole environment into text or sending it, e.g. json.dumps(dict(os.environ)).
        # Copying it to start a child process is normal and is not flagged.
        if PY_SERIALISERS.match(name) and any("os.environ" in self._expand(a) for a in node.args):
            if not any(isinstance(a, ast.Subscript) for a in node.args):
                self.hits.append(("env-dump", node.lineno, name))

    def _expand(self, node: ast.expr) -> str:
        """Source text of an argument, with the whole-environment forms kept recognisable."""
        try:
            text = ast.unparse(node)
        except Exception:
            return ""
        if re.search(r"os\.environ(\.get\(|\[)", text):
            return ""  # reading single named variables is ordinary
        head = text.split(".")[0].split("(")[-1]
        return text.replace(head, self.aliases.get(head, head), 1) if head in self.aliases else text


PY_RULES = {
    "exec-decoded": (
        "critical",
        "Runs code that was decoded or downloaded",
        "Decoding or downloading text and executing it is the classic way to hide malware.",
    ),
    "exec": (
        "low",
        "Runs dynamically built code",
        "exec, eval or a dynamic import with a value that is not fixed text.",
    ),
    "process": ("low", "Runs shell commands", "The code starts other programs."),
    "network": ("info", "Makes network connections", "The code can talk to the internet."),
    "env-dump": (
        "medium",
        "Collects all environment variables",
        "Environment variables often hold API keys and tokens. Reading all of them at once is unusual.",
    ),
}


def check_python_file(rel: str, source: str, install_time: bool, demote: bool) -> list[Finding]:
    lines = source.splitlines()
    findings, caps = _text_findings(rel, lines, demote)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return findings + _combo_findings(rel, caps, set(), demote, None, lines)
    visitor = _PyVisitor()
    visitor.visit(tree)

    first_line: dict[str, int] = {}
    for kind, line, name in visitor.hits:
        caps.add({"exec-decoded": "exec", "env-dump": "secrets"}.get(kind, kind))
        if kind in first_line:
            continue
        first_line[kind] = line
        severity, title, detail = PY_RULES[kind]
        findings.append(
            Finding(
                f"py-{kind}",
                "info" if demote else severity,
                title,
                f"{detail} First use: {name}().",
                rel,
                line,
                _snippet(lines, line),
            )
        )
    anchor = min(first_line.values()) if first_line else None
    # Reading a version file with exec() is a common, harmless setup.py habit, so plain exec
    # does not count here; exec of decoded or downloaded text does.
    names = {"process": "process", "network": "network", "exec-decoded": "exec"}
    install_caps = {names[k] for k in visitor.install_kinds if k in names} if install_time else set()
    return findings + _combo_findings(rel, caps, install_caps, demote, anchor, lines)


def _combo_findings(
    rel: str, caps: set[str], install_caps: set[str], demote: bool, line: int | None, lines: list[str]
) -> list[Finding]:
    """Dangerous combinations: what a file can do matters more than any single call."""
    out = []
    if {"secrets", "network"} <= caps:
        out.append(
            Finding(
                "secrets-plus-network",
                "info" if demote else "high",
                "Can read secrets and reach the internet",
                "This one file both touches credentials or environment variables and makes "
                "network connections. That is the shape of a data stealer; check it by hand.",
                rel,
                line,
                _snippet(lines, line),
            )
        )
    risky = install_caps
    if risky:
        does = ", ".join(sorted({"exec": "runs dynamic code", "process": "runs commands", "network": "uses the network"}[c] for c in risky))
        out.append(
            Finding(
                "install-time-code",
                "high",
                "Code runs during installation",
                f"This file runs when the package is installed and it {does}. "
                "Installation should only copy files.",
                rel,
                line,
                _snippet(lines, line),
            )
        )
    return out


# --- JavaScript -----------------------------------------------------------

JS_RULES = [
    ("exec", "js-exec", "low", re.compile(r"\beval\s*\(|new\s+Function\s*\(|vm\.runIn\w+Context\s*\("),
     "Runs dynamically built code", "eval, new Function or the vm module."),
    ("process", "js-process", "low",
     re.compile(r"child_process|\bexecSync\s*\(|\bspawnSync\s*\(|\bexecFile(Sync)?\s*\("),
     "Runs shell commands", "The code starts other programs."),
    ("network", "js-network", "info",
     re.compile(r"require\(['\"](https?|net|dgram|axios|node-fetch|got|request)['\"]\)|\bfetch\s*\(|XMLHttpRequest|from\s+['\"](https?|net|axios|node-fetch|got)['\"]"),
     "Makes network connections", "The code can talk to the internet."),
    ("secrets", "js-env-dump", "medium",
     re.compile(r"JSON\.stringify\(\s*process\.env\s*[,)]|Object\.entries\(\s*process\.env\s*\)"),
     "Collects all environment variables",
     "Environment variables often hold API keys and tokens. Reading all of them at once is unusual."),
]
JS_EXEC_DECODED = re.compile(
    r"(eval|Function)\s*\(\s*(atob\s*\(|Buffer\.from\([^)]{0,200}['\"](base64|hex)['\"]|unescape\s*\()"
)
JS_OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,}\b")


def check_js_file(rel: str, source: str, install_time: bool, demote: bool) -> list[Finding]:
    lines = source.splitlines()
    findings, caps = _text_findings(rel, lines, demote)
    first: int | None = None

    def add(rule: str, severity: str, title: str, detail: str, line: int) -> None:
        findings.append(
            Finding(rule, "info" if demote else severity, title, detail, rel, line, _snippet(lines, line))
        )

    matched: set[str] = set()
    for number, text in enumerate(lines, 1):
        if "exec-decoded" not in matched and JS_EXEC_DECODED.search(text):
            matched.add("exec-decoded")
            caps.add("exec")
            first = first or number
            add("js-exec-decoded", "critical", "Runs code that was decoded",
                "Decoding text and executing it is the classic way to hide malware.", number)
        for cap, rule, severity, pattern, title, detail in JS_RULES:
            if rule not in matched and pattern.search(text):
                matched.add(rule)
                caps.add(cap)
                first = first or number
                add(rule, severity, title, detail, number)

    minified = rel.endswith(".min.js") or "/dist/" in f"/{rel}"
    if len(JS_OBFUSCATED.findall(source)) >= 20:
        add("js-obfuscated", "high", "Obfuscated code",
            "Variable names like _0x3fa2 come from an obfuscator. Honest packages ship readable "
            "or minified code, not deliberately scrambled code.", 1)
    elif not minified and any(len(text) > 5000 for text in lines) and len(lines) < 30:
        add("js-packed", "low", "Very long single line",
            "Most of this file is one long line, which makes it hard to review.", 1)
    install_caps = caps & {"exec", "process", "network"} if install_time else set()
    return findings + _combo_findings(rel, caps, install_caps, demote, first, lines)


# --- package structure ----------------------------------------------------

INSTALL_SCRIPT_RISK = re.compile(
    r"curl|wget|https?://|base64|\bnode\s+-e\b|powershell|\bbash\s+-c\b|\bsh\s+-c\b|\beval\b|/dev/tcp|\bnc\b"
)


def check_files(root: Path, info: PackageInfo, only: set[str] | None = None,
                label: str = "") -> tuple[list[Finding], dict]:
    """Walk the unpacked package and run the code checks on every source file.

    `only` limits the scan to those relative paths; `label` is added to reported file names.
    """
    findings: list[Finding] = []
    stats = {"files": 0, "python": 0, "javascript": 0, "skipped_large": 0}

    install_files: set[str] = set()
    if info.ecosystem == "npm":
        for name, command in info.install_scripts.items():
            risky = bool(INSTALL_SCRIPT_RISK.search(command))
            findings.append(
                Finding(
                    "npm-install-script",
                    "high" if risky else "medium",
                    f"Runs a script on install ({name})",
                    "npm runs this command automatically when the package is installed."
                    + (" The command downloads or evaluates something." if risky else ""),
                    "package.json",
                    None,
                    command[:300],
                )
            )
            for script in re.findall(r"[\w./-]+\.(?:c|m)?js", command):
                install_files.add(script.lstrip("./"))

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        stats["files"] += 1
        rel = path.relative_to(root).as_posix()
        parts = set(rel.lower().split("/")[:-1])
        if "node_modules" in parts or (only is not None and rel not in only):
            continue
        demote = bool(parts & NON_SHIPPED_DIRS)
        suffix = path.suffix.lower()

        if suffix == ".pth" and info.ecosystem == "pypi":
            text = path.read_text(errors="replace")
            if re.search(r"^\s*import\s", text, re.M):
                hidden = re.search(r"exec|eval|b64decode|urlopen|requests|subprocess|os\.system|socket", text)
                findings.append(
                    Finding(
                        "pth-code", "high" if hidden else "medium", "Startup hook (.pth file with code)",
                        "Python runs import lines in .pth files every time it starts, "
                        "even if the package is never imported.",
                        rel, 1, text.strip()[:300],
                    )
                )
        elif suffix in (".exe", ".dll", ".scr", ".vbs"):
            findings.append(
                Finding("bundled-executable", "info" if demote else "low",
                        "Bundled Windows executable",
                        "The package ships a ready-made program that this scanner cannot read.", rel)
            )

        if suffix not in (".py", ".js", ".cjs", ".mjs"):
            continue
        if path.stat().st_size > MAX_SOURCE_BYTES:
            stats["skipped_large"] += 1
            continue
        source = path.read_text(errors="replace")
        if suffix == ".py":
            stats["python"] += 1
            install_time = info.ecosystem == "pypi" and rel == "setup.py"
            findings += check_python_file(rel, source, install_time, demote)
        else:
            stats["javascript"] += 1
            findings += check_js_file(rel, source, rel in install_files, demote)

    if any(f.rule == "install-time-code" for f in findings):
        # The script's own behaviour is already reported above; do not count the hook twice.
        for finding in findings:
            if finding.rule == "npm-install-script" and finding.severity == "medium":
                finding.severity = "info"
    if label:
        for finding in findings:
            if finding.file:
                finding.file = f"{finding.file} {label}"
    return findings, stats


# --- name, history, source and advisories ----------------------------------


def check_name(info: PackageInfo) -> list[Finding]:
    target = popular.lookalike_of(info.ecosystem, info.name)
    if not target:
        return []
    return [
        Finding(
            "lookalike-name", "high", f'Name looks like "{target}"',
            f'"{info.name}" is one small change away from the popular package "{target}". '
            "Attackers publish look-alike names to catch typing mistakes. "
            "Make sure this is the package you meant.",
        )
    ]


def check_history(info: PackageInfo, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    dated = [r for r in info.releases if r.published]
    if not info.repo_url:
        findings.append(
            Finding("no-repository", "low", "No source repository linked",
                    "There is no GitHub link, so the published code cannot be compared with its source.")
        )
    if not dated:
        return findings

    first, latest = dated[0], dated[-1]
    if now - first.published < timedelta(days=30):
        findings.append(
            Finding("new-package", "low", "Very new package",
                    f"First published {first.published:%d %b %Y}. New packages have no track record yet.")
        )
    if len(dated) >= 2:
        previous = dated[-2]
        gap = latest.published - previous.published
        if gap > timedelta(days=730) and now - latest.published < timedelta(days=60):
            findings.append(
                Finding("dormant-then-updated", "medium", "Updated after a long silence",
                        f"No release for {gap.days // 365} years, then {latest.version} appeared on "
                        f"{latest.published:%d %b %Y}. Abandoned packages that suddenly update are "
                        "sometimes hijacked accounts.")
            )
        if previous.size and latest.size and latest.size > 3 * previous.size and latest.size > 200_000:
            findings.append(
                Finding("size-jump", "low", "Much larger than the previous version",
                        f"{latest.version} is {latest.size / previous.size:.1f} times the size of "
                        f"{previous.version}.")
            )
        if latest.publisher and previous.publisher and latest.publisher != previous.publisher:
            earlier = {r.publisher for r in dated[:-1]}
            if latest.publisher not in earlier:
                findings.append(
                    Finding("new-publisher", "medium", "Published by a new account",
                            f'{latest.version} was published by "{latest.publisher}", who published '
                            "none of the earlier versions.")
                )
    return findings


GENERATED = re.compile(
    r"(^|/)(PKG-INFO|setup\.cfg|_version\.py|version\.py|MANIFEST\.in)$|\.egg-info/|\.dist-info/"
)
NPM_BUILD_DIRS = {"dist", "build", "lib", "out", "cjs", "esm", "umd", "types", "es", "bundle"}


def check_source_match(root: Path, info: PackageInfo, repo_files: set[str] | None,
                       flagged: set[str]) -> list[Finding]:
    """Code files in the published package that the linked repository does not contain."""
    if not info.repo_url:
        return []
    if repo_files is None:
        return [
            Finding("source-unavailable", "info", "Could not compare with the source repository",
                    f"{info.repo_url} could not be downloaded, so this check was skipped.")
        ]
    missing = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if not path.is_file() or path.suffix not in (".py", ".js", ".cjs", ".mjs"):
            continue
        if GENERATED.search(rel):
            continue
        if info.ecosystem == "npm" and set(rel.split("/")[:-1]) & NPM_BUILD_DIRS:
            continue
        if rel in repo_files or any(f.endswith("/" + rel) for f in repo_files):
            continue
        missing.append(rel)
    if not missing:
        return []
    hot = [m for m in missing if m in flagged]
    shown = ", ".join((hot or missing)[:8]) + (" ..." if len(hot or missing) > 8 else "")
    if hot:
        return [
            Finding("unpublished-source-flagged", "high", "Flagged code is missing from the source repository",
                    f"These files triggered other findings and do not exist in {info.repo_url}: {shown}. "
                    "Code that only exists in the published package is how tampered releases look.")
        ]
    return [
        Finding("unpublished-source", "low", "Some files are not in the source repository",
                f"{len(missing)} code file(s) in the package were not found in {info.repo_url}: {shown}. "
                "This is often a build step or an unpushed change, but it is worth a look.")
    ]


def check_vulnerabilities(vulns: list[dict] | None) -> list[Finding]:
    if vulns is None:
        return [
            Finding("advisories-unavailable", "info", "Could not reach the vulnerability database",
                    "The OSV database did not answer, so known vulnerabilities were not checked.")
        ]
    findings = []
    for vuln in vulns[:20]:
        vuln_id = vuln.get("id", "")
        malicious = vuln_id.startswith("MAL-")
        summary = vuln.get("summary") or (vuln.get("details") or "")[:200] or "No description."
        findings.append(
            Finding(
                "known-malware" if malicious else "known-vulnerability",
                "critical" if malicious else "medium",
                f"Reported as malicious ({vuln_id})" if malicious else f"Known vulnerability {vuln_id}",
                summary,
            )
        )
    return findings


# --- scoring ----------------------------------------------------------------

WEIGHTS = {"info": 0, "low": 3, "medium": 12, "high": 30, "critical": 60}


def score(findings: list[Finding]) -> int:
    """0 (clean) to 100. Repeats of the same rule count for less each time."""
    total = 0.0
    seen: dict[str, int] = {}
    for finding in sorted(findings, key=lambda f: -WEIGHTS[f.severity]):
        repeat = seen.get(finding.rule, 0)
        seen[finding.rule] = repeat + 1
        total += WEIGHTS[finding.severity] * (0.5**repeat)
    return min(100, round(total))


def verdict(points: int) -> str:
    if points >= 70:
        return "dangerous"
    if points >= 40:
        return "suspicious"
    if points >= 15:
        return "review"
    return "clean"


def load_manifest_names(filename: str, content: str) -> list[dict]:
    """Parse requirements.txt or package.json into a list of packages to scan."""
    packages: list[dict] = []
    if filename.lower().endswith(".json") or content.lstrip().startswith("{"):
        data = json.loads(content)
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, spec in (data.get(section) or {}).items():
                exact = re.fullmatch(r"[\^~=v]?(\d+\.\d+\.\d+[\w.+-]*)", str(spec).strip())
                packages.append(
                    {"ecosystem": "npm", "name": name, "version": exact.group(1) if exact else None}
                )
    else:
        for raw in content.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http:", "https:", ".", "/")):
                continue
            match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.!+-]+))?", line)
            if match:
                packages.append({"ecosystem": "pypi", "name": match.group(1), "version": match.group(2)})
    unique = {(p["ecosystem"], p["name"].lower()): p for p in packages}
    return list(unique.values())
