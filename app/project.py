import ast
import hashlib
import io
import json
import re
import sys
import tempfile
import time
import tokenize
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from .archive import ScanError, extract_archive
from .config import MAX_ARCHIVE
from .packages import NPM_NAME, PYPI_NAME, dependency_metadata, fetch_json
from .website import finding

LANGUAGES = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin",
    ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".cpp": "C++", ".c": "C", ".swift": "Swift",
    ".html": "HTML", ".css": "CSS", ".sql": "SQL", ".sh": "Shell",
}
MANIFESTS = {
    "package.json": "npm", "package-lock.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "Yarn",
    "requirements.txt": "pip", "pyproject.toml": "Python / pyproject", "poetry.lock": "Poetry", "uv.lock": "uv",
    "pom.xml": "Maven", "build.gradle": "Gradle", "build.gradle.kts": "Gradle", "Cargo.toml": "Cargo",
    "Cargo.lock": "Cargo", "go.mod": "Go modules", "composer.json": "Composer", "Gemfile": "Bundler",
}
FRAMEWORKS = {
    "next": "Next.js", "react": "React", "vue": "Vue", "@angular/core": "Angular", "express": "Express",
    "fastapi": "FastAPI", "django": "Django", "flask": "Flask", "streamlit": "Streamlit", "svelte": "Svelte",
}
EXACT_VERSION = re.compile(r"^[0-9][0-9a-zA-Z_.+-]{0,69}$")
NPM_EXACT_VERSION = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
SECRET = re.compile(r"""(?ix)\b(?:api[_-]?key|client[_-]?secret|password|access[_-]?token|private[_-]?key)\b["']?\s*[:=]\s*["']([^"'\s]{8,})["']""")
ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.+)")
SECRET_VARIABLE = re.compile(r"(?:^|_)(?:API_KEY|CLIENT_SECRET|PASSWORD|PASSWD|ACCESS_TOKEN|PRIVATE_KEY|SECRET_KEY|JWT_SECRET|AUTH_TOKEN|SECRET|TOKEN)(?:$|_)", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
SOURCE_REFERENCE = re.compile(r"[a-z][a-z0-9+.-]*://|(?:^|\s)(?:git|file|link|workspace):|\S+@\S+:", re.I)
PLACEHOLDER = re.compile(r"example|dummy|replace|placeholder|changeme|your[_-]|test[_-]|fake|^\$|^<|^\*|token-here", re.I)
TODO = re.compile(r"^\s*(?:#|//|/\*|\*)\s*(TODO|FIXME)\b", re.I)
NAMING = re.compile(r"^[a-z_][a-z0-9_]*$")
BRANCHES = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.comprehension, ast.Match)
MAX_TEXT_FILE = 1024 * 1024
MAX_TEXT_TOTAL = 20 * 1024 * 1024
MAX_DUPLICATE_SIGNATURES = 30_000
MAX_DEPENDENCIES = 2000
MAX_LOOKUPS = 100
MAX_FINDINGS_PER_SEVERITY = 300
MAX_PYTHON_TOKENS = 40_000
ANALYSIS_SECONDS = 30


class BoundedFindings(list):
    """Count every observation while retaining a bounded sample of each severity."""

    def __init__(self):
        super().__init__()
        self.counts = Counter()

    def append(self, item):
        severity = item["severity"]
        self.counts[severity] += 1
        if self.counts[severity] <= MAX_FINDINGS_PER_SEVERITY:
            super().append({key: value[:1200] if isinstance(value, str) else value for key, value in item.items()})


def check_analysis_deadline(deadline):
    if time.monotonic() > deadline:
        raise ScanError("The project exceeded the static analysis time limit. Submit a smaller source archive.")


def github_reference(raw):
    try:
        parts = urlsplit(raw.strip())
        if parts.scheme != "https" or parts.netloc.lower() != "github.com" or parts.query or parts.fragment:
            raise ValueError
        owner, repo = parts.path.removeprefix("/").removesuffix("/").split("/")
        repo = repo.removesuffix(".git")
        if not OWNER.fullmatch(owner) or not REPOSITORY.fullmatch(repo) or repo in {".", ".."}:
            raise ValueError
    except ValueError as exc:
        raise ScanError("Enter a public repository URL in the form https://github.com/owner/repository.") from exc
    return owner, repo


def github_archive(url):
    owner, repo = github_reference(url)
    download_url = f"https://codeload.github.com/{owner}/{repo}/zip/HEAD"
    deadline = time.monotonic() + 22
    try:
        with httpx.stream("GET", download_url, follow_redirects=False, trust_env=False, timeout=12, headers={"Accept-Encoding": "identity"}) as response:
            response.raise_for_status()
            if response.headers.get("Content-Encoding", "identity").lower().strip() not in {"", "identity"}:
                raise ScanError("GitHub returned an unsupported content encoding.")
            size = response.headers.get("Content-Length")
            if size and size.isdecimal() and int(size) > MAX_ARCHIVE:
                raise ScanError("The GitHub archive exceeds 15 MiB.")
            data = bytearray()
            for chunk in response.iter_raw(chunk_size=65536):
                if time.monotonic() > deadline or len(data) + len(chunk) > MAX_ARCHIVE:
                    raise ScanError("The GitHub archive exceeded the download time or size limit.")
                data.extend(chunk)
            return bytes(data)
    except httpx.HTTPError as exc:
        raise ScanError("GitHub could not provide the public default-branch archive.") from exc


def parse_document(text, loader, file, findings):
    try:
        result = loader(text)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (ValueError, RecursionError):
        findings.append(finding("Functional", "medium", "Unreadable manifest or contract", "The document could not be parsed as an object.", "Validate the file syntax and top-level structure.", file))
        return {}


def version_record(name, version, ecosystem, kind, path, dependencies):
    if not isinstance(name, str) or not isinstance(version, str) or len(name) > 214 or len(version) > 120:
        return
    patterns = {
        "npm": NPM_NAME, "PyPI": PYPI_NAME, "crates.io": re.compile(r"[a-zA-Z0-9_-]{1,64}"),
        "Go": re.compile(r"[a-zA-Z0-9._~-]+[./][a-zA-Z0-9._/~-]+"),
    }
    if ecosystem not in patterns or not patterns[ecosystem].fullmatch(name):
        return
    version = version.strip()
    # Dependency source URLs may contain repository passwords or signed query tokens.
    # Keep neither the URL nor local paths in saved reports or third-party queries.
    if SOURCE_REFERENCE.search(version) or version.startswith(("./", "../", "/", "~", "\\")) or re.match(r"^[a-zA-Z]:[\\/]", version) or any(ord(char) < 32 for char in version):
        version = "[source reference withheld]"
    key = (ecosystem, re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name, version, kind)
    if len(dependencies) < MAX_DEPENDENCIES:
        dependencies.setdefault(key, {
            "name": key[1], "version": version, "ecosystem": ecosystem, "kind": kind, "manifest": path,
            "exact": bool((NPM_EXACT_VERSION if ecosystem == "npm" else EXACT_VERSION).fullmatch(version)),
        })


def npm_dependencies(data, name, path, dependencies):
    sections = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
    if name == "package.json":
        for section in sections:
            values = data.get(section)
            if isinstance(values, dict):
                for dependency, version in values.items():
                    version_record(dependency, version, "npm", section, path, dependencies)
        return
    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("", {})
        direct = {
            dep for section in sections
            for dep in (root[section] if isinstance(root.get(section), dict) else {})
        } if isinstance(root, dict) else set()
        for location, entry in packages.items():
            if not isinstance(entry, dict) or "node_modules/" not in location:
                continue
            dep = entry.get("name") or location.rsplit("node_modules/", 1)[-1]
            kind = "resolved direct" if location == f"node_modules/{dep}" and dep in direct else "resolved transitive"
            version_record(dep, entry.get("version"), "npm", kind, path, dependencies)


def requirement_entry(requirement, path, dependencies):
    match = re.match(r"^\s*([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*([^;#]*)", requirement)
    if match:
        name, constraint = match.groups()
        version = constraint.strip()
        if version.startswith("==") and EXACT_VERSION.fullmatch(version[2:].strip()):
            version = version[2:].strip()
        version_record(name, version or "unversioned", "PyPI", "declared", path, dependencies)


class FunctionMetrics(ast.NodeVisitor):
    def __init__(self, body):
        self.branches = 0
        self.loaded = set()
        for statement in body:
            self.visit(statement)

    def visit(self, node):
        if isinstance(node, BRANCHES):
            self.branches += len(node.cases) if isinstance(node, ast.Match) else 1
        elif isinstance(node, ast.BoolOp):
            self.branches += len(node.values) - 1
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            self.loaded.add(node.id)
        return super().visit(node)

    def visit_FunctionDef(self, node):
        pass

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef


def python_findings(text, path, findings):
    try:
        for count, _ in enumerate(tokenize.generate_tokens(io.StringIO(text).readline), 1):
            if count > MAX_PYTHON_TOKENS:
                findings.append(finding("Code quality", "info", "Python parsing limit reached", "Function-level checks were skipped for this file.", "Review the file with the project’s own linter.", path))
                return
        tree = ast.parse(text)
    except (SyntaxError, RecursionError, ValueError, tokenize.TokenError) as exc:
        findings.append(finding("Functional", "medium", "Python syntax could not be parsed", f"Line {getattr(exc, 'lineno', None) or 'unknown'}", "Check syntax against the supported Python version.", path))
        return
    rules = {
        "eval": ("Dynamic evaluation", "Parse input explicitly using the format the application expects."),
        "exec": ("Dynamic source execution", "Replace dynamic code execution with explicit operations."),
        "pickle.loads": ("Unsafe deserialization candidate", "Use safe serialization for untrusted data."),
        "pickle.load": ("Unsafe deserialization candidate", "Use safe serialization for untrusted data."),
        "os.system": ("Shell execution candidate", "Use an argument list and validate any external input."),
        "hashlib.md5": ("Weak digest candidate", "Review the use and choose a secure hash for security-sensitive operations."),
        "hashlib.sha1": ("Weak digest candidate", "Review the use and choose a secure hash for security-sensitive operations."),
        "yaml.unsafe_load": ("Unsafe YAML deserialization candidate", "Use safe_load when parsing untrusted input."),
    }
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update({alias.asname or alias.name.split(".")[0]: alias.name if alias.asname else alias.name.split(".")[0] for alias in node.names})
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            imports.update({alias.asname or alias.name: f"{node.module}.{alias.name}" for alias in node.names})

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            location = f"{path}:{node.lineno}"
            size = node.end_lineno - node.lineno + 1
            metrics = FunctionMetrics(node.body)
            if size > 60:
                findings.append(finding("Technical debt", "low", "Long Python function", f"{node.name} spans {size} lines.", "Split independent operations into focused functions.", location))
            complexity = metrics.branches + 1
            if complexity > 10:
                findings.append(finding("Code quality", "medium", "High branch complexity", f"{node.name} has an estimated complexity of {complexity}.", "Simplify branching and test distinct paths.", location))
            if not NAMING.fullmatch(node.name):
                findings.append(finding("Code quality", "low", "Function naming differs from snake_case", node.name, "Check project naming conventions before renaming public functions.", location))
            args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            unused = [arg.arg for arg in args if arg.arg not in metrics.loaded and not arg.arg.startswith("_") and arg.arg not in {"self", "cls"}]
            if unused and not node.decorator_list and not any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) for item in ast.walk(ast.Module(body=node.body, type_ignores=[]))):
                findings.append(finding("Code quality", "info", "Possibly unused function parameters", ", ".join(unused), "Check caller and interface requirements before removing parameters.", location))
        elif isinstance(node, ast.Call):
            location = f"{path}:{node.lineno}"
            expression = node.func
            parts = []
            while isinstance(expression, ast.Attribute):
                parts.append(expression.attr)
                expression = expression.value
            if isinstance(expression, ast.Name):
                call = ".".join([imports.get(expression.id, expression.id), *reversed(parts)])
                if call in rules:
                    title, advice = rules[call]
                    findings.append(finding("Security", "medium", title, f"Observed call to {call}. Input provenance has not been evaluated.", advice, location))
                if call.startswith("subprocess.") and any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True for keyword in node.keywords):
                    findings.append(finding("Security", "medium", "Subprocess explicitly uses a shell", call, "Prefer an argument list with shell disabled.", location))
                first = node.args[0] if node.args else None
                interpolated = isinstance(first, (ast.JoinedStr, ast.BinOp)) or (isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute) and first.func.attr == "format")
                if call.endswith((".execute", ".executemany")) and interpolated:
                    findings.append(finding("Security", "medium", "Interpolated database query candidate", "A computed expression is passed to a query method.", "Review input handling and use parameterized queries.", location))


def osv_results(dependencies):
    candidates = sorted({(item["ecosystem"], item["name"], item["version"]) for item in dependencies if item["exact"]})
    selected = candidates[:MAX_LOOKUPS]
    stamp = datetime.now(timezone.utc).isoformat()
    if not selected:
        return {"status": "no_exact_versions", "checked": 0, "eligible": 0, "advisories": []}
    body = {"queries": [{"package": {"ecosystem": ecosystem, "name": name}, "version": version} for ecosystem, name, version in selected]}
    try:
        result = fetch_json("POST", "https://api.osv.dev/v1/querybatch", json=body)["results"]
        if not isinstance(result, list) or len(result) != len(selected):
            raise ValueError
        incomplete = len(candidates) > len(selected) or any(row.get("next_page_token") for row in result)
        advisories = []
        for (ecosystem, name, version), row in zip(selected, result):
            for item in row.get("vulns", []):
                advisory_id = item.get("id")
                if not isinstance(advisory_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", advisory_id):
                    raise ValueError
                if len(advisories) >= 500:
                    incomplete = True
                    break
                modified = item.get("modified")
                advisories.append({
                    "ecosystem": ecosystem, "name": name, "version": version, "id": advisory_id,
                    "modified": modified[:40] if isinstance(modified, str) else None,
                })
        return {"status": "partial" if incomplete else "checked", "checked": len(selected), "eligible": len(candidates), "queried_at": stamp, "advisories": advisories}
    except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return {"status": "unavailable", "checked": 0, "eligible": len(candidates), "attempted_at": stamp, "advisories": []}


def analyze_directory(root):
    findings = BoundedFindings()
    deadline = time.monotonic() + ANALYSIS_SECONDS
    languages, manifests, dependencies = Counter(), [], {}
    tests, scripts, contracts, coverage, licenses = [], {}, [], [], []
    chunks = defaultdict(list)
    paths = sorted(file for file in root.rglob("*") if file.is_file())
    skipped = 0
    text_budget = MAX_TEXT_TOTAL
    for file in paths:
        check_analysis_deadline(deadline)
        path = file.relative_to(root).as_posix()
        suffix = file.suffix
        if suffix in LANGUAGES:
            languages[LANGUAGES[suffix]] += 1
        if file.name in MANIFESTS:
            manifests.append({"path": path, "tool": MANIFESTS[file.name]})
        if suffix in LANGUAGES and (re.search(r"(^|[./_])(test|tests|spec|__tests__)([./_]|$)", path, re.I) or file.name.endswith("Test.java")):
            tests.append(path)
        if file.name.upper().startswith(("LICENSE", "COPYING")):
            licenses.append(path)
        if suffix not in LANGUAGES and file.name not in MANIFESTS and not (suffix in {".json", ".yml", ".yaml", ".ini", ".toml", ".cfg", ".xml", ".env", ".pem", ".key"} or file.name.startswith(".env")):
            continue
        size = file.stat().st_size
        if size > MAX_TEXT_FILE or size > text_budget:
            skipped += 1
            continue
        text_budget -= size
        try:
            source = file.read_text(encoding="utf-8-sig")
        except UnicodeError:
            skipped += 1
            continue
        if "\0" in source:
            skipped += 1
            continue

        if file.name in {"package.json", "package-lock.json"}:
            data = parse_document(source, json.loads, path, findings)
            npm_dependencies(data, file.name, path, dependencies)
            declared = data.get("scripts")
            if file.name == "package.json" and isinstance(declared, dict):
                scripts[path] = sorted(declared)
            if file.name == "package.json" and isinstance(data.get("license"), str):
                licenses.append(f"{path}: {data['license'][:120]}")
        elif file.name == "pyproject.toml":
            data = parse_document(source, tomllib.loads, path, findings)
            project = data.get("project") or {}
            if isinstance(project, dict):
                declared = project.get("dependencies")
                if isinstance(declared, list):
                    for value in declared:
                        if isinstance(value, str):
                            requirement_entry(value, path, dependencies)
                if isinstance(project.get("license"), str):
                    licenses.append(f"{path}: {project['license'][:120]}")
        elif file.name in {"Cargo.lock", "uv.lock", "poetry.lock"}:
            data = parse_document(source, tomllib.loads, path, findings)
            packages = data.get("package")
            ecosystem = "crates.io" if file.name == "Cargo.lock" else "PyPI"
            if isinstance(packages, list):
                for entry in packages:
                    if isinstance(entry, dict):
                        if ecosystem == "crates.io" and "crates.io" not in str(entry.get("source", "")):
                            continue
                        if ecosystem == "PyPI" and (
                            (isinstance(entry.get("source"), dict) and entry["source"].get("editable"))
                            or (isinstance(entry.get("source"), dict) and entry["source"].get("type") in {"git", "directory", "file"})
                        ):
                            continue
                        version_record(entry.get("name"), entry.get("version"), ecosystem, "lockfile", path, dependencies)
        elif file.name == "go.mod":
            for match in re.finditer(r"(?m)^\s*(?:require +)?([a-zA-Z0-9._~-]+[./][a-zA-Z0-9._/~-]+)\s+(v[0-9][0-9a-zA-Z_.+\-]+)(?:\s*//\s*(indirect))?\s*$", source):
                name, version, indirect = match.groups()
                version_record(name, version.removeprefix("v"), "Go", "resolved transitive" if indirect else "resolved direct", path, dependencies)
        elif file.name == "requirements.txt":
            for line in source.splitlines():
                requirement_entry(line, path, dependencies)
        elif file.name in {"openapi.json", "swagger.json"}:
            data = parse_document(source, json.loads, path, findings)
            valid = isinstance(data.get("paths"), dict) and any(isinstance(data.get(key), str) for key in ("openapi", "swagger"))
            contracts.append({"path": path, "paths": len(data["paths"]) if valid else 0, "valid_structure": valid})
            if not valid:
                findings.append(finding("Functional", "medium", "OpenAPI structure incomplete", "Expected a version and paths object.", "Validate the contract with an OpenAPI schema validator.", path))
        elif file.name in {"coverage.json", "coverage-summary.json"}:
            data = parse_document(source, json.loads, path, findings)
            totals = data.get("totals")
            istanbul = data.get("total", {})
            percent = totals.get("percent_covered") if isinstance(totals, dict) else None
            if isinstance(istanbul, dict) and isinstance(istanbul.get("lines"), dict):
                percent = istanbul["lines"].get("pct")
            if type(percent) in (int, float) and 0 <= percent <= 100:
                coverage.append({"path": path, "percent": percent})

        if suffix == ".py":
            try:
                python_findings(source, path, findings)
            except RecursionError:
                findings.append(finding("Code quality", "info", "Python tree exceeded analyzer depth", "Some function-level checks were skipped.", "Review deeply nested source with the project’s own linter.", path))
        lines = source.splitlines()
        if suffix in LANGUAGES and len(lines) > 500:
            findings.append(finding("Technical debt", "low", "Large source file", f"{len(lines)} lines.", "Split the file along existing responsibility boundaries.", path))
        content = []
        task_count = 0
        for line_number, line in enumerate(lines, 1):
            if line_number % 256 == 0:
                check_analysis_deadline(deadline)
            marker = TODO.match(line)
            if marker:
                task_count += 1
            match = SECRET.search(line)
            env = ENV_ASSIGNMENT.match(line) if file.name.startswith(".env") or suffix == ".env" else None
            env_secret = bool(env and SECRET_VARIABLE.search(env[1]) and len(env[2].strip("\"' ")) >= 8 and not PLACEHOLDER.search(env[2]))
            if (match and not PLACEHOLDER.search(match[1])) or env_secret or PRIVATE_KEY.search(line):
                findings.append(finding("Security", "high", "Possible hardcoded credential", "A credential-like literal was found. Its value is withheld.", "Confirm whether it is active and rotate or move it to managed secrets.", f"{path}:{line_number}"))
            if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} and re.search(r"\.innerHTML\s*=|\bdangerouslySetInnerHTML\s*=|\beval\s*\(", line):
                findings.append(finding("Security", "medium", "Dynamic DOM or code sink", "A potentially sensitive sink appears in the source. Input provenance has not been evaluated.", "Review whether user-controlled input can reach the sink.", f"{path}:{line_number}"))
            if suffix in LANGUAGES and len(line.strip()) >= 10 and not line.lstrip().startswith(("#", "//", "/*")):
                content.append((line_number, line.strip()))
        if task_count:
            findings.append(finding("Technical debt", "info", "Maintenance markers", f"{task_count} TODO/FIXME markers.", "Triage actionable notes into the project backlog.", path))
        for start in range(0, len(content) - 7, 8):
            group = content[start:start+8]
            digest = hashlib.sha256("\n".join(line for _, line in group).encode()).digest()
            if digest not in chunks and len(chunks) >= MAX_DUPLICATE_SIGNATURES:
                continue
            if len(chunks[digest]) < 4:
                chunks[digest].append(f"{path}:{group[0][0]}")
    duplicates = [matches for matches in chunks.values() if len(matches) > 1]
    for matches in duplicates[:30]:
        findings.append(finding("Technical debt", "low", "Repeated eight-line block", "; ".join(matches[1:]), "Review whether the repeated blocks can share an implementation.", matches[0]))
    items = list(dependencies.values())
    check_analysis_deadline(deadline)
    intel = osv_results(items)
    registry = dependency_metadata(items)
    for match in intel["advisories"]:
        findings.append(finding("Dependencies", "high", "Published advisory matches an exact version", f"{match['id']} · {match['ecosystem']} {match['name']} {match['version']}", "Review the advisory and upgrade to an unaffected release."))
    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    counts = findings.counts
    total_findings = sum(counts.values())
    score = max(0, 100 - 12 * counts["high"] - 5 * counts["medium"] - 2 * counts["low"])
    return {
        "score": score if languages or manifests else None,
        "score_method": "Start at 100 and subtract 12 per high, 5 per medium, and 2 per low finding. Floor at 0. Informational findings do not affect the score.",
        "findings": sorted(findings, key=lambda item: severity_order[item["severity"]])[:300],
        "severity_counts": dict(counts), "findings_total": total_findings, "files": len(paths), "languages": dict(languages),
        "frameworks": sorted({FRAMEWORKS[item["name"]] for item in items if item["name"] in FRAMEWORKS}),
        "manifests": manifests[:120], "tree": [path.relative_to(root).as_posix() for path in paths[:80]],
        "dependencies": items[:500], "dependency_count": len(items), "dependency_intelligence": intel, "registry_metadata": registry,
        "functionality": {"test_count": len(tests), "tests": tests[:100], "build_scripts": dict(list(scripts.items())[:30]), "contracts": contracts[:30], "coverage": coverage[:30]},
        "licenses": licenses[:60], "duplicates": len(duplicates), "skipped_text_files": skipped,
        "notes": [
            "Static inspection only. Build scripts and tests were never executed, and imported coverage is project-supplied.",
            "Security patterns are review candidates. An OSV version match is advisory evidence, and runtime reachability remains unknown.",
            "The inventory supports modern npm lockfiles, npm declarations, pip and PEP 621 declarations, uv, Poetry, Cargo lockfiles, and Go modules. OSV checks exact versions.",
            "The npm and PyPI registries are queried for up to 16 packages. The license displayed is the latest release’s metadata and may differ from the installed version.",
            "Source parsing is limited to 1 MiB per file and 20 MiB per assessment. Duplication is sampled in groups of eight normalized source lines.",
            "Python AST checks are skipped above 40,000 tokens per file. The report retains at most 300 findings; totals include additional observations.",
            "Dependency source URLs are withheld from reports. Dependency names and exact versions are sent to OSV; package names are sent to npm or PyPI for metadata.",
        ],
    }


def project_scan(archive):
    with tempfile.TemporaryDirectory(prefix="devguard-") as work:
        root = Path(work)
        extract_archive(archive, root)
        return analyze_directory(root)
