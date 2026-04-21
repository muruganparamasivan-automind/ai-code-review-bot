"""
Security Analyzer
Scans diffs for OWASP Top 10, secrets, injection vulnerabilities,
authentication issues, and insecure patterns — without LLM (fast static scan).
"""

import re
from src.analyzers.diff_parser import FileDiff
from src.utils.logger import get_logger

logger = get_logger(__name__)

# Patterns that indicate security issues
SECURITY_PATTERNS = [
    # Secrets & credentials
    {"pattern": r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{3,}["\']', "title": "Hardcoded password", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)(api[_-]?key|apikey)\s*=\s*["\'][A-Za-z0-9+/]{16,}["\']', "title": "Hardcoded API key", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)(secret[_-]?key|secret)\s*=\s*["\'][^"\']{8,}["\']', "title": "Hardcoded secret", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)(access[_-]?token|auth[_-]?token)\s*=\s*["\'][A-Za-z0-9+/._-]{16,}["\']', "title": "Hardcoded token", "severity": "critical", "category": "security"},
    {"pattern": r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', "title": "Private key in code", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)aws_secret_access_key\s*=\s*["\'][^"\']+["\']', "title": "AWS secret key exposed", "severity": "critical", "category": "security"},
    {"pattern": r'ghp_[A-Za-z0-9]{36}', "title": "GitHub PAT exposed", "severity": "critical", "category": "security"},
    {"pattern": r'sk-[A-Za-z0-9]{32,}', "title": "OpenAI API key exposed", "severity": "critical", "category": "security"},

    # SQL Injection
    {"pattern": r'(?i)(execute|cursor\.execute|db\.query|\.raw)\s*\(\s*[f"\'].*\%s.*["\'].*\+', "title": "Potential SQL injection via string formatting", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)f["\']SELECT.*WHERE.*\{', "title": "SQL query with f-string interpolation", "severity": "high", "category": "security"},
    {"pattern": r'(?i)"SELECT.*"\s*\+\s*\w+', "title": "SQL query with string concatenation", "severity": "high", "category": "security"},

    # Command injection
    {"pattern": r'(?i)(subprocess\.(call|run|Popen)|os\.system|os\.popen)\s*\(.*\+', "title": "Possible command injection via string concatenation", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)shell\s*=\s*True', "title": "shell=True enables shell injection", "severity": "high", "category": "security"},
    {"pattern": r'(?i)eval\s*\(.*request|eval\s*\(.*input|eval\s*\(.*param', "title": "eval() with user input — RCE risk", "severity": "critical", "category": "security"},

    # Path traversal
    {"pattern": r'(?i)open\s*\(.*request\.|open\s*\(.*input\.|open\s*\(.*param', "title": "File open with user-controlled path", "severity": "high", "category": "security"},
    {"pattern": r'\.\./|\.\.\\', "title": "Path traversal pattern detected", "severity": "medium", "category": "security"},

    # XSS
    {"pattern": r'(?i)innerHTML\s*=.*\+|innerHTML\s*=.*\$\{', "title": "innerHTML with dynamic content — XSS risk", "severity": "high", "category": "security"},
    {"pattern": r'(?i)dangerouslySetInnerHTML', "title": "dangerouslySetInnerHTML usage — ensure sanitization", "severity": "medium", "category": "security"},
    {"pattern": r'(?i)document\.write\s*\(', "title": "document.write() — XSS risk", "severity": "medium", "category": "security"},

    # Insecure cryptography
    {"pattern": r'(?i)(md5|sha1)\s*\(|hashlib\.(md5|sha1)', "title": "Weak cryptographic hash (MD5/SHA1)", "severity": "medium", "category": "security"},
    {"pattern": r'(?i)random\.(random|randint|choice)\b(?!.*crypto)', "title": "Non-cryptographic random for security context", "severity": "medium", "category": "security"},
    {"pattern": r'(?i)ssl\._create_unverified_context|verify\s*=\s*False', "title": "SSL verification disabled", "severity": "high", "category": "security"},

    # Authentication / Authorization
    {"pattern": r'(?i)if\s+.*==\s*["\']admin["\']|if\s+.*==\s*["\']root["\']', "title": "Hardcoded role check — use RBAC", "severity": "medium", "category": "security"},
    {"pattern": r'(?i)jwt\.decode\(.*verify\s*=\s*False|jwt\.decode\(.*options.*verify', "title": "JWT signature verification disabled", "severity": "critical", "category": "security"},
    {"pattern": r'(?i)allow_all_origins\s*=\s*True|CORS.*\*', "title": "CORS wildcard — overly permissive", "severity": "medium", "category": "security"},

    # Logging sensitive data
    {"pattern": r'(?i)(print|log|logger)\s*\(.*password|console\.log.*password|console\.log.*token', "title": "Logging sensitive data", "severity": "high", "category": "security"},
    {"pattern": r'(?i)(print|log|logger)\s*\(.*secret|console\.log.*secret|console\.log.*api.?key', "title": "Logging secret/API key", "severity": "critical", "category": "security"},

    # Pickle / deserialization
    {"pattern": r'(?i)pickle\.loads?\s*\(', "title": "Unsafe deserialization with pickle", "severity": "high", "category": "security"},
    {"pattern": r'(?i)yaml\.load\s*\([^,)]+\)', "title": "yaml.load() without Loader — use yaml.safe_load()", "severity": "high", "category": "security"},
]

# Performance anti-patterns
PERFORMANCE_PATTERNS = [
    {"pattern": r'for\s+\w+\s+in\s+range\(len\(', "title": "Use enumerate() instead of range(len())", "severity": "low", "category": "performance"},
    {"pattern": r'\+=\s*[\"\']', "title": "String concatenation in loop — use join()", "severity": "medium", "category": "performance"},
    {"pattern": r'\.append\(.*\bfor\b', "title": "List append in loop — consider list comprehension", "severity": "low", "category": "performance"},
    {"pattern": r'SELECT \*', "title": "SELECT * — fetch only needed columns", "severity": "medium", "category": "performance"},
    {"pattern": r'(?i)time\.sleep\s*\(\d+\)', "title": "Hard-coded sleep — consider event-driven approach", "severity": "low", "category": "performance"},
    {"pattern": r'for\s+\w+\s+in\s+\w+:.*\n.*\.objects\.', "title": "Possible N+1 query in loop", "severity": "high", "category": "performance"},
]


class SecurityAnalyzer:
    def analyze(self, file_diffs: list[FileDiff]) -> dict:
        findings = []
        critical_count = 0

        for fd in file_diffs:
            if fd.is_binary or fd.is_deleted_file:
                continue

            # Only scan added lines
            added_content = "\n".join(fd.added_lines)
            lines = fd.added_lines

            for pattern_def in SECURITY_PATTERNS:
                matches = list(re.finditer(pattern_def["pattern"], added_content, re.MULTILINE))
                for match in matches:
                    # Find line number
                    line_num = added_content[:match.start()].count("\n") + 1
                    snippet = match.group(0)[:100]
                    severity = pattern_def["severity"]
                    if severity == "critical":
                        critical_count += 1

                    findings.append({
                        "file": fd.filename,
                        "line": line_num,
                        "severity": severity,
                        "title": pattern_def["title"],
                        "body": f"Pattern detected: `{snippet}`\n\nThis pattern can lead to security vulnerabilities. Review and remediate.",
                        "fix": self._get_fix_suggestion(pattern_def["title"]),
                    })

        status = "❌ FAILED" if critical_count > 0 else ("⚠️ WARNINGS" if findings else "✅ PASSED")
        return {
            "findings": findings,
            "critical_count": critical_count,
            "total": len(findings),
            "summary": f"{status} ({len(findings)} issues, {critical_count} critical)",
        }

    def _get_fix_suggestion(self, title: str) -> str:
        fixes = {
            "Hardcoded password": "Use environment variables: `os.getenv('DB_PASSWORD')`",
            "Hardcoded API key": "Store in .env file and use `os.getenv('API_KEY')`",
            "SQL query with f-string": "Use parameterized queries: `cursor.execute('SELECT * WHERE id = %s', (id,))`",
            "shell=True": "Avoid shell=True; pass command as list: `subprocess.run(['cmd', 'arg'])`",
            "JWT signature verification disabled": "Remove `verify=False` and always verify JWT signatures",
            "SSL verification disabled": "Remove `verify=False`; fix the certificate issue instead",
            "Weak cryptographic hash": "Use SHA-256 or better: `hashlib.sha256()`",
        }
        for key, fix in fixes.items():
            if key.lower() in title.lower():
                return fix
        return "Review and apply security best practices for this pattern."


class ComplexityAnalyzer:
    def analyze(self, file_diffs: list[FileDiff]) -> dict:
        findings = []
        for fd in file_diffs:
            if fd.is_binary:
                continue
            added = "\n".join(fd.added_lines)

            # Deep nesting (4+ levels)
            nesting = re.findall(r'^(\s{16,})', added, re.MULTILINE)
            if nesting:
                findings.append({
                    "file": fd.filename, "line": 1, "severity": "medium",
                    "title": "Deep nesting detected (4+ levels)",
                    "body": "Deeply nested code is hard to test and maintain. Extract into functions.",
                })

            # Very long functions (proxy: large hunks)
            if fd.additions > 100:
                findings.append({
                    "file": fd.filename, "line": 1, "severity": "low",
                    "title": f"Large change: +{fd.additions} lines added",
                    "body": "Consider breaking into smaller functions or splitting across files.",
                })

        total = len(findings)
        return {
            "findings": findings,
            "summary": f"{'⚠️' if total else '✅'} {total} complexity issues",
        }


class TestCoverageAnalyzer:
    def analyze(self, file_diffs: list[FileDiff]) -> dict:
        src_files = [f for f in file_diffs if not f.is_test_file and not f.is_config_file]
        test_files = [f for f in file_diffs if f.is_test_file]
        findings = []

        # Check if source changes have corresponding tests
        for sf in src_files:
            base_name = sf.filename.rsplit(".", 1)[0].split("/")[-1]
            has_test = any(base_name in tf.filename for tf in test_files)
            if not has_test and sf.additions > 20:
                findings.append({
                    "file": sf.filename, "line": 1, "severity": "medium",
                    "title": f"No test file found for {sf.filename}",
                    "body": f"Added {sf.additions} lines with no corresponding test changes. Consider adding tests.",
                })

        coverage = f"{len(test_files)}/{max(len(src_files), 1)} source files have tests"
        return {
            "findings": findings,
            "test_file_count": len(test_files),
            "source_file_count": len(src_files),
            "summary": f"{'⚠️' if findings else '✅'} {coverage}",
        }


class PerformanceAnalyzer:
    def analyze(self, file_diffs: list[FileDiff]) -> dict:
        findings = []
        for fd in file_diffs:
            if fd.is_binary:
                continue
            added = "\n".join(fd.added_lines)
            for pattern_def in PERFORMANCE_PATTERNS:
                if re.search(pattern_def["pattern"], added, re.MULTILINE):
                    findings.append({
                        "file": fd.filename, "line": 1,
                        "severity": pattern_def["severity"],
                        "title": pattern_def["title"],
                        "body": "Performance anti-pattern detected. Review for optimization opportunities.",
                    })

        return {
            "findings": findings,
            "summary": f"{'⚠️' if findings else '✅'} {len(findings)} performance patterns",
        }
