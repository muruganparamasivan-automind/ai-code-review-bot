"""Tests for AI Code Review Bot"""
import pytest
from src.analyzers.diff_parser import DiffParser, FileDiff
from src.analyzers.security import SecurityAnalyzer, ComplexityAnalyzer, TestCoverageAnalyzer

SAMPLE_DIFF = '''diff --git a/src/auth.py b/src/auth.py
index 1234567..abcdefg 100644
--- a/src/auth.py
+++ b/src/auth.py
@@ -1,5 +1,15 @@
 import os
+import hashlib
 
+PASSWORD = "admin123"
+API_KEY = "sk-abcdefghijklmnop123456789012345678"
+
+def authenticate(user_input):
+    query = f"SELECT * FROM users WHERE name = '{user_input}'"
+    return db.execute(query)
+
+def hash_password(pwd):
+    return hashlib.md5(pwd.encode()).hexdigest()
+
 def login():
     pass
'''

CLEAN_DIFF = '''diff --git a/src/utils.py b/src/utils.py
index 1234567..abcdefg 100644
--- a/src/utils.py
+++ b/src/utils.py
@@ -1,3 +1,10 @@
+def calculate_total(items: list[float]) -> float:
+    """Calculate sum of all items."""
+    if not items:
+        return 0.0
+    return sum(items)
+
+def format_currency(amount: float, currency: str = "USD") -> str:
+    """Format amount as currency string."""
+    return f"{currency} {amount:.2f}"
'''


class TestDiffParser:
    def setup_method(self):
        self.parser = DiffParser()

    def test_parse_basic_diff(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        assert len(diffs) == 1
        assert diffs[0].filename == "src/auth.py"

    def test_detect_python_language(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        assert diffs[0].language == "Python"

    def test_count_additions(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        assert diffs[0].additions > 0

    def test_empty_diff(self):
        diffs = self.parser.parse("")
        assert diffs == []

    def test_language_detection(self):
        for ext, lang in [(".py", "Python"), (".ts", "TypeScript"), (".go", "Go"), (".rs", "Rust")]:
            diff = f'diff --git a/file{ext} b/file{ext}\n--- a/file{ext}\n+++ b/file{ext}\n@@ -1 +1,2 @@\n+new line'
            result = self.parser.parse(diff)
            if result:
                assert result[0].language == lang, f"Expected {lang} for {ext}"

    def test_added_lines_extraction(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        added = diffs[0].added_lines
        assert any("PASSWORD" in l for l in added)
        assert any("API_KEY" in l for l in added)


class TestSecurityAnalyzer:
    def setup_method(self):
        self.analyzer = SecurityAnalyzer()
        self.parser = DiffParser()

    def test_detects_hardcoded_password(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        result = self.analyzer.analyze(diffs)
        titles = [f["title"] for f in result["findings"]]
        assert any("password" in t.lower() or "secret" in t.lower() or "api key" in t.lower() for t in titles)

    def test_detects_sql_injection(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        result = self.analyzer.analyze(diffs)
        titles = [f["title"].lower() for f in result["findings"]]
        assert any("sql" in t or "injection" in t or "f-string" in t or "interpolation" in t for t in titles)

    def test_detects_weak_hash(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        result = self.analyzer.analyze(diffs)
        titles = [f["title"].lower() for f in result["findings"]]
        assert any("md5" in t or "weak" in t or "hash" in t for t in titles)

    def test_clean_code_passes(self):
        diffs = self.parser.parse(CLEAN_DIFF)
        result = self.analyzer.analyze(diffs)
        assert result["critical_count"] == 0

    def test_severity_levels(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        result = self.analyzer.analyze(diffs)
        severities = {f["severity"] for f in result["findings"]}
        assert "critical" in severities or "high" in severities


class TestTestCoverageAnalyzer:
    def setup_method(self):
        self.analyzer = TestCoverageAnalyzer()
        self.parser = DiffParser()

    def test_detects_missing_tests(self):
        diffs = self.parser.parse(SAMPLE_DIFF)
        result = self.analyzer.analyze(diffs)
        assert "summary" in result
        assert "source_file_count" in result

    def test_recognizes_test_files(self):
        test_diff = 'diff --git a/tests/test_auth.py b/tests/test_auth.py\n--- a/tests/test_auth.py\n+++ b/tests/test_auth.py\n@@ -1 +1,5 @@\n' + "+def test_login():\n" * 5
        diffs = self.parser.parse(test_diff)
        assert diffs[0].is_test_file is True
