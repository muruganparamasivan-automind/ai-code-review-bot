"""
Diff Parser
Parses unified git diffs into structured FileDiff objects.
Detects language, classifies change types, extracts context.
"""

import re
from dataclasses import dataclass, field
from typing import Optional

LANGUAGE_MAP = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
    ".jsx": "React JSX", ".tsx": "React TSX", ".java": "Java",
    ".go": "Go", ".rs": "Rust", ".cpp": "C++", ".c": "C",
    ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".swift": "Swift",
    ".kt": "Kotlin", ".scala": "Scala", ".sh": "Shell",
    ".yml": "YAML", ".yaml": "YAML", ".json": "JSON",
    ".sql": "SQL", ".tf": "Terraform", ".dockerfile": "Dockerfile",
    ".md": "Markdown", ".html": "HTML", ".css": "CSS",
}


@dataclass
class HunkLine:
    line_number: int
    content: str
    change_type: str  # added / removed / context


@dataclass
class FileDiff:
    filename: str
    old_filename: Optional[str]
    language: str
    additions: int
    deletions: int
    patch: str
    hunks: list = field(default_factory=list)
    is_new_file: bool = False
    is_deleted_file: bool = False
    is_renamed: bool = False
    is_binary: bool = False

    @property
    def is_test_file(self) -> bool:
        name = self.filename.lower()
        return any(p in name for p in ["test_", "_test.", ".test.", ".spec.", "/tests/", "/test/", "__tests__"])

    @property
    def is_config_file(self) -> bool:
        name = self.filename.lower()
        return any(p in name for p in [".yml", ".yaml", ".json", ".toml", ".ini", ".env", "config", "settings"])

    @property
    def added_lines(self) -> list[str]:
        return [l for l in self.patch.split("\n") if l.startswith("+") and not l.startswith("+++")]

    @property
    def removed_lines(self) -> list[str]:
        return [l for l in self.patch.split("\n") if l.startswith("-") and not l.startswith("---")]


class DiffParser:
    def parse(self, diff_text: str) -> list[FileDiff]:
        """Parse a unified diff into structured FileDiff objects."""
        if not diff_text or not diff_text.strip():
            return []

        file_diffs = []
        # Split on diff --git headers
        file_sections = re.split(r'(?=diff --git )', diff_text.strip())

        for section in file_sections:
            if not section.strip():
                continue
            fd = self._parse_file_section(section)
            if fd:
                file_diffs.append(fd)

        return file_diffs

    def _parse_file_section(self, section: str) -> Optional[FileDiff]:
        """Parse a single file's diff section."""
        lines = section.strip().split("\n")
        if not lines:
            return None

        # Extract filenames
        filename, old_filename = self._extract_filenames(lines)
        if not filename:
            return None

        # Detect special states
        is_new = any("new file mode" in l for l in lines[:10])
        is_deleted = any("deleted file mode" in l for l in lines[:10])
        is_renamed = "rename" in section[:200].lower()
        is_binary = "Binary files" in section

        # Count additions/deletions
        additions = sum(1 for l in lines if l.startswith("+") and not l.startswith("+++"))
        deletions = sum(1 for l in lines if l.startswith("-") and not l.startswith("---"))

        # Extract patch (everything from first @@ onwards)
        patch_start = next((i for i, l in enumerate(lines) if l.startswith("@@")), len(lines))
        patch = "\n".join(lines[patch_start:])

        # Detect language
        ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        # Special cases
        if filename.lower() == "dockerfile" or filename.lower().endswith("dockerfile"):
            ext = ".dockerfile"
        language = LANGUAGE_MAP.get(ext, ext.lstrip(".").upper() or "Unknown")

        return FileDiff(
            filename=filename,
            old_filename=old_filename,
            language=language,
            additions=additions,
            deletions=deletions,
            patch=patch,
            is_new_file=is_new,
            is_deleted_file=is_deleted,
            is_renamed=is_renamed,
            is_binary=is_binary,
        )

    def _extract_filenames(self, lines: list[str]) -> tuple[Optional[str], Optional[str]]:
        """Extract new and old filenames from diff header."""
        for line in lines[:5]:
            if line.startswith("diff --git "):
                # diff --git a/path/to/file b/path/to/file
                m = re.match(r'diff --git a/(.*?) b/(.*)', line)
                if m:
                    return m.group(2), m.group(1)

        # Try +++ / --- lines
        new_file = next((l[4:] for l in lines if l.startswith("+++ b/")), None)
        old_file = next((l[4:] for l in lines if l.startswith("--- a/")), None)
        return new_file, old_file

    def get_changed_line_numbers(self, patch: str) -> list[int]:
        """Extract line numbers of added lines from a patch."""
        line_numbers = []
        current_line = 0
        for line in patch.split("\n"):
            m = re.match(r'@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@', line)
            if m:
                current_line = int(m.group(1)) - 1
            elif line.startswith("+") and not line.startswith("+++"):
                current_line += 1
                line_numbers.append(current_line)
            elif not line.startswith("-"):
                current_line += 1
        return line_numbers
