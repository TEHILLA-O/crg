"""Safe filesystem walker used by every scanner. Never executes scanned code."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    "dist",
    "build",
    ".eggs",
    ".crg",
    ".idea",
    ".vscode",
    "htmlcov",
}

SKIP_FILE_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".exe",
    ".bin",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
}

MAX_FILE_BYTES = 1_500_000

TEXT_SUFFIXES = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".txt",
    ".cfg",
    ".ini",
    ".env",
    ".md",
    ".html",
    ".htm",
    ".xml",
    ".tf",
    ".hcl",
    ".sh",
    ".dockerfile",
}


def is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.endswith(".egg-info")


def iter_files(root: Path) -> Iterator[Path]:
    """Yield readable files under *root*, skipping vendor and VCS directories."""
    root = root.resolve()
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not should_skip_dir(d)]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.suffix.lower() in SKIP_FILE_SUFFIXES:
                continue
            try:
                if path.is_symlink():
                    continue
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def read_text(path: Path) -> str | None:
    """Read a file as UTF-8 text, returning None for binary or unreadable files."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


def relative_to(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def file_is_ignored(source: str) -> bool:
    head = "\n".join(source.splitlines()[:5])
    return "crg: ignore-file" in head


def line_is_ignored(source: str, line: int) -> bool:
    lines = source.splitlines()
    if line < 1 or line > len(lines):
        return False
    current = lines[line - 1]
    previous = lines[line - 2] if line >= 2 else ""
    return "crg: ignore" in current or "crg: ignore" in previous


def looks_textual(path: Path) -> bool:
    if is_dockerfile(path):
        return True
    if path.suffix.lower() in TEXT_SUFFIXES:
        return True
    if path.name.lower() in {
        "requirements.txt",
        "pipfile",
        "package.json",
        "package-lock.json",
        "pyproject.toml",
        "gemfile",
        "go.mod",
    }:
        return True
    return path.suffix == ""
