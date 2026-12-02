"""Sandbox environment for safe code analysis and patch testing."""

from __future__ import annotations

import itertools
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ai_crypto_reviewer.exceptions import EnvironmentError


class Sandbox:
    """Provides an isolated environment for analyzing and testing code patches.

    Creates a temporary copy of the target directory so that modifications
    during patch testing don't affect the original codebase.
    """

    def __init__(self, target_path: str, cleanup: bool = True):
        self.target_path = Path(target_path).resolve()
        self.cleanup = cleanup
        self._sandbox_dir: Path | None = None
        self._sandbox_identity: tuple[int, int] | None = None
        self._sandbox_parent: Path | None = None
        self._original_cwd = os.getcwd()

    @property
    def sandbox_path(self) -> Path:
        if self._sandbox_dir is None:
            raise EnvironmentError("Sandbox not initialized. Call create() first.")
        return self._sandbox_dir

    def create(self) -> Path:
        """Create sandbox by copying target to a temporary directory."""
        if not self.target_path.exists():
            raise EnvironmentError(f"Target path does not exist: {self.target_path}")

        if self._sandbox_dir is not None:
            return self.sandbox_path
        self._sandbox_parent = Path(tempfile.gettempdir()).resolve()
        for version in itertools.count(1):
            name = "crypto_review" if version == 1 else f"crypto_review_v{version}"
            directory = self._sandbox_parent / name
            try:
                directory.mkdir(mode=0o700)
            except FileExistsError:
                continue
            identity = directory.lstat()
            self._sandbox_dir = directory
            self._sandbox_identity = (identity.st_dev, identity.st_ino)
            break

        try:
            destination = self.sandbox_path / self.target_path.name
            if self.target_path.is_file():
                shutil.copy2(self.target_path, destination)
            else:
                shutil.copytree(
                    self.target_path,
                    destination,
                    ignore=shutil.ignore_patterns(
                        "__pycache__", ".git", "node_modules", ".venv", "venv",
                        "*.pyc", ".tox", "*.egg-info", "dist", "build",
                    ),
                )
        except BaseException:
            self.cleanup_sandbox()
            raise

        return self.sandbox_path

    def get_sandbox_copy(self, relative_path: str = "") -> Path:
        """Map a target-relative or absolute target path to its sandbox copy."""
        if not self._sandbox_dir:
            raise EnvironmentError("Sandbox not initialized.")
        sandbox_root = (self._sandbox_dir / self.target_path.name).resolve()
        if not relative_path:
            return sandbox_root

        requested_path = Path(relative_path)
        if ".." in requested_path.parts or (requested_path.anchor and not requested_path.is_absolute()):
            raise EnvironmentError(f"Path is outside the sandbox target: {relative_path}")

        if self.target_path.is_file():
            original_path = (
                requested_path.resolve()
                if requested_path.is_absolute()
                else self.target_path.parent / requested_path
            )
            if original_path != self.target_path:
                raise EnvironmentError(f"Path is outside the sandbox target: {relative_path}")
            return sandbox_root

        if requested_path.is_absolute():
            try:
                requested_path = requested_path.resolve().relative_to(self.target_path)
            except ValueError as error:
                raise EnvironmentError(f"Path is outside the sandbox target: {relative_path}") from error

        sandbox_file = (sandbox_root / requested_path).resolve()
        if not sandbox_file.is_relative_to(sandbox_root):
            raise EnvironmentError(f"Path is outside the sandbox target: {relative_path}")
        return sandbox_file

    def apply_patch_to_file(self, file_path: str, new_content: str) -> None:
        """Write new content to a file within the sandbox."""
        sandbox_file = self.get_sandbox_copy(file_path)
        sandbox_file.parent.mkdir(parents=True, exist_ok=True)
        sandbox_file.write_text(new_content, encoding="utf-8")

    def read_file(self, file_path: str) -> str:
        """Read a file from the sandbox."""
        sandbox_file = self.get_sandbox_copy(file_path)
        return sandbox_file.read_text(encoding="utf-8", errors="replace")

    def run_command(self, cmd: str | list[str], timeout: int = 120, cwd: str = "") -> tuple[str, int]:
        """Run a command within the sandbox directory."""
        work_dir = self.get_sandbox_copy(cwd) if cwd else self.get_sandbox_copy()
        if self.target_path.is_file():
            work_dir = work_dir.parent
        try:
            if isinstance(cmd, str):
                result = subprocess.run(
                    cmd, shell=True, capture_output=True, text=True,
                    timeout=timeout, cwd=str(work_dir),
                    encoding="utf-8", errors="replace",
                )
            else:
                result = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=timeout, cwd=str(work_dir),
                    encoding="utf-8", errors="replace",
                )
            return result.stdout + result.stderr, result.returncode
        except subprocess.TimeoutExpired:
            return "[command timed out]", -1
        except FileNotFoundError as e:
            return f"[command not found: {e}]", -2

    def run_python_tests(self, test_command: str = "", timeout: int = 120) -> tuple[str, int]:
        """Run Python tests in the sandbox."""
        if test_command:
            return self.run_command(test_command, timeout=timeout)

        # Try pytest first, then unittest
        last_no_tests_result: tuple[str, int] | None = None
        for cmd in [
            [sys.executable, "-m", "pytest", "--tb=short", "-q"],
            [sys.executable, "-m", "pytest", "--tb=short", "-q", "tests/"],
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
            [sys.executable, "-m", "unittest", "discover"],
        ]:
            output, rc = self.run_command(cmd, timeout=timeout)
            if "No module named" in output:
                continue
            if "pytest" in cmd and rc in (4, 5):
                last_no_tests_result = last_no_tests_result or (output, rc)
                continue
            if "unittest" in cmd and "Ran 0 tests" in output:
                last_no_tests_result = last_no_tests_result or (output, 5)
                continue
            if "unittest" in cmd and rc > 0 and "not importable" in output:
                continue
            if rc >= 0:
                return output, rc

        if last_no_tests_result is not None:
            return last_no_tests_result
        return "No test runner found (pytest/unittest)", -1

    def cleanup_sandbox(self) -> None:
        """Remove the sandbox directory."""
        directory = self._sandbox_dir
        if directory is None:
            return
        try:
            identity = directory.lstat()
            if (directory.parent == self._sandbox_parent and directory.resolve() == directory
                    and not directory.is_symlink()
                    and (identity.st_dev, identity.st_ino) == self._sandbox_identity):
                shutil.rmtree(directory, ignore_errors=True)
        except OSError:
            pass
        finally:
            self._sandbox_dir = None
            self._sandbox_identity = None
            self._sandbox_parent = None

    def __enter__(self) -> Sandbox:
        self.create()
        return self

    def __exit__(self, *args) -> None:
        if self.cleanup:
            self.cleanup_sandbox()
