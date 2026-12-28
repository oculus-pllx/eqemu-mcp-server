"""Search text is always one argument behind the end-of-options marker, in every place that starts a program."""

import ast
import subprocess
from pathlib import Path

import pytest

from eqemu_mcp import helpers

PACKAGE = Path(helpers.__file__).parent
HOSTILE = ["--files", "--pre=sh", "-f/etc/passwd", "-e", "--", "$(id)", "a; id", "-"]


@pytest.fixture(params=["rg", "/nonexistent/rg"])
def started(request, monkeypatch):
    """Every command the search starts, without running any of them."""
    commands = []

    def fake_run(command, **kwargs):
        commands.append((command, kwargs))
        if command[0] == "/nonexistent/rg":
            raise FileNotFoundError(command[0])
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="")

    monkeypatch.setenv("RG_PATH", request.param)
    monkeypatch.setattr(helpers.subprocess, "run", fake_run)
    return commands


@pytest.mark.parametrize("text", HOSTILE)
def test_search_text_is_a_fixed_argument(started, tmp_path, text):
    helpers.ripgrep_search(text, tmp_path)

    assert started
    for command, kwargs in started:
        marker = command.index("--")
        assert command[marker + 1:] == [text, str(tmp_path)]
        assert not kwargs.get("shell")


@pytest.mark.parametrize("glob", ["--pre=sh", "-x", "*.lua"])
def test_file_filter_cannot_become_an_option(started, tmp_path, glob):
    helpers.ripgrep_search("x", tmp_path, file_glob=glob)

    for command, _ in started:
        options = command[1:command.index("--")]
        assert glob not in options
        assert any(option.endswith("=" + glob) for option in options)


@pytest.mark.parametrize("rg", ["rg", "/nonexistent/rg"])
def test_search_text_that_looks_like_an_option_is_found_as_text(tmp_path, monkeypatch, rg):
    monkeypatch.setenv("RG_PATH", rg)
    (tmp_path / "a.txt").write_text("use --files here\n")
    (tmp_path / "b.txt").write_text("nothing\n")

    assert helpers.ripgrep_search("--files", tmp_path) == "a.txt:1:use --files here"


def test_programs_are_started_in_one_reviewed_place_each():
    """A new subprocess call must be reviewed here, and none may use a shell."""
    calls = []
    for path in sorted(PACKAGE.glob("*.py")):
        source = path.read_text()
        assert "os.system" not in source and "os.popen" not in source and "shell=True" not in source
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                    calls.append(path.name)
    assert sorted(calls) == ["helpers.py", "tools_docs.py"]
