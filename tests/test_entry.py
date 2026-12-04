"""Entry points: ``poubelmail`` (console script) and ``python -m poubelmail``."""

from __future__ import annotations

import runpy
import sys

import pytest

from poubelmail import __version__
from poubelmail._entry import main


def test_the_console_script_runs_the_cli(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["poubelmail", "--version"])
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_python_dash_m_runs_the_cli(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["poubelmail", "--version"])
    sys.modules.pop("poubelmail.__main__", None)
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_module("poubelmail", run_name="__main__")
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_importing_the_module_does_not_start_the_server():
    import importlib

    sys.modules.pop("poubelmail.__main__", None)
    module = importlib.import_module("poubelmail.__main__")
    assert module.main is main
