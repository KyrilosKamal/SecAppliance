"""Packaging metadata tests (offline; no build, no network).

These guard the installable-distribution contract: pyproject.toml exists,
the version is single-sourced from ``main.__version__``, the pinned runtime
dependencies match ``requirements.txt`` exactly, the ``secappliance`` console
script points at the Typer app, and the data files the scanner reads at
runtime (signatures + report templates) are declared as package data so an
installed copy works outside the repository.
"""
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "pyproject.toml"


def _load_pyproject():
    with PYPROJECT.open("rb") as fh:
        return tomllib.load(fh)


def test_pyproject_declares_project_metadata():
    data = _load_pyproject()
    project = data["project"]
    assert project["name"] == "secappliance"
    assert project["requires-python"] == ">=3.11"
    assert "version" in project["dynamic"]


def test_version_is_single_sourced_from_main():
    data = _load_pyproject()
    dynamic = data["tool"]["setuptools"]["dynamic"]
    assert dynamic["version"] == {"attr": "main.__version__"}


def test_dependencies_match_requirements_txt():
    data = _load_pyproject()
    declared = data["project"]["dependencies"]
    requirements = [
        line.strip()
        for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert declared == requirements


def test_console_script_entry_point():
    data = _load_pyproject()
    assert data["project"]["scripts"] == {"secappliance": "main:app"}


def test_packages_and_package_data_declared():
    data = _load_pyproject()
    setuptools_cfg = data["tool"]["setuptools"]
    assert setuptools_cfg["py-modules"] == ["main"]
    include = setuptools_cfg["packages"]["find"]["include"]
    for package in ("core*", "utils*", "config*", "reporting*"):
        assert package in include
    package_data = setuptools_cfg["package-data"]
    assert "signatures.json" in package_data["config"]
    assert "cve_signatures.json" in package_data["config"]
    assert "*.html" in package_data["reporting.templates"]
    assert "*.css" in package_data["reporting.templates"]


def test_runtime_packages_have_init_files():
    # Regular packages (not namespace packages) so package data installs
    # predictably and sibling imports keep resolving the same way.
    for package in ("core", "utils", "config", "reporting", "reporting/templates"):
        assert (ROOT / package / "__init__.py").is_file(), package


def test_runtime_data_files_exist():
    assert (ROOT / "config" / "signatures.json").is_file()
    assert (ROOT / "reporting" / "templates" / "executive_report.html").is_file()
    assert (ROOT / "reporting" / "templates" / "style.css").is_file()
