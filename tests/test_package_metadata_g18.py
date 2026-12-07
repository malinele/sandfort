"""G18-1: the SDK package metadata and install text that a package index page shows."""

import json
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY_SDK = ROOT / "sdk" / "python"
TS_SDK = ROOT / "sdk" / "typescript"
REPO = "https://github.com/malinele/sandfort"


def pyproject() -> dict:
    return tomllib.loads((PY_SDK / "pyproject.toml").read_text(encoding="utf-8"))


def test_python_sdk_pyproject_lists_the_five_urls() -> None:
    urls = pyproject()["project"]["urls"]
    assert urls == {
        "Homepage": "https://sandfort.dev",
        "Documentation": "https://docs.sandfort.dev",
        "Repository": REPO,
        "Changelog": f"{REPO}/blob/main/CHANGELOG.md",
        "Issues": f"{REPO}/issues",
    }


def test_python_sdk_pyproject_names_its_readme_keywords_and_classifiers() -> None:
    project = pyproject()["project"]
    assert project["readme"] == "README.md"
    assert (PY_SDK / "README.md").is_file()
    assert project["keywords"]
    classifiers = project["classifiers"]
    assert any(c.startswith("Programming Language :: Python :: 3.12") for c in classifiers)
    assert all(not c.startswith("Development Status :: 5") for c in classifiers)


def test_python_sdk_version_stays_dynamic() -> None:
    project = pyproject()["project"]
    assert "version" not in project and project["dynamic"] == ["version"]


def test_typescript_package_json_names_the_repository_directory_and_bugs() -> None:
    package = json.loads((TS_SDK / "package.json").read_text(encoding="utf-8"))
    assert package["repository"] == {
        "type": "git",
        "url": f"git+{REPO}.git",
        "directory": "sdk/typescript",
    }
    assert package["bugs"] == {"url": f"{REPO}/issues"}
    assert package["version"] == "0.3.0"


def test_python_readme_no_longer_says_it_is_unpublished() -> None:
    text = (PY_SDK / "README.md").read_text(encoding="utf-8")
    assert "not published on a package index" not in text
    assert "pip install --pre sandfort-sdk" in text


def test_typescript_readme_no_longer_says_the_url_stays_enumerable() -> None:
    text = (TS_SDK / "README.md").read_text(encoding="utf-8")
    assert "stays enumerable" not in text and "stay enumerable" not in text
    assert "Object.assign" in text and "util.inspect" in text
