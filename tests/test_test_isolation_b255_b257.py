# ruff: noqa: F401, F811  (the fixtures imported from test_postgres are used by name)
"""B255 and B257: tests do not reach the developer's cluster, and Postgres tests share no rows.

B255: a test that runs the deploy script ``redeploy-beta.sh`` through ``subprocess`` passes the
environment of ``tests/redeploy_sandbox_support.py`` (``env=``), so the script never sees the
developer's own ``KUBECONFIG``. The scan below covers every test file, not a fixed list.

B257: the egress summary Postgres tests clear shared tables. Each test of those modules gets a
database of its own, cloned from one migrated template inside the module container, so the
tests hold when they run in parallel against one server.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
from sqlalchemy import text

from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from test_postgres import client, postgres_url

TESTS = Path(__file__).resolve().parent
SCRIPT_NAME = "redeploy-beta.sh"
SUBPROCESS_CALLS = {"run", "Popen", "call", "check_call", "check_output"}
# Runs that end before the script reaches kubectl: a syntax check and the help text (the script
# handles --help while it reads its arguments).
HARMLESS_ARGUMENTS = {"-n", "--help"}
PRIVATE_DATABASE_MODULES = (
    "test_egress_summary_worker_pg_b5.py",
    "test_egress_summary_e2e_pg_b5.py",
)


def _script_aliases(tree: ast.Module) -> set[str]:
    """Names bound at module level to an expression that names the deploy script."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and SCRIPT_NAME in ast.unparse(node.value):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def _mentions(source: str, names: set[str]) -> bool:
    if SCRIPT_NAME in source:
        return True
    return any(re.search(rf"\b{re.escape(name)}\b", source) for name in names)


def script_runs_without_env(path: Path) -> list[int]:
    """Lines of ``subprocess`` calls that run or source the deploy script with no ``env=``.

    A call counts when it names the script (the literal or a module constant bound to it), or
    when its function sources a script and names it anywhere. ``bash -n`` and ``--help`` runs
    are left out, they never reach kubectl.
    """
    text_ = path.read_text(encoding="utf-8")
    if SCRIPT_NAME not in text_:
        return []
    tree = ast.parse(text_)
    aliases = _script_aliases(tree)
    bad: set[int] = set()
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef):
            continue
        body = ast.get_source_segment(text_, function) or ""
        sources = "source " in body and _mentions(body, aliases)
        for node in ast.walk(function):
            if not isinstance(node, ast.Call):
                continue
            func = ast.unparse(node.func)
            if not func.startswith("subprocess.") or func.split(".")[-1] not in SUBPROCESS_CALLS:
                continue
            literals = {
                part.value for part in ast.walk(node) if isinstance(part, ast.Constant)
            }
            if literals & HARMLESS_ARGUMENTS:
                continue
            if (sources or _mentions(ast.unparse(node), aliases)) and all(
                keyword.arg != "env" for keyword in node.keywords
            ):
                bad.add(node.lineno)
    return sorted(bad)


def test_no_test_runs_the_deploy_script_without_the_sandboxed_env() -> None:
    offenders = {
        path.name: lines
        for path in sorted(TESTS.glob("test_*.py"))
        if path.name != Path(__file__).name
        for lines in [script_runs_without_env(path)]
        if lines
    }
    assert offenders == {}


def test_the_scan_sees_a_run_that_leaves_the_env_out(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import subprocess\n"
        "REDEPLOY = ROOT / 'deploy' / 'redeploy-beta.sh'\n"
        "def literal():\n"
        "    subprocess.run(['bash', 'deploy/' + 'redeploy-beta.sh', '--status'])\n"
        "def alias():\n"
        "    subprocess.run(['bash', str(REDEPLOY), '--status'])\n"
        "def alias_sandboxed():\n"
        "    subprocess.run(['bash', str(REDEPLOY)], env={})\n"
        "def sources():\n"
        "    subprocess.run(['bash', '-c', 'source x'], capture_output=True)\n"
        "def popen():\n"
        "    subprocess.Popen(['bash', str(REDEPLOY)])\n"
        "def help_run():\n"
        "    subprocess.run(['bash', str(REDEPLOY), '--help'])\n"
        "def other():\n"
        "    subprocess.run(['git', 'status'])\n",
        encoding="utf-8",
    )
    assert script_runs_without_env(sample) == [4, 6, 12]


def test_the_private_database_fixture_is_the_one_both_postgres_modules_use() -> None:
    for name in PRIVATE_DATABASE_MODULES:
        tree = ast.parse((TESTS / name).read_text(encoding="utf-8"))
        imported = {
            alias.name: node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        functions = ast.FunctionDef | ast.AsyncFunctionDef
        defined = {n.name for n in tree.body if isinstance(n, functions)}
        assert imported.get("database_url") != "test_postgres", name
        assert "database_url" in defined | set(imported), name


@pytest.mark.docker
async def test_two_private_databases_share_no_rows(postgres_url: str) -> None:
    from test_egress_summary_worker_pg_b5 import private_database

    async with private_database(postgres_url) as first, private_database(postgres_url) as second:
        assert first != second
        assert await _orgs_after_fresh_state(first, seed=True) == 1
        assert await _orgs_after_fresh_state(second, seed=False) == 0


async def _orgs_after_fresh_state(url: str, *, seed: bool) -> int:
    """Run ``fresh_state`` (clears tables, adds an org) on ``url`` if asked, then count orgs."""
    from test_egress_summary_worker_pg_b5 import fresh_state

    engine = create_engine(Settings(database_url=url))
    try:
        made = create_session_factory(engine)
        if seed:
            await fresh_state(made)
        async with made() as session:
            counted = await session.execute(text("SELECT count(*) FROM organizations"))
            return int(counted.scalar_one())
    finally:
        await engine.dispose()
