"""The hunt command: what it prints and which exit code a caller can rely on."""

from __future__ import annotations

import json
import sys
from collections.abc import Generator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.agent.hunter.support import ScriptedModel, Step, World, finish, get, running_lab, stop
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.cli.app import app as command_line

#: The package re-exports the Typer object under the module's name, which hides the module.
_MODULE = sys.modules["vuln_proof_claw.cli.app"]


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "cli.db")
    engine = next(engines)
    monkeypatch.setattr(_MODULE, "create_engine_from_settings", lambda _settings: engine)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _hunt(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    *steps: Step,
    options: tuple[str, ...] = ("--no-fixed-checks",),
    testers: int = 1,
) -> tuple[int, str]:
    model = ScriptedModel(*steps)
    monkeypatch.setattr(_MODULE, "AnthropicModel", lambda *_args, **_options: model)
    result = CliRunner().invoke(
        command_line,
        [
            *("mission", "hunt", world.mission.id, "--entry", world.lab.base, "--json"),
            *("--testers", str(testers), *options),
        ],
    )
    return result.exit_code, result.stdout


def test_completed_hunt_exits_zero(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    code, output = _hunt(world, monkeypatch, get(world.lab.base), finish(), finish())

    assert code == 0
    document = json.loads(output)
    assert document["schema_version"] == "hunt-v1"
    assert document["complete"] is True
    assert document["requests_sent"] == 1


def test_fixed_checks_run_without_the_model_asking(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, output = _hunt(world, monkeypatch, get(world.lab.base), finish(), finish(), options=())

    assert code == 0
    document = json.loads(output)
    # The model sent nothing at all, and the run is still not counted as empty.
    assert document["requests_sent"] > 1
    assert document["outcome"] == "finished"
    assert any("/env" in item["text"] for item in document["observations"])


def test_interrupted_hunt_has_its_own_exit_code(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, output = _hunt(world, monkeypatch, get(world.lab.base), stop("refusal"))

    assert code == 3
    assert json.loads(output)["outcome"] == "refused"


def test_unknown_mission_does_not_start(world: World) -> None:
    result = CliRunner().invoke(
        command_line, ["mission", "hunt", "missing", "--entry", world.lab.base]
    )

    assert result.exit_code == 1
    assert "mission_not_found" in result.output
