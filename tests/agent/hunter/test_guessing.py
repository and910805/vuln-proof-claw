"""Addresses the target never mentions: found by code, from names the model supplies."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import ScriptedModel, World, call, finish, get, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.guessing import AddressSearch, spelled_out
from vuln_proof_claw.domain.autonomous import MissionBudget

POSTS = ("exploit_attempt", "api_post_request")


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "guessing.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _paths(search: AddressSearch) -> list[str]:
    return [item.target.removeprefix(search.origin) for item in search.found]


def test_only_what_differs_from_a_missing_neighbour_is_found(world: World) -> None:
    # The lab answers every unknown address with 200 and the same page.
    gateway = world.gateway()
    search = AddressSearch(world.lab.base, 50)
    text = search.look(gateway, "GET", ["/env", "/nothing", "/admin", "/api/profile", "/api/none"])

    assert _paths(search) == ["/env", "/admin", "/api/profile"]
    assert "GET /env: HTTP 200" in text
    assert "/nothing" not in text
    assert search.found[0].evidence_id in text
    # Five guesses, and one neighbour that cannot exist in each of the two folders.
    assert (search.tried, search.left) == (7, 43)
    # A guess is not an examination.
    assert gateway.attempted == set()


def test_choices_stand_for_every_pair(world: World) -> None:
    assert list(spelled_out("/a/{b, c}/{d,e}")) == ["/a/b/d", "/a/b/e", "/a/c/d", "/a/c/e"]
    assert list(spelled_out("/a")) == ["/a"]
    search = AddressSearch(world.lab.base, 50)
    search.look(world.gateway(), "GET", ["/api/{orders,profile,none}", "/{broken"])
    assert _paths(search) == ["/api/orders", "/api/profile"]


def test_guessing_leaves_requests_for_the_hunt(tmp_path: Path) -> None:
    engines = build_engine(tmp_path / "budget.db")
    engine = next(engines)
    budget = MissionBudget(
        requests_per_minute_per_domain=100, requests_per_hour=20, requests_per_day=20
    )
    with running_lab() as lab, session_factory(engine)() as session:
        world = World(session, lab, budget=budget)
        search, gateway = AddressSearch(lab.base, 1_000), world.gateway()
        text = search.look(gateway, "GET", ["/{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o}"])
        again = search.look(gateway, "GET", ["/{p,q,r,s}"])
        assert gateway.requests_left()[0] >= 9
    next(engines, None)
    assert "asked for 10 addresses" in text
    assert "5 were over the limit" in text
    assert "asked for 0 addresses" in again


def test_an_address_is_asked_for_once(world: World) -> None:
    gateway = world.gateway()
    gateway.send("GET", f"{world.lab.base}/env")
    search = AddressSearch(world.lab.base, 50)
    search.look(gateway, "GET", ["/env", "/env/", "/api/profile", "/api/profile"])
    search.look(gateway, "GET", ["/api/profile"])
    assert world.lab.seen.count("/env") == 1
    assert world.lab.seen.count("/api/profile") == 1


@pytest.mark.parametrize(
    "path",
    ["env", "//other.company.com/x", "/a?b=1", "/a#b", "/%2e%2e/x", "/a/../b", "http://x/", ""],
)
def test_only_plain_paths_are_sent(world: World, path: str) -> None:
    search = AddressSearch(world.lab.base, 50)
    text = search.look(world.gateway(), "GET", [path])
    if path.startswith("//"):
        # It stays a path on the authorised host and is never read as another one.
        assert all(seen.startswith("/") for seen in world.lab.seen)
    else:
        assert world.lab.seen == []
        assert "1 were known already or not a plain path" in text


def test_the_limit_holds_across_calls(world: World) -> None:
    gateway = world.gateway()
    search = AddressSearch(world.lab.base, 4)
    search.look(gateway, "GET", [f"/one{number}" for number in range(3)])
    assert search.left == 0
    text = search.look(gateway, "GET", ["/env"])
    assert "1 were over the limit" in text
    assert "/env" not in world.lab.seen


def test_destructive_names_are_never_sent(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=POSTS))
    search = AddressSearch(world.lab.base, 50)
    text = search.look(gateway, "POST", ["/api/deleteAll", "/api/find"])
    assert [path for path, _body in world.lab.posted if "delete" in path] == []
    assert _paths(search) == ["/api/find"]
    assert "1 were not sent" in text


def test_guessing_by_post_stops_without_an_approval(world: World) -> None:
    search = AddressSearch(world.lab.base, 50)
    text = search.look(world.gateway(), "POST", ["/api/find", "/api/coupon", "/upload"])
    assert "stopped:" in text
    assert world.lab.posted == []
    assert search.found == []


def test_a_hunt_is_asked_about_what_it_found_but_did_not_examine(world: World) -> None:
    hunter = ScriptedModel(
        get(world.lab.base),
        call("guess_addresses", method="GET", paths=["/env", "/nothing"]),
        finish(),
        get(f"{world.lab.base}/env"),
        finish(),
    )
    result = world.hunt(hunter, coverage_checks=1).run()
    told = str(hunter.requests[3])
    assert "never examined" in told
    assert "- /env" in told
    assert "/env" not in result.coverage.never_requested
    document = result.as_document()["addresses_guessed"]
    assert isinstance(document, dict)
    assert [item["path"] for item in document["found"]] == ["/env"]


def test_the_tool_can_be_left_out(world: World) -> None:
    hunter = ScriptedModel(
        get(world.lab.base),
        call("guess_addresses", method="GET", paths=["/env"]),
        finish(),
    )
    result = world.hunt(hunter, address_guesses=0).run()
    assert "/env" not in world.lab.seen
    assert result.as_document()["addresses_guessed"] is None
