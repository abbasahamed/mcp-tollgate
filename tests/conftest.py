from collections.abc import Iterator

import pytest

from demo.harness import World


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="module")
def world() -> Iterator[World]:
    """A running gateway and servers, shared by a module. Tests isolate themselves with session ids."""
    with World(overrides={"limits": {"calls_per_minute": 100_000, "burst": 10_000}}) as w:
        yield w
