import pytest

from xlocks.core.config import Config
from xlocks.core.store import Store


@pytest.fixture
def config(tmp_path):
    return Config(home=tmp_path / "home", dns_port=0, refresh_interval=0.0)


@pytest.fixture
def store(config):
    instance = Store(config)
    yield instance
    instance.close()
