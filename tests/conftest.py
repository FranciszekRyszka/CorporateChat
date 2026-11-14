import os
import tempfile
from pathlib import Path

import pytest

# Baza testowa musi być ustawiona przed importem `database`, który czyta DATABASE_URL przy imporcie.
_tmpdir = tempfile.mkdtemp(prefix="corporatechat-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmpdir) / 'test.db'}"

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from database import Base, engine  # noqa: E402


@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    main.manager.active.clear()
    with TestClient(main.app) as test_client:  # lifespan tworzy tabele i domyślne pokoje
        yield test_client


def as_user(username: str) -> dict:
    return {"X-Username": username}
