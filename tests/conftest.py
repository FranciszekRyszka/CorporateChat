import os
import tempfile
from pathlib import Path

import pytest

# Bazy testowe muszą być ustawione przed importem `database`, który czyta adresy baz przy imporcie.
_tmpdir = tempfile.mkdtemp(prefix="corporatechat-tests-")
os.environ["USERS_DATABASE_URL"] = f"sqlite:///{Path(_tmpdir) / 'users.db'}"
os.environ["MESSAGES_DATABASE_URL"] = f"sqlite:///{Path(_tmpdir) / 'messages.db'}"

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from database import drop_all  # noqa: E402


@pytest.fixture
def client():
    drop_all()
    main.manager.active.clear()
    with TestClient(main.app) as test_client:  # lifespan tworzy tabele i domyślne pokoje
        yield test_client


def as_user(username: str) -> dict:
    return {"X-Username": username}
