"""Pytest configuration isolating default database calls from the local dev SQLite file."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.db import models  # noqa: F401
from backend.app.db.database import Base, get_db
from backend.main import app


@pytest.fixture(autouse=True)
def _isolate_default_db(tmp_path):
    """Redirect get_db to a temporary SQLite DB unless a test overrides it explicitly."""
    if get_db in app.dependency_overrides:
        yield
        return

    db_file = tmp_path / "pytest_isolated.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield
    finally:
        if app.dependency_overrides.get(get_db) is _override_get_db:
            app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()
