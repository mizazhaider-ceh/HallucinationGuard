"""Database session management (SQLite dev, PostgreSQL prod, no interface change)."""
from __future__ import annotations

import os
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from hguard.core.models import Base

_engine = None
_Session: sessionmaker | None = None


def init_db(database_url: str | None = None) -> None:
    global _engine, _Session
    if _engine is not None and database_url is None:
        return
    url = database_url or os.environ.get("HGUARD_DATABASE_URL", "sqlite:///hguard.db")
    kw = {"future": True}
    if url.startswith("sqlite"):
        kw["connect_args"] = {"check_same_thread": False}
    _engine = create_engine(url, **kw)
    Base.metadata.create_all(_engine)
    _Session = sessionmaker(bind=_engine, expire_on_commit=False, class_=Session)


@contextmanager
def session_scope():
    if _Session is None:
        init_db()
    assert _Session is not None
    s = _Session()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()
