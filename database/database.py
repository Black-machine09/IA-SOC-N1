"""
database/database.py

Setup de engine e sessão SQLAlchemy. SQLite por defeito (ver config.py),
preparado para trocar por Postgres no futuro só mudando DATABASE_URL.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from config import settings
from database.models import Base

_connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(settings.DATABASE_URL, connect_args=_connect_args, echo=False)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db() -> None:
    """Cria tabelas novas e adiciona campos opcionais sem apagar dados."""
    Base.metadata.create_all(bind=engine)
    for column_name, sql_type in (
        ("wazuh_rule_level", "INTEGER"),
        ("raw_payload", "JSON"),
    ):
        try:
            with engine.begin() as connection:
                columns = {column["name"] for column in inspect(connection).get_columns("alerts")}
                if column_name not in columns:
                    connection.execute(
                        text(f"ALTER TABLE alerts ADD COLUMN {column_name} {sql_type}")
                    )
        except OperationalError:
            columns = {column["name"] for column in inspect(engine).get_columns("alerts")}
            if column_name not in columns:
                raise


@contextmanager
def get_session() -> Iterator[Session]:
    """Context manager de sessão: garante commit/rollback/close corretos.

    Uso:
        with get_session() as session:
            session.add(obj)
    """
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
