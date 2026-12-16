"""
tests/conftest.py — FASE 9

Fixture de base de dados partilhada pelos novos testes (Fase 2-8). Não
altera tests/test_models.py, que já define a sua própria fixture local
(local override tem precedência dentro desse módulo — sem conflito).
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile

import pytest

# Isola os testes da base de dados real antes de database.database ler
# settings.DATABASE_URL. Sem isto, o drop_all/create_all abaixo apagava os
# alertas persistidos do webhook no soc_triage.db do projeto.
_TEST_DB_DIR = tempfile.mkdtemp(prefix="soc-triage-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_DIR}/test.db"
atexit.register(shutil.rmtree, _TEST_DB_DIR, ignore_errors=True)

from database.database import engine
from database.models import Base


@pytest.fixture(autouse=True)
def _fresh_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
