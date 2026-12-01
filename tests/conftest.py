import os
import tempfile

_db = tempfile.NamedTemporaryFile(prefix="ids-test-", suffix=".db", delete=False)
_db.close()
os.environ["DATABASE_URL"] = "sqlite:///" + _db.name.replace("\\", "/")
os.environ["MODEL_PATH"] = "models/test-missing-model.pkl"
os.environ["SIEM_LOG_PATH"] = _db.name + ".jsonl"
os.environ["SIEM_WEBHOOK_URL"] = ""


def pytest_sessionfinish(session, exitstatus) -> None:
    from src.api.database import engine

    engine.dispose()
    try:
        os.remove(_db.name)
    except OSError:
        pass
    try:
        os.remove(_db.name + ".jsonl")
    except OSError:
        pass
