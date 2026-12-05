"""COINBREAKER backend — DB engine/session. SQLite file locally;
set COINBREAKER_DATABASE_URL to a PostgreSQL URL to use Postgres."""
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

DATABASE_URL = os.environ.get(
    "COINBREAKER_DATABASE_URL",
    "sqlite:///" + os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "coinbreaker.db"))

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
