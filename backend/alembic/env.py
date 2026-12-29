import os
import sys
from logging.config import fileConfig
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Ensure pure-python SQLAlchemy mode
os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

from alembic import context
from sqlalchemy import engine_from_config, pool, text

from backend.app.core.config import normalize_database_url, settings
from backend.app.database.base import Base
import backend.app.models  # load all models

# this is the Alembic Config object
config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_migration_url() -> str:
    """Resolve Alembic target URL: explicit config override -> DATABASE_URL env -> settings."""
    configured = (config.get_main_option("sqlalchemy.url") or "").strip()
    if configured:
        return normalize_database_url(configured)
    env_url = (os.environ.get("DATABASE_URL") or "").strip()
    return normalize_database_url(env_url or settings.DATABASE_URL)


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_migration_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    configuration = config.get_section(config.config_ini_section) or {}
    db_url = get_migration_url()
    configuration["sqlalchemy.url"] = db_url

    connect_args = {}
    if db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
        )

        with context.begin_transaction():
            # Widen alembic_version.version_num on PostgreSQL so long revision IDs
            # (e.g. 0004_honeytoken_lifecycle_management, 36 chars) fit without truncation.
            if connection.dialect.name == "postgresql":
                connection.execute(
                    text(
                        """
                        CREATE TABLE IF NOT EXISTS alembic_version (
                            version_num VARCHAR(128) NOT NULL,
                            CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
                        )
                        """
                    )
                )
                connection.execute(
                    text(
                        "ALTER TABLE alembic_version "
                        "ALTER COLUMN version_num TYPE VARCHAR(128)"
                    )
                )
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

