"""0015 - Drop legacy single-column UNIQUE(source_ip) on attacker_profiles.

0001_initial_schema created an unnamed UNIQUE(source_ip) constraint on
attacker_profiles, and 0002_multi_tenant_support added the composite
uq_attacker_tenant_source_ip(tenant_id, source_ip) without dropping the legacy
constraint. On PostgreSQL, that blocked two tenants from observing the same
source_ip (causing UniqueViolation during ingestion).

Revision ID: 0015_drop_legacy_attacker_ip_uq
Revises: 0014_widen_honeytoken_masked
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0015_drop_legacy_attacker_ip_uq"
down_revision: Union[str, None] = "0014_widen_honeytoken_masked"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _single_column_source_ip_constraints(bind) -> list[str]:
    inspector = sa.inspect(bind)
    names: list[str] = []
    for uq in inspector.get_unique_constraints("attacker_profiles"):
        cols = uq.get("column_names") or []
        name = uq.get("name")
        if cols == ["source_ip"] and name:
            names.append(name)
    return names


def upgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql:
        if ctx.dialect.name == "postgresql":
            op.execute(
                "ALTER TABLE attacker_profiles "
                "DROP CONSTRAINT IF EXISTS attacker_profiles_source_ip_key"
            )
        return

    bind = op.get_bind()
    legacy_names = _single_column_source_ip_constraints(bind)
    if bind.dialect.name == "sqlite":
        # SQLite creates an unnamed UNIQUE(source_ip) constraint from 0001_initial_schema
        # (reflecting with name=None). Rebuild the table from reflected metadata with
        # single-column UNIQUE(source_ip) stripped while preserving all rows, indexes,
        # and the composite uq_attacker_tenant_source_ip constraint.
        inspector = sa.inspect(bind)
        has_single_col_uq = any(
            (uq.get("column_names") or []) == ["source_ip"]
            for uq in inspector.get_unique_constraints("attacker_profiles")
        )
        if has_single_col_uq:
            meta = sa.MetaData()
            clean_table = sa.Table("attacker_profiles", meta, autoload_with=bind)
            clean_table.constraints = {
                c
                for c in clean_table.constraints
                if not (
                    isinstance(c, sa.UniqueConstraint)
                    and [col.name for col in c.columns] == ["source_ip"]
                )
            }
            with op.batch_alter_table(
                "attacker_profiles",
                copy_from=clean_table,
                recreate="always",
            ):
                pass
    else:
        for name in legacy_names:
            op.drop_constraint(name, "attacker_profiles", type_="unique")


def downgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql:
        op.create_unique_constraint(
            "attacker_profiles_source_ip_key",
            "attacker_profiles",
            ["source_ip"],
        )
        return

    bind = op.get_bind()
    if _single_column_source_ip_constraints(bind):
        return
    with op.batch_alter_table("attacker_profiles") as batch_op:
        batch_op.create_unique_constraint(
            "attacker_profiles_source_ip_key",
            ["source_ip"],
        )
