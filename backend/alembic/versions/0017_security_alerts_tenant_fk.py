"""0017 - Add tenant FK with ON DELETE CASCADE to security_alerts.

Revision ID: 0017_security_alerts_tenant_fk
Revises: 0016_security_alerts
"""

from typing import Sequence, Union
from alembic import context, op
import sqlalchemy as sa


revision: str = "0017_security_alerts_tenant_fk"
down_revision: Union[str, None] = "0016_security_alerts"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

FK_NAME = "fk_security_alerts_tenant_id"
NAMING_CONVENTION = {"fk": "fk_%(table_name)s_%(column_0_name)s"}


def _check_orphan_alerts() -> None:
    """Refuse to add FK if security_alerts contains tenant_id values absent from tenants."""
    bind = op.get_bind()
    orphan_count = bind.execute(
        sa.text(
            "SELECT COUNT(*) FROM security_alerts sa "
            "LEFT JOIN tenants t ON t.tenant_id = sa.tenant_id "
            "WHERE t.tenant_id IS NULL"
        )
    ).scalar()
    if orphan_count and int(orphan_count) > 0:
        raise RuntimeError(
            f"Cannot apply {FK_NAME}: found {int(orphan_count)} orphan row(s) in "
            "security_alerts whose tenant_id does not exist in tenants. "
            "Backfill missing tenants or remove orphan rows manually before migrating."
        )


def upgrade() -> None:
    if not context.is_offline_mode():
        _check_orphan_alerts()

    bind = op.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""

    if dialect_name == "sqlite":
        with op.batch_alter_table("security_alerts", naming_convention=NAMING_CONVENTION) as batch_op:
            batch_op.create_foreign_key(
                FK_NAME,
                "tenants",
                ["tenant_id"],
                ["tenant_id"],
                ondelete="CASCADE",
            )
    else:
        op.create_foreign_key(
            FK_NAME,
            "security_alerts",
            "tenants",
            ["tenant_id"],
            ["tenant_id"],
            ondelete="CASCADE",
        )


def downgrade() -> None:
    bind = op.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""

    if dialect_name == "sqlite":
        with op.batch_alter_table("security_alerts", naming_convention=NAMING_CONVENTION) as batch_op:
            batch_op.drop_constraint(FK_NAME, type_="foreignkey")
    else:
        op.drop_constraint(FK_NAME, "security_alerts", type_="foreignkey")
