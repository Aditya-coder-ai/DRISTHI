"""0013 - Persist ineligible_reasons on rl_decision_logs for RL auditability.

Revision ID: 0013_rl_decision_ineligible_reasons
Revises: 0012_threat_intel_blocklist
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0013_rl_decision_ineligible_reasons"
down_revision: Union[str, None] = "0012_threat_intel_blocklist"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "rl_decision_logs",
        sa.Column("ineligible_reasons", JSONType, nullable=True),
    )


def downgrade() -> None:
    with op.batch_alter_table("rl_decision_logs") as batch_op:
        batch_op.drop_column("ineligible_reasons")
