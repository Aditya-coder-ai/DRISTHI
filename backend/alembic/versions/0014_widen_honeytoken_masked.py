"""0014 - Widen honeytokens.token_value_masked from VARCHAR(128) to VARCHAR(512).

Revision ID: 0014_widen_honeytoken_masked
Revises: 0013_rl_decision_ineligible_reasons
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0014_widen_honeytoken_masked"
down_revision: Union[str, None] = "0013_rl_decision_ineligible_reasons"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("honeytokens") as batch_op:
        batch_op.alter_column(
            "token_value_masked",
            existing_type=sa.String(length=128),
            type_=sa.String(length=512),
            existing_nullable=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(
            "UPDATE honeytokens "
            "SET token_value_masked = LEFT(token_value_masked, 128) "
            "WHERE LENGTH(token_value_masked) > 128"
        )
    else:
        op.execute(
            "UPDATE honeytokens "
            "SET token_value_masked = SUBSTR(token_value_masked, 1, 128) "
            "WHERE LENGTH(token_value_masked) > 128"
        )

    with op.batch_alter_table("honeytokens") as batch_op:
        batch_op.alter_column(
            "token_value_masked",
            existing_type=sa.String(length=512),
            type_=sa.String(length=128),
            existing_nullable=False,
        )
