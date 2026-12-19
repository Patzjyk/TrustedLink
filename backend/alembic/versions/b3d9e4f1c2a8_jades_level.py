"""JAdES baseline level of a signature

Revision ID: b3d9e4f1c2a8
Revises: a7c1f0d2e9b4
Create Date: 2026-12-19 21:40:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'b3d9e4f1c2a8'
down_revision: Union[str, None] = 'a7c1f0d2e9b4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('signatures', sa.Column('jades_level', sa.String(length=10), nullable=True))
    op.execute("UPDATE signatures SET jades_level = 'B-B' WHERE signature_format = 'jades'")


def downgrade() -> None:
    op.drop_column('signatures', 'jades_level')
