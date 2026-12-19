"""JAdES signatures: certificate choice step and self-contained signature files

Revision ID: a7c1f0d2e9b4
Revises: cc338152017e
Create Date: 2026-12-19 21:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'a7c1f0d2e9b4'
down_revision: Union[str, None] = 'cc338152017e'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Existing links keep payload version 1 and raw signatures; they stay verifiable.
    op.add_column('links', sa.Column('payload_version', sa.Integer(), server_default='1', nullable=False))
    op.add_column('links', sa.Column('short_url', sa.Text(), nullable=True))
    op.add_column('links', sa.Column('signer_account', sa.String(length=64), nullable=True))
    op.add_column('links', sa.Column('pending_jades_header', sa.Text(), nullable=True))
    op.add_column('links', sa.Column('verification_code', sa.String(length=8), nullable=True))
    op.add_column('signatures', sa.Column('signature_format', sa.String(length=20), server_default='raw-pss', nullable=False))
    op.add_column('signatures', sa.Column('jades', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('signatures', 'jades')
    op.drop_column('signatures', 'signature_format')
    op.drop_column('links', 'verification_code')
    op.drop_column('links', 'pending_jades_header')
    op.drop_column('links', 'signer_account')
    op.drop_column('links', 'short_url')
    op.drop_column('links', 'payload_version')
