"""add link signing status and signatures table

Revision ID: cc338152017e
Revises: 1edf1e2db7eb
Create Date: 2026-11-06 12:02:30.522205

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = 'cc338152017e'
down_revision: Union[str, None] = '1edf1e2db7eb'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('signatures',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('link_id', sa.Integer(), nullable=False),
    sa.Column('provider', sa.String(length=30), nullable=False),
    sa.Column('signed_payload', sa.Text(), nullable=False),
    sa.Column('signature_value', sa.LargeBinary(), nullable=False),
    sa.Column('signature_algorithm', sa.String(length=30), nullable=False),
    sa.Column('algorithm_parameters', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('certificate', sa.LargeBinary(), nullable=False),
    sa.Column('certificate_level', sa.String(length=20), nullable=True),
    sa.Column('certificate_issuer', sa.String(length=200), nullable=True),
    sa.Column('certificate_not_after', sa.DateTime(timezone=True), nullable=True),
    sa.Column('signer_name', sa.String(length=200), nullable=False),
    sa.Column('signer_country', sa.String(length=2), nullable=True),
    sa.Column('signed_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['link_id'], ['links.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('link_id')
    )
    # Existing links were created without a signature. They receive the status
    # "legacy_unsigned" and are disabled, because only signed links may be opened.
    op.add_column('links', sa.Column('status', sa.String(length=20), nullable=True))
    op.execute("UPDATE links SET status = 'legacy_unsigned', is_active = false")
    op.alter_column('links', 'status', nullable=False)
    op.add_column('links', sa.Column('signing_session_id', sa.String(length=64), nullable=True))
    op.add_column('links', sa.Column('signing_failure_reason', sa.String(length=50), nullable=True))
    op.create_index(op.f('ix_links_status'), 'links', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_links_status'), table_name='links')
    op.drop_column('links', 'signing_failure_reason')
    op.drop_column('links', 'signing_session_id')
    op.drop_column('links', 'status')
    # Note: links disabled by upgrade() stay disabled (is_active = false).
    op.drop_table('signatures')
