"""public append-only transparency log (Merkle tree, signed tree heads)

Revision ID: c5e2a9b7d1f3
Revises: b3d9e4f1c2a8
Create Date: 2026-12-19 22:30:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'c5e2a9b7d1f3'
down_revision: Union[str, None] = 'b3d9e4f1c2a8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'log_entries',
        sa.Column('index', sa.Integer(), autoincrement=False, nullable=False),
        sa.Column('link_id', sa.Integer(), nullable=False),
        sa.Column('leaf_input', sa.Text(), nullable=False),
        sa.Column('leaf_hash', sa.LargeBinary(), nullable=False),
        sa.Column('logged_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['link_id'], ['links.id'], ondelete='RESTRICT'),
        sa.PrimaryKeyConstraint('index'),
        sa.UniqueConstraint('link_id'),
    )
    op.create_table(
        'tree_heads',
        sa.Column('tree_size', sa.Integer(), autoincrement=False, nullable=False),
        sa.Column('root_hash', sa.LargeBinary(), nullable=False),
        sa.Column('timestamp', sa.String(length=20), nullable=False),
        sa.Column('signature', sa.LargeBinary(), nullable=False),
        sa.Column('tsa_token', sa.LargeBinary(), nullable=True),
        sa.PrimaryKeyConstraint('tree_size'),
    )
    # Append-only at the database level as well: no UPDATE or DELETE on the log.
    op.execute("""
        CREATE FUNCTION trustedlink_log_is_append_only() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'the transparency log is append-only'; END;
        $$ LANGUAGE plpgsql;
    """)
    for table in ('log_entries', 'tree_heads'):
        op.execute(f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                   f"FOR EACH ROW EXECUTE FUNCTION trustedlink_log_is_append_only()")


def downgrade() -> None:
    for table in ('log_entries', 'tree_heads'):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
    op.execute("DROP FUNCTION IF EXISTS trustedlink_log_is_append_only()")
    op.drop_table('tree_heads')
    op.drop_table('log_entries')
