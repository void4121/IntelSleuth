"""Undo for deleted entities, every source of an entity/link (ADR 0023)

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-30 15:00:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None


def _add(table: str, column: sa.Column) -> None:
    """Plain ADD COLUMN unless it is already there; never batch mode (see 0008: it cascade-deletes)."""
    if column.name not in {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}:
        op.add_column(table, column)


def upgrade() -> None:
    _add('entities', sa.Column('sources', sa.JSON(), nullable=False, server_default='[]'))
    _add('edges', sa.Column('sources', sa.JSON(), nullable=False, server_default='[]'))
    if 'deletions' not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table('deletions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('case_id', sa.Integer(), nullable=False),
        sa.Column('data', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['case_id'], ['cases.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
        )
        op.create_index('ix_deletions_case_id', 'deletions', ['case_id'], unique=False)


def downgrade() -> None:
    # WARNING: batch mode rebuilds the tables; run a downgrade only on a backup copy (see 0009).
    op.drop_index('ix_deletions_case_id', table_name='deletions')
    op.drop_table('deletions')
    with op.batch_alter_table('edges', schema=None) as batch_op:
        batch_op.drop_column('sources')
    with op.batch_alter_table('entities', schema=None) as batch_op:
        batch_op.drop_column('sources')
