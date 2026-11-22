"""add traceroute and alert notification models

Revision ID: 3da7195e912c
Revises: 2ca1594d866b
Create Date: 2026-11-22 19:50:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '3da7195e912c'
down_revision: Union[str, Sequence[str], None] = '2ca1594d866b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema idempotently."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if 'traceroute_results' not in existing_tables:
        op.create_table(
            'traceroute_results',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('target', sa.String(length=255), nullable=False),
            sa.Column('total_hops', sa.Integer(), nullable=False, server_default=sa.text('0')),
            sa.Column('status', sa.String(length=32), nullable=False, server_default='completed'),
            sa.Column('hops_json', sa.Text(), nullable=False),
            sa.Column('error_message', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint('id')
        )
        op.create_index(op.f('ix_traceroute_results_id'), 'traceroute_results', ['id'], unique=False)
        op.create_index(op.f('ix_traceroute_results_target'), 'traceroute_results', ['target'], unique=False)
        op.create_index(op.f('ix_traceroute_results_created_at'), 'traceroute_results', ['created_at'], unique=False)

    if 'alert_notifications' not in existing_tables:
        op.create_table(
            'alert_notifications',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('alert_type', sa.String(length=64), nullable=False),
            sa.Column('severity', sa.String(length=16), nullable=False),
            sa.Column('title', sa.String(length=255), nullable=False),
            sa.Column('message', sa.Text(), nullable=False),
            sa.Column('target', sa.String(length=255), nullable=True),
            sa.Column('source', sa.String(length=64), nullable=False, server_default='netscope_engine'),
            sa.Column('status', sa.String(length=32), nullable=True, server_default='active'),
            sa.Column('dispatched_webhook', sa.Boolean(), nullable=True, server_default=sa.text('0')),
            sa.Column('dispatched_email', sa.Boolean(), nullable=True, server_default=sa.text('0')),
            sa.Column('created_at', sa.DateTime(), nullable=True),
            sa.Column('acknowledged_at', sa.DateTime(), nullable=True),
            sa.Column('resolved_at', sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint('id')
        )
        op.create_index(op.f('ix_alert_notifications_id'), 'alert_notifications', ['id'], unique=False)
        op.create_index(op.f('ix_alert_notifications_alert_type'), 'alert_notifications', ['alert_type'], unique=False)
        op.create_index(op.f('ix_alert_notifications_severity'), 'alert_notifications', ['severity'], unique=False)
        op.create_index(op.f('ix_alert_notifications_status'), 'alert_notifications', ['status'], unique=False)
        op.create_index(op.f('ix_alert_notifications_created_at'), 'alert_notifications', ['created_at'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if 'alert_notifications' in existing_tables:
        op.drop_table('alert_notifications')
    if 'traceroute_results' in existing_tables:
        op.drop_table('traceroute_results')
