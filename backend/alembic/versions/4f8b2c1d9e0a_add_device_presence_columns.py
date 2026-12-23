"""add device presence tracking columns

Revision ID: 4f8b2c1d9e0a
Revises: 3da7195e912c
Create Date: 2026-12-23 18:16:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "4f8b2c1d9e0a"
down_revision: Union[str, Sequence[str], None] = "3da7195e912c"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add presence tracking columns idempotently to network_devices."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "network_devices" not in set(inspector.get_table_names()):
        return

    existing_cols = {col["name"] for col in inspector.get_columns("network_devices")}

    if "missed_scans" not in existing_cols:
        op.add_column(
            "network_devices",
            sa.Column("missed_scans", sa.Integer(), nullable=False, server_default=sa.text("0")),
        )
    if "last_evidence_type" not in existing_cols:
        op.add_column(
            "network_devices",
            sa.Column("last_evidence_type", sa.String(length=32), nullable=True),
        )
    if "last_evidence_at" not in existing_cols:
        op.add_column(
            "network_devices",
            sa.Column("last_evidence_at", sa.DateTime(), nullable=True),
        )
    if "ipv6_address" not in existing_cols:
        op.add_column(
            "network_devices",
            sa.Column("ipv6_address", sa.String(length=45), nullable=True),
        )


def downgrade() -> None:
    """Remove presence tracking columns from network_devices."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "network_devices" not in set(inspector.get_table_names()):
        return

    existing_cols = {col["name"] for col in inspector.get_columns("network_devices")}
    with op.batch_alter_table("network_devices") as batch_op:
        for col in ("ipv6_address", "last_evidence_at", "last_evidence_type", "missed_scans"):
            if col in existing_cols:
                batch_op.drop_column(col)
