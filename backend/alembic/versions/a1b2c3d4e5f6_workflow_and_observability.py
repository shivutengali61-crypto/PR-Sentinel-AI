"""Add review jobs queue, policy metadata, telemetry, and finding test/feedback fields.

Revision ID: a1b2c3d4e5f6
Revises: 097ff888a6bd
Create Date: 2026-12-29 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "a1b2c3d4e5f6"
down_revision: str | None = "097ff888a6bd"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("repositories") as batch_op:
        batch_op.add_column(sa.Column("policy_config_json", sa.JSON(), nullable=True))

    with op.batch_alter_table("reviews") as batch_op:
        batch_op.add_column(
            sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(sa.Column("ai_provider", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("ai_tokens_input", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("ai_tokens_output", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("ai_estimated_cost_usd", sa.Float(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("prompt_injection_indicators_json", sa.JSON(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("policy_verdict", sa.String(length=32), nullable=False, server_default="pass")
        )
        batch_op.add_column(sa.Column("policy_violations_json", sa.JSON(), nullable=True))

    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("suggested_test", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("diff_position_valid", sa.Boolean(), nullable=False, server_default=sa.true())
        )
        batch_op.add_column(sa.Column("feedback_note", sa.Text(), nullable=True))

    op.create_table(
        "review_jobs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("delivery_id", sa.String(length=128), nullable=True),
        sa.Column("repository", sa.String(length=201), nullable=False),
        sa.Column("pull_number", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("include_ai", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("review_id", sa.Integer(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["review_id"], ["reviews.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_review_jobs_id", "review_jobs", ["id"], unique=False)
    op.create_index("ix_review_jobs_delivery_id", "review_jobs", ["delivery_id"], unique=False)
    op.create_index("ix_review_jobs_repository", "review_jobs", ["repository"], unique=False)
    op.create_index("ix_review_jobs_status", "review_jobs", ["status"], unique=False)
    op.create_index("ix_review_jobs_created_at", "review_jobs", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_review_jobs_created_at", table_name="review_jobs")
    op.drop_index("ix_review_jobs_status", table_name="review_jobs")
    op.drop_index("ix_review_jobs_repository", table_name="review_jobs")
    op.drop_index("ix_review_jobs_delivery_id", table_name="review_jobs")
    op.drop_index("ix_review_jobs_id", table_name="review_jobs")
    op.drop_table("review_jobs")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_column("feedback_note")
        batch_op.drop_column("diff_position_valid")
        batch_op.drop_column("suggested_test")

    with op.batch_alter_table("reviews") as batch_op:
        batch_op.drop_column("policy_violations_json")
        batch_op.drop_column("policy_verdict")
        batch_op.drop_column("prompt_injection_indicators_json")
        batch_op.drop_column("ai_estimated_cost_usd")
        batch_op.drop_column("ai_tokens_output")
        batch_op.drop_column("ai_tokens_input")
        batch_op.drop_column("ai_provider")
        batch_op.drop_column("duration_ms")

    with op.batch_alter_table("repositories") as batch_op:
        batch_op.drop_column("policy_config_json")
