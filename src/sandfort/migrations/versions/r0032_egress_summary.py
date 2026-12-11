"""egress_reporters, egress_summary_buckets, egress_summary_state (B5 phase 2b, round 120)

The proxy's per-sandbox egress decision counts arrive on the report route and wait in
``egress_summary_buckets`` until the closer writes one ``sandbox.egress_summary`` audit row
per bucket. ``egress_reporters`` holds one row per proxy process, with its loss intervals (a
JSON list of at most 8 merged ``[since, until]`` pairs, B210). This revision was changed in
place before it was released, so a development database already on 0032 needs a reset.
``egress_summary_state`` holds one row (id 1) with ``closed_through`` and ``written_through``,
seeded here with both at the epoch.

Revision 0030 is retired and never used. The downgrade drops the three tables and with them
every count that was not written into an audit row yet.

Revision ID: 0032
Revises: 0031
"""

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "0032"
down_revision: str | None = "0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
REPORTERS = "egress_reporters"
BUCKETS = "egress_summary_buckets"
STATE = "egress_summary_state"
REPORTER_INDEXES = {
    "ix_egress_reporters_last_seen_at": ["last_seen_at"],
    "ix_egress_reporters_ended_at_last_seen_at_acked_until": [
        "ended_at",
        "last_seen_at",
        "acked_until",
    ],
}
BUCKET_INDEXES = {
    "ix_egress_summary_buckets_window_end": ["window_end"],
    "ix_egress_summary_buckets_window_start": ["window_start"],
}


def _moment(name: str, nullable: bool = False) -> sa.Column[datetime]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _count(name: str) -> sa.Column[int]:
    return sa.Column(name, sa.BigInteger(), nullable=False, server_default="0")


def upgrade() -> None:
    op.create_table(
        REPORTERS,
        sa.Column("instance_id", sa.String(64), nullable=False),
        sa.Column("last_seq", sa.BigInteger(), nullable=False),
        sa.Column("last_digest", sa.String(64), nullable=True),
        _moment("acked_until"),
        _moment("first_seen_at"),
        _moment("last_seen_at"),
        _moment("ended_at", nullable=True),
        sa.Column("loss_intervals", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        _count("loss_unattributed"),
        _count("loss_events"),
        sa.PrimaryKeyConstraint("instance_id", name=op.f("pk_egress_reporters")),
    )
    op.create_table(
        BUCKETS,
        sa.Column("sandbox_id", sa.String(64), nullable=False),
        _moment("window_start"),
        _moment("window_end"),
        sa.Column("org_id", sa.String(30), nullable=False),
        _count("allowed"),
        _count("dropped"),
        _count("unknown"),
        _count("carried"),
        _count("lost"),
        sa.Column("denied", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("instances", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        _moment("carried_from", nullable=True),
        sa.Column("lossy", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name=op.f("fk_egress_summary_buckets_org_id_organizations"),
        ),
        sa.PrimaryKeyConstraint(
            "sandbox_id", "window_start", "window_end", name=op.f("pk_egress_summary_buckets")
        ),
    )
    state = op.create_table(
        STATE,
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        _moment("closed_through"),
        _moment("written_through"),
        sa.CheckConstraint("id = 1", name=op.f("ck_egress_summary_state_single_row")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_egress_summary_state")),
    )
    for name, columns in REPORTER_INDEXES.items():
        op.create_index(name, REPORTERS, columns)
    for name, columns in BUCKET_INDEXES.items():
        op.create_index(name, BUCKETS, columns)
    op.bulk_insert(state, [{"id": 1, "closed_through": EPOCH, "written_through": EPOCH}])


def downgrade() -> None:
    for name in BUCKET_INDEXES:
        op.drop_index(name, table_name=BUCKETS)
    for name in REPORTER_INDEXES:
        op.drop_index(name, table_name=REPORTERS)
    op.drop_table(STATE)
    op.drop_table(BUCKETS)
    op.drop_table(REPORTERS)
