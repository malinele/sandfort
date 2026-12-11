"""Egress summary tables (B5 phase 2b): reporters, open buckets and the two watermarks.

* ``egress_reporters``: one row per proxy process (``instance_id``) that reported. The loss
  intervals (``loss_intervals``, a JSON list of at most ``MAX_LOSS_INTERVALS`` merged
  ``[since, until]`` pairs, ``sandfort.domain.loss_intervals``) and the two loss counts live
  here. The index on (``ended_at``, ``last_seen_at``, ``acked_until``) narrows the successor
  floor query to live, recent rows behind ``first_seen_at``. The ``instance_id`` filter of
  that query is not in the index, so each row the index lets through costs one table read
  (there are few).
* ``egress_summary_buckets``: counts of one sandbox in one window that is not written yet. The
  key holds ``window_end``, so two window sizes never share a row. There is no foreign key to
  ``sandboxes``: a bucket outlives a purged sandbox until the closer writes its row.
* ``egress_summary_state``: one row (``id`` 1) with ``closed_through`` and ``written_through``.

Every stored count saturates at 2**53 - 1 (the repositories enforce it).
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    false,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from sandfort.db.base import Base

SUCCESSOR_INDEX = "ix_egress_reporters_ended_at_last_seen_at_acked_until"
STATE_ROW_ID = 1


def _count() -> Mapped[int]:
    return mapped_column(BigInteger, nullable=False, default=0, server_default="0")


def _moment(nullable: bool = False) -> Any:
    return mapped_column(DateTime(timezone=True), nullable=nullable)


class EgressReporterRow(Base):
    __tablename__ = "egress_reporters"
    __table_args__ = (
        Index("ix_egress_reporters_last_seen_at", "last_seen_at"),
        Index(SUCCESSOR_INDEX, "ended_at", "last_seen_at", "acked_until"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    acked_until: Mapped[datetime] = _moment()
    first_seen_at: Mapped[datetime] = _moment()
    last_seen_at: Mapped[datetime] = _moment()
    ended_at: Mapped[datetime | None] = _moment(nullable=True)
    loss_intervals: Mapped[list[list[str]]] = mapped_column(
        JSON, nullable=False, default=list, server_default=text("'[]'")
    )
    loss_unattributed: Mapped[int] = _count()
    loss_events: Mapped[int] = _count()


class EgressSummaryBucketRow(Base):
    __tablename__ = "egress_summary_buckets"
    __table_args__ = (
        Index("ix_egress_summary_buckets_window_end", "window_end"),
        Index("ix_egress_summary_buckets_window_start", "window_start"),
    )

    sandbox_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(30), ForeignKey("organizations.id"), nullable=False)
    allowed: Mapped[int] = _count()
    dropped: Mapped[int] = _count()
    unknown: Mapped[int] = _count()
    carried: Mapped[int] = _count()
    lost: Mapped[int] = _count()
    denied: Mapped[dict[str, int]] = mapped_column(
        JSON, nullable=False, default=dict, server_default=text("'{}'")
    )
    instances: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list, server_default=text("'[]'")
    )
    carried_from: Mapped[datetime | None] = _moment(nullable=True)
    lossy: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )


class EgressSummaryStateRow(Base):
    __tablename__ = "egress_summary_state"
    __table_args__ = (CheckConstraint(f"id = {STATE_ROW_ID}", name="single_row"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    closed_through: Mapped[datetime] = _moment()
    written_through: Mapped[datetime] = _moment()
