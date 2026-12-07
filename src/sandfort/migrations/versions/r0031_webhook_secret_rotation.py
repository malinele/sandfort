"""webhook_endpoints: previous_secret, previous_secret_expires_at (B78, round 117)

``POST /v1/webhooks/{id}/rotate-secret`` keeps the replaced signing secret, sealed like the
current one, until ``previous_secret_expires_at``. Until then the dispatcher signs every
delivery with both secrets. Both columns are NULL when no rotation window is open, and no row is
backfilled.

Revision 0030 is reserved for B5 (``egress_summary``) and does not exist yet, so this revision
follows the current head, 0029. When 0030 lands it must name 0031 as its ``down_revision`` (or
this one must be moved after it) so the history stays linear.

Revision ID: 0031
Revises: 0029
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0031"
down_revision: str | None = "0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("webhook_endpoints") as batch:
        batch.add_column(sa.Column("previous_secret", sa.Text(), nullable=True))
        batch.add_column(
            sa.Column("previous_secret_expires_at", sa.DateTime(timezone=True), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("webhook_endpoints") as batch:
        batch.drop_column("previous_secret_expires_at")
        batch.drop_column("previous_secret")
