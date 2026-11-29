"""sandboxes: egress_tls (credential injection phase 1a, round 108)

``egress_tls`` is a nullable JSON list of ``{host, methods, path_prefixes}`` rules, stored beside
``egress_allowlist`` under the same ``egress_policy_generation``. SQL NULL means the sandbox was
created without the mode, and no row is backfilled. An empty list is valid and means the mode is
on with no terminated host yet.

Revision ID: 0029
Revises: 0028
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("sandboxes") as batch:
        batch.add_column(sa.Column("egress_tls", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("sandboxes") as batch:
        batch.drop_column("egress_tls")
