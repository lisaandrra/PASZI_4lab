from alembic import op
from app import Base,seed
from sqlalchemy.orm import Session
revision='001'; down_revision=None
# Initial schema for the teaching project.
def upgrade():
    Base.metadata.create_all(op.get_bind())
    with Session(bind=op.get_bind()) as db: seed(db)
def downgrade(): Base.metadata.drop_all(op.get_bind())
