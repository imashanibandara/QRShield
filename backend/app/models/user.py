"""
User ORM model (maps to the 'users' table in database/schema.sql).

Passwords are NEVER stored in plaintext: Werkzeug's generate_password_hash
creates a salted hash (scrypt by default in Werkzeug 3.x).
"""

from __future__ import annotations

from flask_login import UserMixin
from sqlalchemy import CheckConstraint, func
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="user")
    # Mapped to DB column 'is_active'; exposed via the is_active property below
    # so it integrates cleanly with Flask-Login's UserMixin without descriptor clashes.
    active = db.Column("is_active", db.Boolean, nullable=False, default=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="chk_users_role"),
        CheckConstraint("email = LOWER(email)", name="chk_users_email_lowercase"),
    )

    @property
    def is_active(self) -> bool:
        """Used by Flask-Login to block deactivated accounts."""
        return bool(self.active)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def set_password(self, plain_password: str) -> None:
        """Hash and store a user's password."""
        self.password_hash = generate_password_hash(plain_password)

    def check_password(self, plain_password: str) -> bool:
        """Verify a candidate password against the stored salted hash."""
        if not self.password_hash or not plain_password:
            return False
        return check_password_hash(self.password_hash, plain_password)

    def to_dict(self) -> dict:
        """Return ONLY safe public user fields (never password_hash)."""
        return {
            "id": self.id,
            "email": self.email,
            "full_name": self.full_name,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return f"<User id={self.id} role={self.role!r}>"
