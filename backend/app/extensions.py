"""
Shared Flask extension instances.

Keeping extensions here avoids circular imports between app/__init__.py,
models, and routes.
"""

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
login_manager = LoginManager()
