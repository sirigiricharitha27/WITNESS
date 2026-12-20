"""WSGI entry point for Render, Railway, and other Python hosts."""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "api"))
from app import create_app  # noqa: E402

app = create_app()
