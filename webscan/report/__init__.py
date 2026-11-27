"""Report writers."""

from .html_report import write_html
from .json_report import write_json

__all__ = ["write_json", "write_html"]
