"""Burp Suite integration: report import (XML issue reports, saved HTTP messages)."""

from zeroxdate.integrations.burp.importer import import_burp_report, import_burp_messages

__all__ = ["import_burp_report", "import_burp_messages"]