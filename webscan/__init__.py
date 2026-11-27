"""webscan: a minimal, configurable web vulnerability scanner for course labs.

The first version intentionally keeps a small feature budget:
one same-domain crawler, four rules, three verdicts, and JSON/HTML reports.
See README.md and ROADMAP.md for scope and planned changes.
"""

import warnings

# urllib3 emits a harmless compatibility warning on macOS' LibreSSL build.
warnings.filterwarnings("ignore", message=".*urllib3.*")

__version__ = "0.1.0"
