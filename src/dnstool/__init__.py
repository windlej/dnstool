"""dnstool - All-in-one DNS analysis tool with TUI interface."""

import warnings

__version__ = "0.2.0"

# dnspython registers DSA support at import time, which makes `cryptography`
# emit a deprecation warning even though dnstool only ever *reports* DSA keys.
warnings.filterwarnings("ignore", message=r"DSA is deprecated", category=Warning)
