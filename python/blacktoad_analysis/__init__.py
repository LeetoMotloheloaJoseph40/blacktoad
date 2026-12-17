"""BlackToad Python source analysis helper.

Parses Python source with the standard-library ``ast`` module and reports
facts about calls that execute SQL. It never imports, runs or evaluates the
code it reads. Findings are decided by the Rust rule engine.
"""

PROTOCOL_VERSION = 1
__version__ = "0.1.0"
