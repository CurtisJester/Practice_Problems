from datetime import datetime
from zoneinfo import ZoneInfo

# Example for raw_log filtration
FORBIDDEN_CHARS=["~"]

ORG_TZ = ZoneInfo("America/New_York")

DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
DATETIME_FORMAT_NO_ZONE = "%Y-%m-%dT%H:%M:%S"

# Initial Time for RiskEngine's accelerated "time engine"
INITIAL_TIME = datetime(2026, 1, 14) #, tzinfo=ORG_TZ)

# Constant in place of empty quotes for more verbose reading
SUCCESS_AFTER_FAILURES = ""