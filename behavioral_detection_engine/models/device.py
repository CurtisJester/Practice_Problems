from uuid import UUID
from datetime import datetime

# This class is unused; is set for extensibility purposes
class Device:
    name: str
    org_owned: bool
    ip_history: list[dict]

    def __init__(self, name: str):
        self.name = name

    def set_org_owned(self, boolean: bool):
        self.org_owned = boolean

    def add_ip(self, ip_addr: str, date_seen: datetime, user: UUID = None):
        self.ip_history.append({
            "ip_addr": ip_addr,
            "date_seen": date_seen,
            "user": user
        })
        self.ip_history.sort(key=lambda x: x["date_seen"], reverse=True)
        self._history_cull()

    def _history_cull(self):
        if len(self.ip_history) > 7:
            self.ip_history.pop(0)
