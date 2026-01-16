from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from behavioral_detection_engine.domain.shared import FORBIDDEN_CHARS, ORG_TZ
from behavioral_detection_engine.util.uuid_util import generate_uuid


@dataclass(frozen=True)
class Event:
    _raw: str
    timestamp: datetime = field(init=False)
    user: str = field(init=False, default=None)
    ip: str = field(init=False, default=None)
    action: str = field(init=False, default=None)
    status: str = field(init=False, default=None)
    geo: str = field(init=False, default=None)
    device: str = field(init=False, default=None)
    uuid: UUID = field(init=False)

    def __parse_raw(self):
        parts = [part.strip() for part in self._raw.split(" ")]

        try:
            object.__setattr__(self, "timestamp", datetime.fromisoformat(parts[0].replace("Z", "").replace("T", " ")))
        except ValueError as e:
            # Failsafe - Failure to parse, setting as now.
            object.__setattr__(self, "timestamp", datetime.now().astimezone(ORG_TZ))

        kv_store = {}
        for part in parts[1:]:
            k, v = part.split("=")
            kv_store[k] = v

        if kv_store.get("user"):
            object.__setattr__(self, "user", kv_store["user"])
        if kv_store.get("ip"):
            object.__setattr__(self, "ip", kv_store["ip"])
        if kv_store.get("action"):
            object.__setattr__(self, "action", kv_store["action"])
        if kv_store.get("status"):
            object.__setattr__(self, "status", kv_store["status"])
        if kv_store.get("geo"):
            object.__setattr__(self, "geo", kv_store["geo"])
        if kv_store.get("device"):
            object.__setattr__(self, "device", kv_store["device"])

    def __post_init__(self):
        self.__parse_raw()
        object.__setattr__(self,"uuid",generate_uuid(self.serialize()))

    def serialize(self):
        return {
            "timestamp": self.timestamp.isoformat(),
            "user": self.user,
            "ip": self.ip,
            "action": self.action,
            "status": self.status,
            "geo": self.geo,
            "device": self.device,
        }