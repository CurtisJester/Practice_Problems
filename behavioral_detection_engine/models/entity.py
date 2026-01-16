from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Optional
from uuid import UUID

from behavioral_detection_engine.domain.shared import DATETIME_FORMAT, INITIAL_TIME
from behavioral_detection_engine.util.uuid_util import generate_uuid
from behavioral_detection_engine.domain.shared import SUCCESS_AFTER_FAILURES

if TYPE_CHECKING:
    from behavioral_detection_engine.models.risk_signal import RiskSignal


class Entity:
    uuid: UUID
    risk: float
    last_updated: datetime
    signals_count: dict
    evidence_uuids: list[UUID]
    last_alert_timestamp: Optional[datetime]
    _entity_type: str

    def __init__(self, entity_type: str):
        self.risk = 0.0
        self.last_updated_time = INITIAL_TIME
        self.last_alert_timestamp = None
        self.evidence_uuids = []
        self._entity_type = entity_type
        self.signals_count = {
            "failed_login":  0,
            "new_ip": 0,
            "geo_change": 0,
            "after_hours": 0,
            "suspicious_login": 0
        }

    def return_signals_count(self)  -> dict[str, int]:
        return self.signals_count

    def entity_type(self) -> str:
        return self._entity_type

    def update_alert_time(self, e_timestamp: datetime) -> None:
        self.last_alert_timestamp = e_timestamp

    def last_updated(self):
        return self.last_updated_time.strftime(DATETIME_FORMAT)

    def _risk_decay(self, periods: int):
        self.risk = self.risk * (0.9 ** periods)

    def apply_decay(self, now: datetime):
        delta = now - self.last_updated_time
        # Number of 5 min periods between last update
        periods = delta.total_seconds() / 60 / 5
        self._risk_decay(int(periods))
        self.last_updated_time = now

    def add_contributor_uuid(self, uuid: UUID):
        self.evidence_uuids.append(uuid)

    def return_contributor_uuids(self) -> list[UUID]:
        return self.evidence_uuids

    def check_threshold(self) -> str:
        if self.risk < 10.0:
            return "No Risk"
        elif 10.0 <= self.risk < 20.0:
            return "Elevated Risk"
        elif 20.0 <= self.risk < 35.0:
            return "High Risk"
        else:
            return "Critical"

class IPEntity(Entity):
    ip_address: str
    high_risk_ip: bool
    region: str

    def __init__(self, ip_address: str, region_code: str):
        super().__init__(entity_type="IP")
        self.ip_address = ip_address
        self.high_risk_ip = False
        self.region = region_code
        self.uuid = generate_uuid(self.serialize())
        del self.signals_count

    def set_high_risk_ip(self, boolean: bool):
        self.high_risk_ip = boolean

    def apply_signal(self, signal: RiskSignal, signal_type: str):
        self.risk += signal.base_score
        return self.check_threshold()

    def serialize(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "risk": self.risk,
            "high_risk_ip": self.high_risk_ip,
            "last_updated": self.last_updated(),
            "evidence_uuids": self.evidence_uuids,
        }


class UserEntity(Entity):
    username: str # Unique usernames only
    is_admin: bool
    device_set: set
    region: str
    _entity_type: str = "User"

    def __init__(self, username:str, is_admin: bool = False):
        super().__init__(entity_type="User")
        self.username = username
        self.is_admin = is_admin
        self.device_set = set()
        self.region = "US"
        self.uuid = generate_uuid(self.serialize())

    def apply_signal(self, signal: RiskSignal, signal_type: str) -> str:
        if self.is_admin and signal_type != SUCCESS_AFTER_FAILURES:
            signal.base_score *= 1.5
        self.risk += signal.base_score

        if signal_type == "":
            return "No Risk"
        self.signals_count[signal_type] += 1
        return self.check_threshold()

    def new_device(self, device: str) -> bool:
        if device not in self.device_set:
            self.device_set.add(device)
            return True
        return False

    def remove_device(self, device: str):
        self.device_set.discard(device)

    def serialize(self) -> dict:
        return {
            "username": self.username,
            "is_admin": self.is_admin,
            "devices": list(self.device_set),
            "risk": self.risk,
            "last_updated": self.last_updated(),
            "evidence_uuids": self.evidence_uuids,
        }