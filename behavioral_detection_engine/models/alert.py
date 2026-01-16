from __future__ import annotations

from ossaudiodev import control_names
from typing import TYPE_CHECKING
from uuid import UUID
from behavioral_detection_engine.util.uuid_util import generate_uuid

if TYPE_CHECKING:
    from behavioral_detection_engine.models.entity import Entity, IPEntity, UserEntity
    from behavioral_detection_engine.models.event import Event


class Alert:
    uuid: UUID
    alert_name: str
    entity_name: str
    entity_type: str
    risk_score: float
    threshold: str
    contributors: dict[str, int]
    recent_events: list[Event]

    def __init__(
            self,
            entity: IPEntity | UserEntity,
            contributors: dict[str, int] | None = None,
            recent_events: list[dict] | None = None
    ) -> None:
        self.entity_type = entity.entity_type()

        if self.entity_type == "User":
            self.entity_name = entity.username
        if self.entity_type == "IP":
            self.entity_name = entity.ip_address

        self.risk_score = entity.risk
        if self.risk_score >= 10:
            self.threshold = "Elevated Risk"
        elif self.risk_score >= 20:
            self.threshold = "High Risk"
        elif self.risk_score >= 35:
            self.threshold = "Critical"
        else:
            self.threshold = "Base Case reached; Error on set threshold value"

        self.contributors = contributors
        self.recent_events = recent_events
        self.uuid = generate_uuid(self.serialize())

    def serialize(self) -> dict:
        return {
            "entity_name": self.entity_name,
            "entity_type": self.entity_type,
            "risk_score": self.risk_score,
            "threshold": self.threshold,
            "contributors": self.contributors,
            "recent_events": self.recent_events,
        }


class IPAlert(Alert):
    def __init__(self, ip_entity: IPEntity):
        super().__init__(
            entity=ip_entity
        )
        del self.contributors
        del self.recent_events
