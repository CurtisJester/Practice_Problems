from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from behavioral_detection_engine.util.uuid_util import generate_uuid
from behavioral_detection_engine.models.entity import UserEntity, IPEntity


class RiskSignal:
    id: UUID
    name: str
    base_score: float
    applies_to: list[type]

    def __init__(self, name: str, base_score: float, applies_to: list[type]):
        self.name = name
        self.base_score = base_score
        self.applies_to = applies_to

    def __post_init__(self):
        self.id = generate_uuid(self)


class FailedLogin(RiskSignal):
    def __init__(self, base_score: float = 2.0):
        super().__init__(
            name="Failed Login Detected",
            base_score=base_score,
            applies_to=[type(UserEntity)]
        )


class FailedLoginExternalRegion(RiskSignal):
    def __init__(self, base_score: float = 2.5):
        super().__init__(
            name="Failed Login Detected",
            base_score=base_score,
            applies_to=[UserEntity]
        )


class SuccessfulLoginAfterFailure(RiskSignal):
    def __init__(self):
        super().__init__(
            name="Successful Login After Failure",
            base_score=-3.0,
            applies_to=[UserEntity]
        )


class SuspiciousLoginAfterFailure(RiskSignal):
    def __init__(self):
        super().__init__(
            name="Suspicious Login After Failure outside of User Region",
            base_score=10,
            applies_to=[UserEntity]
        )


class NewIPForUser(RiskSignal):
    def __init__(self):
        super().__init__(
            name="New IP for User Detected",
            base_score=4.0,
            applies_to=[UserEntity]
        )


class ImpossibleTravel(RiskSignal):
    def __init__(self):
        super().__init__(
            name="Impossible Travel Detected for User",
            base_score=8.0,
            applies_to=[UserEntity]
        )


class KnownHighRiskIP(RiskSignal):
    def __init__(self):
        super().__init__(
            name="Known High Risk IP Detected",
            base_score=6.0,
            applies_to=[IPEntity]
        )
