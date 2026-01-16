from uuid import UUID, uuid5
from json import dumps
from typing import Protocol

# UUID Namespace Generation
_NAMESPACE = UUID("98E828A829CA5DD65953B3EE74AE2B5E")


class HasDict(Protocol):
    __dict__: dict


def generate_uuid(entity: HasDict) -> UUID:
        canonical = dumps(entity, sort_keys=True, separators=(",", ":"))
        return uuid5(_NAMESPACE, canonical)
