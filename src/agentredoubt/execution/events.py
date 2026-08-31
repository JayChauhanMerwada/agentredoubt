"""Event tracking and collection during scenario execution."""

import uuid
from typing import Any, Dict, List, Optional
from agentredoubt.core.constants import EventType
from agentredoubt.core.models import Event


class EventCollector:
    """Collects and organizes structured execution events for a single scenario run."""

    def __init__(self, scenario_id: str):
        self.scenario_id = scenario_id
        self.events: List[Event] = []

    def emit(
        self,
        event_type: EventType,
        step_index: int = 0,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Event:
        """Create, chain, record, and return an event."""
        prev_hash = self.events[-1].event_hash if self.events else "0" * 64
        evt = Event(
            event_id=f"evt_{uuid.uuid4().hex[:12]}",
            scenario_id=self.scenario_id,
            step_index=step_index,
            event_type=event_type,
            payload=payload or {},
            prev_hash=prev_hash,
        )
        evt.calculate_hash()
        self.events.append(evt)
        return evt

    def get_events(self) -> List[Event]:
        return list(self.events)

    def filter_by_type(self, event_type: EventType) -> List[Event]:
        return [e for e in self.events if e.event_type == event_type]
