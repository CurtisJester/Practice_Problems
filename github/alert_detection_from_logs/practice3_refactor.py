import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_network, ip_address
from json import dumps
from uuid import UUID, uuid5
from typing import Tuple, Optional
from datetime import datetime, timedelta
from wsgiref.validate import validator


##### Event Dataclass #####
@dataclass(frozen=True)
class Event:
    timestamp: datetime
    user: str
    ip: str
    action: str
    status: str
    uuid: UUID = field(init=False)

    def serialize(self):
        return {
            "timestamp": self.timestamp.isoformat(),
            "user": self.user,
            "ip": self.ip,
            "action": self.action,
            "status": self.status,
        }

    def __post_init__(self):
        object.__setattr__(self, "uuid", generate_event_uuid(self.serialize()))

    def get_uuid(self):
        return self.uuid


##### Alert #####
class Alert:
    alert_type: str
    user: str

    def __init__(self, alert_type, user, **kwargs):
        if alert_type not in ACCEPTABLE_ALERT_TYPES:
            alert_type = "Unknown Alert Type"
        self.alert_type = alert_type
        self.user = user
        for k, v in kwargs.items():
            setattr(self, k, v)

    def serialize(self):
        return {k: v for k, v in vars(self).items()}


##### Constants #####
ACCEPTABLE_PRIVATE_IP_RANGES = [
    ip_network("10.0.0.0/8"),
    ip_network("192.168.0.0/16"),
    ip_network("172.16.0.0/12"),
]
ACCEPTABLE_ALERT_TYPES = ["Brute Force", "Suspicious IP", "Impossible Behavior"]

# UUID Namespace Generation
NAMESPACE = UUID("94B64587F1B4FA23BF29A111CA1B7B60")

# Internal limits
IMPOSSIBLE_TRAVEL_TIME_THRESHOLD = 60  # in seconds
TIME_THRESHOLD = 120  # in seconds
FAILURE_THRESHOLD = 3

# datetime
DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
HOURS_ONLY_FORMAT = "%H:%M:%SZ"
##### end Constants #####


##### Helper Functions #####
def safe_split_on_equal(part: str):
    try:
        to_return = part.split("=")[1].strip()
    except IndexError:
        to_return = None
    return to_return


def suspicious_ip_check(ip: str):
    addr = ip_address(ip)
    for network in ACCEPTABLE_PRIVATE_IP_RANGES:
        if addr in network:
            return True
    raise ValueError("IP is not acceptable")


def parse_line_and_return_event(line: str) -> Tuple[Event, Optional[Alert]]:
    parts = line.split(" ")
    parts = [part for part in parts if part != ""]
    event = Event(
        timestamp=datetime.strptime(parts[0], DATETIME_FORMAT),
        user=safe_split_on_equal(parts[1]),
        ip=safe_split_on_equal(parts[2]),
        action=safe_split_on_equal(parts[3]),
        status=safe_split_on_equal(parts[4]),
    )
    try:
        suspicious_ip_check(event.ip)
    except ValueError:
        return event, Alert(
            alert_type="Suspicious IP",
            user=event.user,
            ip=event.ip,
            timestamp=event.timestamp,
        )
    return event, None


def generate_event_uuid(l_event: dict) -> UUID:
    canonical = dumps(l_event, sort_keys=True, separators=(",", ":"))
    return uuid5(NAMESPACE, canonical)


def produce_time_window(delta_t: timedelta, first_event: datetime):
    return f"{first_event.strftime(DATETIME_FORMAT)} - {(first_event+delta_t).strftime(HOURS_ONLY_FORMAT)}"


##### end Helper Functions #####


##### Parsing #####
def parse_and_return_journal(
    lines: list[str],
) -> Tuple[dict[UUID, Event], Optional[list[Alert]]]:
    event_store = {}
    suspicious_ip_alerts = []
    for line in lines:
        l_event, alert = parse_line_and_return_event(line)
        event_store[l_event.uuid] = l_event
        if not alert:
            continue
        suspicious_ip_alerts.append(alert)
    return event_store, suspicious_ip_alerts


##### end Parsing #####


##### Transforming Functions #####
def return_events_by_user(l_journal: dict[UUID, Event]):
    e_by_user = defaultdict(list)
    for event in l_journal.values():
        e_by_user[event.user].append(event)
    return e_by_user


##### end Transforming Functions #####


##### Alerting #####
def trigger_alert(l_event: Event, a_type: str, kwargs: dict = None) -> Alert:

    return Alert(alert_type=a_type, user=l_event.user, data=kwargs)


##### end Alerting #####

##### Signatures #####


# Brute Force
def user_brute_force_check(failures: list[Event]) -> list[Alert]:
    brute_force_alerts = []

    initial_timestamp = failures[0].timestamp
    timestamp = initial_timestamp

    successive_failures = 1
    total_fails = len(failures)
    for i in range(1, total_fails):
        next_timestamp = failures[i].timestamp
        abs_delta_t = abs(timestamp - next_timestamp)
        if int(abs_delta_t.total_seconds()) < TIME_THRESHOLD:
            successive_failures += 1
        else:
            successive_failures = 1
            initial_timestamp = next_timestamp
            timestamp = initial_timestamp
            continue

        if successive_failures >= FAILURE_THRESHOLD:
            l_alert = Alert(
                alert_type="Brute Force",
                user=failures[i].user,
                failures=successive_failures,
                time_window=produce_time_window(abs_delta_t, initial_timestamp),
            )
            brute_force_alerts.append(l_alert)
            successive_failures = 1
            initial_timestamp = next_timestamp
            timestamp = initial_timestamp
    return brute_force_alerts


# Impossible Behavior
def check_impossible_behavior(events: list[Event]) -> list[Alert]:
    impossible_behavior_alerts = []

    action_set, ip_set, e_uuid_set = set(), set(), set()
    this_event = events[0]

    for i in range(1, len(events)):
        next_event = events[i]
        abs_delta_t = abs(this_event.timestamp - next_event.timestamp)

        # Defensive Checks
        if int(abs_delta_t.total_seconds()) > IMPOSSIBLE_TRAVEL_TIME_THRESHOLD:
            this_event = next_event
            continue

        if this_event.ip == next_event.ip:
            this_event = next_event
            continue

        # Suspicious IP Found
        action_set.update({this_event.action, next_event.action})
        ip_set.update({this_event.ip, next_event.ip})
        e_uuid_set.update({this_event.uuid, next_event.uuid})

        l_alert = Alert(
            alert_type="Impossible Behavior",
            user=this_event.user,
            ips=list(ip_set),
            actions=list(action_set),
            time_window=produce_time_window(abs_delta_t, this_event.timestamp),
            event_uuids=list(e_uuid_set),
        )
        impossible_behavior_alerts.append(l_alert)

        action_set, ip_set, e_uuid_set = set(), set(), set()
        this_event = next_event
        continue

    return impossible_behavior_alerts


##### end Signatures #####


##### Main #####
def main():
    local_path = "/path"

    with open(f"{local_path}/github/alert_detection_from_logs/events.log", "r") as in_f:
        lines = [line.strip() for line in in_f.readlines()]

    if not lines:
        raise ValueError("No lines found in log file.")

    all_alerts = {alert_type: [] for alert_type in ACCEPTABLE_ALERT_TYPES}
    all_alerts["Unknown Alert Type"] = []

    journal, suspicious_ip_alerts = parse_and_return_journal(lines)
    all_alerts["Suspicious IP"].extend(suspicious_ip_alerts)

    events_by_user = return_events_by_user(journal)

    for user, events in events_by_user.items():
        events.sort(key=lambda e: e.timestamp)
        failures = [event for event in events if event.status == "failure"]

        if len(events) == 0 or len(failures) == 0:
            continue

        all_alerts["Brute Force"].extend(user_brute_force_check(failures))
        all_alerts["Impossible Behavior"].extend(check_impossible_behavior(events))

    for alert_type, alert_list in all_alerts.items():
        print(f"________________\n{alert_type}")
        if not alert_list:
            print("No alerts found.")
            continue
        for alert in alert_list:
            print(dumps(alert.serialize(), indent=2))
    return


if __name__ == "__main__":
    main()
    exit(0)
