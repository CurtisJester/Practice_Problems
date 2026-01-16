from datetime import datetime, timedelta
from typing import Optional, Tuple
from logging import Logger
from queue import Queue
from time import sleep

from behavioral_detection_engine.util.consts import EVENTS_LOG_DIR, BED_LOGGING_PATH, WORK_BEGIN_HOUR, WORK_END_HOUR
from behavioral_detection_engine.domain.shared import ORG_TZ, INITIAL_TIME, SUCCESS_AFTER_FAILURES, DATETIME_FORMAT, \
    DATETIME_FORMAT_NO_ZONE

from behavioral_detection_engine.engine.logging_config import configure_logging

from behavioral_detection_engine.models.alert import Alert, IPAlert
from behavioral_detection_engine.models.event import Event
from behavioral_detection_engine.models.entity import IPEntity, UserEntity
from behavioral_detection_engine.models.risk_signal import *


class RiskEngine:
    _current_time: datetime
    event_store: dict[UUID, Event]
    alert_store: dict[UUID, Alert]
    entity_store: dict[UUID, UserEntity | IPEntity]
    risk_signal_store: dict[UUID, RiskSignal]

    _dangerous_regions: list[str]
    _mins_per_sec: int # Minutes that pass per real-world second (using sleep(1))
    _admin_list: Optional[list[str]]
    logger: Logger

    def __init__(self, mins_per_sec: int = 10, admin_list: list[str] = None):
        self._current_time = INITIAL_TIME
        self.logger = configure_logging(log_filename= BED_LOGGING_PATH / "testing.log")
        self.event_store = {}
        self.alert_store = {}
        self.entity_store = {}
        self._mins_per_sec = mins_per_sec
        self._admin_list = admin_list if admin_list else []
        self._dangerous_regions = ["CN", "RU", "BR"]
        self.__post_init__()

    def set_speed_factor(self, i: int) -> None:
        self._mins_per_sec = i

    def list_admins(self) -> list[str]:
        return self._admin_list

    def update_time(self) -> datetime:
        self._current_time = self._current_time + timedelta(minutes=self._mins_per_sec)
        return self._current_time

    def get_dangerous_regions(self) -> list[str]:
        return self._dangerous_regions

    def get_timestamp(self) -> datetime:
        return self._current_time

    def get_timestamp_str(self) -> str:
        return self._current_time.strftime("%Y-%m-%d %H:%M:%S")

    def pull_events_from_file(self) -> list[str]:
        self.logger.log(level=10, msg="Pulling events to memory from: {}".format(EVENTS_LOG_DIR))
        with open(EVENTS_LOG_DIR / "events.log", "r") as log_file:
            events = [line.strip() for line in log_file.readlines()]
        return events

    def user_entity_generation(self, users: set[str]) -> None:
        for user in users:
            admin_bool = False if user not in self._admin_list else True
            user_obj = UserEntity(username=user, is_admin=admin_bool)
            self.entity_store[user_obj.uuid] = user_obj

    def ip_entity_generation(self, region_dict: dict[str, list[str]]) -> None:
        for region, ip_list in region_dict.items():
            ip_obj_list = [IPEntity(ip_address=ip, region_code=region) for ip in ip_list]
            for entity in ip_obj_list:

                if entity.region in self.get_dangerous_regions():
                    entity.set_high_risk_ip(True)

                self.entity_store[entity.uuid] = entity

    def __post_init__(self):
        # Populate data stores
        events_obj_list = [Event(_raw=event) for event in self.pull_events_from_file()]
        self.event_store = {event.uuid: event for event in events_obj_list}

        user_set = {event.user for event in self.event_store.values()}
        self.user_entity_generation(user_set)

        region_to_ips = {
            event.geo: set() for event in self.event_store.values()
        }
        for event in self.event_store.values():
            region_to_ips[event.geo].add(event.ip)
        region_to_ips = {region: list(ip_set) for region, ip_set in region_to_ips.items()}
        self.ip_entity_generation(region_to_ips)

    ############ Sub-routines for signal detections ###################################
    def detect_failed_logins(self, event: Event) -> Tuple[Optional[RiskSignal], Optional[UUID]]:
        return_signal, affected_u_uuid = None, None
        for user_uuid, user_obj in self.entity_store.items():
            if user_obj.entity_type() != "User":
                continue
            if event.user != user_obj.username:
                continue

            event_region_same_as_user_region = event.geo == user_obj.region
            if not event_region_same_as_user_region:
                return_signal = FailedLoginExternalRegion()
                affected_u_uuid = user_uuid
                break
            return_signal = FailedLogin()
            affected_u_uuid = user_uuid
            break
        return return_signal, affected_u_uuid

    def return_evidence_collection(self, user_uuid: UUID) -> dict[UUID, Event]:
        evidence = self.entity_store[user_uuid].return_contributor_uuids()
        return {e_uuid: e for e_uuid, e in self.event_store.items() if e_uuid in evidence}

    def prune_by_timeframe(self, events: dict[UUID, Event], timeframe_in_mins: int):
        disregard_e_uuid = []
        for e_uuid, e in events.items():
            if e.timestamp < self._current_time - timedelta(minutes=timeframe_in_mins):
                disregard_e_uuid.append(e_uuid)
        return {e_uuid: e for e_uuid, e in events.items() if e_uuid not in disregard_e_uuid}

    @staticmethod
    def event_outside_work_hours(e_time: datetime):
        if WORK_BEGIN_HOUR <= e_time.hour <= WORK_END_HOUR:
            return True
        return False

    def trigger_alert(self, uuid: UUID):
        entity = self.entity_store[uuid]
        if entity.entity_type() == "IP":
            alert = IPAlert(
                ip_entity=entity
            )
            self.logger.info(f"Set alert for IP: {entity.ip_address} -- Dangerous region.")
            if entity.last_alert_timestamp is None:
                self.logger.warning(f"Alert triggered for entity {entity.uuid}. IP address is in dangerous region.")
                self.alert_store[alert.uuid] = alert
                return

            if entity.last_alert_timestamp + timedelta(minutes=30) > self._current_time:
                self.logger.info(f"Alert on uuid: {uuid} is within 2 minutes of a prior alert "
                                 f"triggered for this IP. Suppressing...")
            return

        alert = Alert(
            entity=entity,
            contributors=entity.return_signals_count(),
            recent_events=[
                e.serialize() for e in self.prune_by_timeframe(
                    self.return_evidence_collection(uuid),
                    timeframe_in_mins=30
                ).values()
            ]
        )
        self.logger.info(f"Alert generated for User: {entity.username}.")
        if entity.last_alert_timestamp is not None:
            last_alert = entity.last_alert_timestamp
            if type(alert.recent_events[-1]) == dict:
                pass
            most_recent_event_timestamp = datetime.strptime(alert.recent_events[-1]["timestamp"], DATETIME_FORMAT_NO_ZONE)
            if abs(last_alert - most_recent_event_timestamp) < timedelta(minutes=2):
                self.logger.info(f"Alert on uuid: {uuid} is within 2 minutes of a prior alert "
                                 f"triggered for this user. Suppressing...")
                return

        entity.update_alert_time(
            datetime.strptime(alert.recent_events[0]["timestamp"], DATETIME_FORMAT_NO_ZONE)
        )

        self.alert_store[uuid] = alert
        self.logger.warning(f"Alert (UUID) {str(alert.uuid)[:7]}... stored for: {alert.entity_name}. Alert: {alert.serialize()}")
        return

    def return_user_logins(self, user_uuid: UUID, success_filter: bool = False):
        """ Only returns events up to self._current_time"""
        user_obj = self.entity_store[user_uuid]
        collection =  {
            e_uuid: e for e_uuid, e in self.event_store.items()
            if e.user == user_obj.username
               and e.action == "login"
               and e.timestamp < self.get_timestamp()
        }

        if success_filter:
            collection = {
                e_uuid: e for e_uuid, e in collection.items()
                if e.status == "success"
            }
        return collection

    def check_impossible_travel(self, user_uuid: UUID):
        user_success_logins = self.prune_by_timeframe(
            self.return_user_logins(user_uuid, success_filter=True),
            timeframe_in_mins=30
        )
        user_success_logins = self.sort_events_by_timestamp(
            list(user_success_logins.values())
        )

        if len(user_success_logins) <= 1:
            return "No Risk"

        region_set = set()
        for e in user_success_logins:
            region_set.add(e.geo)

        if len(region_set) <= 1:
            return "No Risk"

        # Gather evidence and submit to user
        evidence_uuids = [event.uuid for event in user_success_logins]
        for e_uuid in evidence_uuids:
            self.entity_store[user_uuid].add_contributor_uuid(e_uuid)

        return self.entity_store[user_uuid].apply_signal(
            signal=ImpossibleTravel(),
            signal_type="geo_change",
        )

    @staticmethod
    def sort_events_by_timestamp(event_list: list[Event]) -> list[Event]:
        return sorted(event_list, key=lambda e: e.timestamp)

    def check_benign_login_success(self, user_uuid: UUID):
        user_logins = self.prune_by_timeframe(
            self.return_user_logins(user_uuid, success_filter=False),
            timeframe_in_mins=30
        )

        if not user_logins:
            return "No Risk"

        user_logins = self.sort_events_by_timestamp(
            list(user_logins.values())
        )

        i = len(user_logins) - 1
        if i == 0:
            return

        failure_count = 0
        while i != 0:
            if user_logins[i].status == "failure":
                failure_count += 1
            else:
                # If not continuous failures, reset count
                failure_count = 0
            if failure_count >= 2:
                break
            i -= 1
        self.logger.info(f"User {self.entity_store[user_uuid].username} has logged in after {failure_count} or more failures.")
        self.entity_store[user_uuid].apply_signal(
            signal=SuccessfulLoginAfterFailure(),
            signal_type=SUCCESS_AFTER_FAILURES
        )
        return
    ###################################################################################


    def handle_event(self, event: Event):
        after_hours = self.event_outside_work_hours(event.timestamp)

        # Update user device set
        for user_uuid, user_obj in self.entity_store.items():
            if user_obj.entity_type() != "User":
                continue
            if event.user != user_obj.username:
                continue
            if user_obj.new_device(event.device):
                user_obj.add_contributor_uuid(event.uuid)
                signal = NewIPForUser()
                signal.base_score *= 2 if after_hours else 1
                signal.base_score += 2 if event.device == "unknown" else 0
                risk_determination = user_obj.apply_signal(
                    signal=signal,
                    signal_type="new_ip"
                )

                if risk_determination != "No Risk":
                    self.trigger_alert(user_uuid)
                break

        # 1. Failed Logons
        if event.action == "login" and event.status == "failure":
            signal, affected_u_uuid = self.detect_failed_logins(event)
            if signal is not None:
                signal_type = "failed_login"
                if after_hours:
                    signal.base_score *= 2
                    signal_type = "after_hours"
                self.entity_store[affected_u_uuid].apply_signal(
                    signal=signal,
                    signal_type = signal_type
                )

        # 2. Non-suspicious Logon
        # 3. Check Impossible Travel
        if event.action == "login" and event.status == "success":
            for user_uuid, user_obj in self.entity_store.items():
                if user_obj.entity_type() != "User":
                    continue
                if user_obj.username != event.user:
                    continue
                self.check_benign_login_success(user_uuid)
                risk_determination = self.check_impossible_travel(user_uuid)

                if risk_determination == "No Risk":
                    break

                self.trigger_alert(
                    user_uuid,
                )
                self.logger.warning(f"Alert triggered for {user_uuid}: Impossible travel across regions in small timeframe.")

        # 4. Detect Dangerous Region Downloads
        if event.action == "download" and event.geo in self.get_dangerous_regions():
            ip_entities = {uuid: obj for uuid, obj in self.entity_store.items() if obj.entity_type() == "IP"}
            for ip_uuid, ip_obj in ip_entities.items():
                if ip_obj.ip_address != event.ip:
                    continue
                ip_risk_determination = ip_obj.apply_signal(
                    signal=KnownHighRiskIP(),
                    signal_type="ip_change"
                )

                if ip_risk_determination == "No Risk":
                    break

                self.trigger_alert(
                    ip_uuid,
                )
        return

    def decay_risks(self):
        for e_uuid, e_obj in self.entity_store.items():
            e_obj.apply_decay(self._current_time)


    def start(self):
        self.logger.info("Starting Risk Engine")
        self.logger.info(f"Dangerous Regions: {self.get_dangerous_regions()}")
        self.logger.info(f"Admins: {self.list_admins()}")
        buffer = Queue()

        first_event_time = list(self.event_store.values())[0].timestamp

        while True:
            curr_time = self.get_timestamp()
            print(self.get_timestamp_str())
            if first_event_time - timedelta(minutes=15) > curr_time:
                # "Fast-forward" to the first event timestamp zone
                self.update_time()
                continue

            self.decay_risks()
            for uuid, event in self.event_store.items():
                if curr_time - timedelta(minutes=self._mins_per_sec) < event.timestamp <= curr_time:
                    buffer.put(uuid)

            while not buffer.empty():
                uuid = buffer.get()
                self.handle_event(
                    self.event_store.get(uuid)
                )
                pass

            for user_uuid, user_obj in self.entity_store.items():
                if user_obj.entity_type() != "User":
                    continue
                print("\t", user_obj.username, "\t", user_obj.risk)

            self.update_time()
            sleep(1)





