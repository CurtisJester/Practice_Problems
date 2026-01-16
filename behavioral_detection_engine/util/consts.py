import pathlib

# 24 Hour Time
WORK_BEGIN_HOUR = 8
WORK_END_HOUR   = 17

HOME_DIR = pathlib.Path.home()
PROJECT_HOME = HOME_DIR / "PycharmProjects" / "Scratch" / "behavioral_detection_engine"
EVENTS_LOG_DIR = PROJECT_HOME / "log"
BED_LOGGING_PATH = PROJECT_HOME / "logging"