from logging import Logger, getLogger, Handler, FileHandler, StreamHandler, Formatter, LogRecord
from json import dumps
from typing import Tuple


class JSONFormatter(Formatter):
    def format(self, record: LogRecord) -> str:
        log_record = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "module": record.module,
            "function": record.funcName,
            "message": record.getMessage(),
        }
        return dumps(log_record)

def return_stream_handler() -> StreamHandler:
    handler = StreamHandler()
    handler.setFormatter(
        Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
    )
    return handler


def return_file_handler(log_filename: str) -> FileHandler:
    handler = FileHandler(log_filename)
    handler.setFormatter(JSONFormatter())
    return handler


def configure_logging(log_filename: str = "bdengine.log") -> Logger:
    logger = getLogger("BDengine")
    if logger.hasHandlers():
        logger.handlers.clear()
    logger.addHandler(return_stream_handler())
    logger.addHandler(return_file_handler(log_filename))
    logger.log(level=0, msg="Logging configured, logger initialized.")
    return logger
