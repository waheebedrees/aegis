from typing import Any, Optional
import logging

from typing import Optional


class CustomFormatter(logging.Formatter):
    grey = '\x1b[38;21m'
    blue = '\x1b[38;5;39m'
    yellow = '\x1b[38;5;226m'
    red = '\x1b[38;5;196m'
    bold_red = '\x1b[31;1m'
    reset = '\x1b[0m'
    INFO = '\033[38;5;46m'

    def __init__(self, fmt):
        super().__init__()
        self.fmt = fmt
        self.FORMATS = {
            logging.DEBUG: self.INFO + self.fmt + self.reset,
            logging.INFO: self.blue + self.fmt + self.reset,
            logging.WARNING: self.yellow + self.fmt + self.reset,
            logging.ERROR: self.bold_red + self.fmt + self.reset,
            logging.CRITICAL: self.bold_red + self.fmt + self.reset
        }

  
class ConsoleHandler(logging.StreamHandler):
    def __init__(self, level=logging.INFO):
        super().__init__()
        self.setLevel(level)
        self.setFormatter(CustomFormatter(
            '%(asctime)s - %(levelname)s - %(message)s'))


class CustomFileHandler(logging.FileHandler):
    def __init__(self):
        super().__init__("new_zero.log", encoding="UTF-8")
        self.setLevel(logging.INFO)
        self.setFormatter(logging.Formatter(
            "%(message)s",
        ))


class Logger(logging.Logger):
    def __init__(self, name: str):
        super().__init__(name, level=logging.INFO)
        self.propagate = False
        self.addHandler(ConsoleHandler())
        self.addHandler(CustomFileHandler())


_logger: Optional[Logger] = None


def get_logger(name: str) -> Logger:
    global _logger
    if _logger is None:
        _logger = Logger(name)
    return _logger
