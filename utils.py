"""
CryptoRadar - أدوات مشتركة
نظام logging موحّد يُستخدم بكل وحدات المشروع
"""

import logging
import sys
import os


def get_logger(module_name: str) -> logging.Logger:
    logger = logging.getLogger(module_name)

    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    os.makedirs("logs", exist_ok=True)

    formatter = logging.Formatter(
        "%(asctime)s | %(name)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)

    file_handler = logging.FileHandler("logs/cryptoradar.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger


class CryptoRadarError(Exception):
    pass


class ParsingError(CryptoRadarError):
    pass


class AttackError(CryptoRadarError):
    pass


class MigrationCheckError(CryptoRadarError):
    pass
