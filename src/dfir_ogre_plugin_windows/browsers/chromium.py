"""Identify Chromium products from collected Windows profile paths."""

from pathlib import PureWindowsPath


def chromium_browser(path: PureWindowsPath, default: str = "chromium") -> str:
    parts = [part.casefold() for part in path.parts]
    for vendor, product in zip(parts, parts[1:]):
        if vendor == "google" and product.startswith("chrome"):
            return "chrome"
        if vendor == "microsoft" and product == "edge":
            return "edge"
    return default
