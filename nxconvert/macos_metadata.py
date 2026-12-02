"""Helpers for filtering Finder metadata from converted Nintendo packages."""


def is_macos_metadata_name(name: str) -> bool:
    """Identify Finder/AppleDouble metadata by filename or archive path."""
    parts = name.replace("\\", "/").casefold().split("/")
    return any(
        part == ".ds_store" or part.startswith("._") or part == "__macosx"
        for part in parts
    )
