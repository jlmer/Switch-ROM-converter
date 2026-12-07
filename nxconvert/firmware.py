from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import tempfile
import unicodedata
from threading import Event
from typing import Callable, Optional
import uuid

from .converter import CHUNK_SIZE, ConversionOptions, Converter
from .errors import ConversionCancelled, ConversionError, FormatError
from .keys import KeyStore
from .macos_metadata import is_macos_metadata_name


ProgressCallback = Callable[[str], None]


@dataclass(frozen=True)
class FirmwareConversionOptions:
    """Options for converting a flat firmware NCA directory."""

    overwrite: bool = False
    chunk_size: int = CHUNK_SIZE

    def __post_init__(self) -> None:
        # Keep the same alignment and minimum-size guarantees as game
        # conversion.  ConversionOptions is the single source of truth for
        # validating the chunk size used by the NCA decryptor.
        ConversionOptions(chunk_size=self.chunk_size)


class FirmwareConverter:
    """Convert the NCA files in a firmware dump to NxEmu's ``.dnca`` form.

    NxEmu's folder installer expects the firmware NCAs directly in one folder,
    with the encrypted NCA payload replaced by a DNCA payload.  The input is
    never modified; the complete output directory is assembled in a staging
    directory and committed only after every NCA has been validated.
    """

    def __init__(
        self,
        keys: KeyStore,
        *,
        progress: Optional[ProgressCallback] = None,
        cancel: Optional[Event] = None,
        options: Optional[FirmwareConversionOptions] = None,
    ) -> None:
        self.keys = keys
        self.progress = progress or (lambda _message: None)
        self.cancel = cancel or Event()
        self.options = options or FirmwareConversionOptions()
        # Reuse Converter's tested NCA implementation, including XTS, CTR,
        # CTR-EX/BKTR handling and the post-decryption filesystem checks.
        self._nca_converter = Converter(
            keys,
            progress=self.progress,
            cancel=self.cancel,
            options=ConversionOptions(chunk_size=self.options.chunk_size),
        )

    def _log(self, message: str) -> None:
        self.progress(message)

    def _check_cancelled(self) -> None:
        if self.cancel.is_set():
            raise ConversionCancelled("firmware conversion cancelled")

    @staticmethod
    def _source_files(input_dir: Path) -> list[Path]:
        if not input_dir.is_dir():
            raise ConversionError(f"firmware folder not found: {input_dir}")

        # NxEmu scans only the immediate directory for .dnca files.  Mirror
        # that contract rather than flattening nested directories ambiguously.
        sources = sorted(
            (
                path
                for path in input_dir.iterdir()
                if path.is_file()
                and not is_macos_metadata_name(path.name)
                and path.suffix.casefold() in {".nca", ".dnca"}
            ),
            key=lambda path: path.name.casefold(),
        )
        if not sources:
            raise FormatError(f"no NCA (.nca/.dnca) files found in {input_dir}")

        output_names: set[str] = set()
        for source in sources:
            output_name = unicodedata.normalize("NFC", f"{source.stem}.dnca").casefold()
            if output_name in output_names:
                raise FormatError(f"NCA names that produce the same output: {source.name}")
            output_names.add(output_name)
        return sources

    @staticmethod
    def _output_name(source: Path) -> str:
        return f"{source.stem}.dnca"

    def _decrypt_one(self, source: Path, staging_dir: Path) -> None:
        self._check_cancelled()
        output_path = staging_dir / self._output_name(source)
        fd, partial_name = tempfile.mkstemp(
            prefix=f".{output_path.name}.",
            suffix=".partial",
            dir=staging_dir,
        )
        os.close(fd)
        partial_path = Path(partial_name)
        try:
            if source.stat().st_size == 0:
                raise FormatError(f"empty NCA: {source.name}")
            self._nca_converter.convert_nca_file(source, partial_path)
            os.replace(partial_path, output_path)
        finally:
            try:
                partial_path.unlink()
            except FileNotFoundError:
                pass

    def _commit(self, staging_dir: Path, output_dir: Path) -> None:
        backup_dir: Optional[Path] = None
        if output_dir.exists():
            if not self.options.overwrite:
                raise ConversionError(
                    f"output already exists: {output_dir} (use --overwrite)"
                )
            if not output_dir.is_dir():
                raise ConversionError(f"the output exists and is not a folder: {output_dir}")
            backup_dir = output_dir.with_name(
                f".{output_dir.name}.{uuid.uuid4().hex}.backup"
            )
            os.replace(output_dir, backup_dir)

        try:
            os.replace(staging_dir, output_dir)
        except Exception:
            if backup_dir is not None and backup_dir.exists() and not output_dir.exists():
                os.replace(backup_dir, output_dir)
            raise

        if backup_dir is not None:
            try:
                shutil.rmtree(backup_dir)
            except OSError:
                # The new output is already committed. Keep the backup if a
                # platform temporarily prevents cleanup; it is recoverable.
                self._log(f"warning: previous folder retained at {backup_dir}")

    def convert(self, input_dir: Path, output_dir: Optional[Path] = None) -> Path:
        input_dir = input_dir.expanduser().resolve()
        sources = self._source_files(input_dir)

        if output_dir is None:
            output_dir = input_dir.with_name(f"{input_dir.name}.decrypted")
        output_dir = output_dir.expanduser().resolve()
        if output_dir == input_dir:
            raise ConversionError("the input and output folders must differ")

        output_dir.parent.mkdir(parents=True, exist_ok=True)
        if output_dir.exists() and not self.options.overwrite:
            raise ConversionError(
                f"output already exists: {output_dir} (use --overwrite)"
            )

        total_size = sum(path.stat().st_size for path in sources)
        self._nca_converter._total_work = total_size
        self._nca_converter._done_work = 0
        self._log(f"firmware: {len(sources)} NCA files to process")

        staging_dir: Optional[Path] = Path(
            tempfile.mkdtemp(prefix=f".{output_dir.name}.", suffix=".partial", dir=output_dir.parent)
        )
        try:
            for index, source in enumerate(sources, 1):
                self._check_cancelled()
                self._log(f"firmware: NCA {index}/{len(sources)}: {source.name}")
                self._decrypt_one(source, staging_dir)
            self._check_cancelled()
            self._commit(staging_dir, output_dir)
            staging_dir = None
            self._log(f"firmware conversion complete: {output_dir}")
            return output_dir
        except ConversionCancelled:
            self._log("firmware conversion cancelled; partial output removed")
            raise
        except Exception:
            self._log("firmware conversion failed; partial output removed")
            raise
        finally:
            if staging_dir is not None:
                shutil.rmtree(staging_dir, ignore_errors=True)
