from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

import zstandard

from nxconvert.converter import ConversionOptions, Converter
from nxconvert.errors import ConversionCancelled, NxConvertError
from nxconvert.formats import parse_pfs0
from nxconvert.gui_workflow import Job, RunOptions, resolve_jobs
from nxconvert.keys import KeyStore
from nxconvert.ncz_dnsz import NCZ_PREFIX_SIZE, NCZ_SECTION, expand_dnsz


class OutputTest(unittest.TestCase):
    def test_planning_checks_compressed_names_and_keeps_firmware(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            game = Job(root / "game.nsp", "game", root)
            card = Job(root / "game.xci", "game", root)
            firmware = Job(root / "firmware", "firmware", root / "firmware.decrypted")
            normal = RunOptions(root / "prod.keys", None)
            compressed = RunOptions(root / "prod.keys", None, compressed=True)
            self.assertEqual([job.output.suffix for job in resolve_jobs([game, card], normal)], [".dnsp", ".dxci"])
            jobs = resolve_jobs([game, firmware], compressed)
            self.assertEqual(jobs[0].output, root / "game.nx")
            self.assertEqual(jobs[1].output, firmware.output)
            with self.assertRaisesRegex(NxConvertError, "same output"):
                resolve_jobs([Job(root / "game.dnsp", "game", root), Job(root / "game.dxci", "game", root)], compressed)
            with self.assertRaisesRegex(NxConvertError, "same output"):
                resolve_jobs([Job(root / "game.dnsp", "game", root), Job(root / "GAME.dxci", "game", root)], compressed)

    def test_cancel_during_disk_sync_preserves_existing_output(self):
        cancel = Event()
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "game.nsp"
            source.write_bytes(struct.pack("<4sIII", b"PFS0", 0, 0, 0))
            output = source.with_suffix(".dnsp")
            output.write_bytes(b"existing output")
            converter = Converter(KeyStore(), cancel=cancel, options=ConversionOptions(overwrite=True))

            with patch("nxconvert.converter.flush_mapped_file", side_effect=lambda _: cancel.set()):
                with self.assertRaises(ConversionCancelled):
                    converter.convert(source, root)

            self.assertEqual(output.read_bytes(), b"existing output")
            self.assertEqual(set(root.iterdir()), {source, output})

    def test_expand_dnsz_preserves_payload_and_rebuilds_entry_offsets(self):
        prefix = bytes(NCZ_PREFIX_SIZE)
        expanded = b"data" * 8192
        ncz = prefix + b"NCZSECTN" + struct.pack("<Q", 1) + NCZ_SECTION.pack(
            NCZ_PREFIX_SIZE, len(expanded), 1, 0, bytes(16), bytes(16)
        ) + zstandard.ZstdCompressor().compress(expanded)
        metadata = b"metadata"
        strings = b"a.ncz\0b.cnmt.nca\0"
        table = struct.pack("<QQIIQQII", 0, len(ncz), 0, 0, len(ncz), len(metadata), 6, 0)
        data = struct.pack("<4sIII", b"PFS0", 2, len(strings), 0) + table + strings + ncz + metadata
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "game.dnsz"
            output = source.with_suffix(".dnsp")
            source.write_bytes(data)
            expand_dnsz(source, output, Event())
            package = output.read_bytes()
            entries = parse_pfs0(package).entries
            self.assertEqual([entry.name for entry in entries], ["a.nca", "b.cnmt.nca"])
            self.assertEqual(package[entries[0].absolute_offset:entries[1].absolute_offset], prefix + expanded)
            self.assertEqual(package[entries[1].absolute_offset:], metadata)
            cancel = Event()
            cancel.set()
            with self.assertRaises(ConversionCancelled):
                expand_dnsz(source, output.with_stem("cancelled"), cancel)


if __name__ == "__main__":
    unittest.main()
