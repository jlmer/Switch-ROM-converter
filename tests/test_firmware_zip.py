from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from nxconvert.errors import NxConvertError
from nxconvert.firmware import FirmwareConverter
from nxconvert.gui_workflow import zip_ncas


class FirmwareZipTest(unittest.TestCase):
    def make_archive(self, names):
        buffer = BytesIO()
        with ZipFile(buffer, "w") as archive:
            for name in names:
                archive.writestr(name, b"synthetic data")
        return ZipFile(buffer)

    def test_nested_entries_are_collected_and_unrelated_files_are_ignored(self):
        with self.make_archive(["firmware/Z.nca", "info.txt", "nested/A.dnca"]) as archive:
            self.assertEqual([member.filename for member in zip_ncas(archive)], ["firmware/Z.nca", "nested/A.dnca"])

    def test_rejects_nonportable_paths(self):
        for name in ("../escape.nca", "nested\\..\\escape.nca", "/absolute.nca", "C:\\absolute.nca"):
            with self.subTest(name=name), self.make_archive([name]) as archive:
                with self.assertRaisesRegex(NxConvertError, "invalid NCA path"):
                    zip_ncas(archive)

    def test_rejects_duplicate_output_names_even_in_different_subfolders(self):
        for names in (["nested/game.nca", "GAME.dnca"], ["nested/café.nca", "cafe\u0301.dnca"]):
            with self.subTest(names=names), self.make_archive(names) as archive:
                with self.assertRaisesRegex(NxConvertError, "same output"):
                    zip_ncas(archive)

    def test_firmware_folder_rejects_normalized_filename_collision(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "café.nca").touch()
            (folder / "cafe\u0301.dnca").touch()
            with self.assertRaisesRegex(NxConvertError, "same output"):
                FirmwareConverter._source_files(folder)
