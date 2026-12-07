from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nxconvert.gui import _default_key_path


class AppImagePackagingTest(unittest.TestCase):
    def test_find_keys_beside_appimage_launched_from_another_directory(self):
        # The unpacked executable lives inside a temporary mount (issue #2).
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            portable = root / "portable"
            portable.mkdir()
            mount = root / "appimage-mount"
            executable = mount / "Switch ROM Converter"
            keys = portable / "prod.keys"
            keys.write_text("header_key = " + "01" * 32, encoding="ascii")

            with (patch("nxconvert.gui.sys.platform", "linux"),
                  patch("nxconvert.gui.sys.executable", str(executable)),
                  patch("nxconvert.gui.Path.cwd", return_value=root),
                  patch.dict("nxconvert.gui.os.environ", {"APPIMAGE": str(portable / "converter.AppImage")})):
                self.assertEqual(_default_key_path("prod.keys"), keys)
