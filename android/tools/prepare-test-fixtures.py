"""Encrypt the headers of generated NXFormat test packages with a synthetic key."""
from pathlib import Path
import sys
from zipfile import ZipFile

from nxconvert.converter import Converter
from nxconvert.keys import KeyStore
from nxconvert.formats import parse_pfs0
from nxconvert.smoke import _encrypt_container_headers

fixtures = Path(sys.argv[1])
output = Path(sys.argv[2])
output.mkdir(parents=True, exist_ok=True)
key = bytes(range(32))
(output / "prod.keys").write_text(f"header_key = {key.hex()}\n", encoding="ascii")
(output / "title.keys").write_text(f"{'02' * 16} = {'03' * 16}\n", encoding="ascii")
converter = Converter(KeyStore())
for filename, name, collect in (
    ("Synthetic Game.nsp", "synthetic.nsp", converter._collect_nsp),
    ("Synthetic Card.xci", "synthetic.xci", converter._collect_xci),
    ("Synthetic Update.dnsp", "update.nsp", converter._collect_nsp),
    ("Synthetic DLC.dnsp", "dlc.nsp", converter._collect_nsp),
    ("Synthetic Other Game.nsp", "second-game.nsp", converter._collect_nsp),
    ("Synthetic Other Update.nsp", "unrelated-update.nsp", converter._collect_nsp),
):
    source = (fixtures / filename).read_bytes()
    _, ncas = collect(source)
    offsets = (nca.offset for nca in ncas)
    _encrypt_container_headers(bytearray(source), offsets, output / name, key)

package = (output / "synthetic.nsp").read_bytes()
entry = parse_pfs0(package).entries[0]
firmware = package[entry.absolute_offset:entry.absolute_offset + entry.size]
(output / "firmware.nca").write_bytes(firmware)
with ZipFile(output / "firmware.zip", "w") as archive:
    archive.writestr("nested/firmware.nca", firmware)

(output / "base.dnsp").write_bytes((fixtures / "Synthetic Game.nsp").read_bytes())
card = bytearray((fixtures / "Synthetic Card.xci").read_bytes())
card[0x100:0x104] = b"DXCI"
(output / "card.dxci").write_bytes(card)
(output / "update.dnsp").write_bytes((fixtures / "Synthetic Update.dnsp").read_bytes())
(output / "dlc.dnsp").write_bytes((fixtures / "Synthetic DLC.dnsp").read_bytes())
