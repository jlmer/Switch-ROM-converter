use nxformat_packer::native::synthetic::{dnsp, dxci, title_entries, TitleSpec};
use std::fs;
use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let output = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("fixture output directory"),
    );
    fs::create_dir_all(&output)?;
    const APP: u64 = 0x0100_0000_0001_0000;
    let mut title = TitleSpec::application(APP, 0, 1);
    title.program.as_mut().unwrap().romfs_bytes = 128 * 1024;
    let entries = title_entries(&title);
    fs::write(output.join("Synthetic Game.nsp"), dnsp(&entries))?;
    let mut card = dxci(&[("secure", entries)]);
    card[0x100..0x104].copy_from_slice(b"HEAD");
    fs::write(output.join("Synthetic Card.xci"), card)?;
    let update = TitleSpec::patch(APP, 3, 5);
    fs::write(
        output.join("Synthetic Update.dnsp"),
        dnsp(&title_entries(&update)),
    )?;
    let dlc = TitleSpec::add_on(APP, APP + 0x1001, 0, 7);
    fs::write(
        output.join("Synthetic DLC.dnsp"),
        dnsp(&title_entries(&dlc)),
    )?;
    const OTHER_APP: u64 = 0x0100_0000_0002_0000;
    for (name, title) in [
        (
            "Synthetic Other Game.nsp",
            TitleSpec::application(OTHER_APP, 0, 9),
        ),
        (
            "Synthetic Other Update.nsp",
            TitleSpec::patch(OTHER_APP, 2, 12),
        ),
        (
            "Synthetic Orphan Update.nsp",
            TitleSpec::patch(0x0100_0000_0003_0000, 6, 16),
        ),
    ] {
        fs::write(output.join(name), dnsp(&title_entries(&title)))?;
    }
    Ok(())
}
