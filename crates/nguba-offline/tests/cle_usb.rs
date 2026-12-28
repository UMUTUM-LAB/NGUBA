//! Essai sur un vrai disque Windows, que `format_disk` efface entièrement.
//! Lancé par la CI sur un disque virtuel, dont elle donne le numéro et la taille.
#![cfg(windows)]

use nguba_offline::key;

fn number(name: &str) -> u64 {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} absent")).parse().unwrap()
}

#[test]
#[ignore = "efface le disque NGUBA_DISQUE_ESSAI"]
fn a_disk_becomes_a_rescue_key_then_a_normal_one() {
    let (disk, size) = (number("NGUBA_DISQUE_ESSAI") as u32, number("NGUBA_DISQUE_TAILLE"));
    let archive = std::fs::read(std::env::var("NGUBA_CLE_ARCHIVE").unwrap()).unwrap();
    let files = key::unpack(&archive).unwrap();

    let root = key::format_disk(disk, size, true).unwrap();
    key::write_files(&root, &files, |_, _| {}).unwrap();
    println!("clé prête : {}", root.display());
    for (name, bytes) in &files {
        assert_eq!(&std::fs::read(root.join(name)).unwrap(), bytes);
    }

    let root = key::format_disk(disk, size, false).unwrap();
    assert!(!root.join("EFI").exists());
}
