//! Mesure l'analyse de fichiers avec un vrai jeu de règles, telle que Nguba la
//! fait, et cherche les fausses alertes de la lecture par morceaux.
//! cargo run --release -p nguba-engine --example gros_fichiers -- <rules-bundle.json> <seuil en Mo> <fichiers ou dossiers...>
use nguba_engine::{bundle, Engine, ScanEvent};
use std::time::Instant;
fn main() {
    let mut a = std::env::args().skip(1);
    let rules = a.next().expect("règles");
    let mo: u64 = a.next().and_then(|m| m.parse().ok()).expect("seuil en Mo");
    let sig = std::fs::read_to_string(format!("{rules}.sig")).unwrap();
    let mut e = Engine::from_bundle(&bundle::verify(&std::fs::read(rules).unwrap(), &sig).unwrap(), None).unwrap();
    e.set_max_file_size(mo << 20);
    let (mut files, mut bytes, start) = (0, 0, Instant::now());
    for root in a {
        for f in walkdir::WalkDir::new(root).into_iter().flatten().filter(|f| f.metadata().is_ok_and(|m| m.is_file() && e.is_big(m.len()))) {
            let t = Instant::now();
            match e.scan_file(f.path()) {
                ScanEvent::Scanned(r) => {
                    (files, bytes) = (files + 1, bytes + r.size);
                    if r.is_infected() || r.size >= 100 << 20 {
                        println!("{} : {} Mo, {:?}, {:.2?}, {:?}", f.path().display(), r.size >> 20, r.coverage, t.elapsed(), r.detections.iter().map(|d| &d.rule).collect::<Vec<_>>());
                    }
                }
                x => println!("{x:?}"),
            }
        }
    }
    println!("{files} fichiers, {} Mo, {:.1?}", bytes >> 20, start.elapsed());
}
