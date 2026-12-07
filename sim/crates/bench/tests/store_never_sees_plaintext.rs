//! Every scenario embeds `SENTINEL` in every plaintext. After running them all
//! against file-backed stores, no store file may contain it.

use bench::scenarios::*;
use bench_core::MlsBackend;
use store::Store;

fn run_all_file_backed<B: MlsBackend>(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    let mut next = |tag: &str| {
        let p = dir.join(format!("{}-{tag}-{}.db", B::NAME, paths.len()));
        paths.push(p.clone());
        Store::open(&p).unwrap()
    };
    s1_basic::<B>(next("s1")).unwrap();
    s2_offline::<B>(next("s2"), 2).unwrap();
    s3_remove::<B>(next("s3")).unwrap();
    s4_fork::<B>(next("s4")).unwrap();
    s5_sequencer_partition::<B>(next("s5a")).unwrap();
    s5_sequencer_race::<B>(next("s5b")).unwrap();
    s6_constrained::<B>(next("s6a"), next("s6b"), lora::EU868_SF7, 0.1).unwrap();
    paths
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn store_files_contain_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let mut paths = run_all_file_backed::<openmls_be::OpenMls>(dir.path());
    paths.extend(run_all_file_backed::<mlsrs_be::MlsRs>(dir.path()));
    assert_eq!(paths.len(), 16);
    for p in &paths {
        let bytes = std::fs::read(p).unwrap();
        assert!(bytes.len() > 4096, "{} looks empty", p.display());
        assert!(
            !contains(&bytes, SENTINEL.as_bytes()),
            "plaintext found in {}",
            p.display()
        );
    }
    // Sanity check that the search would catch it.
    let canary = dir.path().join("canary.db");
    let s = Store::open(&canary).unwrap();
    s.put_key_package("x", SENTINEL.as_bytes()).unwrap();
    drop(s);
    assert!(contains(
        &std::fs::read(&canary).unwrap(),
        SENTINEL.as_bytes()
    ));
}
