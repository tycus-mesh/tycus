# Simulator and measurements

A separate cargo workspace, so that `mesh-core`'s `modelled` feature never reaches a production build. It runs the production `mesh-core`, `link-sched` and `mesh-link` code over a modelled LoRa channel and IP pipes, carrying real MLS ciphertext. It checks itself against real daemons in the equivalence tests.

- **Reports:**
  - `cargo run --manifest-path sim/Cargo.toml -p bench --release -- mesh` writes the baseline `results/mesh.{csv,md}`;
  - `-- all` writes `results/report.md`.
- **Baseline policy:** a change that moves a number archives the old pair in `results/historical/`, and FINDINGS.md explains every moved cell.
- **Crates:**
  - `mesh` (the world and topologies), `bench` (reports and scenario tests), `equivalence` (simulator against real daemons);
  - the MLS backends, and an `rns` model checked by `tools/rns-check`.
- **Full test run:** `scripts/test-all.sh` (quick, integration, simulator, equivalence).

Back to [ARCHITECTURE.md](../ARCHITECTURE.md).
