use std::path::PathBuf;

use anyhow::Result;
use bench::{measure, mesh_report, reticulum, scenarios};
use clap::{Parser, Subcommand};
use mlsrs_be::MlsRs;
use openmls_be::OpenMls;

#[derive(Parser)]
#[command(about = "MLS over constrained links: scenarios and measurements")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run scenarios S1–S6 on both backends and print the results.
    Scenarios,
    /// Run the size matrix and LoRa model, write CSVs and report.md.
    Measure {
        #[arg(long, default_value = "results")]
        out: PathBuf,
        /// Seeded trials per lossy LoRa configuration.
        #[arg(long, default_value_t = 50)]
        trials: usize,
    },
    /// Replacement-network simulator (N1–N6): writes mesh.md and mesh.csv.
    Mesh {
        #[arg(long, default_value = "results")]
        out: PathBuf,
    },
    /// Scenarios + measurements in one report.
    All {
        #[arg(long, default_value = "results")]
        out: PathBuf,
        #[arg(long, default_value_t = 50)]
        trials: usize,
    },
}

fn run_scenarios() -> Result<String> {
    let mut s = String::new();
    for r in scenarios::run_all::<OpenMls>()? {
        s.push_str(&r.render());
        s.push('\n');
    }
    for r in scenarios::run_all::<MlsRs>()? {
        s.push_str(&r.render());
        s.push('\n');
    }
    Ok(s)
}

fn run_measure(out: &PathBuf, trials: usize, scenario_text: &str) -> Result<()> {
    std::fs::create_dir_all(out)?;
    let mut sizes = Vec::new();
    measure::measure_backend::<OpenMls>(&mut sizes)?;
    measure::measure_backend::<MlsRs>(&mut sizes)?;
    let samples = out.join("samples");
    std::fs::create_dir_all(&samples)?;
    let mut exported = 0;
    for r in measure::deployable(&sizes, "openmls") {
        std::fs::write(
            samples.join(format!("{}_n{}.bin", r.item, r.group_size)),
            &r.payload,
        )?;
        exported += 1;
    }
    let lora_rows = measure::lora_matrix(&sizes, trials)?;
    std::fs::write(out.join("sizes.csv"), measure::sizes_csv(&sizes))?;
    std::fs::write(out.join("lora.csv"), measure::lora_csv(&lora_rows))?;
    let observed = out.join("rns_check");
    let compared = if observed.join("observed.csv").exists() {
        let rows = reticulum::compare(&observed.join("samples"), &observed.join("observed.csv"))?;
        let bad = rows.iter().filter(|r| !r.exact()).count();
        println!(
            "Reticulum model vs real RNS: {}/{} rows exact",
            rows.len() - bad,
            rows.len()
        );
        Some(rows)
    } else {
        println!(
            "no {}/observed.csv; Reticulum model not cross-checked",
            observed.display()
        );
        None
    };
    let rns_section = reticulum::report(&sizes, compared.as_deref())?;
    let report = measure::report_md(
        &sizes,
        &lora_rows,
        &rns_section,
        scenario_text,
        &["openmls", "mls-rs"],
    );
    std::fs::write(out.join("report.md"), &report)?;
    println!(
        "wrote {} size rows, {} LoRa rows, {exported} samples to {}",
        sizes.len(),
        lora_rows.len(),
        out.display()
    );
    Ok(())
}

fn run_mesh(out: &PathBuf) -> Result<()> {
    std::fs::create_dir_all(out)?;
    let (md, csv) = mesh_report::report()?;
    std::fs::write(out.join("mesh.md"), &md)?;
    std::fs::write(out.join("mesh.csv"), &csv)?;
    println!(
        "wrote {} mesh rows to {}",
        csv.lines().count() - 1,
        out.display()
    );
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Scenarios => print!("{}", run_scenarios()?),
        Cmd::Measure { out, trials } => {
            run_measure(&out, trials, "_Run `all` to include scenarios._\n")?
        }
        Cmd::Mesh { out } => run_mesh(&out)?,
        Cmd::All { out, trials } => {
            let s = run_scenarios()?;
            print!("{s}");
            run_measure(&out, trials, &s)?;
        }
    }
    Ok(())
}
