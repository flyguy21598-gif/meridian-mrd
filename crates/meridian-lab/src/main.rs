mod attack_lab;
mod mining_lab;
mod sim_suite;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "meridian-lab", about = "Meridian (MRD) Mining, Monetary, Scaling & Adversarial Laboratory")]
struct Cli {
    #[arg(long, default_value = "./experiments/data")]
    out_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run all 3 candidate PoW parameter sweeps + NIST PQ signature benchmarks.
    Mining,
    /// Run 124 deterministic monetary, difficulty, selfish-mining, scaling & partition simulations.
    Simulate,
    /// Run all 20 adversarial attack scenarios against real Meridian components.
    Attack,
    /// Run the entire laboratory suite end-to-end.
    All,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Mining => {
            let r = mining_lab::run_mining_lab(&cli.out_dir);
            println!(
                "Mining lab complete: {} PoW parameter sweeps + {} signature benchmarks written to {}",
                r.sweeps.len(),
                r.pq_benchmarks.len(),
                cli.out_dir.display()
            );
        }
        Cmd::Simulate => {
            let s = sim_suite::run_simulation_suite(&cli.out_dir);
            println!(
                "Simulation suite complete: {} deterministic configurations written to {}",
                s.total_configurations,
                cli.out_dir.display()
            );
        }
        Cmd::Attack => {
            let a = attack_lab::run_attack_lab(&cli.out_dir).await;
            println!(
                "Attack lab complete: {} adversarial scenarios executed and written to {}",
                a.total_attacks_executed,
                cli.out_dir.display()
            );
        }
        Cmd::All => {
            let r = mining_lab::run_mining_lab(&cli.out_dir);
            println!(
                "[1/3] Mining lab complete: {} sweeps, {} PQ benchmarks",
                r.sweeps.len(),
                r.pq_benchmarks.len()
            );
            let s = sim_suite::run_simulation_suite(&cli.out_dir);
            println!(
                "[2/3] Simulation suite complete: {} configurations",
                s.total_configurations
            );
            let a = attack_lab::run_attack_lab(&cli.out_dir).await;
            println!(
                "[3/3] Attack lab complete: {} scenarios executed",
                a.total_attacks_executed
            );
            println!(
                "TOTAL experimental configurations executed: {} (Mining sweeps: {}, Simulations: {}, Attack scenarios: {})",
                r.sweeps.len() + s.total_configurations + a.total_attacks_executed,
                r.sweeps.len(),
                s.total_configurations,
                a.total_attacks_executed
            );
        }
    }
}
