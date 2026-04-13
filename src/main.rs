use std::env::args;
use std::error::Error;
use std::fs::File;

use log_sentinel::splitlog;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = args().collect();
    if args.len() < 2 {
        eprintln!("NEED LOG FILE. Usage: {} <log_file>", args[0]);
        std::process::exit(1);
    }

    let log_file_arg: &str = &args[1];

    let log_file = File::open(log_file_arg)?;

    let log_entries = splitlog::split_log(log_file);

    
    // PRINT THE REPORT

    println!("{} lines processed.", log_entries.total_lines);

    println!("-------- Brute-Force Attacks --------");
    let mut brute_force_found = false;

    for (ip, count) in &log_entries.ip_counts {
        if *count >= 5 {
            println!("Attacker IP: {} -> {} attempts", ip, count);
            brute_force_found = true;
        }
    }
    if !brute_force_found {
        println!("✅ㅤNo brute-force attacks detected.");
    }

    println!("-------- Suspicious Activity --------");
    for (ip, path) in &log_entries.suspicious_paths {
        println!("Attacker IP: {} -> Path: {}", ip, path);
    }
    if log_entries.suspicious_paths.is_empty() {
        println!("✅ㅤNo suspicious paths detected.");
    }

    println!("-------- SQL Injection --------");
    for (ip, payload) in &log_entries.sql_injection_attempts {
        println!("Attacker IP: {} -> Payload: {}", ip, payload);
    }
    if log_entries.sql_injection_attempts.is_empty() {
        println!("✅ㅤNo SQL injection attempts detected.");
    }

    println!("-------- Status Summary --------");
    println!("🚫ㅤ{} requests returned 401.", log_entries.status_401_count);
    println!("⛔ㅤ{} requests returned 403.", log_entries.status_403_count);
    println!("❓ㅤ{} requests returned 404.", log_entries.status_404_count);
    println!("⚠️ㅤ{} requests returned 500.", log_entries.status_500_count);

    Ok(())
}
