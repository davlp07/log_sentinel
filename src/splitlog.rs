use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};

use crate::analyzer::log_analysis;

pub struct LogReport {
    pub ip_counts: HashMap<String, u32>,
    pub suspicious_paths: HashMap<String, String>,
    pub sql_injection_attempts: HashMap<String, String>,
    pub status_401_count: u32,
    pub status_403_count: u32,
    pub status_404_count: u32,
    pub status_500_count: u32,
    pub total_lines: u64,
}

impl LogReport {
    pub fn new() -> Self {
        Self {
            ip_counts: HashMap::new(),
            suspicious_paths: HashMap::new(),
            sql_injection_attempts: HashMap::new(),
            status_401_count: 0,
            status_403_count: 0,
            status_404_count: 0,
            status_500_count: 0,
            total_lines: 0,
        }
    }
}

pub fn split_log(file: File) -> LogReport {
    let reader = BufReader::new(file);

    let mut report = LogReport::new();

    for line in reader.lines() {
        match line {
            Ok(log_line) => {
                report.total_lines += 1;
                log_analysis(&log_line, &mut report)
            }
            Err(e) => eprintln!("Error reading line: {}", e),
        }
    }

    report
}
