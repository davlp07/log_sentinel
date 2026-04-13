use super::LogReport;

const SQLI_SIGNATURES: &[&str] = &[
    // 1. Bypasses Clássicos de Autenticação
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "admin' --",
    "' OR 1=1 --",
    // 2. Injeção Baseada em União (Roubo de Dados)
    "UNION SELECT",
    "UNION ALL SELECT",
    // 3. Blind SQL Injection (Ataques Baseados em Tempo)
    "WAITFOR DELAY",
    "SLEEP(",
    "pg_sleep(",
    // 4. Comentários Maliciosos e Testes de Erro
    "--;",
    "/*",
    "@@version",
];

const SUSPICIOUS_PATHS: &[&str] = &[
    // 1. Path Traversal Direto (Tentativa de escapar da pasta pública)
    "../",
    "..\\",      // Versão Windows
    "%2e%2e%2f", // "../" com URL Encoding (Tentativa de burlar filtros simples)
    // 2. Arquivos Críticos de Sistema (Linux/Unix)
    "/etc/passwd",  // Lista de usuários do sistema
    "/etc/shadow",  // Hashes de senhas (crítico se acessar)
    "/.ssh/id_rsa", // Chaves privadas (acesso total ao servidor)
    "/var/log/",    // O atacante tentando ler os próprios logs para ver se foi detectado
    // 3. Arquivos Críticos de Sistema (Windows)
    "boot.ini",
    "win.ini",
    // 4. Vazamento de Configurações Web (Scanning)
    ".env",          // Arquivo de variáveis de ambiente (contém senhas de banco)
    "wp-config.php", // Configuração do WordPress
];


pub fn log_analysis(log_line: &str, report: &mut LogReport) {
    let mut parts = log_line.split_whitespace();
    let ip = parts.next().unwrap_or("UNKNOWN_IP");

    // 1 - Brute-force IP address
    if ip != "-" && ip != "UNKNOWN_IP" {
        let count = report.ip_counts.entry(ip.to_string()).or_insert(0);
        *count += 1;
    }

    // 2 - Path Analysis
    let mut parts_aspas = log_line.split('"');

    if let Some(requisition) = parts_aspas.nth(1) {
        // 2.1 - SQL Injection
        if SQLI_SIGNATURES.iter().any(|&sig| requisition.contains(sig)) {
            report
                .sql_injection_attempts
                .insert(ip.to_string(), requisition.to_string());
        }

        // 2.2 - Suspicious Paths
        if SUSPICIOUS_PATHS
            .iter()
            .any(|&path| requisition.contains(path))
        {
            report
                .suspicious_paths
                .insert(ip.to_string(), requisition.to_string());
        }
    }

    // 3 - Status Summary
        if let Some(status_code) = parts_aspas.next() && let Some(status) = status_code.split_whitespace().next() {
            match status {
                "401" => report.status_401_count += 1,
                "403" => report.status_403_count += 1,
                "404" => report.status_404_count += 1,
                "500" => report.status_500_count += 1,
                _ => (),
            }
        }
}

