# 🛡️ LogSentinel-RS

> Um analisador forense de logs web de alta performance e baixo consumo de memória, escrito inteiramente em Rust.

## 🎯 Sobre o Projeto

O **LogSentinel-RS** nasceu da necessidade de processar gigabytes de logs de servidores web (como Apache e Nginx) em busca de ameaças cibernéticas, sem comprometer a memória RAM do sistema. 

Ao invés de carregar o arquivo inteiro na memória, a ferramenta utiliza um modelo de **Processamento em Fluxo (Streaming)**, fatiando e analisando dados linha a linha com alocação zero (Zero-Allocation Parsing) sempre que possível.

## ⚡ Funcionalidades (MVP)

A ferramenta atualmente detecta três categorias principais de ataque através de análise de assinaturas e comportamento:

1. **🔒 Ataques de Força Bruta (Brute Force):** Monitora IPs que excedem limites anormais de requisições falhas ou acessos sequenciais rápidos.
2. **📂 Path Traversal (LFI):** Detecta tentativas de escape de diretório web (ex: `../../`) e buscas por arquivos sensíveis do sistema operacional (ex: `/etc/passwd`).
3. **💉 SQL Injection (SQLi):** Identifica bypasses clássicos de autenticação e tentativas de injeção baseadas em união e tempo (ex: `' OR '1'='1`, `UNION SELECT`).

## 🛠️ Decisões Arquiteturais e Técnicas

Como o foco do projeto é **Segurança e Performance**, as seguintes abordagens foram implementadas em Rust:

* **Memory Safety & Streaming:** Uso de `BufReader` para ler arquivos massivos linha a linha, prevenindo ataques de negação de serviço (DoS) ou estouro de memória (Out-Of-Memory) na própria ferramenta de análise.
* **Zero-Allocation Parsing:** Uso extensivo de iteradores preguiçosos (`split_whitespace` e `split`) para fatiar strings sem alocar novos `Vec<String>` no Heap, economizando ciclos de CPU.
* **Error Handling Robusto:** Abandono do uso de `.unwrap()` e `.expect()`. Todo o I/O de arquivos e parsing é protegido pelo sistema de tipos `Result` e `Option` do Rust, garantindo que logs corrompidos não causem `panic!` na aplicação.
* **Sanitização de Dados:** Tratamento de *Dirty Data* (como IPs mascarados por `-`) na entrada do pipeline.

## 🚀 Como Executar

Certifique-se de ter o [Rust e o Cargo instalados](https://www.rust-lang.org/tools/install) em sua máquina.

1. Clone o repositório:
   ```bash
   git clone [https://github.com/SEU_USUARIO/log_sentinel.git](https://github.com/davilp07/log_sentinel.git)
   cd log_sentinel