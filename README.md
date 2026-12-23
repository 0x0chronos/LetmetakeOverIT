# LetmetakeOverIT

Scanner de alta precisão para detecção de **Subdomain Takeover** em programas autorizados de Bug Bounty e auditorias de higiene DNS — **criada por Chronos**.

Desenvolvido em **Rust** (`tokio` + `hickory-resolver` + `reqwest`), combinando:
- **97+ fingerprints curados** (`can-i-take-over-xyz` + `custom_fingerprints.json` + overrides e 25 regiões AWS S3 embutidos no binário).
- **Matching DNS estrito** (sufixo DNS exato e IP/CIDR via `ipnet`, evitando falsos positivos por substring).
- **CNAME Chain Takeover**: verifica cada elo intermediário da cadeia `CNAME` para `NXDOMAIN` + domínio disponível.
- **Dangling NS Takeover**: identifica provedores cloud DNS (AWS Route53, GCP DNS, Azure DNS, DigitalOcean, Vultr, Linode) e envia probe `SOA` UDP direto buscando `SERVFAIL`/`REFUSED`.
- **RDAP-first + fallback WHOIS**: checa disponibilidade de domínios expirados via `rdap.org` com cache concorrente por domínio registrável.
- **Classificação em 3 níveis de confiança**: `CONFIRMED`, `POTENTIAL`, `UNLIKELY`.

## Compilação

```bash
cd LetmetakeOverIT
cargo build --release
```

O binário será gerado em `target/release/LetmetakeOverIT` (ou `LetmetakeOverIT.exe` no Windows).

## Uso

<img width="1420" height="920" alt="image" src="https://github.com/user-attachments/assets/ac4558f5-874b-4a20-8c18-1d484bdad31a" />

```bash
# Domínio único
./target/release/LetmetakeOverIT -d sub.example.com -v

# Lista de subdomínios com saída JSONL e filtro de edge cases
./target/release/LetmetakeOverIT -l subs.txt -t 80 --exclude-unlikely --json -o takeover.jsonl

# Via stdin com checagem extra de Cloud CIDR e SRV
cat subs.txt | ./target/release/LetmetakeOverIT -l - --check-a-cidr --check-srv -q
```

### Flags principais
- `-d, --domain <DOMINIO>`: testa um único domínio.
- `-l, --list <ARQUIVO>`: arquivo de subdomínios (ou `-` para `stdin`).
- `-o, --output <ARQUIVO>`: salva achados em arquivo.
- `--json`: exporta em formato JSONL.
- `-t, --threads <N>`: concorrência (padrão `50`).
- `--timeout <SEG>`: timeout de DNS/HTTP/RDAP (padrão `8`).
- `-eu, --exclude-unlikely`: ignora achados `UNLIKELY` / edge cases.
- `--check-ns`: probe SOA para Dangling NS (padrão `true`).
- `--check-cname-chain`: checa elos intermediários de CNAME (padrão `true`).
- `--check-a-cidr`: verifica IPs em CIDRs de nuvem sem resposta HTTP.
- `--check-srv`: verifica alvos `SRV` órfãos.
- `--update-fingerprints`: baixa versão atualizada do `fingerprints.json`.
