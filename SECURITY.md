# Security Policy — SOVECA (OCVCE)

## Reporting a Vulnerability (EU CRA Art. 13/14 & RFC 9116)

Please report suspected security vulnerabilities in **SOVECA** responsibly and confidentially before public disclosure so we can investigate, prepare a remediation, and coordinate advisories in accordance with **Regulation (EU) 2024/2847 (Cyber Resilience Act)**.

- **Primary Security Contact:** [preier@ppc.at](mailto:preier@ppc.at)
- **Phone (Authorities / Urgent Incidents):** `+43 664 8585826`
- **Manufacturer:** Wolfgang Preier, Sportplatzgasse 3, 7441 Pilgersdorf, Austria
- **Website / Well-Known Security Policy:** [https://www.ppc.at/.well-known/security.txt](https://www.ppc.at/.well-known/security.txt)
- **Preferred Languages:** English (`en`), German (`de`)

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`main`) | Security fixes & active development toward `1.0.0` |

## Cryptographic Guarantees of SOVECA Itself

- SOVECA forbids `unsafe` Rust code at the Cargo workspace level (`unsafe_code = "forbid"`).
- Attestation verification validates both cryptographic DSSE signatures and mandatory `in-toto` v1 subject SHA-256 / SHA-512 digests against physical artifacts.
