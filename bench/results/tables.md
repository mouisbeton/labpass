Machine: amd64 | windows/amd64 | Go 1.27.4 | 10 runs, median

### Encrypt throughput (MiB/s)

| Size | AES-256-GCM | DES-CBC + HMAC | RC4-drop3072 + HMAC | AES-256-CBC + HMAC (control) |
|---|---|---|---|---|
| 1 KiB | 440.7 | 60.9 | 77.8 | 205.9 |
| 100 KiB | 2934.9 | 76.7 | 351.3 | 527.6 |
| 1 MiB | 3477.2 | 78.5 | 371.5 | 528.5 |
| 10 MiB | 2961.9 | 76.5 | 350.5 | 493.7 |
| 50 MiB | 3367.0 | 75.1 | 379.4 | 518.7 |
| 100 MiB | 3515.0 | 80.7 | 383.0 | 534.0 |

### Storage overhead (extra bytes per stored copy)

| Size | AES-256-GCM | DES-CBC + HMAC | RC4-drop3072 + HMAC | AES-256-CBC + HMAC (control) |
|---|---|---|---|---|
| 1 KiB | 45 B (4.39%) | 77 B (7.52%) | 61 B (5.96%) | 93 B (9.08%) |
| 100 KiB | 45 B (0.04%) | 77 B (0.08%) | 61 B (0.06%) | 93 B (0.09%) |
| 1 MiB | 45 B (0.00%) | 77 B (0.01%) | 61 B (0.01%) | 93 B (0.01%) |
| 10 MiB | 270 B (0.00%) | 590 B (0.01%) | 430 B (0.00%) | 750 B (0.01%) |
| 50 MiB | 1270 B (0.00%) | 2870 B (0.01%) | 2070 B (0.00%) | 3670 B (0.01%) |
| 100 MiB | 2520 B (0.00%) | 5720 B (0.01%) | 4120 B (0.00%) | 7320 B (0.01%) |

### Key cost

| Operation | Median (ms) | Min | Max | CV |
|---|---|---|---|---|
| `derive_keys` | 47.3 | 38.2 | 51.9 | 12.1% |
| `wrap_secret` | 0.001 | 0.001 | 0.001 | 9.4% |
| `unwrap_secret` | 0.001 | 0.000 | 0.001 | 7.2% |

### Upload cost (new secret + wrap + encrypt, x3 app ciphers)

| Size | Median (ms) | Min | Max | CV |
|---|---|---|---|---|
| 1 KiB | 0.033 | 0.032 | 0.037 | 4.9% |
| 100 KiB | 1.6 | 1.4 | 1.7 | 5.2% |
| 1 MiB | 15.6 | 14.4 | 17.1 | 5.3% |
| 10 MiB | 151.1 | 143.2 | 155.9 | 2.8% |
| 50 MiB | 796.5 | 734.7 | 859.9 | 4.9% |
| 100 MiB | 1502.5 | 1438.5 | 1561.6 | 2.5% |

### HMAC-SHA256 alone (same 1 MiB chunks as the app)

| Size | Median (ms) | MiB/s | CV |
|---|---|---|---|
| 1 KiB | 0.001 | 906.9 | 4.2% |
| 100 KiB | 0.055 | 1785.5 | 3.5% |
| 1 MiB | 0.553 | 1808.7 | 2.3% |
| 10 MiB | 5.6 | 1801.6 | 2.8% |
| 50 MiB | 27.9 | 1790.4 | 4.7% |
| 100 MiB | 56.8 | 1762.1 | 3.0% |

### HMAC share of encrypt time (rest = cipher + per-item setup)

| Size | DES-CBC + HMAC: HMAC share / rest MiB/s | RC4-drop3072 + HMAC: HMAC share / rest MiB/s | AES-256-CBC + HMAC (control): HMAC share / rest MiB/s |
|---|---|---|---|
| 1 KiB | 7% / 65.3 | 9% / 85.1 | 23% / 266.4 |
| 100 KiB | 4% / 80.2 | 20% / 437.4 | 30% / 749.0 |
| 1 MiB | 4% / 82.1 | 21% / 467.5 | 29% / 746.7 |
| 10 MiB | 4% / 79.9 | 19% / 435.1 | 27% / 680.0 |
| 50 MiB | 4% / 78.4 | 21% / 481.4 | 29% / 730.2 |
| 100 MiB | 5% / 84.6 | 22% / 489.4 | 30% / 766.2 |

_HMAC and cipher medians come from separate runs, so shares are estimates. 'n/a' = HMAC median was longer than the whole encrypt median (noise)._

### Share key delivery (asymmetric, Assignment 2)

| Scheme | Key generation (ms) | Encrypt share key (ms) | Decrypt share key (ms) | Token (characters) | Public key (bytes) |
|---|---|---|---|---|---|
| RSA-2048 | 35.7 (cv 26%) | 0.027 (cv 3%) | 0.692 (cv 3%) | 379 | 294 |
| RSA-3072 | 180.2 (cv 16%) | 0.121 (cv 9%) | 2.3 (cv 6%) | 550 | 422 |
| RSA-4096 | 336.6 (cv 50%) | 0.214 (cv 7%) | 4.8 (cv 2%) | 720 | 550 |
| X25519 | 0.034 (cv 3%) | 0.071 (cv 6%) | 0.037 (cv 3%) | 144 | 32 |

_RSA key generation searches for random primes, so its time varies a lot from run to run (high CV is expected)._
