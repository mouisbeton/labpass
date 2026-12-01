# Cipher benchmark

Measures the portal's own encryption code in Go (`internal/lac`), the same code the app runs:

- the three ciphers every file is stored with: AES-256-GCM, DES-CBC + HMAC, RC4-drop3072 + HMAC;
- AES-256-CBC + HMAC as a control (benchmark only);
- key cost, the cost of a whole upload, and HMAC alone;
- for Assignment 2: how the share key is delivered, comparing RSA-2048/3072/4096 with X25519;
- for Assignment 3: PDF signing and verifying time against PDF size, RSA-2048 vs RSA-3072.

The benchmark is `cmd/bench`, the Go port of the old Python `bench/benchmark.py`. It uses the same tests and the same CSV columns.

## How to run

Run from the repo root. The commands are the same in PowerShell and Command Prompt.

```powershell
go test ./...                     # all tests should pass first
go run ./cmd/bench -quick         # quick check: 1 KiB-1 MiB, 3 runs, about a minute -> bench\results\raw\
go run ./cmd/bench                # full run: 1 KiB-100 MiB, 10 runs, about 6 min -> bench\results\
```

For steady numbers:
- Plug the laptop in and set the Windows power mode to "Best performance".
- Close other apps and keep the terminal window visible.
- Don't use the laptop while the run is going.

**Options:**

| Option | What it does |
|---|---|
| `-quick` | Small sizes (1 KiB, 100 KiB, 1 MiB), 3 runs |
| `-runs N`, `-warmup N` | Number of timed runs (default 10, quick 3) and discarded warm-up runs (default 1) |
| `-ciphers aes-gcm,rc4` | Only these ciphers (results go to `raw\`; upload cost is skipped unless all three app ciphers are in) |
| `-skip keys,ciphers,upload,mac,asym,sign` | Leave out some parts |
| `-results <folder>` | Write somewhere other than `bench\results` |

Don't commit a full run made with `-skip`. It rewrites `tables.md` and `machine.json` with only the parts that ran.

**Output:**

| Where | What |
|---|---|
| `bench\results\` | Full runs only: `cipher_speed.csv`, `key_cost.csv`, `upload_cost.csv`, `mac_cost.csv`, `asym_cost.csv`, `machine.json`, `tables.md` (tables for the report), `cipher_speed.svg` (chart) |
| `cmd\labpass\web\asym_cost.csv` | A copy of `asym_cost.csv` from the last full run. The app embeds it, and **Analitik** shows it as "Hasil untuk laporan". Rebuild the app after a new run. |
| `bench\results\raw\` | Quick and subset runs, plus every single timed run (`<time>_real_runs.csv`). Ignored by git. |

**Live run on the Analitik page:** "Jalankan sekarang" runs the share-key part on the server: the same `internal/sharebench` code, but 3 runs per operation, taking about 10 s. Only one run can go at a time for the whole server. Use it for demos. The live numbers are noisier, so report numbers come from `go run ./cmd/bench`.

## What it measures

1. **Encrypt / decrypt speed** (MiB/s) for each cipher and file size (1 KiB to 100 MiB).
2. **Storage overhead:** the extra bytes each stored copy adds (nonces, IVs, tags, HMACs, chunk headers).
3. **Key cost:** `derive_keys` (Argon2id, once per login), `wrap_secret`, `unwrap_secret`.
4. **Upload cost:** what one upload really costs: a new secret + wrap + encrypt, for all three app ciphers.
5. **HMAC-SHA256 alone**, over the same 1 MiB chunks. This separates the cipher's cost from the MAC's cost.
6. **Share key delivery** (Assignment 2): key generation, encrypting and decrypting the 256-bit share key, token length, and public key size.
   - RSA uses OAEP-SHA256 with the share id as the label, the same steps as the app's `lac.EncryptShareKey`.
   - X25519 uses HKDF-SHA256 + AES-256-GCM, the alternative named in the A2 plan. It is benchmark only, not used by the app.
7. **PDF signing** (Assignment 3), with the app's own signing code (`lac.BuildSignedData` / `VerifySignedData`, own PKCS#1 v1.5 with `math/big`), for PDFs of 100 KiB, 1 MiB and 10 MiB:
   - sign = SHA-256 over the PDF + building the CMS signature; verify = SHA-256 + checking it;
   - SHA-256 and the CMS step are also timed alone, and the CMS size is compared with the 16 KiB hex `/Contents` placeholder;
   - the PDF's own `/ByteRange` update is not included yet (that code doesn't exist yet), so random bytes of the PDF's size stand in for it.

   Results go to `sign_cost.csv` and a table in `tables.md`. They are not in this README yet: the full run for the report comes after the PDF step lands.

**How we kept it fair:**
- Test data and key pairs are made before the timer starts.
- The cipher order changes every run.
- Every decrypt is checked against the original. Every share token must decrypt back to its key, and RSA-3072 tokens are cross-checked against the app's own functions.
- 1 warm-up run is thrown away. 10 timed runs are reported as median, min and max.
- Each timed run lasts at least 0.25 s; short operations are repeated and averaged.
- `cv_pct` in the CSVs shows how noisy each measurement was.

## Results

- **Machine:** Intel Core Ultra 7 155H (22 threads), Windows 11, Go 1.27.4.
  - `machine.json` shows the CPU as `amd64`, because the CPU name is only read on Linux.
- **Run:** 2026-12-02, 1 warm-up + 10 runs, median.
- **Noise:** 30 of 48 cipher measurements have cv ≤ 10%; the worst is 26% (RC4 encrypt at 50 MiB). Key, upload and HMAC costs are all ≤ 12%.

![Cipher throughput](results/cipher_speed.svg)

**Encrypt / decrypt speed (MiB/s, higher is faster):**

| Size | AES-256-GCM | DES-CBC + HMAC | RC4 + HMAC | AES-256-CBC + HMAC (control) |
|---|---|---|---|---|
| 1 KiB | 441 / 346 | 61 / 62 | 78 / 73 | 206 / 213 |
| 100 KiB | 2935 / 1302 | 77 / 82 | 351 / 320 | 528 / 596 |
| 1 MiB | 3477 / 1817 | 79 / 89 | 372 / 344 | 529 / 660 |
| 10 MiB | 2962 / 949 | 77 / 76 | 351 / 266 | 494 / 438 |
| 50 MiB | 3367 / 1230 | 75 / 82 | 379 / 309 | 519 / 567 |
| 100 MiB | 3515 / 1359 | 81 / 84 | 383 / 320 | 534 / 563 |

**Other costs:**

| | Result |
|---|---|
| Login key derivation (Argon2id) | 47.3 ms |
| Wrap / unwrap one item key | about 0.001 ms each |
| Upload, all three copies: 1 KiB / 1 MiB / 10 MiB / 100 MiB | 0.03 ms / 15.6 ms / 151 ms / 1.50 s |
| Storage overhead per copy at 100 MiB | 2.5 KB (AES-GCM) to 7.3 KB (AES-CBC), under 0.01% |
| HMAC-SHA256 alone | about 1,800 MiB/s |
| HMAC share of encrypt time at 100 MiB | DES 5%, RC4 22%, AES-CBC 30% |

**Share key delivery (median ms; RSA-3072 is what the app uses):**

| Scheme | Key generation | Encrypt share key | Decrypt share key | Token | Public key |
|---|---|---|---|---|---|
| RSA-2048 | 35.7 | 0.027 | 0.69 | 379 characters | 294 bytes |
| RSA-3072 | 180.2 | 0.121 | 2.3 | 550 characters | 422 bytes |
| RSA-4096 | 336.6 | 0.214 | 4.8 | 720 characters | 550 bytes |
| X25519 | 0.034 | 0.071 | 0.037 | 144 characters | 32 bytes |

RSA key generation searches for random primes, so its time varies a lot from run to run (cv 16–50%).

All tables, with min/max and cv: [`results/tables.md`](results/tables.md).

## Conclusion

**AES-256-GCM is the best choice for the portal: it is both the fastest and the strongest of the three.** DES and RC4 are much slower and weaker. They stay only as the comparison copies the course asks for.

- **AES-GCM is far ahead.** At 100 MiB it encrypts at 3,515 MiB/s, against 383 for RC4 and 81 for DES. That is about 44x faster than DES and 9x faster than RC4. The CPU has AES instructions; DES and RC4 run in plain software.
- **The cipher itself matters.** AES-CBC and DES-CBC use the same mode and the same HMAC. AES is about 6.6x faster (534 vs 81 MiB/s), or about 9x once HMAC time is removed (766 vs 85).
- **The mode matters too.** AES-GCM and AES-CBC + HMAC use the same cipher, but GCM is about 6.6x faster. GCM encrypts and makes its tag in one hardware-assisted pass. CBC is sequential, and its HMAC is a second pass that takes about 30% of its time.
- **RC4 has no advantage.** It is slower than the AES-CBC control (383 vs 534 MiB/s) and is the weakest cipher of the three.
- **Small items cost microseconds.** At 1 KiB, one AES-GCM item takes about 2 µs and DES about 16 µs. The cipher choice shows, but no user will feel it. This covers the small personal-data record.
- **Speed stays flat from 100 KiB to 100 MiB.** The Python version slowed down on big files (279 MiB/s at 100 MiB); Go doesn't.
  - AES-GCM *decrypt* is slower than encrypt (1,359 vs 3,515 MiB/s at 100 MiB). This was not investigated; it is probably the app's per-chunk checks on the way back, not GCM itself.
- **The student barely notices any of this.** Storing a 100 MiB face video as three encrypted copies takes about 1.5 s, once. Login takes 47 ms. The storage overhead is under 0.01% on big files. Keeping three copies is affordable in speed and space. Its real cost is security: the data is only as safe as the weakest copy (see the project plan).
- **Share key (Assignment 2):** every scheme is cheap enough that users never notice.
  - RSA-3072 key generation (180 ms) happens once at registration. Decrypting a token (2.3 ms) happens once per import.
  - X25519 wins on every measure: key generation about 5,300x faster, decryption about 60x faster, a token almost 4x shorter (144 vs 550 characters), and a 32-byte public key.
  - RSA-4096 doubles RSA-3072's cost; RSA-2048 is cheaper but gives only 112-bit security.

**Compared with the old Python numbers** (2026-10-27, Python 3.13.3 + PyCryptodome; kept in git history before commit `fbe0b5b`): the order of the ciphers is the same, but every speed is higher in Go (AES-GCM at 100 MiB: 279 → 3,515 MiB/s). The fixed per-item cost that made all ciphers equal at 1 KiB in Python is gone.

**Limits:**
- One laptop, so the server would give different numbers.
- Only one CPU core is used.
- The HMAC share is an estimate, because the HMAC and cipher timings come from separate runs.
- RSA key-generation times are noisy by nature.
- Live runs on the Analitik page are noisier than this run.
