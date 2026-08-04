# Applied Cryptography — ECDH Key Exchange and RSA in C

From-scratch implementations of Elliptic-Curve Diffie–Hellman key agreement and the
RSA cryptosystem in C, built on libsodium and GMP, with command-line tooling for key
generation, encryption, and decryption.

![C](https://img.shields.io/badge/C-GCC-A8B9CC?logo=c&logoColor=white)
![libsodium](https://img.shields.io/badge/libsodium-Curve25519-1E88E5)
![GMP](https://img.shields.io/badge/GMP-arbitrary_precision-orange)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## Table of Contents

- [Overview](#overview)
- [Build](#build)
- [ECDH Key Exchange](#ecdh-key-exchange)
- [RSA Cryptosystem](#rsa-cryptosystem)
- [Implementation Notes](#implementation-notes)
- [Repository Structure](#repository-structure)
- [Security Notice](#security-notice)
- [License](#license)

---

## Overview

Two independent binaries covering complementary halves of public-key cryptography:

| Binary | Primitive | Library | Purpose |
|---|---|---|---|
| `ecdh_assign_1` | Elliptic-Curve Diffie–Hellman | libsodium | Establish a shared secret over an insecure channel |
| `rsa_assign_1` | RSA | GMP | Key generation, encryption, decryption |

The RSA side implements the arithmetic directly — primality selection, totient
computation, public-exponent search, and modular exponentiation — rather than calling a
library primitive. GMP supplies arbitrary-precision integers; the protocol logic is
implemented here.

### Prerequisites

| Dependency | Purpose |
|---|---|
| GCC | Compilation |
| `libsodium` | Curve25519 scalar multiplication |
| `libgmp`, `libgmpxx` | Arbitrary-precision arithmetic |

```bash
# Debian / Ubuntu
sudo apt install build-essential libsodium-dev libgmp-dev
```

## Build

```bash
make          # builds both binaries
make clean    # removes objects and binaries
```

Compiled with `-Wall -g -O2`. `ecdh_assign_1` links `-lsodium`; `rsa_assign_1` links
`-lgmp -lgmpxx`.

---

## ECDH Key Exchange

Derives a shared secret between two parties using Curve25519 scalar multiplication.
Private keys may be supplied explicitly or generated randomly.

### Usage

```
./ecdh_assign_1 -o <output_file> [-a <alice_private>] [-b <bob_private>] [-h]
```

| Flag | Description |
|---|---|
| `-o <path>` | Output file for public keys and derived secrets |
| `-a <number>` | Alice's private key — random if omitted |
| `-b <number>` | Bob's private key — random if omitted |
| `-h` | Help |

```bash
./ecdh_assign_1 -o shared.txt              # both keypairs random
./ecdh_assign_1 -o shared.txt -a 42 -b 99  # both keys supplied
```

### Protocol

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A: a (private)<br/>A = a·G
    Note over B: b (private)<br/>B = b·G
    A->>B: A (public)
    B->>A: B (public)
    Note over A: S = a·B
    Note over B: S = b·A
    Note over A,B: Shared secret S — identical,<br/>never transmitted
```

| Path | libsodium call |
|---|---|
| Random keypair | `crypto_box_keypair` |
| Public key from supplied private key | `crypto_scalarmult_base` |
| Shared secret derivation | `crypto_scalarmult` |

Both public keys and both derived secrets are written to the output file MSB-to-LSB in
hexadecimal, with an explicit indication of whether the two secrets match — the
correctness check for the exchange.

---

## RSA Cryptosystem

### Usage

```
./rsa_assign_1 [-g <length>] [-i <input>] [-o <output>] [-k <keyfile>] [-a] [-h]
```

| Flag | Description |
|---|---|
| `-g <length>` | Generate a keypair of the given bit length |
| `-i <path>` | Input file |
| `-o <path>` | Output file |
| `-k <path>` | Key file to use |
| `-a` | Perform encryption / decryption |
| `-h` | Help |

```bash
./rsa_assign_1 -g 1024                                  # -> public_1024.key, private_1024.key
./rsa_assign_1 -i plaintext.txt -o cipher.txt -k public_1024.key -a
./rsa_assign_1 -i cipher.txt -o decrypted.txt -k private_1024.key -a
```

Key files are named by bit length (`private_1024.key`, `public_1024.key`), so multiple
key sizes coexist without collision.

### Key generation

`rsa_key_gener.c` derives the parameter set:

1. Select primes *p* and *q*, seeded from the system clock.
2. Compute *n = p·q* and the totient.
3. Search for a public exponent *e* coprime to the totient (`Calc_e`).
4. Compute the private exponent *d* as the modular inverse of *e*.
5. Write the keypair to length-named files.

Constraint violations — a non-prime factor, or no valid exponent — are reported rather
than silently accepted.

### Encryption and decryption

`rsa_enc_dec.c` handles message transformation:

- **Encoding.** Each plaintext character is converted to a **zero-padded three-digit**
  ASCII representation (`h` → `072`). Fixed width is what makes decryption unambiguous:
  without it, the concatenated digit string cannot be split back into characters.
- **Ciphering.** `mpz_powm` computes *C = M<sup>e</sup> mod n*.
- **Deciphering.** The inverse exponentiation, then a three-digit regrouping back to
  characters.

`Read_Key` parses comma-delimited key files and returns the public or private set
depending on the caller.

---

## Implementation Notes

**Fixed-width ASCII encoding.** The three-digit padding is the load-bearing detail in
the message pipeline — variable-width encoding makes the ciphertext ambiguous to parse.

**Argument handling.** Both tools use POSIX `getopt` for option parsing, dispatching on
the parsed selector.

**Separation of concerns.** RSA is split across three units — `rsa_assign.c`
(entry point and dispatch), `rsa_key_gener.c` (parameter generation), and
`rsa_enc_dec.c` (message transformation) — with headers exposing only the
cross-unit interface.

---

## Repository Structure

```
.
├── Makefile              # Builds both binaries
├── ecdh.c                # ECDH implementation (libsodium)
├── rsa_assign.c          # RSA entry point, getopt dispatch
├── rsa_key_gener.c/.h    # Prime selection, totient, exponents
├── rsa_enc_dec.c/.h      # ASCII encoding, modular exponentiation
└── plaintext.txt         # Sample input
```

---

## Security Notice

Written for study, not for production use. Specifically:

- Primes are seeded from the system clock, not a cryptographically secure RNG.
- The RSA implementation uses textbook encryption with no padding scheme
  (no OAEP/PKCS#1 v1.5), which is malleable and not IND-CPA secure.
- No constant-time guarantees — the arithmetic is not side-channel hardened.

Use a vetted library (libsodium, OpenSSL) for anything real. The value here is in the
construction being visible rather than hidden behind an API.

---

## License

Released under the [MIT License](LICENSE).
