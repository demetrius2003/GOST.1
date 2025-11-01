# GOST 28147-89 (Magma) — Pure Perl reference implementation

This repository contains a pure-Perl reference implementation of the Russian block cipher GOST 28147-89 (aka Magma in GOST R 34.12-2015), delivered in two forms:

- Single-file script: `gost28147.pl`
- CPAN-style library: `lib/Crypt/Gost28147` with tests under `t/`

Both deliverables are self-contained and avoid external XS/deps. Focus is on correctness and readability (not speed).

## Features

- Block cipher GOST 28147-89 (64-bit block, 256-bit key)
- Modes (script and library): ECB, CBC, CFB, OFB, CTR, gamma (sync)
- 32-bit Feistel core per spec with rotl11 and S-box mapping by nibbles
- Pluggable S-box sets:
  - `default`: widely used test set
  - `tc26`: official Magma S-boxes from GOST R 34.12-2015 §5.1.1
  - `cryptopro`: popular CryptoPro set (supported as a parameter; see KAT notes)
- MAC (imitovstavka) 32-bit (simple, zero-padded block chain)
- KAT tests for Magma/TC26; roundtrip tests for ECB/CBC; S-box sanity tests

## Repository layout

```
.
├── gost28147.pl                      # Single-file CLI script
├── lib/
│   └── Crypt/
│       ├── Gost28147.pm              # Facade (new/encrypt/decrypt/mac)
│       ├── Gost28147/BlockCipher.pm  # Core Feistel and key schedule
│       ├── Gost28147/Modes.pm        # Modes + MAC (library use)
│       └── Gost28147/SBoxes.pm       # S-box sets (default/cryptopro/tc26)
├── t/
│   ├── 01-load.t
│   ├── 02-ecb_cbc.t
│   ├── 03-sboxes.t
│   ├── 04-mac.t
│   ├── 05-kat-optional.t             # Loads KATs from t/vectors/* if present
│   └── 06-kat-tc26.t                 # Official Magma KATs (GOST R 34.12-2015)
└── t/vectors/
    ├── gost28147_tc26_ecb.txt        # Filled with Annex A.2 ECB vectors
    └── gost28147_cryptopro_ecb.txt   # Placeholder for CryptoPro KAT (see below)
```

## Status

- Library tests: PASS
  - `01-load`, `02-ecb_cbc`, `03-sboxes`, `04-mac`, `06-kat-tc26`
  - `05-kat-optional` skips if no vectors provided — this is expected until vectors are added
- Script self-test (`perl gost28147.pl --test`): PASS (ECB/CBC roundtrip and MAC length)

## References

- GOST R 34.12-2015 (Block ciphers): official Magma (n=64) definition
  - §5.1.1 — S-boxes π0..π7 for Magma (tc26 set)
  - Annex A.2 — ECB KAT example (used by `t/06-kat-tc26.t`)
- GOST R 34.13-2015 (Modes): ECB/CBC/CFB/OFB/CTR/gamma and MAC modes
- RFC 5830, RFC 4357: parameters, modes, interoperability notes

## Implementation details (important nuances)

- Feistel core (Magma/TC26 per GOST R 34.12-2015):
  - 32 rounds, 32-bit halves a1||a0, `g[k](a0) = rotl11( S(a0 + k) )`
  - `S` maps 8 nibbles with π0..π7 applied to nibble indices from LSB to MSB
  - Rounds 1..31: `a0' = a1 xor g[k[i]](a0); (a1,a0) = (a0, a0')`
  - Round 32 (G*): output `(y1||y0) = ((a1 xor g[k[32]](a0)) || a0)`
  - Key schedule order for 32 subkeys: K1..K24 increasing (K1..K8 repeated ×3), K25..K32 decreasing (K8..K1)
- Endianness: blocks and subkeys are handled as big-endian 32-bit words (`pack/unpack 'N'`) in the library; the script is kept consistent
- Modes:
  - ECB/CBC use PKCS#7 padding in this implementation; stream-like modes (CFB/OFB/CTR/gamma) operate without padding
- MAC: simple 32-bit tag over zero-padded blocks (for illustration; not CMAC)

## Using the library

```perl
use Crypt::Gost28147;

my $key = pack('H*', 'ffeeddccbbaa99887766554433221100' .
                        'ffeeddccbbaa99887766554433221100');
my $iv  = pack('H*', '1234567890abcdef');

my $g = Crypt::Gost28147->new(key => $key, sbox => 'tc26');

my $ct = $g->encrypt("\x11\x22\x33\x44\x55\x66\x77\x88", { mode => 'cbc', iv => $iv });
my $pt = $g->decrypt($ct, { mode => 'cbc', iv => $iv });
my $mac = $g->mac("data to authenticate");
```

## Using the script

```bash
# Quick self-test
perl gost28147.pl --test

# Encrypt (hex input via stdin), ECB default S-box
echo -n 1122334455667788 | perl gost28147.pl --encrypt \
  --key=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 \
  --mode=ecb

# CBC with IV and tc26 S-box
echo -n 1122334455667788 | perl gost28147.pl --encrypt \
  --key=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 \
  --mode=cbc --iv=1234567890abcdef --sbox=tc26
```

## Tests

Prereqs: Perl 5.8+, Test::More (core on Strawberry Perl). Then:

```bash
perl -Ilib -MTest::Harness -e "runtests @ARGV" \
  t/01-load.t t/02-ecb_cbc.t t/03-sboxes.t t/04-mac.t t/06-kat-tc26.t
```

Optional KAT file loader (skips if none):

- `t/05-kat-optional.t` reads lines from `t/vectors/gost28147_cryptopro_ecb.txt` (or others you add) in the format:

```
<KEY_HEX> <PT_HEX> <CT_HEX> <SBOX_NAME>
```

If the file is missing or empty, the test is skipped with a clear message.

## KAT vectors and provenance

- Magma/TC26 (official):
  - S-boxes: `lib/Crypt/Gost28147/SBoxes.pm` (`tc26`), taken from GOST R 34.12-2015 §5.1.1
  - ECB KATs: `t/06-kat-tc26.t` use Annex A.2 from GOST R 34.12-2015; vectors are listed in `t/vectors/gost28147_tc26_ecb.txt`
- CryptoPro:
  - We support selecting `sbox => 'cryptopro'` in the API.
  - Public, authoritative ECB KAT pairs that match the CryptoPro S-box are not included in this repo. RFC 4357 documents parameters/modes but does not publish ECB KAT. Some third-party libraries (e.g., Bouncy Castle, Crypto++) carry test material; integration is possible, but we avoid embedding non-standard/proprietary vectors by default.
  - To enable CryptoPro KAT locally, add lines to `t/vectors/gost28147_cryptopro_ecb.txt`:
    ```
    ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 1122334455667788 <EXPECTED_CT_HEX> cryptopro
    ```
    Then run: `perl -Ilib -MTest::Harness -e "runtests @ARGV" t/05-kat-optional.t`

## Security & compatibility notes

- This is a reference/educational implementation. Do not use in production as-is.
- Padding/streaming details may need alignment to your protocol (CBC IV use, CTR counter endianness, gamma parameters), verify with your spec.
- S-box sets are critical to interoperability — use the correct one for your domain (e.g., `tc26` for Magma per GOST R 34.12-2015).

## License

MIT (or Public Domain). Use at your own risk.

## Acknowledgments

Thanks to the official standards:
- GOST R 34.12-2015 (Block ciphers)
- GOST R 34.13-2015 (Modes)
- RFC 5830 / RFC 4357

Contributions and PRs to extend KAT coverage (especially for CryptoPro) are welcome.
