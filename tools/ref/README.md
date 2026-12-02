# Independent reference implementation

Pure-Python implementation of SOOR's chunk format, used to confirm
`testvectors/v1.json` without any of the Rust crates:

- `soor_ref.py`: BLAKE3 (keyed and `derive_key`) and HChaCha20 written from
  scratch; only ChaCha20-Poly1305 comes from the `cryptography` package.
- `check_vectors.py`: recomputes every vector, including a port of the
  FastCDC 2020 cut algorithm (normalisation level 1, seeded gear tables).
- `gear_tables.py`: the GEAR and MASKS data tables of FastCDC 2020.

```sh
python tools/ref/check_vectors.py            # defaults to testvectors/v1.json
```

Needs Python 3.10+ and `cryptography`. CI runs it on every push. If the Rust
code and this reference disagree, find which one deviates from the format and
fix it; never edit a vector to match either implementation.
