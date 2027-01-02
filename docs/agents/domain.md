# Domain Docs

How engineering skills should consume domain documentation when exploring `prismitm-rustls`.

## Where domain docs live

This repository is the `rustls` fork for `prismitm`. Authoritative domain terminology and architecture decision records (such as DFM pure-Rust ML-KEM-768 and TLS mirroring ADRs) live in the sibling/parent **`lyousan/prismitm`** repository:

- `GLOSSARY.md` (in `prismitm`)
- `docs/adr/` (in `prismitm`)

If neither exists locally inside `prismitm-rustls`, **proceed silently** — do not create duplicate `GLOSSARY.md` or `docs/adr/` files in this fork unless explicitly requested.

## Use the glossary's vocabulary

When naming PRISMITM-DFM concepts (in issue titles, PR descriptions, test names, or code comments), stay consistent with the vocabulary defined in `prismitm`'s `GLOSSARY.md` and `docs/adr/`.

## Flag ADR conflicts

If a proposed change contradicts an accepted ADR in `prismitm`, surface it explicitly rather than silently overriding:

> _Contradicts ADR-0026 (pure-Rust ML-KEM-768), but worth reopening because…_
