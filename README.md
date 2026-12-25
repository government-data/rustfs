# lake-rustfs

The lake of Government Data on [RustFS](https://github.com/rustfs/rustfs), as
the `lake-rustfs` module: it provides the capability `lake` (S3, Iceberg
REST, STS, the gate's mTLS and `lake-admin/1`) to the modules that require
it.

## Layout

- `crates/lake-rustfs-admin/`: the lake admin adapter. It serves
  `lake-admin/1` (a lake's health, its warehouses and their replication)
  to the core's server alone, with mTLS of the installation's CA both
  ways, and keeps no data of its own; from the lake's root keys it keeps its
  own admin user (quality-sdk decision 0019).
- `Dockerfile`: the adapter's image (distroless, non-root, port 9020).
- `module.yaml`: the module's manifest for quality-sdk, and its one version
  source.
- `compose.yml`: what an installation runs on the lake's machine, the
  images by digest from the signed index (`IMAGE_RUSTFS`, `IMAGE_GATE`,
  `IMAGE_ADMIN`): RustFS with the machine's certificate, the gate in front
  of it on the machine's one port (`RUSTFS_PORT`, 443) and the adapter
  behind the gate: under the machine's name the gate serves S3 and the
  Iceberg catalog, under `admin.<machine name>` it passes the adapter's
  TLS through by SNI without terminating it. One node, with one drive by default or several
  (`LAKE_DRIVES`, each a disk of its own mounted under `LAKE_DATA` as `1`,
  `2`, …; four advised, since a one-drive node cannot grow in place).
- `compose/`: the entrypoints `compose.yml` mounts: RustFS's drives and
  TLS, and the gate.
- `tools/package.sh`: the module's package, `lake-rustfs-<version>.tar.gz`,
  the same bytes for the same commit.
- `tools/verify/`: scripts that check the compose against Docker and RustFS,
  run by hand.

## Workarounds to drop

- **Console sign-in state cookie (RustFS 1.1.0).** RustFS 1.1.0's admin
  gateway drops every handler's `Set-Cookie`, so the browser never gets the
  `rustfs_oidc_state` cookie the OIDC authorize sets, and every console
  sign-in fails at the callback ("OIDC login was not started by this
  browser"). Upstream: issue rustfs/rustfs#10808, fixed on `main` by
  rustfs/rustfs#10670 (78e86a8, 2026-12-19), in no release yet. Here the
  gate sends `GET /rustfs/admin/v3/oidc/authorize/…` to the adapter
  (`crates/lake-rustfs-admin/src/oidc_state.rs`, on its port 9021), which
  asks RustFS and adds the cookie RustFS built (its state, path and
  attributes) only when RustFS's answer has none; the gate's
  `oidc-callback` router clears it (`oidc-clear`). Once the pinned RustFS
  carries #10670, remove the `oidc-authorize`/`oidc-callback` routers and
  `oidc-clear` from `compose/lake-gate.sh` and the adapter's `oidc_state`.

## Build

Requires Rust 1.90 or newer.

```sh
cargo fmt --all -- --check
cargo clippy -p lake-rustfs-admin --all-targets --locked -- -D warnings
cargo test -p lake-rustfs-admin --locked
docker build -t lake-rustfs-admin .
tools/package.sh "$(yq -r .version module.yaml)"   # writes dist/
```

## Release

A tag `v<version>`, equal to `module.yaml`'s `version`, pushes the
adapter's image to `government-data/lake-rustfs/admin:<version>` in ECR and
prints its digest; if that version is already there it pushes nothing. The
package is built, kept as the run's artifact and its SHA-256 printed. RustFS
itself is not built here: it is the mirrored image in
`government-data/lake-rustfs/rustfs`, pinned by digest.

## License

MIT.
