# Pinned Docker Images & Local Toolchain

All container images used in this study are pinned by immutable registry digest (`RepoDigests`) and local `ImageID` (`amd64/linux`). Machine-readable pins live in [`docker_pins.json`](docker_pins.json).

## 1. Core Study Images (12 Primary DBMS Images)

| Image Tag | RepoDigest (SHA-256) | Image ID (prefix) | Flags / Notes | Study Role |
|---|---|---|---|---|
| `mysql:8.0.23` | `mysql@sha256:6e0014cdd88092545557dee5e9eb7e1a3c84c9a14ad2418d5f2231e930967a38` | `cbe8815cbea8` | `--innodb-use-native-aio=0` | Role B-1 `Bug#32424884` buggy baseline |
| `mysql:8.0.26` | `mysql@sha256:5d52dc010398db422949f079c76e98f6b62230e5b59c0bf7582409d2c85abacb` | `9da615fced53` | `--innodb-use-native-aio=0` | Role B-1 `Bug#32424884` fixed release |
| `mysql:8.0.31` | `mysql@sha256:3d7ae561cf6095f6aca8eb7830e1d14734227b1fb4748092f2be2cfbccf7d614` | `7484689f290f` | `--innodb-use-native-aio=0` | Role B-1 `Bug#34554755` buggy baseline |
| `mysql:8.0.32` | `mysql@sha256:f496c25da703053a6e0717f1d52092205775304ea57535cc9fcaa6f35867800b` | `412b8cc72e4a` | `--innodb-use-native-aio=0` | Role A / B-2 (`Bug#35634714`) buggy; B-1 `Bug#34554755` fixed |
| `mysql:8.4.10` | `mysql@sha256:8dbcf531a03aade657e181b9cf2f1d1803ce621a1d55610cb44cb531ab7d7db6` | `9cffaceb9b62` | `--innodb-use-native-aio=0` | Core LTS calibration engine & Role A/B-2 fixed |
| `mysql:9.1.0` | `mysql@sha256:0255b469f0135a0236d672d60e3154ae2f4538b146744966d96440318cc822c6` | `56a8c14e1404` | `--innodb-use-native-aio=0` | Role B-1 `Bug#37161583` & `Bug#33767814` buggy |
| `mysql:9.2.0` | `mysql@sha256:0596fa224cdf3b3355ce3ddbfd7ce77be27ec9e51841dfc5d2e1c8b81eea69d2` | `567107cb6971` | `--innodb-use-native-aio=0` | Role B-1 `Bug#37161583` & `Bug#33767814` fixed |
| `mysql:9.7.1` | `mysql@sha256:cbade841779f1661300e705721f9d2ff159865cc7a8a291affbff43ac6ec7f1d` | `d04ab00413e7` | `--innodb-use-native-aio=0` | Role A `Bug#36448705` & Role B-1 `Bug#37308710` buggy |
| `mysql:9.7.4` | `mysql@sha256:86b390ef642f89a0157d6215dee33ddc928b8b0ecab173117f56f6c40cb24eab` | `c7e157ee39fa` | `--innodb-use-native-aio=0` | Core calibration engine, fuzzers, Role B-1 fixed |
| `mariadb:12.3.2` | `mariadb@sha256:a02fe89cb597d4375812b2eac90cf9d0775d4686daa7f7cc750ebbcad7525bbc` | `57c69e064d6c` | `--performance-schema=ON` | Historical MariaDB screening baseline |
| `mariadb:12.3.3` | `mariadb@sha256:d46e102fa8b9b72bfcdeb56f9dd538742092119dc8b11f31fe662605cd234cd9` | `2215e9af9663` | `--performance-schema=ON` (for work witness) | Core calibration engine & Mozi/TPC-H panel |
| `postgres:18.6` | `postgres@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280` | `a6638641707c` | Standard stock config | TPC-H / TPC-DS / JOB panels |

## 2. Historical Regression & Auxiliary Tags (16 Additional Tags)

| Image Tag | RepoDigest (SHA-256) | Image ID (prefix) | Notes |
|---|---|---|---|
| `mysql:8.0.22` | `mysql@sha256:0fd2898dc1c946b34dceaccc3b80d38b1049285c1dab70df7480de62265d6213` | `d4c3cafb11d5` | Historical bug sweep |
| `mysql:8.0.27` | `mysql@sha256:e9027fe4d91c0153429607251656806cc784e914937271037f7738bd5b8e7709` | `3218b38490ce` | Historical bug sweep |
| `mysql:8.0.28` | `mysql@sha256:fc77d54cacef90ad3d75964837fad0f2a9a368b69e7d799665a3f4e90e600c2d` | `f2ad9f23df82` | Historical bug sweep |
| `mysql:8.0.29` | `mysql@sha256:152cf187a3efc56afb0b3877b4d21e231d1d6eb828ca9221056590b0ac834c75` | `33037edcac9b` | Historical bug sweep |
| `mysql:8.0.30` | `mysql@sha256:3c1aab708f6e57fc4dccafe36baccc7219acfb4ec450f3fb6d370ea89409e906` | `dbaea59d1b41` | Historical bug sweep |
| `mysql:8.4` | `mysql@sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902` | `0f1a0ccadda3` | Mapped to `8.4.13` in `eval_bug_recovery.py` |
| `mysql:9.0.0` | `mysql@sha256:72a37ddc9f839cfd84f1f6815fb31ba26f37f4c200b90e49607797480e3be446` | `5cde95de907d` | Historical bug sweep |
| `mysql:9.3.0` | `mysql@sha256:b9d8b7ec6e6aced08b1cfe50776f8e323c0a625adf4e10e69f90fc686ea10807` | `850100bac3be` | Historical bug sweep |
| `mysql:9.4.0` | `mysql@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2` | `98dbb21ac6e2` | Historical bug sweep |
| `mysql:9.5.0` | `mysql@sha256:57c892ddeb17e6c7dddf219914db017b2cf3e2797806a75424444b83622cc8ef` | `b2150accc6e3` | Historical bug sweep |
| `mysql:9.6.0` | `mysql@sha256:c5df04bee1a42b74a5841c6409e669cf62126cd0416f00c1cea8ab933b9361b9` | `f4bf11049853` | Historical bug sweep |
| `mysql:9.7.0` | `mysql@sha256:c11782aa2a96624c1efc121768641d96954faa136d6aa82751b032d8c426ffbc` | `094aec64961b` | Historical bug sweep |
| `mysql:9.7` | `mysql@sha256:29abb0a179982e4a8928138bfc7f918af9eda64e7eeb1b1d084c1720a20159e6` | `3234c1932b55` | Mapped to `9.7.2` in `eval_bug_recovery.py` |
| `mysql:26.7.0` | _none (local Image ID only)_ | `d236310860c6` | Auxiliary screening tag (local Image ID only; not required by any paper table or `--live-smoke`) |
| `mysql:26.10.0` | `mysql@sha256:7b16ec7caa94ca7e92f4c5ec287de69d2e8738db056ceb629022951a6f6d910b` | `bd99e7baa019` | Historical bug sweep |
| `postgres:17` | `postgres@sha256:3b0cda93be7c8dba2ed484d19393d93845dc3dafb88973e248ba8e6d99d784e1` | `81edcaa5ff29` | Historical PostgreSQL comparison |

## 3. Reference Trace-Free Engine, Base Image, and Local Toolchain

- `pingcap/tidb:v8.5.8` (`pingcap/tidb@sha256:df168c764bf2dfdb166dc37a5c3b0e210d29d5f3ab2d33317fd0fdf7b32037f5`) — `Abstain/NoSurface` reference engine.
- `python:3.11-slim` (`python@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535`) — Artifact container base image.
- **DuckDB & Python Libraries**: `duckdb==1.5.6` (`duckdb-passlog v1.5.6 (Variegata) 069cc9f`), `sqlglot==30.37.0` (vendored verbatim in `vendor/`), `PyMySQL==1.2.0`, `psycopg2-binary==2.9.13`.
- **Host / Build Toolchain**: Python `3.10.12`, `pdfTeX 3.141592653-2.6-1.40.29 (TeX Live 2026)`, `BibTeX 0.99e (TeX Live 2026)`, `Docker 28.0.2`.

### 3.1 DuckDB `v1.5.6` Pass-Log Probe Build Provenance (`patches/`)

All MySQL, MariaDB, and PostgreSQL experiments run unmodified stock DBMS binaries. For the §5.3 DuckDB 20k ground-truth study, the instrumented `duckdb-passlog` CLI is built from upstream DuckDB `v1.5.6` (`Variegata`, commit `069cc9f9b5be802405797faecc284961b07c70ef`) with a single read-only patch (`patches/duckdb-passlog.patch`) on `Optimizer::RunOptimizer`:

- **Patch**: [`patches/duckdb-passlog.patch`](patches/duckdb-passlog.patch) (emits one JSONL record per optimizer pass when `DUCKDB_PASSLOG` is set; leaves query execution and optimizer decisions untouched).
- **Standalone Build**:
  ```bash
  bash ./patches/build_duckdb_passlog.sh
  ```
- **Optional Containerized Build**:
  ```bash
  docker build --build-arg BUILD_DUCKDB_PASSLOG=1 -t paper-a-artifact .
  ```

### 3.2 MySQL 9.4.0 PassProbe (`§4.1`) & `gcov` (`§4.2`) Build Provenance

For the §4.1 220-cell real-workload benchmark (`scripts/eval_real_workload_probe.py`), MySQL 9.4.0 is compiled from upstream tag `mysql-9.4.0` with the read-only JSONL pass-commit probe [`patches/mysql94-passprobe.patch`](patches/mysql94-passprobe.patch) using [`patches/Dockerfile.mysql94-passprobe`](patches/Dockerfile.mysql94-passprobe) (`mysql94-passprobe:latest`).

For the §4.2 blind C++ source-level `gcov` held-out validation (`scripts/validate_gcov_heldout.py`), MySQL 9.4.0 is compiled from upstream tag `mysql-9.4.0` (`https://github.com/mysql/mysql-server.git`) with `-DENABLE_GCOV=ON` using [`patches/Dockerfile.mysql94-gcov`](patches/Dockerfile.mysql94-gcov):

```bash
docker build -f patches/Dockerfile.mysql94-gcov -t mysql94-gcov:latest patches/
python3 scripts/validate_gcov_heldout.py --run --gcov-image mysql94-gcov:latest
```

You can also override the image tag via `MYSQL94_GCOV_IMAGE` (defaults to `mysql94-gcov:latest`; historical local build tag recorded in `data/gcov_heldout_validation.json`).

### 3.3 Pinned Upstream SQLancer Commit (`scripts/audit_dqp_multitable_control.py`)

For the §5.1 multi-table SQLancer DQP ablation (`scripts/audit_dqp_multitable_control.py`), supply an upstream `sqlancer/sqlancer` `main` checkout pinned to commit `a513c87781ed879e5aae6bc78f8b6c6056bd7a99` (committed `2026-11-15`) via `--sqlancer-dir` (or `SQLANCER_DIR`):

```bash
git clone https://github.com/sqlancer/sqlancer.git /tmp/sqlancer-upstream
git -C /tmp/sqlancer-upstream checkout a513c87781ed879e5aae6bc78f8b6c6056bd7a99
python3 scripts/audit_dqp_multitable_control.py --run --sqlancer-dir /tmp/sqlancer-upstream
```

> **Version disambiguation (`pom.xml` `2.0.0` vs. `v2.0.0` release tag)**: Upstream `sqlancer/sqlancer` `main` at `a513c87781ed879e5aae6bc78f8b6c6056bd7a99` still declares `<version>2.0.0</version>` in `pom.xml` (so Maven emits `target/sqlancer-2.0.0.jar`), even though it is distinct from the historical `2022-01-12` `v2.0.0` release tag (`77a5fd6b768d23e20a08b2dd603c724dcde54b87`, Maven Central `com.sqlancer:sqlancer:2.0.0`). The 2022 `v2.0.0` tag lacks MySQL `DQP`/`DQE`/`EET` oracles and uses `Randomly.smallNumber() + 1` in `MySQLProvider.java`, whereas `sqlancer/main` (`a513c877`) includes `DQP`/`DQE`/`EET` and pins `MySQLProvider.java:142` to `Randomly.getNotCachedInteger(1, 2)`.

## 4. Automatic Digest Resolution & Pull-by-Digest

All runnable scripts under `scripts/` and `reproduce_tables.sh --live-smoke` resolve DBMS tags automatically through [`scripts/docker_pins.py`](scripts/docker_pins.py) to immutable `@sha256:` `RepoDigests` (preventing floating-tag drift even when upstream tags such as `mysql:9.7.4` or `mariadb:12.3.3` move on Docker Hub). To pre-pull a pinned digest manually:

```bash
docker pull mysql@sha256:86b390ef642f89a0157d6215dee33ddc928b8b0ecab173117f56f6c40cb24eab
python3 scripts/docker_pins.py --verify-local
```
