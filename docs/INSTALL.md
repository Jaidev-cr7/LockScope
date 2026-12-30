# LockScope — Installation & Build Guide

LockScope builds and runs **without root privileges** and **without system `sqlite3.h` headers**. The repository vendors the SQLite 3.55.0 amalgamation (`third_party/sqlite-amalgamation-3550000/`) for building the static test/benchmark library, while `build/liblockscope.so` is a portable SQLite loadable extension (`sqlite3ext.h`) that runs inside any host SQLite >= 3.35.

---

## 1. Tested Environment

All build, integration, and verification targets were tested on:

| Component | Verified Version | Notes |
|---|---|---|
| OS / Kernel | Ubuntu 24.04 (`Linux 7.0.0-44-generic` x86_64) | Linux only (uses `CLOCK_MONOTONIC`, `/proc/locks`, `/proc/<pid>/fdinfo`, `gettid`) |
| C Compiler | `gcc` 13.3.0 (`-std=gnu11`) | `clang` is not required |
| Vendored SQLite | 3.55.0 (`third_party/sqlite-amalgamation-3550000`) | Used for `liblockscope_static.a`, C unit tests, and header definitions |
| Python | 3.12.3 (stdlib `sqlite3` linked to system `libsqlite3.so.0` **3.45.1**) | Requires Python >= 3.10 with `sqlite3.Connection.enable_load_extension` |
| Java (optional) | OpenJDK 21 (`javac` / `java` 21) | No Maven or Gradle required; uses checksum-pinned `sqlite-jdbc-3.55.0.0.jar` |
| Docker (optional) | Docker 29.x | Reproducible clean Ubuntu 24.04 container via `Dockerfile` |
| eBPF (optional) | `bpftrace` 0.20.2 + `/sys/kernel/btf/vmlinux` | Requires `sudo` at runtime; not required for normal LockScope operation |

---

## 2. Building Without Root

### Prerequisites (Ubuntu / Debian)

Only `gcc`, `make`, and `python3` are required for the core C shim and Python analyzer:

```bash
# Already present on most Linux dev machines; shown for clean environments:
# apt-get install -y build-essential python3 python3-pip
```

No `libsqlite3-dev` or `sqlite3` CLI package is needed.

### Build C Artifacts

From the repository root:

```bash
make all
```

This produces:
- `build/liblockscope.so` — SQLite loadable extension (`make ext`), usable by Python `sqlite3`, Java `sqlite-jdbc`, or any SQLite >= 3.35 host supporting `load_extension`.
- `build/liblockscope_static.a` — Static library bundled with vendored SQLite 3.55.0 (`make static`), used by C tests (`make test-c`) and benchmarks.

Optional sanitizer builds (for development/verification):

```bash
make clean && make SAN=address test-c   # AddressSanitizer + UndefinedBehaviorSanitizer
make clean && make SAN=thread test-c    # ThreadSanitizer
```

---

## 3. Installing the Python CLI & Integration

The analyzer and `lockscope` CLI use only the Python standard library (`dependencies = []` in `pyproject.toml`).

### Install the `lockscope` CLI (Editable, Offline-Safe)

```bash
pip install --no-build-isolation --no-deps -e .
```

Verify the installation:

```bash
lockscope --help
```

Alternatively, run without installing into your Python environment:

```bash
PYTHONPATH=analyzer python3 -m lockscope --help
```

### Python Application Integration (`lockscope_py`)

The Python integration package lives at `integrations/python/lockscope_py/`. Add `integrations/python` to `PYTHONPATH` (or install into your environment) and verify against your system SQLite:

```bash
make test-py-int
```

---

## 4. Java Integration (`sqlite-jdbc`)

Java support uses OpenJDK 21 (`javac`/`java`) and `org.xerial:sqlite-jdbc` **3.55.0.0** with zero custom JNI and no Maven/Gradle build tool.

### Fetch the Checksum-Pinned JDBC Driver

```bash
bash integrations/java/fetch-driver.sh
```

This downloads `integrations/java/lib/sqlite-jdbc-3.55.0.0.jar` from Maven Central and verifies its SHA-256 checksum against `integrations/java/lib/sqlite-jdbc-3.55.0.0.jar.sha256` (or pins it against Maven Central's `.sha1` on first download).

### Build & Verify Java Integration

```bash
make test-java
```

`integrations/java/run.sh` automatically invokes `fetch-driver.sh` if the JAR is missing, compiles `LockScope.java`, `TwoThreadDemo.java`, and `TwoJvmDemo.java`, and verifies both URI mode (`?vfs=lockscope`) and `LOCKSCOPE_DEFAULT_VFS=1` mode across threads and separate JVMs.

---

## 5. Docker Build (Reproducible Clean Environment)

A self-contained `Dockerfile` based on `ubuntu:24.04` installs `build-essential`, `gcc`, `make`, `python3`, `python3-pip`, `openjdk-21-jdk-headless`, `lsof`, and `curl`, builds `make clean all`, and runs `test-contract`, `test-c`, and `test-regress`:

```bash
make docker-test
# Equivalent to:
docker build -t lockscope:test .
```

Run the full test target inside the built image:

```bash
docker run --rm lockscope:test
```

---

## 6. Optional eBPF Mode (`bpftrace`)

eBPF tracing (`ebpf/lockscope_fcntl.bt` + `ebpf/collect.py`) is **strictly optional** and only adds event-driven `fcntl(2)` syscall visibility for **uninstrumented external processes**.

### Requirements
- Linux kernel with `CONFIG_BPF=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_HAVE_SYSCALL_TRACEPOINTS=y`, and readable `/sys/kernel/btf/vmlinux`
- `bpftrace` (tested with `v0.20.2`)
- `sudo` / `CAP_BPF` + `CAP_PERFMON` at invocation time

> **Security note:** Do **not** weaken host kernel security with persistent `sysctl` changes (such as setting `kernel.perf_event_paranoid=-1` or `kernel.unprivileged_bpf_disabled=0` in `/etc/sysctl.conf`). Run `bpftrace` on demand via `sudo` only when diagnosing an uninstrumented external holder.

### Usage

```bash
# 1. Get the target database inode (and optional -shm inode)
stat -c '%i' /path/to/app.db

# 2. Capture raw fcntl lock events (run as root; Ctrl-C to stop)
sudo bpftrace ebpf/lockscope_fcntl.bt <DB_INO> <SHM_INO_OR_0> > /tmp/raw_ebpf.jsonl

# 3. Normalize into lockscope.event/1 JSONL for `lockscope analyze`
python3 ebpf/collect.py --in /tmp/raw_ebpf.jsonl --out <run_dir>/ebpf.jsonl \
  --db-id <MAJ>:<MIN>:<DB_INO> --shm-ino <SHM_INO_OR_0>
```

---

## 7. Runtime Configuration (Environment Variables)

All runtime options are read from the process environment when `liblockscope.so` initializes:

| Variable | Default | Description |
|---|---|---|
| `LOCKSCOPE_MODE` | `record` | `off` (no VFS registered), `passthrough` (VFS registered, no recording), or `record` |
| `LOCKSCOPE_DIR` | `./lockscope-traces` | Root directory for trace output |
| `LOCKSCOPE_RUN_ID` | auto-generated | Subdirectory name under `LOCKSCOPE_DIR` (set identically across processes to group a multi-process run) |
| `LOCKSCOPE_DEFAULT_VFS` | `0` | Set to `1` to register `lockscope` as the default VFS (instruments unmodified `sqlite3_open` / JDBC URLs) |
| `LOCKSCOPE_BASE_VFS` | default (`unix`) | Underlying SQLite VFS name to wrap |
| `LOCKSCOPE_RING_CELLS` | `16384` | Power-of-2 MPSC ring capacity (min `64`, max `262144`; 256 bytes/cell) |
| `LOCKSCOPE_RING_FILE` | `1` | `1` = `MAP_SHARED` file-backed ring (`proc-<id>.ring` for `SIGKILL` recovery), `0` = anonymous `mmap` |
| `LOCKSCOPE_FLUSH_MS` | `5` | Flusher thread idle poll interval in milliseconds |
| `LOCKSCOPE_SQL_MAX` | `192` | Maximum SQL text length recorded per interned `sql_def` (truncated texts are flagged) |
| `LOCKSCOPE_REDACT_SQL` | `0` | Set to `1` to replace SQL literals with `?` before logging |
| `LOCKSCOPE_WAL_PEEK` | `1` | Set to `1` to sample WAL-index header/read-marks from `xShmMap` region 0 |
| `LOCKSCOPE_LOCK_ONLY` | `0` | Set to `1` to suppress non-lock/contextual events under extreme burst load |
