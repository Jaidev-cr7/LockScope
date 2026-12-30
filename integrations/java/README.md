# LockScope Java Integration (`sqlite-jdbc`)

Zero-JNI LockScope integration for Java using `org.xerial:sqlite-jdbc`.

## Requirements

- **JDK**: OpenJDK 21 (`java` / `javac` 21+)
- **OS**: Linux (`build/liblockscope.so`), macOS (`build/liblockscope.dylib`), or Windows (`build/lockscope.dll` / `build/Release/lockscope.dll`)
- **JDBC driver**: `integrations/java/lib/sqlite-jdbc-3.55.0.0.jar` (bundled SQLite 3.55.0; downloaded via `./fetch-driver.sh`)
- **Native shim**: built via `make ext` or `cmake --build build`

## Why `sqlite-jdbc` Needs Its Own Extension Load

`org.xerial:sqlite-jdbc` bundles a **private copy of SQLite** inside its native JNI shared library. SQLite's VFS registry (`sqlite3_vfs_register`) and auto-extension list (`sqlite3_auto_extension`) are global per SQLite library instance — registering LockScope in system `libsqlite3.so.0` is invisible to `sqlite-jdbc`.

`LockScope.install(libPath, makeDefault)` solves this with **zero custom JNI**:
1. Opens a bootstrap `jdbc:sqlite::memory:` connection with `SQLiteConfig.enableLoadExtension(true)`.
2. Verifies `sqlite_version() >= 3.35.0`.
3. Executes `SELECT load_extension('<abs>/liblockscope.so')`.
4. `sqlite3_lockscope_init` returns `SQLITE_OK_LOAD_PERMANENTLY`, keeping the `lockscope` VFS and `sqlite3_auto_extension` active for every subsequent JDBC connection in the JVM.

## Usage

```java
Path lib = LockScope.defaultLibraryPath(Paths.get("."));
Path db  = Paths.get("/tmp/app.db");

// 1. Install once per JVM (idempotent)
LockScope.install(lib, false);

// 2. Open instrumented connections (uses jdbc:sqlite:file:///...?vfs=lockscope; Windows drive paths supported)
try (LockScope.LockScopeConnection c = LockScope.open(db, "worker-A", 3000)) {
    long connId = c.connId();
    c.executeUpdate("INSERT INTO items VALUES (1)");
}
```

To instrument unmodified JDBC URLs (`jdbc:sqlite:/path/to/db`), set `LOCKSCOPE_DEFAULT_VFS=1` in the process environment before starting the JVM and pass `makeDefault = true`.

## Running Tests & Demo

```bash
# Run full integration test suite (TwoThreadDemo, TwoJvmDemo, URI & default VFS modes, VirtualThreadDemo)
make test-java
# or directly:
bash integrations/java/run.sh --test

# Run human-readable demo + analyzer report
bash integrations/java/run.sh --demo
```

## Caveats

1. **`sqlite-jdbc` default `busy_timeout = 3000 ms`**: Unlike raw SQLite C (default 0 ms), `sqlite-jdbc` sets a 3000 ms busy timeout by default. Pass `busyTimeoutMs` explicitly to `LockScope.open(...)` if you want immediate `SQLITE_BUSY` failures or longer waits.
2. **Java 21 Virtual Threads**: Virtual threads may migrate across OS carrier threads between JDBC/native calls. As a result, OS `tid` values on successive lock events for one connection may differ, and thread-local `ctx_level=E` context is not guaranteed across carrier migrations; connection-level attribution (`conn_no`, `ctx_level=S/M`) remains exact because it is bound to the `sqlite3*` / `sqlite3_file*` handle.
3. **Environment variables**: `LOCKSCOPE_MODE`, `LOCKSCOPE_DIR`, `LOCKSCOPE_RUN_ID`, and `LOCKSCOPE_DEFAULT_VFS` must be set in the environment *before* the JVM starts (before `LockScope.install()`).
