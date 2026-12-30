package com.lockscope;

import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteOpenMode;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * LockScope integration for sqlite-jdbc (org.xerial:sqlite-jdbc 3.55.0.0+).
 *
 * Loads liblockscope.so directly into sqlite-jdbc's bundled SQLite engine via
 * SQLite's load_extension() mechanism (zero custom JNI required).
 */
public final class LockScope {
    private static final AtomicBoolean INSTALLED = new AtomicBoolean(false);
    private static volatile boolean defaultVfsMode = false;

    private LockScope() {}

    /**
     * Install the LockScope VFS and auto-extension into sqlite-jdbc's bundled SQLite engine.
     * Idempotent per JVM.
     *
     * @param libPath     Path to build/liblockscope.so
     * @param makeDefault If true (or if LOCKSCOPE_DEFAULT_VFS=1), connections default to plain URLs
     */
    public static synchronized void install(Path libPath, boolean makeDefault) throws SQLException {
        if (INSTALLED.get()) {
            return;
        }
        Objects.requireNonNull(libPath, "libPath must not be null");
        Path resolved = libPath.toAbsolutePath().normalize();
        if (!Files.isRegularFile(resolved)) {
            throw new SQLException("LockScope native library not found: " + resolved);
        }
        String absLib = resolved.toString();
        SQLiteConfig bootCfg = new SQLiteConfig();
        bootCfg.enableLoadExtension(true);

        try (Connection boot = DriverManager.getConnection("jdbc:sqlite::memory:", bootCfg.toProperties())) {
            verifySqliteVersion(boot);
            try (PreparedStatement ps = boot.prepareStatement("SELECT load_extension(?)")) {
                ps.setString(1, absLib);
                ps.execute();
            }
        }

        defaultVfsMode = makeDefault || "1".equals(System.getenv("LOCKSCOPE_DEFAULT_VFS"));
        INSTALLED.set(true);
    }

    private static void verifySqliteVersion(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT sqlite_version()")) {
            if (!rs.next()) {
                throw new SQLException("Failed to query sqlite_version()");
            }
            String ver = rs.getString(1);
            String[] parts = ver.split("\\.");
            int major = parts.length > 0 ? Integer.parseInt(parts[0]) : 0;
            int minor = parts.length > 1 ? Integer.parseInt(parts[1]) : 0;
            if (major < 3 || (major == 3 && minor < 35)) {
                throw new SQLException("LockScope requires SQLite >= 3.35.0, found " + ver);
            }
        }
    }

    /**
     * Resolve the default platform-specific LockScope native library path under {@code repoRoot}:
     * Linux: {@code build/liblockscope.so}, macOS: {@code build/liblockscope.dylib} (with .so fallback),
     * Windows: {@code build/Release/lockscope.dll}, {@code build/Debug/lockscope.dll}, or {@code build/lockscope.dll}.
     */
    public static Path defaultLibraryPath(Path repoRoot) {
        Objects.requireNonNull(repoRoot, "repoRoot must not be null");
        Path build = repoRoot.toAbsolutePath().normalize().resolve("build");
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("mac") || os.contains("darwin")) {
            Path dylib = build.resolve("liblockscope.dylib");
            if (Files.isRegularFile(dylib)) {
                return dylib;
            }
            Path so = build.resolve("liblockscope.so");
            if (Files.isRegularFile(so)) {
                return so;
            }
            return dylib;
        }
        if (os.contains("win")) {
            Path[] candidates = new Path[] {
                build.resolve("Release").resolve("lockscope.dll"),
                build.resolve("Debug").resolve("lockscope.dll"),
                build.resolve("lockscope.dll"),
                build.resolve("Release").resolve("liblockscope.dll"),
                build.resolve("Debug").resolve("liblockscope.dll"),
                build.resolve("liblockscope.dll"),
            };
            for (Path cand : candidates) {
                if (Files.isRegularFile(cand)) {
                    return cand;
                }
            }
            return build.resolve("lockscope.dll");
        }
        return build.resolve("liblockscope.so");
    }

    /**
     * Build a JDBC URL for the given database path.
     *
     * @param dbPath      Database file path
     * @param useVfsParam If true, returns jdbc:sqlite:file:... URI with ?vfs=lockscope
     *                    (handles POSIX and Windows drive paths via Path.toUri())
     */
    public static String jdbcUrl(Path dbPath, boolean useVfsParam) {
        Path normalized = dbPath.toAbsolutePath().normalize();
        if (!useVfsParam) {
            return "jdbc:sqlite:" + normalized;
        }
        String fileUri = normalized.toUri().toString();
        return "jdbc:sqlite:" + fileUri + "?vfs=lockscope";
    }

    /**
     * Open a LockScope-instrumented JDBC connection using the default VFS mode.
     */
    public static LockScopeConnection open(Path dbPath, String tag, int busyTimeoutMs) throws SQLException {
        return open(dbPath, tag, busyTimeoutMs, !defaultVfsMode);
    }

    /**
     * Open a LockScope-instrumented JDBC connection with explicit URI vfs parameter control.
     */
    public static LockScopeConnection open(Path dbPath, String tag, int busyTimeoutMs, boolean useVfsParam)
            throws SQLException {
        SQLiteConfig cfg = new SQLiteConfig();
        if (useVfsParam) {
            cfg.setOpenMode(SQLiteOpenMode.OPEN_URI);
        }
        cfg.setBusyTimeout(busyTimeoutMs);

        String url = jdbcUrl(dbPath, useVfsParam);
        Connection conn = DriverManager.getConnection(url, cfg.toProperties());
        try {
            if (tag != null && !tag.isEmpty()) {
                try (PreparedStatement ps = conn.prepareStatement("SELECT lockscope_tag(?)")) {
                    ps.setString(1, tag);
                    ps.execute();
                }
            }
            long connId = 0;
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT lockscope_conn_id()")) {
                if (rs.next()) {
                    connId = rs.getLong(1);
                }
            }
            return new LockScopeConnection(conn, connId);
        } catch (SQLException e) {
            try {
                conn.close();
            } catch (SQLException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
    }

    /**
     * Wrapper around a JDBC Connection exposing LockScope connection ID, tagging,
     * notes, and error recording.
     */
    public static final class LockScopeConnection implements AutoCloseable {
        private final Connection conn;
        private final long connId;

        LockScopeConnection(Connection conn, long connId) {
            this.conn = conn;
            this.connId = connId;
        }

        public Connection connection() {
            return conn;
        }

        public long connId() {
            return connId;
        }

        public void tag(String tag) throws SQLException {
            try (PreparedStatement ps = conn.prepareStatement("SELECT lockscope_tag(?)")) {
                ps.setString(1, tag);
                ps.execute();
            }
        }

        public void note(String text) throws SQLException {
            try (PreparedStatement ps = conn.prepareStatement("SELECT lockscope_note(?)")) {
                ps.setString(1, text);
                ps.execute();
            }
        }

        public void noteError(SQLException e) {
            if (e == null) return;
            String msg = e.getMessage() == null ? "" : e.getMessage();
            if (msg.length() > 80) {
                msg = msg.substring(0, 80);
            }
            String escaped = escapeJson(msg);
            String payload = "{\"kind\":\"app_error\",\"rc\":" + e.getErrorCode()
                    + ",\"msg\":\"" + escaped + "\"}";
            try (PreparedStatement ps = conn.prepareStatement("SELECT lockscope_note(?)")) {
                ps.setString(1, payload);
                ps.execute();
            } catch (SQLException ignored) {
                // Best-effort error recording; never mask the caller's SQLException.
            }
        }

        private static String escapeJson(String s) {
            StringBuilder sb = new StringBuilder(s.length() + 8);
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                switch (ch) {
                    case '\\': sb.append("\\\\"); break;
                    case '"':  sb.append("\\\""); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (ch < 0x20) {
                            sb.append(' ');
                        } else {
                            sb.append(ch);
                        }
                }
            }
            return sb.toString();
        }

        public boolean execute(String sql) throws SQLException {
            try (Statement st = conn.createStatement()) {
                return st.execute(sql);
            } catch (SQLException e) {
                noteError(e);
                throw e;
            }
        }

        public int executeUpdate(String sql) throws SQLException {
            try (Statement st = conn.createStatement()) {
                return st.executeUpdate(sql);
            } catch (SQLException e) {
                noteError(e);
                throw e;
            }
        }

        @Override
        public void close() throws SQLException {
            conn.close();
        }
    }
}
