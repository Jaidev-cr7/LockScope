import com.lockscope.LockScope;
import com.lockscope.LockScope.LockScopeConnection;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Two-JVM cross-process contention demo:
 * Parent JVM spawns a child JVM (synchronized via stdout pipe, never SQLite).
 * Child JVM (jvm-holder) holds a WAL write transaction for ~1.25s; parent JVM
 * (jvm-waiter) contends and succeeds once child commits.
 */
public final class TwoJvmDemo {
    private static final String WORK_SQL =
            "INSERT INTO items(worker, seq) " +
            "SELECT 'holder', x FROM (" +
            "  WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 80000) " +
            "  SELECT x FROM cnt" +
            ") WHERE x = 80000";

    public static void main(String[] args) throws Exception {
        if (args.length >= 3 && "--child".equals(args[0])) {
            runChild(Paths.get(args[1]), Paths.get(args[2]));
            return;
        }
        if (args.length < 2) {
            System.err.println("Usage: TwoJvmDemo <liblockscope.so> <dbPath>");
            System.exit(1);
        }
        runParent(Paths.get(args[0]), Paths.get(args[1]));
    }

    private static void runChild(Path libPath, Path dbPath) throws Exception {
        LockScope.install(libPath, true);
        try (LockScopeConnection c = LockScope.open(dbPath, "jvm-holder", 3000)) {
            c.connection().setAutoCommit(false);
            c.executeUpdate("INSERT INTO items(worker, seq) VALUES('holder', 0)");
            long t0 = System.nanoTime();
            System.out.println("READY connId=" + c.connId());
            System.out.flush();
            while (System.nanoTime() - t0 < 1_250_000_000L) {
                c.executeUpdate(WORK_SQL);
            }
            c.connection().commit();
        }
    }

    private static void runParent(Path libPath, Path dbPath) throws Exception {
        LockScope.install(libPath, true);

        // Initialize DB in WAL mode
        try (LockScopeConnection init = LockScope.open(dbPath, "jvm-init", 3000)) {
            init.execute("PRAGMA journal_mode=WAL");
            init.execute("CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT, worker TEXT, seq INT)");
        }

        String javaBin = Paths.get(System.getProperty("java.home"), "bin", "java").toString();
        String cp = System.getProperty("java.class.path");

        ProcessBuilder pb = new ProcessBuilder(
                javaBin, "-cp", cp, "TwoJvmDemo", "--child",
                libPath.toAbsolutePath().toString(),
                dbPath.toAbsolutePath().toString()
        );
        pb.redirectError(ProcessBuilder.Redirect.INHERIT);
        Process child = pb.start();
        try {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(child.getInputStream()))) {
                String line = br.readLine();
                if (line == null || !line.startsWith("READY")) {
                    throw new RuntimeException("Child JVM did not signal READY: " + line);
                }
                System.out.println("Child signaled: " + line);

                try (LockScopeConnection waiter = LockScope.open(dbPath, "jvm-waiter", 5000)) {
                    System.out.println("jvm-waiter connId=" + waiter.connId());
                    waiter.executeUpdate("INSERT INTO items(worker, seq) VALUES('waiter', 1)");
                }
            }

            int rc = child.waitFor();
            if (rc != 0) {
                throw new RuntimeException("Child JVM exited with code " + rc);
            }
        } finally {
            if (child.isAlive()) {
                child.destroyForcibly();
            }
        }
        System.out.println("TwoJvmDemo OK");
    }
}
