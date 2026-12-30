import com.lockscope.LockScope;
import com.lockscope.LockScope.LockScopeConnection;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.SQLException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Two-thread same-JVM contention demo:
 * Thread A (java-writer-A) holds a WAL write transaction with active SQLite work
 * for ~1.25s; Thread B (java-writer-B) contends with busyTimeout=3000ms and succeeds.
 */
public final class TwoThreadDemo {
    private static final String WORK_SQL =
            "INSERT INTO items(worker, seq) " +
            "SELECT 'A', x FROM (" +
            "  WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 80000) " +
            "  SELECT x FROM cnt" +
            ") WHERE x = 80000";

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: TwoThreadDemo <liblockscope.so> <dbPath> [useVfsParam:true|false]");
            System.exit(1);
        }
        Path libPath = Paths.get(args[0]);
        Path dbPath = Paths.get(args[1]);
        boolean useVfsParam = args.length < 3 || Boolean.parseBoolean(args[2]);

        LockScope.install(libPath, !useVfsParam);

        // Initialize schema in WAL mode
        try (LockScopeConnection init = LockScope.open(dbPath, "java-init", 3000, useVfsParam)) {
            init.execute("PRAGMA journal_mode=WAL");
            init.execute("CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT, worker TEXT, seq INT)");
        }

        CountDownLatch holderInWrite = new CountDownLatch(1);
        AtomicReference<Throwable> errA = new AtomicReference<>();
        AtomicReference<Throwable> errB = new AtomicReference<>();

        Thread writerA = new Thread(() -> {
            try (LockScopeConnection c = LockScope.open(dbPath, "java-writer-A", 3000, useVfsParam)) {
                System.out.println("java-writer-A connId=" + c.connId());
                c.connection().setAutoCommit(false);
                c.executeUpdate("INSERT INTO items(worker, seq) VALUES('A', 0)");
                long t0 = System.nanoTime();
                holderInWrite.countDown();
                // Keep statement actively executing for ~1.25s so analyzer classifies long_write_transaction
                while (System.nanoTime() - t0 < 1_250_000_000L) {
                    c.executeUpdate(WORK_SQL);
                }
                c.connection().commit();
            } catch (Throwable t) {
                holderInWrite.countDown();
                errA.set(t);
            }
        }, "java-writer-A");

        Thread writerB = new Thread(() -> {
            try (LockScopeConnection c = LockScope.open(dbPath, "java-writer-B", 3000, useVfsParam)) {
                System.out.println("java-writer-B connId=" + c.connId());
                holderInWrite.await();
                c.executeUpdate("INSERT INTO items(worker, seq) VALUES('B', 1)");
            } catch (Throwable t) {
                errB.set(t);
            }
        }, "java-writer-B");

        writerA.start();
        writerB.start();
        writerA.join();
        writerB.join();

        if (errA.get() != null) throw new RuntimeException("writerA failed", errA.get());
        if (errB.get() != null) throw new RuntimeException("writerB failed", errB.get());

        System.out.println("TwoThreadDemo OK trace_dir=" + System.getenv("LOCKSCOPE_DIR"));
    }
}
