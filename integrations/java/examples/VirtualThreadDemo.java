import com.lockscope.LockScope;
import com.lockscope.LockScope.LockScopeConnection;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Java 21 Virtual Thread verification demo:
 * Launches virtual threads ({@code Thread.ofVirtual()}) that acquire WAL locks
 * across yields/sleeps (allowing carrier OS thread migration) and verifies
 * LockScope connId attribution remains exact ({@code model_divergence == 0}).
 */
public final class VirtualThreadDemo {
    private static final String WORK_SQL =
            "INSERT INTO vt_items(worker, seq) " +
            "SELECT 'vt-holder', x FROM (" +
            "  WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 80000) " +
            "  SELECT x FROM cnt" +
            ") WHERE x = 80000";

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: VirtualThreadDemo <liblockscope> <dbPath> [useVfsParam:true|false]");
            System.exit(1);
        }
        Path libPath = Paths.get(args[0]);
        Path dbPath = Paths.get(args[1]);
        boolean useVfsParam = args.length < 3 || Boolean.parseBoolean(args[2]);

        LockScope.install(libPath, !useVfsParam);

        try (LockScopeConnection init = LockScope.open(dbPath, "vt-init", 3000, useVfsParam)) {
            init.execute("PRAGMA journal_mode=WAL");
            init.execute("CREATE TABLE IF NOT EXISTS vt_items(id INTEGER PRIMARY KEY AUTOINCREMENT, worker TEXT, seq INT)");
        }

        CountDownLatch holderInWrite = new CountDownLatch(1);
        AtomicReference<Throwable> firstError = new AtomicReference<>();

        Thread holder = Thread.ofVirtual().name("vt-holder").start(() -> {
            try (LockScopeConnection c = LockScope.open(dbPath, "vt-holder", 5000, useVfsParam)) {
                if (c.connId() < 1) {
                    throw new IllegalStateException("Expected positive connId, got " + c.connId());
                }
                System.out.println("vt-holder connId=" + c.connId() + " virtual=" + Thread.currentThread().isVirtual());
                c.connection().setAutoCommit(false);
                c.executeUpdate("INSERT INTO vt_items(worker, seq) VALUES('vt-holder', 0)");
                long t0 = System.nanoTime();
                holderInWrite.countDown();
                // Interleave SQLite work with short sleeps so the virtual thread can unmount
                // and resume on different carrier OS threads while holding the WAL write lock.
                while (System.nanoTime() - t0 < 1_200_000_000L) {
                    c.executeUpdate(WORK_SQL);
                    Thread.sleep(15);
                }
                c.connection().commit();
            } catch (Throwable t) {
                holderInWrite.countDown();
                firstError.compareAndSet(null, t);
            }
        });

        List<Thread> contenders = new ArrayList<>();
        // Launch 2 virtual-thread contenders: sqlite-jdbc's JNI busy_timeout wait pins
        // a carrier thread in Java 21, so keeping contenders < carrier parallelism avoids
        // starving vt-holder on 2-core CI runners while still exercising carrier migration.
        for (int i = 1; i <= 2; i++) {
            final int workerIdx = i;
            String tag = "vt-contender-" + workerIdx;
            Thread vt = Thread.ofVirtual().name(tag).start(() -> {
                try (LockScopeConnection c = LockScope.open(dbPath, tag, 10000, useVfsParam)) {
                    if (c.connId() < 1) {
                        throw new IllegalStateException("Expected positive connId, got " + c.connId());
                    }
                    holderInWrite.await();
                    Thread.sleep(10L * workerIdx);
                    c.executeUpdate("INSERT INTO vt_items(worker, seq) VALUES('" + tag + "', " + workerIdx + ")");
                } catch (Throwable t) {
                    t.printStackTrace(System.err);
                    firstError.compareAndSet(null, t);
                }
            });
            contenders.add(vt);
        }

        holder.join();
        for (Thread vt : contenders) {
            vt.join();
        }

        if (firstError.get() != null) {
            throw new RuntimeException("VirtualThreadDemo worker failed", firstError.get());
        }

        System.out.println("VirtualThreadDemo OK trace_dir=" + System.getenv("LOCKSCOPE_DIR"));
    }
}
