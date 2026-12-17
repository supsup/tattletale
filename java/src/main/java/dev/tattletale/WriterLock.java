package dev.tattletale;

import dev.tattletale.Watch.Exit;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/** The lock file, unlike the pid file, must keep the same inode across restarts. */
record WriterLock(FileLock lease) implements AutoCloseable {
    private static final String FAILURE = "tattletale: cannot lock data directory";

    static WriterLock acquire(String dbPath) {
        Path db = Path.of(Paths.abspath(dbPath));
        FileChannel channel = null;
        boolean transferred = false;
        try {
            Path directory = db.getParent();
            if (directory == null) throw new Exit(FAILURE);
            Files.createDirectories(directory);
            Path file = directory.resolve("tattletale.lock");
            channel = FileChannel.open(file, Set.of(StandardOpenOption.CREATE, StandardOpenOption.READ,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                    || !Integer.valueOf(1).equals(Files.getAttribute(file, "unix:nlink", LinkOption.NOFOLLOW_LINKS)))
                throw new Exit(FAILURE);

            FileLock lease = channel.tryLock();
            ByteBuffer buffer = ByteBuffer.allocate(32);
            while (buffer.hasRemaining() && channel.read(buffer) > 0) { /* bounded local read */ }
            String previous = StandardCharsets.US_ASCII.decode(buffer.flip()).toString();
            if (lease == null) {
                String owner = previous.strip();
                throw new Exit("tattletale: watcher lock held by "
                        + (owner.matches("[0-9]{1,19}") ? "pid " + owner : "another process"));
            }
            if ((Files.exists(db) && Files.isSameFile(file, db)) || !previous.matches("(?:[0-9]{1,19}\\n?)?"))
                throw new Exit(FAILURE);
            ByteBuffer pid = StandardCharsets.US_ASCII.encode(ProcessHandle.current().pid() + "\n");
            channel.truncate(0);
            while (pid.hasRemaining()) channel.write(pid);
            transferred = true;
            return new WriterLock(lease);
        } catch (IOException | UnsupportedOperationException e) {
            throw new Exit(FAILURE);
        } finally {
            if (!transferred && channel != null) {
                try { channel.close(); } catch (IOException ignored) { /* preserve the refusal */ }
            }
        }
    }

    @Override public void close() throws IOException {
        lease.channel().close(); // also releases the record lock
    }
}
