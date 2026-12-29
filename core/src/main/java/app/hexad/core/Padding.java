package app.hexad.core;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.SecureRandom;

/** Counts what is written and ends it with a padding packet (RFC 9580, section 5.14). */
final class Padding extends FilterOutputStream {
    private static final int HEADER = 6;
    private static final int LEAST = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private long written;

    Padding(OutputStream out) { super(out); }

    @Override public void write(int b) throws IOException {
        out.write(b);
        written++;
    }

    @Override public void write(byte[] b, int off, int len) throws IOException {
        out.write(b, off, len);
        written += len;
    }

    /**
     * The size to round up to. Only the few leading bits of it depend on the content, so it gives away very little, and
     * it is at most 12 percent larger ("Padme", from the paper on PURBs).
     */
    static long rounded(long size) {
        if (size <= LEAST) return LEAST;
        int e = 63 - Long.numberOfLeadingZeros(size);
        long mask = (1L << e - (32 - Integer.numberOfLeadingZeros(e))) - 1;
        return size + mask & ~mask;
    }

    void finish() throws IOException {
        long n = rounded(written + HEADER) - written - HEADER;
        out.write(new byte[] {(byte) 0xd5, (byte) 0xff, (byte) (n >> 24), (byte) (n >> 16), (byte) (n >> 8), (byte) n});
        byte[] b = new byte[8192];
        while (n > 0) {
            RANDOM.nextBytes(b);
            int part = (int) Math.min(n, b.length);
            out.write(b, 0, part);
            n -= part;
        }
    }
}
