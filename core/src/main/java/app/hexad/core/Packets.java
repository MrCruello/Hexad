package app.hexad.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.Packet;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyEncSessionPacket;
import org.bouncycastle.bcpg.UnknownBCPGKey;

/**
 * Prepares OpenPGP data for BouncyCastle, which gives up where RFC 9580 asks to carry on. Padding, markers and
 * unknown non-critical packets are left out, as are signatures, subkeys and session-key packets of an
 * unknown kind (sections 4.3, 5.2.5 and 5.14). An unknown critical packet is an error.
 */
final class Packets extends InputStream {
    /** No honest signature or session-key packet comes near this. */
    private static final int MAX_SMALL = 4 << 20;

    private static final int MAX_SESSION_KEYS = 10_000;

    private final InputStream in;
    private final List<byte[]> sessionKeys = new ArrayList<>();
    private byte[] ready = new byte[0];
    private int at;
    private long left;
    private boolean partial;
    private boolean toEnd;

    private Packets(InputStream in) { this.in = in; }

    /** Binary packets, as found inside a message. */
    static InputStream of(InputStream packets) { return new Packets(packets); }

    /** Armored or binary data. */
    static InputStream open(InputStream data) throws IOException {
        InputStream b = data.markSupported() ? data : new BufferedInputStream(data, 1 << 16);
        b.mark(1);
        int first = b.read();
        b.reset();
        return new Packets(first >= 0 && (first & 0x80) == 0 ? new Dearmor(b) : b);
    }

    @Override public int read() throws IOException {
        byte[] one = new byte[1];
        return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
    }

    @Override public int read(byte[] b, int off, int len) throws IOException {
        if (len == 0) return 0;
        while (at == ready.length && left == 0 && !toEnd) {
            if (partial) nextLength();
            else if (!nextPacket()) return -1;
        }
        if (at < ready.length) {
            int n = Math.min(len, ready.length - at);
            System.arraycopy(ready, at, b, off, n);
            at += n;
            return n;
        }
        int n = in.read(b, off, toEnd ? len : (int) Math.min(len, left));
        if (n < 0) {
            if (toEnd) return -1;
            throw new EOFException("the data is cut off");
        }
        if (!toEnd) left -= n;
        return n;
    }

    @Override public void close() throws IOException { in.close(); }

    private void give(byte[] data) { ready = data; at = 0; }

    private int octet() throws IOException {
        int b = in.read();
        if (b < 0) throw new EOFException("the data is cut off");
        return b;
    }

    private long number(int octets, ByteArrayOutputStream raw) throws IOException {
        long n = 0;
        for (int i = 0; i < octets; i++) {
            int b = octet();
            raw.write(b);
            n = n << 8 | b;
        }
        return n;
    }

    /** Reads a new-format length into {@link #left} and {@link #partial}. */
    private void length(ByteArrayOutputStream raw) throws IOException {
        int b = octet();
        raw.write(b);
        partial = b >= 224 && b < 255;
        if (b < 192) left = b;
        else if (b < 224) left = ((b - 192) << 8) + number(1, raw) + 192;
        else left = b == 255 ? number(4, raw) : 1L << (b & 31);
    }

    private void nextLength() throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        length(raw);
        give(raw.toByteArray());
    }

    /** Sets up the next packet that is to be passed on; false at the end of the data. */
    private boolean nextPacket() throws IOException {
        for (;;) {
            int head = in.read();
            if (head < 0) return release(0, new byte[0]);
            if ((head & 0x80) == 0) throw new IOException("unexpected data between packets");
            ByteArrayOutputStream raw = new ByteArrayOutputStream();
            raw.write(head);
            int tag;
            if ((head & 0x40) != 0) {
                tag = head & 0x3F;
                length(raw);
            } else {
                tag = (head >> 2) & 15;
                int kind = head & 3;
                toEnd = kind == 3;
                left = toEnd ? 0 : number(1 << kind, raw);
            }
            if (tag == 10 || tag == 21 || tag >= 40) {
                body(Integer.MAX_VALUE, null);
            } else if (tag == 0 || tag > 21 || tag == 15 || tag == 16) {
                throw new IOException("unknown critical packet of type " + tag);
            } else if (tag <= 4 || tag == 7 || tag == 14) {
                ByteArrayOutputStream whole = new ByteArrayOutputStream();
                body(MAX_SMALL, whole);
                byte[] p = packet(tag, whole.toByteArray());
                if (!readable(p)) continue;
                if (tag == 1 || tag == 3) {
                    sessionKeys.add(p);
                    if (sessionKeys.size() > MAX_SESSION_KEYS) throw new IOException("too many recipients");
                    continue;
                }
                return release(0, p);
            } else {
                int version = 0;
                if (tag == 18 && left > 0) {
                    version = octet();
                    raw.write(version);
                    left--;
                }
                return release(version, raw.toByteArray());
            }
        }
    }

    /**
     * Passes on the session keys held back so far, then {@code next}. A session key for the other version of the
     * content must not count (section 10.3.2.1), and the content's version is only known now.
     */
    private boolean release(int contentVersion, byte[] next) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] k : sessionKeys) {
            if (contentVersion == 0 || (k[6] == 6) == (contentVersion == 2)) out.write(k);
        }
        sessionKeys.clear();
        out.write(next);
        give(out.toByteArray());
        return ready.length > 0;
    }

    /** Reads the rest of the current packet, in all its parts. */
    private void body(int max, ByteArrayOutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        long total = 0;
        for (;;) {
            while (left > 0 || toEnd) {
                int n = in.read(buf, 0, toEnd ? buf.length : (int) Math.min(buf.length, left));
                if (n < 0) {
                    if (!toEnd) throw new EOFException("the data is cut off");
                    toEnd = false;
                    return;
                }
                if (!toEnd) left -= n;
                total += n;
                if (total > max) throw new IOException("a packet is too large");
                if (out != null) out.write(buf, 0, n);
            }
            if (!partial) return;
            length(new ByteArrayOutputStream());
        }
    }

    static byte[] packet(int tag, byte[] body) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(body.length + 6);
        out.write(0xC0 | tag);
        out.write(0xFF);
        for (int s = 24; s >= 0; s -= 8) out.write(body.length >> s);
        out.write(body, 0, body.length);
        return out.toByteArray();
    }

    private static boolean readable(byte[] packet) {
        try {
            if (!numbersFit(packet)) return false;
            if ((packet[0] & 0x3F) == 2) return Pgp.IMPL.pgpObjectFactory(new ByteArrayInputStream(packet)).nextObject() != null;
            Packet p = new BCPGInputStream(new ByteArrayInputStream(packet)).readPacket();
            if (p instanceof SecretKeyPacket) p = ((SecretKeyPacket) p).getPublicKeyPacket();
            if (p instanceof SymmetricKeyEncSessionPacket) {
                SymmetricKeyEncSessionPacket k = (SymmetricKeyEncSessionPacket) p;
                return k.getVersion() < 6 || Rules.strongS2k(k.getS2K());
            }
            return p != null && !(p instanceof PublicKeyPacket && ((PublicKeyPacket) p).getKey() instanceof UnknownBCPGKey);
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /** Section 3.2: the numbers in version 6 packets have no leading zeros and leave no gap. */
    private static boolean numbersFit(byte[] p) {
        int tag = p[0] & 0x3F;
        if (tag > 2 || p.length < 10 || p[6] != 6) return true;
        try {
            int at;
            int count;
            if (tag == 2) {
                int algorithm = p[8];
                at = 10;
                for (int i = 0; i < 2; i++) at = Math.addExact(at, Math.addExact(4, Math.toIntExact(number(p, at, 4))));
                at += 2;
                at += 1 + (p[at] & 0xFF);
                count = algorithm == 1 || algorithm == 3 ? 1 : algorithm == 17 || algorithm == 19 ? 2 : 0;
            } else {
                at = 8 + (p[7] & 0xFF);
                int algorithm = p[at++];
                count = algorithm == 1 || algorithm == 2 ? 1 : 0;
            }
            if (count == 0) return true;
            while (count-- > 0) {
                int bits = (int) number(p, at, 2);
                int end = at + 2 + (bits + 7) / 8;
                if (end > p.length || new BigInteger(1, Arrays.copyOfRange(p, at + 2, end)).bitLength() != bits) return false;
                at = end;
            }
            return at == p.length;
        } catch (ArithmeticException | IndexOutOfBoundsException e) {
            return false;
        }
    }

    private static long number(byte[] p, int at, int octets) {
        long n = 0;
        for (int i = 0; i < octets; i++) n = n << 8 | p[at + i] & 0xFF;
        return n;
    }

    /**
     * The first armored block of a text. The checksum is ignored whatever it says (RFC 9580, section 6.1), and so
     * are blanks. BouncyCastle does neither.
     */
    private static final class Dearmor extends InputStream {
        private final InputStream in;
        private final byte[] buf = new byte[1 << 16];
        private int pos;
        private int end;
        private int bits;
        private int have;
        private boolean tail;
        private boolean done;

        Dearmor(InputStream in) throws IOException {
            this.in = in;
            String l;
            do {
                l = line();
                if (l == null) throw new IOException("no OpenPGP data was found");
            } while (!l.contains("-----BEGIN PGP "));
            do {
                l = line();
                if (l == null) throw new EOFException("the last line is missing");
            } while (!l.isBlank() && l.contains(":"));
            // A block without its blank line still has its data.
            if (!l.isBlank()) pending = l;
        }

        private String pending = "";
        private int pendingAt;

        private int next() throws IOException {
            if (pendingAt < pending.length()) return pending.charAt(pendingAt++);
            if (pos == end) {
                pos = 0;
                end = in.read(buf, 0, buf.length);
                if (end <= 0) { end = 0; return -1; }
            }
            return buf[pos++] & 0xFF;
        }

        private String line() throws IOException {
            StringBuilder sb = new StringBuilder();
            for (int c; (c = next()) != '\n'; ) {
                if (c < 0) return sb.length() == 0 ? null : sb.toString();
                // Longer lines occur in the text around a block; their end does not matter.
                if (sb.length() < 4096) sb.append((char) c);
            }
            return sb.toString();
        }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            int n = 0;
            while (n < len && !done) {
                int c = next();
                if (c < 0) throw new EOFException("the last line is missing");
                int v = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26
                    : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
                if (c == '-') done = true;
                else if (c == '=') tail = true;
                else if (v >= 0 && !tail) {
                    bits = bits << 6 | v;
                    have += 6;
                    if (have >= 8) {
                        have -= 8;
                        b[off + n++] = (byte) (bits >> have);
                    }
                }
            }
            return n == 0 && len > 0 ? -1 : n;
        }
    }
}
