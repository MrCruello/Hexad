package app.hexad.desktop;

import java.awt.BasicStroke;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Shape;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;

import javax.swing.Icon;

import app.hexad.core.KeyInfo;

/** Filled for post-quantum keys, half for partly, outline for classical, crossed when unusable. */
final class HexIcon implements Icon {
    private final int size;
    private final int level;

    HexIcon(int size, int level) { this.size = size; this.level = level; }

    int level() { return level; }

    static HexIcon of(KeyInfo k, int size) {
        if (k.status() != KeyInfo.Status.VALID) return new HexIcon(size, -1);
        return new HexIcon(size, k.postQuantum() ? 2 : k.postQuantumEncryption() || k.postQuantumSigning() ? 1 : 0);
    }

    static String describe(KeyInfo k) {
        if (k.status() != KeyInfo.Status.VALID) return status(k);
        String pq = k.postQuantum() ? "Post-quantum"
            : k.postQuantumEncryption() ? "Post-quantum encryption, classical signatures"
            : k.postQuantumSigning() ? "Classical encryption, post-quantum signatures" : "Classical";
        return k.deprecated() ? pq + ", deprecated" : pq;
    }

    static String status(KeyInfo k) {
        return switch (k.status()) {
            case VALID -> "";
            case EXPIRED -> "Expired";
            case REVOKED -> "Revoked";
            case INVALID -> "Not usable";
        };
    }

    static BufferedImage logo(int size) {
        BufferedImage i = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = i.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(new java.awt.Color(0x1D4E89));
        g.fill(hexagon(size, size * 0.46));
        g.setColor(java.awt.Color.WHITE);
        g.fill(hexagon(size, size * 0.21));
        g.dispose();
        return i;
    }

    private static Shape hexagon(double size, double r) {
        Path2D p = new Path2D.Double();
        for (int i = 0; i < 6; i++) {
            double a = Math.PI / 3 * i - Math.PI / 2;
            double x = size / 2 + r * Math.cos(a), y = size / 2 + r * Math.sin(a);
            if (i == 0) p.moveTo(x, y); else p.lineTo(x, y);
        }
        p.closePath();
        return p;
    }

    @Override public void paintIcon(Component c, Graphics g0, int x, int y) {
        Graphics2D g = (Graphics2D) g0.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.translate(x, y);
        g.setColor(Ui.accent());
        g.setStroke(new BasicStroke(size / 13f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        Shape h = hexagon(size, size * 0.43);
        if (level == 2) g.fill(h);
        g.draw(h);
        if (level == 1) { g.clip(new Rectangle2D.Double(0, 0, size / 2.0, size)); g.fill(h); }
        if (level == -1) {
            double a = size * 0.35, b = size * 0.65;
            g.draw(new Line2D.Double(a, a, b, b));
            g.draw(new Line2D.Double(b, a, a, b));
        }
        g.dispose();
    }

    @Override public int getIconWidth() { return size; }
    @Override public int getIconHeight() { return size; }
}
