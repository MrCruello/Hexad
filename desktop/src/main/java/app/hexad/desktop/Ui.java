package app.hexad.desktop;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dialog;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;

import app.hexad.core.HexadException;

/** Small building blocks shared by all pages. */
final class Ui {
    static final int GAP = 10;

    enum Tone { PLAIN, GOOD, WARN, BAD }

    private Ui() { }

    static boolean dark() { return com.formdev.flatlaf.FlatLaf.isLafDark(); }

    static Color accent() { return dark() ? new Color(0x7FB2EE) : new Color(0x1D4E89); }

    static Color back(Tone t) {
        return switch (t) {
            case GOOD -> dark() ? new Color(0x17342A) : new Color(0xE2F3E9);
            case WARN -> dark() ? new Color(0x3A2D12) : new Color(0xFDF0D3);
            case BAD -> dark() ? new Color(0x431D20) : new Color(0xFDE6E5);
            case PLAIN -> UIManager.getColor("TextField.background");
        };
    }

    static Color ink(Tone t) {
        return switch (t) {
            case GOOD -> dark() ? new Color(0x7FD6A5) : new Color(0x14693F);
            case WARN -> dark() ? new Color(0xF0C46B) : new Color(0x7A4B00);
            case BAD -> dark() ? new Color(0xFF9C98) : new Color(0xA11D24);
            case PLAIN -> UIManager.getColor("Label.foreground");
        };
    }

    /** Swing renders any label text that starts with "&lt;html&gt;". Names from keys must stay plain text. */
    static <T extends JComponent> T noHtml(T c) {
        c.putClientProperty("html.disable", Boolean.TRUE);
        return c;
    }

    static JLabel label(String text) { return noHtml(new JLabel(text)); }

    static JLabel title(String text) {
        JLabel l = label(text);
        l.putClientProperty("FlatLaf.styleClass", "h1");
        return l;
    }

    static JLabel bold(String text) {
        JLabel l = label(text);
        l.setFont(l.getFont().deriveFont(Font.BOLD));
        return l;
    }

    /** Text that wraps and can be selected, but not changed. */
    static JTextArea text(String s) {
        JTextArea a = new JTextArea(s);
        a.setEditable(false);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setOpaque(false);
        a.setBorder(null);
        a.setFont(UIManager.getFont("Label.font"));
        a.setColumns(28);
        return a;
    }

    static JTextArea hint(String s) {
        JTextArea a = text(s);
        a.setForeground(UIManager.getColor("Label.disabledForeground"));
        a.setFocusable(false);
        return a;
    }

    static JPanel note(Tone tone, String title, String body) {
        JPanel p = new JPanel(new BorderLayout(0, 2));
        p.setBackground(back(tone));
        p.setBorder(BorderFactory.createEmptyBorder(9, 12, 9, 12));
        JTextArea b = text(body == null ? title : body);
        b.setForeground(ink(tone));
        if (body != null) {
            JTextArea t = text(title);
            t.setFont(t.getFont().deriveFont(Font.BOLD));
            t.setForeground(ink(tone));
            p.add(t, BorderLayout.NORTH);
        }
        p.add(b);
        p.getAccessibleContext().setAccessibleName(body == null ? title : title + ". " + body);
        return p;
    }

    static JTextArea code(int rows) {
        JTextArea a = new JTextArea(rows, 44);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, UIManager.getFont("Label.font").getSize()));
        a.setMargin(new Insets(6, 8, 6, 8));
        return a;
    }

    static JButton button(String text, Runnable action) {
        JButton b = new JButton(text);
        b.addActionListener(e -> action.run());
        return b;
    }

    static JButton mainButton(String text, Runnable action) {
        JButton b = button(text, action);
        b.putClientProperty("JButton.buttonType", "default");
        b.setBackground(accent());
        b.setForeground(dark() ? new Color(0x0D1826) : Color.WHITE);
        b.setFont(b.getFont().deriveFont(Font.BOLD));
        return b;
    }

    static JPanel row(Component... cs) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEADING, 8, 4)) {
            // FlowLayout reports one line's height even when it wraps; ask for what the width really needs.
            @Override public Dimension getPreferredSize() {
                Dimension d = super.getPreferredSize();
                int w = getWidth();
                if (w <= 0 || w >= d.width) return d;
                int x = 8, h = 4, line = 0;
                for (Component c : getComponents()) {
                    if (!c.isVisible()) continue;
                    Dimension s = c.getPreferredSize();
                    if (x + s.width + 8 > w && x > 8) { h += line + 4; x = 8; line = 0; }
                    x += s.width + 8;
                    line = Math.max(line, s.height);
                }
                return new Dimension(d.width, h + line + 4);
            }
        };
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(0, -8, 0, 0));
        for (Component c : cs) if (c != null) p.add(c);
        return p;
    }

    /** A column of components, each as wide as the column. */
    static class Column extends JPanel implements javax.swing.Scrollable {
        private static final long serialVersionUID = 1L;
        private int next;

        Column() { super(new GridBagLayout()); setOpaque(false); }

        Column put(Component c) { return put(c, 0); }

        Column put(Component c, double weight) {
            GridBagConstraints g = new GridBagConstraints();
            g.gridx = 0;
            g.gridy = next++;
            g.weightx = 1;
            g.weighty = weight;
            g.fill = weight > 0 ? GridBagConstraints.BOTH : GridBagConstraints.HORIZONTAL;
            g.insets = new Insets(g.gridy == 0 ? 0 : GAP, 0, 0, 0);
            add(c, g);
            return this;
        }

        /** Pushes everything above to the top. */
        Column end() { return put(javax.swing.Box.createGlue(), 1); }

        void clear() { removeAll(); next = 0; }

        @Override public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }
        @Override public int getScrollableUnitIncrement(java.awt.Rectangle r, int o, int d) { return 18; }
        @Override public int getScrollableBlockIncrement(java.awt.Rectangle r, int o, int d) { return r.height - 18; }
        @Override public boolean getScrollableTracksViewportWidth() { return true; }
        @Override public boolean getScrollableTracksViewportHeight() {
            return getParent() != null && getParent().getHeight() > getPreferredSize().height;
        }
    }

    static javax.swing.JScrollPane scroll(Component c) {
        javax.swing.JScrollPane s = new javax.swing.JScrollPane(c,
            javax.swing.JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED, javax.swing.JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        if (c instanceof Column) {
            s.setBorder(null);
            s.getViewport().setOpaque(false);
            s.setOpaque(false);
        }
        return s;
    }

    static JPanel field(String name, JComponent input) {
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setOpaque(false);
        JLabel l = bold(name);
        l.setLabelFor(input);
        input.getAccessibleContext().setAccessibleName(name);
        p.add(l, BorderLayout.NORTH);
        p.add(input);
        return p;
    }

    static JPasswordField secret() {
        JPasswordField f = new JPasswordField(22);
        f.putClientProperty("FlatLaf.style", "showRevealButton: true");
        return f;
    }

    static void copy(String s) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(s), null);
    }

    static String message(Throwable e) {
        if (e instanceof HexadException) return e.getMessage();
        if (e instanceof OutOfMemoryError) return "There is not enough memory for this.";
        if (e instanceof java.io.IOException) return "Could not read or write a file: " + e.getMessage();
        return "Something went wrong: " + e;
    }

    /** Runs {@code job} off the event thread with a progress line in {@code out} and the button disabled. */
    static <T> void run(JButton b, Column out, String doing, Callable<T> job, Consumer<T> done) {
        b.setEnabled(false);
        out.clear();
        JProgressBar bar = new JProgressBar();
        bar.setIndeterminate(true);
        bar.setString(doing);
        bar.setStringPainted(true);
        out.put(bar);
        refresh(out);
        new SwingWorker<T, Void>() {
            @Override protected T doInBackground() throws Exception { return job.call(); }

            @Override protected void done() {
                b.setEnabled(true);
                out.clear();
                try {
                    done.accept(get());
                } catch (ExecutionException e) {
                    out.put(note(Tone.BAD, message(e.getCause()), null));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                refresh(out);
            }
        }.execute();
    }

    static void refresh(Component c) {
        c.revalidate();
        c.repaint();
        // Wrapped text only knows its height once it has a width, so lay out a second time.
        SwingUtilities.invokeLater(() -> { c.invalidate(); Container p = c.getParent(); if (p != null) p.validate(); });
    }

    interface Submit { void run() throws Exception; }

    /** A form dialog; without {@code ok} it can only be closed. It stays open and shows the message if {@code submit} fails. True once it succeeded. */
    static boolean dialog(Component owner, String title, JComponent body, String ok, Submit submit) {
        Window w = owner instanceof Window x ? x : SwingUtilities.getWindowAncestor(owner);
        JDialog d = new JDialog(w, title, Dialog.ModalityType.APPLICATION_MODAL);
        boolean[] result = new boolean[1];
        Column problem = new Column();
        JButton cancel = button(ok == null ? "Close" : "Cancel", d::dispose);
        JButton[] act = new JButton[1];
        act[0] = mainButton(ok == null ? "" : ok, () -> {
            if (submit == null) { result[0] = true; d.dispose(); return; }
            cancel.setEnabled(false);
            d.setDefaultCloseOperation(JDialog.DO_NOTHING_ON_CLOSE);
            run(act[0], problem, "Working…", () -> { submit.run(); return true; },
                r -> { result[0] = true; d.dispose(); });
            act[0].addPropertyChangeListener("enabled", e -> {
                cancel.setEnabled(true);
                d.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
                SwingUtilities.invokeLater(d::pack);
            });
            d.pack();
        });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 8, 0));
        buttons.add(cancel);
        if (ok != null) buttons.add(act[0]);
        Column all = new Column().put(title(title)).put(body).put(problem).put(buttons);
        all.setBorder(BorderFactory.createEmptyBorder(18, 20, 16, 20));
        d.setContentPane(all);
        d.getRootPane().setDefaultButton(ok == null ? cancel : act[0]);
        d.getRootPane().registerKeyboardAction(e -> { if (cancel.isEnabled()) d.dispose(); },
            javax.swing.KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ESCAPE, 0), JComponent.WHEN_IN_FOCUSED_WINDOW);
        d.pack();
        d.setSize(Math.max(480, d.getWidth()), d.getHeight());
        d.validate();
        d.pack();
        d.setLocationRelativeTo(w);
        d.setVisible(true);
        return result[0];
    }

    /** A tall dialog whose content scrolls. With {@code ok} null there is only a close button. */
    static void big(Component owner, String title, Column body, String ok, Runnable choice) {
        body.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 10));
        javax.swing.JScrollPane s = scroll(body);
        s.setPreferredSize(KeyDialogs.BIG);
        SwingUtilities.invokeLater(() -> { refresh(body); s.getVerticalScrollBar().setValue(0); });
        if (dialog(owner, title, s, ok, null) && choice != null) choice.run();
    }

    /** Shows entries as they are, without treating any as markup. */
    static <T> void plainText(javax.swing.JComboBox<T> box) {
        box.setRenderer((l, x, i, sel, focus) -> {
            JLabel r = label(String.valueOf(x));
            r.setOpaque(i >= 0);
            r.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
            r.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
            r.setForeground(sel && i >= 0 ? l.getSelectionForeground() : l.getForeground());
            return r;
        });
    }

    static boolean confirm(Component owner, String title, String text, String ok) {
        return dialog(owner, title, text(text), ok, null);
    }

    static void problem(Component owner, Throwable e) {
        dialog(owner, "That did not work", text(message(e)), "Close", null);
    }

    static File saveDialog(Component owner, File suggested) {
        JFileChooser c = new JFileChooser(suggested.getAbsoluteFile().getParentFile());
        c.setSelectedFile(suggested);
        while (c.showSaveDialog(owner) == JFileChooser.APPROVE_OPTION) {
            File f = c.getSelectedFile();
            if (!f.exists() || confirm(owner, "Replace the file?", f.getName() + " already exists.", "Replace")) return f;
        }
        return null;
    }

    /** {@code name} next to {@code source}, numbered if that exists. */
    static File free(File folder, String name) {
        File f = new File(folder, name);
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 2; f.exists(); i++) f = new File(folder, stem + " (" + i + ")" + ext);
        return f;
    }

    /** Two fields and an explicit way to have no passphrase. */
    static final class NewPassphrase extends Column {
        private static final long serialVersionUID = 1L;
        private final JPasswordField a = secret();
        private final JPasswordField b = secret();
        private final JCheckBox none = new JCheckBox("Use no passphrase");

        NewPassphrase(String name) {
            put(field(name, a));
            put(hint("Several random words work well. It cannot be reset if you forget it."));
            put(field("Repeat it", b));
            put(none);
            JTextArea warn = hint("Anyone who can read this computer's files or a copy of the key could then use it.");
            put(warn);
            none.addActionListener(e -> { a.setEnabled(!none.isSelected()); b.setEnabled(!none.isSelected()); });
        }

        char[] get() throws HexadException {
            if (none.isSelected()) return null;
            char[] p = a.getPassword();
            if (p.length == 0) throw invalid("Enter a passphrase, or tick \"Use no passphrase\".");
            if (!java.util.Arrays.equals(p, b.getPassword())) throw invalid("The two passphrases are different.");
            return p;
        }
    }

    static HexadException invalid(String s) { return new HexadException(HexadException.Kind.INVALID_INPUT, s); }
}
