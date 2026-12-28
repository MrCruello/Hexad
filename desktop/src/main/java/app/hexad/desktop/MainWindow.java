package app.hexad.desktop;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Dimension;
import java.io.File;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.prefs.Preferences;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.FlatLightLaf;

import app.hexad.core.Engine;
import app.hexad.core.Keyring;

/** The window: sections on the left, the chosen page on the right. */
final class MainWindow extends JFrame {
    private static final long serialVersionUID = 1L;
    private static final Preferences PREFS = Preferences.userRoot().node("hexad");

    final transient Keyring ring;
    final transient Engine engine;
    private final CardLayout cards = new CardLayout();
    private final JPanel body = new JPanel(cards);
    private final Map<String, JToggleButton> tabs = new LinkedHashMap<>();
    private final transient Map<String, Page> pages = new LinkedHashMap<>();

    /** A page rebuilds what depends on the keyring each time it is shown. */
    interface Page { void shown(); }

    static void theme(boolean dark) {
        UIManager.put("Component.focusWidth", 2);
        UIManager.put("Component.arc", 8);
        UIManager.put("Button.arc", 8);
        UIManager.put("Button.margin", new java.awt.Insets(5, 14, 5, 14));
        UIManager.put("TextComponent.arc", 8);
        FlatLaf.setGlobalExtraDefaults(Map.of("@accentColor", dark ? "#7FB2EE" : "#1D4E89"));
        if (dark) FlatDarkLaf.setup(); else FlatLightLaf.setup();
    }

    static void start(List<File> open) {
        SwingUtilities.invokeLater(() -> {
            theme(PREFS.getBoolean("dark", false));
            try {
                Keyring ring = new Keyring(Cli.defaultHome());
                MainWindow w = new MainWindow(ring);
                w.setVisible(true);
                if (!ring.loadProblems().isEmpty()) {
                    Ui.dialog(w, "Some stored keys could not be read",
                        Ui.text(String.join("\n", ring.loadProblems())), "Close", null);
                }
                if (!open.isEmpty()) w.open(open.get(0));
            } catch (java.io.IOException e) {
                Ui.problem(new JFrame(), e);
                System.exit(2);
            }
        });
    }

    MainWindow(Keyring ring) {
        super(Main.NAME);
        this.ring = ring;
        this.engine = new Engine(ring);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setIconImages(List.of(HexIcon.logo(16), HexIcon.logo(32), HexIcon.logo(64), HexIcon.logo(256)));
        build(ring.list().isEmpty() ? "Keys" : "Encrypt");
        setMinimumSize(new Dimension(820, 560));
        setSize(1080, 740);
        setLocationRelativeTo(null);
    }

    private void build(String first) {
        JPanel nav = new JPanel();
        nav.setLayout(new BoxLayout(nav, BoxLayout.Y_AXIS));
        nav.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(0, 0, 0, 1, UIManager.getColor("Component.borderColor")),
            BorderFactory.createEmptyBorder(16, 12, 14, 12)));
        JLabel brand = Ui.title(Main.NAME);
        brand.setIcon(new HexIcon(26, 2));
        brand.setIconTextGap(9);
        nav.add(brand);
        nav.add(Box.createVerticalStrut(14));
        ButtonGroup g = new ButtonGroup();
        body.removeAll();
        pages.clear();
        tabs.clear();
        page("Encrypt", new WritePage(this, false), nav, g);
        page("Decrypt", new ReadPage(this), nav, g);
        page("Sign", new WritePage(this, true), nav, g);
        page("Keys", new KeysPage(this), nav, g);
        nav.add(Box.createVerticalGlue());
        JCheckBox dark = new JCheckBox("Dark appearance", Ui.dark());
        dark.addActionListener(e -> {
            PREFS.putBoolean("dark", dark.isSelected());
            theme(dark.isSelected());
            build("Keys");
        });
        nav.add(dark);
        JPanel all = new JPanel(new BorderLayout());
        all.add(nav, BorderLayout.WEST);
        all.add(body);
        setContentPane(all);
        go(first);
        revalidate();
        repaint();
    }

    private <P extends JPanel & Page> void page(String name, P p, JPanel nav, ButtonGroup g) {
        JToggleButton b = new JToggleButton(name);
        b.setHorizontalAlignment(SwingConstants.LEADING);
        b.putClientProperty("JButton.buttonType", "toolBarButton");
        b.putClientProperty("FlatLaf.style", "toolbar.selectedBackground: " + (Ui.dark() ? "#7FB2EE" : "#1D4E89")
            + "; toolbar.selectedForeground: " + (Ui.dark() ? "#0D1826" : "#FFFFFF") + "; toolbar.margin: 9,14,9,14");
        b.setMaximumSize(new Dimension(180, 40));
        b.setPreferredSize(new Dimension(160, 40));
        b.addActionListener(e -> go(name));
        g.add(b);
        nav.add(b);
        nav.add(Box.createVerticalStrut(3));
        p.setBorder(BorderFactory.createEmptyBorder(18, 22, 18, 22));
        body.add(p, name);
        tabs.put(name, b);
        pages.put(name, p);
    }

    void go(String name) {
        tabs.get(name).setSelected(true);
        pages.get(name).shown();
        cards.show(body, name);
        setTitle(name + " - " + Main.NAME);
    }

    /** Opens a file handed over by the system, for example by double-clicking it. */
    void open(File f) {
        go("Decrypt");
        ((ReadPage) pages.get("Decrypt")).open(f);
    }
}
