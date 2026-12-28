package app.hexad.desktop;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.datatransfer.DataFlavor;
import java.awt.dnd.DnDConstants;
import java.awt.dnd.DropTarget;
import java.awt.dnd.DropTargetAdapter;
import java.awt.dnd.DropTargetDropEvent;
import java.io.File;
import java.util.ArrayList;
import java.util.List;

import javax.swing.ButtonGroup;
import javax.swing.DefaultListModel;
import javax.swing.JFileChooser;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.JToggleButton;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

/** Text or files to work on, with drag and drop. */
final class Source extends JPanel {
    private static final long serialVersionUID = 1L;
    final JTextArea text = Ui.code(12);
    private final DefaultListModel<File> files = new DefaultListModel<>();
    private final JToggleButton asText = new JToggleButton("Text", true);
    private final JToggleButton asFiles;
    private final CardLayout cards = new CardLayout();
    private final JPanel body = new JPanel(cards);
    private final boolean many;
    private final transient Runnable changed;

    Source(String name, boolean many, Runnable changed) {
        super(new BorderLayout(0, Ui.GAP));
        this.many = many;
        this.changed = changed;
        asFiles = new JToggleButton(many ? "Files" : "File");
        setOpaque(false);
        ButtonGroup g = new ButtonGroup();
        g.add(asText);
        g.add(asFiles);
        asText.addActionListener(e -> mode(false));
        asFiles.addActionListener(e -> mode(true));
        text.getAccessibleContext().setAccessibleName(name);
        text.setLineWrap(true);
        text.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { changed.run(); }
            @Override public void removeUpdate(DocumentEvent e) { changed.run(); }
            @Override public void changedUpdate(DocumentEvent e) { }
        });
        JList<File> list = new JList<>(files);
        list.getAccessibleContext().setAccessibleName(name + ", files");
        list.setCellRenderer((l, f, i, sel, focus) -> {
            javax.swing.JLabel r = Ui.label(f.getName() + "   (" + f.getParent() + ")");
            r.setOpaque(true);
            r.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
            r.setForeground(sel ? l.getSelectionForeground() : l.getForeground());
            r.setBorder(javax.swing.BorderFactory.createEmptyBorder(4, 8, 4, 8));
            return r;
        });
        JPanel fp = new JPanel(new BorderLayout(0, 6));
        fp.setOpaque(false);
        fp.add(Ui.hint(many ? "Drop files here or choose them." : "Drop a file here or choose one."), BorderLayout.NORTH);
        fp.add(new javax.swing.JScrollPane(list));
        fp.add(Ui.row(Ui.button(many ? "Choose files…" : "Choose a file…", this::choose), Ui.button("Remove", () -> {
            for (File f : list.getSelectedValuesList()) files.removeElement(f);
            changed.run();
        })), BorderLayout.SOUTH);
        body.setOpaque(false);
        body.add(new javax.swing.JScrollPane(text), "text");
        body.add(fp, "files");
        add(Ui.row(asText, asFiles), BorderLayout.NORTH);
        add(body);
        DropTargetAdapter drop = new DropTargetAdapter() {
            @Override public void drop(DropTargetDropEvent e) {
                if (!e.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) { e.rejectDrop(); return; }
                e.acceptDrop(DnDConstants.ACTION_COPY);
                try {
                    List<File> l = new ArrayList<>();
                    for (Object o : (List<?>) e.getTransferable().getTransferData(DataFlavor.javaFileListFlavor)) {
                        l.add((File) o);
                    }
                    addFiles(l);
                    e.dropComplete(true);
                } catch (java.awt.datatransfer.UnsupportedFlavorException | java.io.IOException x) {
                    e.dropComplete(false);
                }
            }
        };
        for (java.awt.Component c : new java.awt.Component[] {this, list, text}) {
            c.setDropTarget(new DropTarget(c, DnDConstants.ACTION_COPY, drop));
        }
    }

    private void mode(boolean f) {
        (f ? asFiles : asText).setSelected(true);
        cards.show(body, f ? "files" : "text");
        changed.run();
    }

    private void choose() {
        JFileChooser c = new JFileChooser(files.isEmpty() ? null : files.get(0).getParentFile());
        c.setMultiSelectionEnabled(many);
        if (c.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            addFiles(many ? List.of(c.getSelectedFiles()) : List.of(c.getSelectedFile()));
        }
    }

    void addFiles(List<File> l) {
        if (!many) files.clear();
        for (File f : l) {
            if (f.isFile() && !files.contains(f) && (many || files.isEmpty())) files.addElement(f.getAbsoluteFile());
        }
        mode(true);
    }

    boolean isFiles() { return asFiles.isSelected(); }

    List<File> files() { return java.util.Collections.list(files.elements()); }
}
