package com.aegisj.gui;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.border.EmptyBorder;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FileDialog;
import java.awt.Font;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.GridLayout;
import java.awt.Point;
import java.awt.RenderingHints;
import java.awt.datatransfer.DataFlavor;
import java.awt.dnd.DnDConstants;
import java.awt.dnd.DropTarget;
import java.awt.dnd.DropTargetAdapter;
import java.awt.dnd.DropTargetDropEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.geom.RoundRectangle2D;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * AegisJ - Java Protection Studio.
 *
 * <p>A single-window Swing front end for {@code com.aegisj.AegisJ}. The protector itself runs in
 * a child JVM ({@link Headless}), so a crash or a cancel never takes the window down. The UI is
 * painted by hand: a dark surface, rounded cards, a gradient primary action, custom toggles and
 * a live console.</p>
 */
public final class AegisGui {

    // -----------------------------------------------------------------
    // Palette
    // -----------------------------------------------------------------

    static final Color BG = new Color(0x0E1116);
    static final Color SURFACE = new Color(0x151A21);
    static final Color SURFACE_2 = new Color(0x1B222C);
    static final Color TRACK = new Color(0x232B36);
    static final Color BORDER = new Color(0x273040);
    static final Color TEXT = new Color(0xE6EAF2);
    static final Color MUTED = new Color(0x8B95A7);
    static final Color DIM = new Color(0x5D6675);
    static final Color ACCENT = new Color(0x7C9CFF);
    static final Color ACCENT_2 = new Color(0x9B7CFF);
    static final Color GOOD = new Color(0x4ADE80);
    static final Color WARN = new Color(0xFBBF24);
    static final Color BAD = new Color(0xF87171);

    static final String UI_FAMILY = firstAvailable("Segoe UI", "Inter", "SF Pro Text",
            "Helvetica Neue", "SansSerif");
    static final String MONO_FAMILY = firstAvailable("Consolas", "JetBrains Mono", "Menlo",
            "Monospaced");

    static Font ui(int style, int size) {
        return new Font(UI_FAMILY, style, size);
    }

    static Font mono(int size) {
        return new Font(MONO_FAMILY, Font.PLAIN, size);
    }

    // -----------------------------------------------------------------
    // State
    // -----------------------------------------------------------------

    private final JFrame frame = new JFrame("AegisJ - Java Protection Studio");
    private final LogPane log = new LogPane();
    private final JLabel statusLabel = new JLabel("Idle");
    private final Bar progress = new Bar();
    private final FlatButton action = new FlatButton("Protect artifact", FlatButton.Kind.PRIMARY);
    private final DropZone drop = new DropZone();
    private final JTextField outputField = new JTextField();
    private final JTextField seedField = new JTextField();
    private final JPasswordField secretField = new JPasswordField();
    private final Map<String, Switch> toggles = new LinkedHashMap<>();
    private final Segmented profile = new Segmented(new String[]{"BALANCED", "HARD", "FORTRESS"}, 1);
    private final JLabel layerCount = new JLabel();

    private final JPanel resultCard = new JPanel(new BorderLayout(0, 12));
    private final JLabel resState = new JLabel("No build yet");
    private final JLabel resScore = new JLabel("-");
    private final JLabel resClasses = new JLabel("-");
    private final JLabel resSize = new JLabel("-");
    private final JLabel resTime = new JLabel("-");
    private final FlatButton openFolder = new FlatButton("Open folder", FlatButton.Kind.GHOST);

    private Path input;
    private Path output;
    private Process process;
    private long startedAt;
    private Timer ticker;
    private String lastVerification = "";
    private boolean dragging;

    private AegisGui() {
        build();
    }

    public static void main(String[] args) {
        System.setProperty("awt.useSystemAAFontSettings", "on");
        System.setProperty("swing.aatext", "true");
        SwingUtilities.invokeLater(() -> new AegisGui().show());
    }

    // -----------------------------------------------------------------
    // Window
    // -----------------------------------------------------------------

    private void build() {
        frame.setUndecorated(true);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setBackground(BG);

        JPanel root = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                aa(g2);
                g2.setColor(BG);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 18, 18);
                g2.dispose();
            }
        };
        root.setOpaque(false);
        root.setBorder(BorderFactory.createLineBorder(BORDER, 1));
        root.add(titleBar(), BorderLayout.NORTH);
        root.add(content(), BorderLayout.CENTER);
        root.add(footer(), BorderLayout.SOUTH);

        frame.setContentPane(root);
        frame.setSize(1180, 780);
        frame.setMinimumSize(new Dimension(1080, 700));
        frame.setLocationRelativeTo(null);

        frame.addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override
            public void componentResized(java.awt.event.ComponentEvent e) {
                shapeWindow();
            }
        });
        frame.addWindowListener(new WindowAdapter() {
            @Override
            public void windowOpened(WindowEvent e) {
                shapeWindow();
            }

            @Override
            public void windowClosing(WindowEvent e) {
                // Never leave an orphaned protector process behind.
                if (process != null) {
                    process.destroyForcibly();
                    process = null;
                }
            }
        });

        // Dropping a JAR anywhere on the window selects it.
        root.setDropTarget(new DropTarget(root, DnDConstants.ACTION_COPY, new DropTargetAdapter() {
            @Override
            public void drop(DropTargetDropEvent event) {
                try {
                    event.acceptDrop(DnDConstants.ACTION_COPY);
                    @SuppressWarnings("unchecked")
                    List<File> files = (List<File>) event.getTransferable()
                            .getTransferData(DataFlavor.javaFileListFlavor);
                    for (File file : files) {
                        if (file.getName().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                            selectInput(file.toPath());
                            break;
                        }
                    }
                    event.dropComplete(true);
                } catch (Exception ignored) {
                    event.dropComplete(false);
                }
            }
        }, true));

        seedField.setText(randomSeed());
        outputField.setText(Path.of(System.getProperty("user.home"), "protected.jar").toString());
        secretField.setEchoChar('*');
        refreshLayers();
    }

    private void show() {
        frame.setVisible(true);
        log.append("[gui] AegisJ Studio ready. Drop a JAR or use Browse.", LogPane.INFO);
        snapshotIfRequested();
    }

    /**
     * Development switch: with {@code -Daegisj.gui.snapshot=<file>} the window paints itself
     * into a PNG and exits. It lets a headless check prove that the custom paint works without
     * a human looking at the screen.
     */
    private void snapshotIfRequested() {
        String target = System.getProperty("aegisj.gui.snapshot");
        if (target == null || target.isBlank()) return;
        Timer shot = new Timer(900, e -> {
            try {
                java.awt.image.BufferedImage image = new java.awt.image.BufferedImage(
                        frame.getWidth(), frame.getHeight(),
                        java.awt.image.BufferedImage.TYPE_INT_ARGB);
                Graphics2D g = image.createGraphics();
                frame.paint(g);
                g.dispose();
                javax.imageio.ImageIO.write(image, "png", new File(target));
                System.out.println("[gui] snapshot " + target);
            } catch (Exception failure) {
                failure.printStackTrace();
            }
            System.exit(0);
        });
        shot.setRepeats(false);
        shot.start();
    }

    /** Rounds the window corners where the platform supports shaped windows. */
    private void shapeWindow() {
        try {
            frame.setShape(new RoundRectangle2D.Double(0, 0, frame.getWidth(),
                    frame.getHeight(), 18, 18));
        } catch (RuntimeException ignored) {
            // A platform without shaped-window support simply keeps square corners.
        }
    }

    // -----------------------------------------------------------------
    // Title bar
    // -----------------------------------------------------------------

    private JComponent titleBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setOpaque(false);
        bar.setBorder(new EmptyBorder(10, 16, 10, 12));

        JPanel left = new JPanel(new BorderLayout(10, 0));
        left.setOpaque(false);
        JComponent mark = new JComponent() {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                aa(g2);
                g2.setPaint(new GradientPaint(0, 0, ACCENT, getWidth(), getHeight(), ACCENT_2));
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.setColor(Color.WHITE);
                g2.setFont(ui(Font.BOLD, 11));
                g2.drawString("AJ", 4, 14);
                g2.dispose();
            }
        };
        mark.setPreferredSize(new Dimension(24, 22));

        JPanel names = new JPanel();
        names.setOpaque(false);
        names.setLayout(new BoxLayout(names, BoxLayout.Y_AXIS));
        JLabel title = new JLabel("AEGISJ");
        title.setFont(ui(Font.BOLD, 14));
        title.setForeground(TEXT);
        JLabel sub = new JLabel("Java protection studio");
        sub.setFont(ui(Font.PLAIN, 10));
        sub.setForeground(MUTED);
        names.add(title);
        names.add(sub);

        left.add(mark, BorderLayout.WEST);
        left.add(names, BorderLayout.CENTER);

        JPanel controls = new JPanel(new GridLayout(1, 3, 4, 0));
        controls.setOpaque(false);
        controls.add(new TitleButton(TitleButton.MINIMIZE));
        controls.add(new TitleButton(TitleButton.MAXIMIZE));
        controls.add(new TitleButton(TitleButton.CLOSE));
        controls.setPreferredSize(new Dimension(126, 30));

        bar.add(left, BorderLayout.WEST);
        bar.add(controls, BorderLayout.EAST);

        MouseAdapter drag = new MouseAdapter() {
            Point press;
            Point origin;

            @Override
            public void mousePressed(MouseEvent e) {
                press = e.getPoint();
                origin = frame.getLocation();
            }

            @Override
            public void mouseDragged(MouseEvent e) {
                if (press == null || origin == null) return;
                frame.setLocation(origin.x + e.getX() - press.x, origin.y + e.getY() - press.y);
            }

            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) toggleMaximise();
            }
        };
        bar.addMouseListener(drag);
        bar.addMouseMotionListener(drag);
        return bar;
    }

    private void toggleMaximise() {
        if ((frame.getExtendedState() & JFrame.MAXIMIZED_BOTH) != 0) {
            frame.setExtendedState(JFrame.NORMAL);
        } else {
            frame.setExtendedState(JFrame.MAXIMIZED_BOTH);
        }
    }

    // -----------------------------------------------------------------
    // Content
    // -----------------------------------------------------------------

    private JComponent content() {
        JPanel content = new JPanel(new BorderLayout(18, 0));
        content.setOpaque(false);
        content.setBorder(new EmptyBorder(2, 18, 14, 18));

        JPanel left = new JPanel();
        left.setOpaque(false);
        left.setLayout(new BoxLayout(left, BoxLayout.Y_AXIS));
        left.add(inputCard());
        left.add(Box.createVerticalStrut(14));
        left.add(outputCard());
        left.add(Box.createVerticalStrut(14));
        left.add(configCard());
        left.add(Box.createVerticalGlue());

        JPanel right = new JPanel(new BorderLayout(0, 14));
        right.setOpaque(false);
        right.setPreferredSize(new Dimension(470, 0));
        right.add(logCard(), BorderLayout.CENTER);
        right.add(resultPanel(), BorderLayout.SOUTH);

        content.add(transparentScroll(left), BorderLayout.CENTER);
        content.add(right, BorderLayout.EAST);
        return content;
    }

    // -----------------------------------------------------------------
    // Input
    // -----------------------------------------------------------------

    private JComponent inputCard() {
        Card card = new Card("INPUT", "The JAR that will be protected");
        card.addBody(drop);
        drop.setPreferredSize(new Dimension(0, 112));
        drop.onPick(this::selectInput);
        drop.onBrowse(this::chooseInput);
        return card;
    }

    private void chooseInput() {
        FileDialog dialog = new FileDialog(frame, "Choose a JAR to protect", FileDialog.LOAD);
        dialog.setFilenameFilter((dir, name) -> name.toLowerCase(Locale.ROOT).endsWith(".jar"));
        dialog.setVisible(true);
        if (dialog.getFile() != null) {
            selectInput(Path.of(dialog.getDirectory(), dialog.getFile()));
        }
    }

    private void selectInput(Path path) {
        if (path == null) return;
        input = path.toAbsolutePath().normalize();
        drop.setFile(input);
        String name = input.getFileName().toString();
        String suggested = name.toLowerCase(Locale.ROOT).endsWith(".jar")
                ? name.substring(0, name.length() - 4) + "-protected.jar"
                : name + "-protected.jar";
        Path parent = input.getParent() == null
                ? Path.of(System.getProperty("user.home")) : input.getParent();
        outputField.setText(parent.resolve(suggested).toString());
        log.append("[gui] input: " + input, LogPane.INFO);
    }

    // -----------------------------------------------------------------
    // Output
    // -----------------------------------------------------------------

    private JComponent outputCard() {
        Card card = new Card("OUTPUT", "Where the protected artifact is written");
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setOpaque(false);
        styleField(outputField);
        FlatButton browse = new FlatButton("Browse", FlatButton.Kind.GHOST);
        browse.addActionListener(e -> chooseOutput());
        row.add(outputField, BorderLayout.CENTER);
        row.add(browse, BorderLayout.EAST);
        card.addBody(row);
        return card;
    }

    private void chooseOutput() {
        FileDialog dialog = new FileDialog(frame, "Protected artifact", FileDialog.SAVE);
        dialog.setFile("protected.jar");
        dialog.setVisible(true);
        if (dialog.getFile() != null) {
            outputField.setText(Path.of(dialog.getDirectory(), dialog.getFile()).toString());
        }
    }

    // -----------------------------------------------------------------
    // Configuration
    // -----------------------------------------------------------------

    private JComponent configCard() {
        Card card = new Card("CONFIGURATION", "Baseline profile and per-layer switches");
        JPanel body = new JPanel();
        body.setOpaque(false);
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));

        body.add(configRow("Profile", profile, null));
        body.add(Box.createVerticalStrut(10));

        JPanel seedRow = new JPanel(new BorderLayout(8, 0));
        seedRow.setOpaque(false);
        styleField(seedField);
        FlatButton random = new FlatButton("Random", FlatButton.Kind.GHOST);
        random.addActionListener(e -> seedField.setText(randomSeed()));
        seedRow.add(seedField, BorderLayout.CENTER);
        seedRow.add(random, BorderLayout.EAST);
        body.add(configRow("Seed", seedRow, "Optional. Hex or decimal; blank lets the tool pick one."));
        body.add(Box.createVerticalStrut(10));

        JPanel secretRow = new JPanel(new BorderLayout(8, 0));
        secretRow.setOpaque(false);
        styleField(secretField);
        FlatButton reveal = new FlatButton("Show", FlatButton.Kind.GHOST);
        reveal.addActionListener(e -> {
            boolean hidden = secretField.getEchoChar() != (char) 0;
            secretField.setEchoChar(hidden ? (char) 0 : '*');
            reveal.setText(hidden ? "Hide" : "Show");
        });
        secretRow.add(secretField, BorderLayout.CENTER);
        secretRow.add(reveal, BorderLayout.EAST);
        body.add(configRow("Deployment secret", secretRow,
                "Required by FORTRESS. Passed as -Daegisj.key, never written to disk."));
        body.add(Box.createVerticalStrut(14));

        JPanel divider = new JPanel();
        divider.setOpaque(false);
        divider.setPreferredSize(new Dimension(0, 1));
        divider.setMaximumSize(new Dimension(Integer.MAX_VALUE, 1));
        divider.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER));
        body.add(divider);
        body.add(Box.createVerticalStrut(12));

        JPanel grid = new JPanel(new GridLayout(0, 2, 14, 8));
        grid.setOpaque(false);
        addToggle(grid, "rename", "Renaming", true);
        addToggle(grid, "trim", "Trim dead code", true);
        addToggle(grid, "constants", "Constant encryption", true);
        addToggle(grid, "controlFlow", "Control-flow", true);
        addToggle(grid, "virtualizer", "Virtualizer", true);
        addToggle(grid, "traps", "Decompiler traps", true);
        addToggle(grid, "extraction", "Method extraction", true);
        addToggle(grid, "indirection", "Access indirection", true);
        addToggle(grid, "ssa", "SSA slot splitting", true);
        addToggle(grid, "packing", "Parameter packing", true);
        addToggle(grid, "integrity", "Anti-tamper", true);
        addToggle(grid, "bait", "Bait and decoys", true);
        addToggle(grid, "packager", "Packager", true);
        addToggle(grid, "hideStructure", "Hide structure", true);
        body.add(grid);
        body.add(Box.createVerticalStrut(10));

        layerCount.setFont(ui(Font.PLAIN, 11));
        layerCount.setForeground(MUTED);
        body.add(layerCount);

        profile.onChange(index -> {
            if (index == 2) {
                statusLabel.setText("FORTRESS needs a deployment secret");
            } else if ("FORTRESS needs a deployment secret".equals(statusLabel.getText())) {
                statusLabel.setText("Idle");
            }
            refreshLayers();
        });

        card.addBody(body);
        return card;
    }

    private JComponent configRow(String label, JComponent control, String hint) {
        JPanel row = new JPanel(new BorderLayout(12, 4));
        row.setOpaque(false);
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, hint == null ? 34 : 52));
        JLabel name = new JLabel(label);
        name.setFont(ui(Font.PLAIN, 12));
        name.setForeground(MUTED);
        name.setPreferredSize(new Dimension(140, 28));
        row.add(name, BorderLayout.WEST);
        row.add(control, BorderLayout.CENTER);
        if (hint != null) {
            JLabel note = new JLabel(hint);
            note.setFont(ui(Font.PLAIN, 10));
            note.setForeground(DIM);
            note.setBorder(new EmptyBorder(0, 152, 0, 0));
            row.add(note, BorderLayout.SOUTH);
        }
        return row;
    }

    private void addToggle(JPanel grid, String key, String label, boolean on) {
        JPanel cell = new JPanel(new BorderLayout(8, 0));
        cell.setOpaque(false);
        Switch toggle = new Switch(on);
        toggle.addActionListener(e -> refreshLayers());
        JLabel name = new JLabel(label);
        name.setFont(ui(Font.PLAIN, 12));
        name.setForeground(TEXT);
        cell.add(toggle, BorderLayout.WEST);
        cell.add(name, BorderLayout.CENTER);
        toggles.put(key, toggle);
        grid.add(cell);
    }

    private void refreshLayers() {
        int on = 0;
        for (Switch toggle : toggles.values()) if (toggle.isSelected()) on++;
        layerCount.setText(on + " of " + toggles.size() + " layers enabled"
                + (profile.index() == 2 ? "  -  FORTRESS pins the strongest setting" : ""));
    }

    // -----------------------------------------------------------------
    // Log and result
    // -----------------------------------------------------------------

    private JComponent logCard() {
        Card card = new Card("CONSOLE", "Live output of the protection run");
        FlatButton clear = new FlatButton("Clear", FlatButton.Kind.GHOST);
        clear.addActionListener(e -> log.clear());
        card.addHeaderAction(clear);

        JScrollPane scroll = new JScrollPane(log);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setOpaque(false);
        scroll.getViewport().setOpaque(false);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        styleScrollBar(scroll.getVerticalScrollBar());
        card.addBody(scroll);
        return card;
    }

    private JComponent resultPanel() {
        resultCard.setOpaque(false);
        resultCard.setBorder(new EmptyBorder(16, 18, 16, 18));

        JPanel inner = new JPanel(new BorderLayout(0, 10));
        inner.setOpaque(false);

        JPanel head = new JPanel(new BorderLayout());
        head.setOpaque(false);
        JLabel title = new JLabel("RESULT");
        title.setFont(ui(Font.BOLD, 11));
        title.setForeground(MUTED);
        resState.setFont(ui(Font.PLAIN, 11));
        resState.setForeground(DIM);
        head.add(title, BorderLayout.WEST);
        head.add(resState, BorderLayout.EAST);

        JPanel grid = new JPanel(new GridLayout(2, 4, 12, 4));
        grid.setOpaque(false);
        grid.add(metric("SCORE", resScore));
        grid.add(metric("CLASSES", resClasses));
        grid.add(metric("SIZE", resSize));
        grid.add(metric("TIME", resTime));

        openFolder.setVisible(false);
        openFolder.addActionListener(e -> openOutputFolder());

        JPanel bottom = new JPanel(new BorderLayout());
        bottom.setOpaque(false);
        bottom.add(grid, BorderLayout.CENTER);
        bottom.add(openFolder, BorderLayout.SOUTH);

        inner.add(head, BorderLayout.NORTH);
        inner.add(bottom, BorderLayout.CENTER);
        resultCard.add(inner, BorderLayout.CENTER);
        resultCard.setMaximumSize(new Dimension(Integer.MAX_VALUE, 170));
        return new CardHost(resultCard);
    }

    private JComponent metric(String label, JLabel value) {
        JPanel cell = new JPanel();
        cell.setOpaque(false);
        cell.setLayout(new BoxLayout(cell, BoxLayout.Y_AXIS));
        JLabel name = new JLabel(label);
        name.setFont(ui(Font.PLAIN, 9));
        name.setForeground(DIM);
        value.setFont(ui(Font.BOLD, 16));
        value.setForeground(TEXT);
        cell.add(name);
        cell.add(value);
        return cell;
    }

    /** Wraps the result content in the same rounded card paint. */
    private static final class CardHost extends JPanel {
        CardHost(JComponent body) {
            setOpaque(false);
            setLayout(new BorderLayout());
            add(body, BorderLayout.CENTER);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = getHeight();
            g2.setColor(SURFACE);
            g2.fillRoundRect(0, 0, w - 1, h - 1, 16, 16);
            g2.setColor(BORDER);
            g2.drawRoundRect(0, 0, w - 1, h - 1, 16, 16);
            g2.dispose();
        }
    }

    private void openOutputFolder() {
        try {
            Path parent = output == null ? null : output.getParent();
            if (parent != null && Files.isDirectory(parent)) {
                Desktop.getDesktop().open(parent.toFile());
            }
        } catch (Exception failure) {
            log.append("[gui] cannot open the folder: " + failure.getMessage(), LogPane.ERROR);
        }
    }

    // -----------------------------------------------------------------
    // Footer and run
    // -----------------------------------------------------------------

    private JComponent footer() {
        JPanel footer = new JPanel(new BorderLayout(16, 0));
        footer.setOpaque(false);
        footer.setBorder(new EmptyBorder(6, 18, 14, 18));

        statusLabel.setFont(ui(Font.PLAIN, 12));
        statusLabel.setForeground(MUTED);
        statusLabel.setPreferredSize(new Dimension(340, 28));

        progress.setPreferredSize(new Dimension(0, 8));

        action.setPreferredSize(new Dimension(190, 42));
        action.addActionListener(e -> {
            if (process != null) {
                cancel();
            } else {
                run();
            }
        });

        JPanel right = new JPanel(new BorderLayout(10, 0));
        right.setOpaque(false);
        right.add(action, BorderLayout.CENTER);
        right.add(new ResizeGrip(), BorderLayout.EAST);

        footer.add(statusLabel, BorderLayout.WEST);
        footer.add(progress, BorderLayout.CENTER);
        footer.add(right, BorderLayout.EAST);
        return footer;
    }

    private void run() {
        statusLabel.setForeground(MUTED);
        resultCard.setVisible(false);

        if (input == null || !Files.isRegularFile(input)) {
            fail("Choose an input JAR first.");
            return;
        }
        String outText = outputField.getText().trim();
        if (outText.isEmpty()) {
            fail("Choose an output path first.");
            return;
        }
        output = Path.of(outText).toAbsolutePath().normalize();
        if (output.equals(input)) {
            fail("The output must be a different file from the input.");
            return;
        }
        String secret = new String(secretField.getPassword());
        boolean fortress = profile.index() == 2;
        if (fortress && secret.isEmpty()) {
            fail("FORTRESS binds the artifact to a deployment secret. Enter one.");
            return;
        }

        try {
            Path settings = Files.createTempFile("aegisj-studio-", ".properties");
            StringBuilder text = new StringBuilder();
            text.append("profile=").append(profile.value()).append('\n');
            text.append("seed=").append(seedField.getText().trim()).append('\n');
            // Properties.load treats a backslash as an escape, so paths are written with
            // forward slashes; Path.of accepts them on every platform.
            text.append("input=").append(input.toString().replace('\\', '/')).append('\n');
            text.append("output=").append(output.toString().replace('\\', '/')).append('\n');
            text.append("secret=").append(secret.replace("\\", "\\\\")).append('\n');
            for (Map.Entry<String, Switch> entry : toggles.entrySet()) {
                text.append(entry.getKey()).append('=')
                        .append(entry.getValue().isSelected()).append('\n');
            }
            Files.writeString(settings, text.toString(), StandardCharsets.UTF_8);

            List<String> command = new ArrayList<>();
            command.add(javaBinary());
            command.add("-cp");
            command.add(System.getProperty("java.class.path"));
            command.add("com.aegisj.gui.Headless");
            command.add(settings.toString());

            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            builder.directory(Path.of(System.getProperty("user.dir")).toFile());
            process = builder.start();

            log.append("", LogPane.PLAIN);
            log.append("[gui] profile " + profile.value() + "  seed " + seedField.getText().trim()
                    + "  layers " + enabledLayers(), LogPane.ACCENT);
            log.append("[gui] " + command.get(command.size() - 2) + " -> " + output,
                    LogPane.ACCENT);

            startedAt = System.nanoTime();
            action.setText("Cancel");
            action.setKind(FlatButton.Kind.DANGER);
            progress.setIndeterminate(true);
            startTicker();
            stream(process);
        } catch (Exception failure) {
            fail("Cannot start the protector: " + failure.getMessage());
        }
    }

    private void stream(Process running) {
        Thread reader = new Thread(() -> {
            try (BufferedReader in = new BufferedReader(new InputStreamReader(
                    running.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    String text = line;
                    if (text.contains("[aegisj] verification:")) lastVerification = text;
                    SwingUtilities.invokeLater(() -> log.append(text, classify(text)));
                }
            } catch (Exception ignored) {
                // The stream closes when the process is destroyed; the exit code below decides.
            }
            int code;
            try {
                code = running.waitFor();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                code = -1;
            }
            int exit = code;
            SwingUtilities.invokeLater(() -> finish(exit));
        }, "aegisj-studio-reader");
        reader.setDaemon(true);
        reader.start();
    }

    private void finish(int exit) {
        stopTicker();
        progress.setIndeterminate(false);
        action.setText("Protect artifact");
        action.setKind(FlatButton.Kind.PRIMARY);
        process = null;
        long millis = (System.nanoTime() - startedAt) / 1_000_000L;

        if (exit == 0 && output != null && Files.isRegularFile(output)) {
            statusLabel.setForeground(GOOD);
            statusLabel.setText("Protected in " + seconds(millis));
            resState.setText("SUCCESS");
            resState.setForeground(GOOD);
            resScore.setText(scoreFromReport());
            resClasses.setText(classCount(output));
            resSize.setText(bytes(Files.exists(output) ? sizeOf(output) : 0L));
            resTime.setText(seconds(millis));
            openFolder.setVisible(true);
            resultCard.setVisible(true);
            progress.setComplete();
            log.append("[gui] done in " + seconds(millis) + "  ->  " + output, LogPane.SUCCESS);
        } else {
            statusLabel.setForeground(BAD);
            statusLabel.setText(exit == 0 ? "Build produced no artifact" : "Failed (exit " + exit + ")");
            resState.setText("FAILED");
            resState.setForeground(BAD);
            resScore.setText("-");
            resClasses.setText("-");
            resSize.setText("-");
            resTime.setText(seconds(millis));
            openFolder.setVisible(false);
            resultCard.setVisible(true);
            progress.setFailed();
            log.append("[gui] the run did not produce an artifact (exit " + exit + ").",
                    LogPane.ERROR);
            if (!lastVerification.isEmpty()) {
                log.append("[gui] last verification: " + lastVerification, LogPane.ERROR);
            }
        }
    }

    private void cancel() {
        if (process == null) return;
        Process running = process;
        process = null;
        running.destroyForcibly();
        stopTicker();
        progress.setIndeterminate(false);
        progress.setFailed();
        action.setText("Protect artifact");
        action.setKind(FlatButton.Kind.PRIMARY);
        statusLabel.setForeground(WARN);
        statusLabel.setText("Cancelled");
        log.append("[gui] cancelled by the user.", LogPane.WARN);
    }

    private void fail(String message) {
        statusLabel.setForeground(BAD);
        statusLabel.setText(message);
        log.append("[gui] " + message, LogPane.ERROR);
    }

    private void startTicker() {
        stopTicker();
        ticker = new Timer(200, e -> {
            long millis = (System.nanoTime() - startedAt) / 1_000_000L;
            statusLabel.setForeground(ACCENT);
            statusLabel.setText("Protecting  -  " + seconds(millis));
        });
        ticker.start();
    }

    private void stopTicker() {
        if (ticker != null) {
            ticker.stop();
            ticker = null;
        }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private int enabledLayers() {
        int on = 0;
        for (Switch toggle : toggles.values()) if (toggle.isSelected()) on++;
        return on;
    }

    private String scoreFromReport() {
        try {
            Path report = output.resolveSibling(output.getFileName() + ".report.json");
            if (!Files.isRegularFile(report)) return "-";
            String json = Files.readString(report, StandardCharsets.UTF_8);
            Matcher matcher = Pattern.compile("\"score\"\\s*:\\s*\"?([0-9]+/[0-9]+)").matcher(json);
            if (matcher.find()) return matcher.group(1);
            return "-";
        } catch (Exception ignored) {
            return "-";
        }
    }

    private static String classCount(Path jar) {
        try (JarFile file = new JarFile(jar.toFile())) {
            int classes = 0;
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                if (entries.nextElement().getName().endsWith(".class")) classes++;
            }
            return String.valueOf(classes);
        } catch (Exception ignored) {
            return "-";
        }
    }

    private static long sizeOf(Path path) {
        try {
            return Files.size(path);
        } catch (Exception ignored) {
            return 0L;
        }
    }

    static String bytes(long value) {
        if (value < 1024) return value + " B";
        if (value < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", value / 1024.0);
        return String.format(Locale.ROOT, "%.1f MB", value / (1024.0 * 1024.0));
    }

    static String seconds(long millis) {
        long total = Math.max(0, millis) / 1000;
        return String.format(Locale.ROOT, "%02d:%02d", total / 60, total % 60);
    }

    private static String javaBinary() {
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        return Path.of(System.getProperty("java.home"), "bin",
                windows ? "java.exe" : "java").toString();
    }

    private static String randomSeed() {
        return "0x" + String.format(Locale.ROOT, "%016X", new Random().nextLong());
    }

    static int classify(String line) {
        String lower = line.toLowerCase(Locale.ROOT);
        if (lower.contains("failed") || lower.contains("exception")
                || lower.contains("error") || lower.contains("passed=false")) {
            return LogPane.ERROR;
        }
        if (lower.contains("passed=true") || lower.contains("self-test passed")
                || lower.startsWith("[gui] done")) {
            return LogPane.SUCCESS;
        }
        if (lower.contains("warn") || lower.contains("skip")) return LogPane.WARN;
        if (line.startsWith("[gui]")) return LogPane.ACCENT;
        if (line.startsWith("[aegisj]")) return LogPane.INFO;
        return LogPane.PLAIN;
    }

    // -----------------------------------------------------------------
    // Styling helpers
    // -----------------------------------------------------------------

    static void aa(Graphics2D g2) {
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL,
                RenderingHints.VALUE_STROKE_PURE);
    }

    static JScrollPane transparentScroll(JComponent body) {
        JScrollPane scroll = new JScrollPane(body);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setOpaque(false);
        scroll.getViewport().setOpaque(false);
        scroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.getVerticalScrollBar().setUnitIncrement(18);
        styleScrollBar(scroll.getVerticalScrollBar());
        return scroll;
    }

    static void styleScrollBar(JScrollBar bar) {
        bar.setOpaque(false);
        bar.setPreferredSize(new Dimension(8, 0));
        bar.setUI(new javax.swing.plaf.basic.BasicScrollBarUI() {
            @Override
            protected JButton createDecreaseButton(int orientation) {
                return zeroButton();
            }

            @Override
            protected JButton createIncreaseButton(int orientation) {
                return zeroButton();
            }

            private JButton zeroButton() {
                JButton button = new JButton();
                button.setPreferredSize(new Dimension(0, 0));
                return button;
            }

            @Override
            protected void paintTrack(Graphics g, JComponent c, java.awt.Rectangle bounds) {
                g.setColor(SURFACE);
                g.fillRect(bounds.x, bounds.y, bounds.width, bounds.height);
            }

            @Override
            protected void paintThumb(Graphics g, JComponent c, java.awt.Rectangle bounds) {
                Graphics2D g2 = (Graphics2D) g.create();
                aa(g2);
                g2.setColor(new Color(0x39445A));
                g2.fillRoundRect(bounds.x + 1, bounds.y + 1, bounds.width - 2,
                        bounds.height - 2, 6, 6);
                g2.dispose();
            }
        });
    }

    static void styleField(JTextField field) {
        field.setOpaque(false);
        field.setForeground(TEXT);
        field.setCaretColor(ACCENT);
        field.setSelectionColor(new Color(0x2E3C5A));
        field.setSelectedTextColor(TEXT);
        field.setFont(ui(Font.PLAIN, 12));
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER, 1, true),
                new EmptyBorder(6, 10, 6, 10)));
    }

    static String firstAvailable(String... names) {
        Set<String> available = new HashSet<>(Arrays.asList(
                GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames()));
        for (String name : names) {
            if (available.contains(name)) return name;
        }
        return names[names.length - 1];
    }

    // =================================================================
    // Components
    // =================================================================

    /** Rounded surface with a title, an optional hint and an optional header action. */
    static final class Card extends JPanel {
        private final JPanel header = new JPanel(new BorderLayout());
        private final JPanel bodyHost = new JPanel(new BorderLayout());

        Card(String title, String hint) {
            setOpaque(false);
            setLayout(new BorderLayout(0, 12));
            setBorder(new EmptyBorder(16, 18, 16, 18));

            header.setOpaque(false);
            JPanel names = new JPanel();
            names.setOpaque(false);
            names.setLayout(new BoxLayout(names, BoxLayout.Y_AXIS));
            JLabel name = new JLabel(title);
            name.setFont(ui(Font.BOLD, 10));
            name.setForeground(MUTED);
            JLabel note = new JLabel(hint);
            note.setFont(ui(Font.PLAIN, 11));
            note.setForeground(DIM);
            names.add(name);
            names.add(note);
            header.add(names, BorderLayout.WEST);
            add(header, BorderLayout.NORTH);

            bodyHost.setOpaque(false);
            add(bodyHost, BorderLayout.CENTER);
        }

        void addBody(JComponent body) {
            bodyHost.add(body, BorderLayout.CENTER);
        }

        void addHeaderAction(JComponent action) {
            header.add(action, BorderLayout.EAST);
        }

        @Override
        public Dimension getMaximumSize() {
            return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = getHeight();
            if (h > 1) {
                g2.setPaint(new GradientPaint(0, 0, mix(SURFACE, ACCENT, 0.03f),
                        0, h, SURFACE));
            } else {
                g2.setColor(SURFACE);
            }
            g2.fillRoundRect(0, 0, w - 1, h - 1, 16, 16);
            g2.setColor(BORDER);
            g2.drawRoundRect(0, 0, w - 1, h - 1, 16, 16);
            g2.dispose();
        }
    }

    static Color mix(Color a, Color b, float amount) {
        return new Color(
                Math.round(a.getRed() + (b.getRed() - a.getRed()) * amount),
                Math.round(a.getGreen() + (b.getGreen() - a.getGreen()) * amount),
                Math.round(a.getBlue() + (b.getBlue() - a.getBlue()) * amount));
    }

    /** Drag-and-drop input surface. */
    static final class DropZone extends JComponent {
        private Path file;
        private boolean hover;
        private java.util.function.Consumer<Path> onPick = p -> { };
        private Runnable onBrowse = () -> { };

        DropZone() {
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseClicked(MouseEvent e) {
                    onBrowse.run();
                }

                @Override
                public void mouseEntered(MouseEvent e) {
                    hover = true;
                    repaint();
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    hover = false;
                    repaint();
                }
            });
        }

        void onPick(java.util.function.Consumer<Path> consumer) {
            this.onPick = consumer;
        }

        void onBrowse(Runnable runnable) {
            this.onBrowse = runnable;
        }

        void setFile(Path path) {
            this.file = path;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = getHeight();

            g2.setColor(hover ? mix(SURFACE_2, ACCENT, 0.10f) : SURFACE_2);
            g2.fillRoundRect(0, 0, w - 1, h - 1, 14, 14);

            g2.setColor(hover ? ACCENT : new Color(0x3A465C));
            g2.setStroke(new BasicStroke(1.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND,
                    1f, new float[]{6f, 5f}, 0f));
            g2.drawRoundRect(1, 1, w - 3, h - 3, 14, 14);
            g2.setStroke(new BasicStroke(1f));

            if (file == null) {
                g2.setColor(TEXT);
                g2.setFont(ui(Font.BOLD, 13));
                centred(g2, "Drop a JAR here", w, h / 2 - 6);
                g2.setColor(MUTED);
                g2.setFont(ui(Font.PLAIN, 11));
                centred(g2, "or click to browse", w, h / 2 + 14);
            } else {
                g2.setColor(ACCENT);
                g2.setFont(ui(Font.BOLD, 13));
                centred(g2, file.getFileName().toString(), w, h / 2 - 8);
                g2.setColor(MUTED);
                g2.setFont(ui(Font.PLAIN, 11));
                String size = Files.isRegularFile(file) ? bytes(sizeOf(file)) : "missing";
                centred(g2, size + "  -  click to change", w, h / 2 + 14);
            }
            g2.dispose();
        }

        private static void centred(Graphics2D g2, String text, int width, int y) {
            int textWidth = g2.getFontMetrics().stringWidth(text);
            g2.drawString(text, (width - textWidth) / 2, y);
        }
    }

    /** Three-way profile selector. */
    static final class Segmented extends JPanel {
        private final List<SegButton> buttons = new ArrayList<>();
        private final ButtonGroup group = new ButtonGroup();
        private java.util.function.IntConsumer onChange = i -> { };

        Segmented(String[] labels, int selected) {
            setOpaque(false);
            setLayout(new GridLayout(1, labels.length, 0, 0));
            setBorder(new EmptyBorder(3, 3, 3, 3));
            for (int i = 0; i < labels.length; i++) {
                SegButton button = new SegButton(labels[i]);
                int index = i;
                button.addActionListener(e -> {
                    repaint();
                    onChange.accept(index);
                });
                group.add(button);
                buttons.add(button);
                add(button);
            }
            buttons.get(Math.max(0, Math.min(selected, labels.length - 1))).setSelected(true);
        }

        void onChange(java.util.function.IntConsumer consumer) {
            this.onChange = consumer;
        }

        int index() {
            for (int i = 0; i < buttons.size(); i++) {
                if (buttons.get(i).isSelected()) return i;
            }
            return 1;
        }

        String value() {
            return buttons.get(index()).getText();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            g2.setColor(SURFACE_2);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);
            g2.setColor(BORDER);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);
            g2.dispose();
        }
    }

    static final class SegButton extends JToggleButton {
        SegButton(String text) {
            super(text);
            setOpaque(false);
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setFont(ui(Font.BOLD, 10));
            setForeground(MUTED);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            Color foreground = MUTED;
            if (isSelected()) {
                if (getWidth() > 1 && getHeight() > 1) {
                    g2.setPaint(new GradientPaint(0, 0, mix(ACCENT, SURFACE, 0.25f),
                            getWidth(), getHeight(), mix(ACCENT_2, SURFACE, 0.30f)));
                } else {
                    g2.setColor(mix(ACCENT, SURFACE, 0.25f));
                }
                g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
                foreground = TEXT;
            }
            g2.setFont(getFont());
            g2.setColor(foreground);
            String text = getText();
            int width = g2.getFontMetrics().stringWidth(text);
            g2.drawString(text, (getWidth() - width) / 2,
                    (getHeight() + g2.getFontMetrics().getAscent()
                            - g2.getFontMetrics().getDescent()) / 2);
            g2.dispose();
        }
    }

    /** Custom painted toggle switch. */
    static final class Switch extends JCheckBox {
        Switch(boolean selected) {
            setSelected(selected);
            setOpaque(false);
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setPreferredSize(new Dimension(38, 21));
            setMinimumSize(new Dimension(38, 21));
            setMaximumSize(new Dimension(38, 21));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = getHeight();
            int arc = h;
            g2.setColor(isSelected() ? mix(ACCENT, ACCENT_2, 0.35f) : TRACK);
            g2.fillRoundRect(0, 0, w, h, arc, arc);
            if (isSelected()) {
                g2.setColor(mix(ACCENT, Color.WHITE, 0.25f));
                g2.drawRoundRect(0, 0, w - 1, h - 1, arc, arc);
            }
            int knob = h - 6;
            int x = isSelected() ? w - knob - 3 : 3;
            g2.setColor(isSelected() ? Color.WHITE : new Color(0x7A8598));
            g2.fillOval(x, 3, knob, knob);
            g2.dispose();
        }
    }

    /** Flat button with three visual variants. */
    static final class FlatButton extends JButton {
        enum Kind { PRIMARY, GHOST, DANGER }

        private Kind kind;
        private boolean hover;

        FlatButton(String text, Kind kind) {
            super(text);
            this.kind = kind;
            setOpaque(false);
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setFont(ui(Font.BOLD, 12));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setBorder(new EmptyBorder(8, 14, 8, 14));
            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent e) {
                    hover = true;
                    repaint();
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    hover = false;
                    repaint();
                }
            });
        }

        void setKind(Kind kind) {
            this.kind = kind;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = getHeight();
            switch (kind) {
                case PRIMARY -> {
                    Color a = hover ? mix(ACCENT, Color.WHITE, 0.12f) : ACCENT;
                    Color b = hover ? mix(ACCENT_2, Color.WHITE, 0.12f) : ACCENT_2;
                    if (w > 1 && h > 1) {
                        g2.setPaint(new GradientPaint(0, 0, a, w, h, b));
                    } else {
                        g2.setColor(a);
                    }
                    g2.fillRoundRect(0, 0, w, h, 10, 10);
                    g2.setColor(Color.WHITE);
                }
                case DANGER -> {
                    g2.setColor(hover ? new Color(0x4A2329) : new Color(0x3A1D22));
                    g2.fillRoundRect(0, 0, w, h, 10, 10);
                    g2.setColor(BAD);
                    g2.drawRoundRect(0, 0, w - 1, h - 1, 10, 10);
                }
                default -> {
                    g2.setColor(hover ? mix(SURFACE_2, ACCENT, 0.12f) : SURFACE_2);
                    g2.fillRoundRect(0, 0, w, h, 10, 10);
                    g2.setColor(hover ? ACCENT : BORDER);
                    g2.drawRoundRect(0, 0, w - 1, h - 1, 10, 10);
                    g2.setColor(TEXT);
                }
            }
            g2.setFont(getFont());
            String text = getText();
            int textWidth = g2.getFontMetrics().stringWidth(text);
            g2.drawString(text, (w - textWidth) / 2,
                    (h + g2.getFontMetrics().getAscent() - g2.getFontMetrics().getDescent()) / 2);
            g2.dispose();
        }
    }

    /** Thin progress bar; indeterminate while running. */
    static final class Bar extends JComponent {
        private boolean indeterminate;
        private boolean failed;
        private boolean complete;
        private int phase;

        Bar() {
            Timer timer = new Timer(28, e -> {
                if (indeterminate) {
                    phase = (phase + 8) % Math.max(1, getWidth());
                    repaint();
                }
            });
            timer.start();
        }

        void setIndeterminate(boolean value) {
            indeterminate = value;
            failed = false;
            complete = false;
            if (!value) phase = 0;
            repaint();
        }

        void setComplete() {
            indeterminate = false;
            complete = true;
            failed = false;
            repaint();
        }

        void setFailed() {
            indeterminate = false;
            complete = false;
            failed = true;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = Math.max(6, getHeight());
            g2.setColor(TRACK);
            g2.fillRoundRect(0, 0, w, h, h, h);
            if (indeterminate) {
                int segment = Math.max(80, w / 4);
                int x = phase - segment;
                g2.setPaint(new GradientPaint(x, 0, mix(ACCENT, TRACK, 0.2f),
                        x + segment, 0, ACCENT_2));
                g2.fillRoundRect(Math.max(0, x), 0, Math.min(segment, w), h, h, h);
            } else if (complete) {
                g2.setColor(GOOD);
                g2.fillRoundRect(0, 0, w, h, h, h);
            } else if (failed) {
                g2.setColor(BAD);
                g2.fillRoundRect(0, 0, w, h, h, h);
            }
            g2.dispose();
        }
    }

    /** Coloured console. */
    static final class LogPane extends JTextPane {
        static final int PLAIN = 0;
        static final int INFO = 1;
        static final int ACCENT = 2;
        static final int SUCCESS = 3;
        static final int WARN = 4;
        static final int ERROR = 5;

        private final SimpleAttributeSet[] styles = new SimpleAttributeSet[6];

        LogPane() {
            setEditable(false);
            setBackground(SURFACE_2);
            setForeground(TEXT);
            setFont(mono(12));
            setBorder(new EmptyBorder(8, 10, 8, 10));
            for (int i = 0; i < styles.length; i++) {
                styles[i] = new SimpleAttributeSet();
                StyleConstants.setFontFamily(styles[i], MONO_FAMILY);
                StyleConstants.setFontSize(styles[i], 12);
                StyleConstants.setForeground(styles[i], switch (i) {
                    case INFO -> AegisGui.ACCENT;
                    case ACCENT -> AegisGui.ACCENT_2;
                    case SUCCESS -> AegisGui.GOOD;
                    case WARN -> AegisGui.WARN;
                    case ERROR -> AegisGui.BAD;
                    default -> AegisGui.TEXT;
                });
            }
        }

        void append(String line, int style) {
            StyledDocument document = getStyledDocument();
            try {
                document.insertString(document.getLength(), line + "\n", styles[style]);
            } catch (BadLocationException ignored) {
                return;
            }
            setCaretPosition(document.getLength());
        }

        void clear() {
            setText("");
        }
    }

    /** Window control button: minimise, maximise, close. */
    static final class TitleButton extends JButton {
        static final int MINIMIZE = 0;
        static final int MAXIMIZE = 1;
        static final int CLOSE = 2;

        private final int kind;
        private boolean hover;

        TitleButton(int kind) {
            this.kind = kind;
            setOpaque(false);
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent e) {
                    hover = true;
                    repaint();
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    hover = false;
                    repaint();
                }
            });
            addActionListener(e -> {
                JFrame window = (JFrame) SwingUtilities.getWindowAncestor(this);
                if (window == null) return;
                switch (kind) {
                    case MINIMIZE -> window.setState(JFrame.ICONIFIED);
                    case MAXIMIZE -> {
                        if ((window.getExtendedState() & JFrame.MAXIMIZED_BOTH) != 0) {
                            window.setExtendedState(JFrame.NORMAL);
                        } else {
                            window.setExtendedState(JFrame.MAXIMIZED_BOTH);
                        }
                    }
                    default -> window.dispatchEvent(new WindowEvent(window,
                            WindowEvent.WINDOW_CLOSING));
                }
            });
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            int w = getWidth();
            int h = getHeight();
            if (hover) {
                g2.setColor(kind == CLOSE ? new Color(0x7A2A32) : new Color(0x232B36));
                g2.fillRoundRect(0, 0, w, h, 8, 8);
            }
            g2.setColor(kind == CLOSE && hover ? Color.WHITE : MUTED);
            g2.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND,
                    BasicStroke.JOIN_ROUND));
            int cx = w / 2;
            int cy = h / 2;
            switch (kind) {
                case MINIMIZE -> g2.drawLine(cx - 5, cy + 3, cx + 5, cy + 3);
                case MAXIMIZE -> g2.drawRect(cx - 4, cy - 4, 9, 9);
                default -> {
                    g2.drawLine(cx - 4, cy - 4, cx + 4, cy + 4);
                    g2.drawLine(cx + 4, cy - 4, cx - 4, cy + 4);
                }
            }
            g2.dispose();
        }
    }

    /** Bottom-right resize grip for the undecorated window. */
    final class ResizeGrip extends JComponent {
        private int startX;
        private int startY;
        private int startWidth;
        private int startHeight;

        ResizeGrip() {
            setPreferredSize(new Dimension(16, 16));
            setCursor(Cursor.getPredefinedCursor(Cursor.SE_RESIZE_CURSOR));
            MouseAdapter handler = new MouseAdapter() {
                @Override
                public void mousePressed(MouseEvent e) {
                    startX = e.getXOnScreen();
                    startY = e.getYOnScreen();
                    startWidth = frame.getWidth();
                    startHeight = frame.getHeight();
                }

                @Override
                public void mouseDragged(MouseEvent e) {
                    int width = Math.max(frame.getMinimumSize().width,
                            startWidth + e.getXOnScreen() - startX);
                    int height = Math.max(frame.getMinimumSize().height,
                            startHeight + e.getYOnScreen() - startY);
                    frame.setSize(width, height);
                }
            };
            addMouseListener(handler);
            addMouseMotionListener(handler);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            aa(g2);
            g2.setColor(new Color(0x3A465C));
            for (int i = 0; i < 3; i++) {
                int offset = 4 + i * 4;
                g2.drawLine(getWidth() - offset, getHeight() - 2,
                        getWidth() - 2, getHeight() - offset);
            }
            g2.dispose();
        }
    }
}
