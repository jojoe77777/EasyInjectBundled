package com.easyinject;

import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.win32.StdCallLibrary;

import java.awt.AWTEvent;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dialog;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Frame;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.KeyEventDispatcher;
import java.awt.KeyboardFocusManager;
import java.awt.RenderingHints;
import java.awt.Shape;
import java.awt.Toolkit;
import java.awt.event.FocusEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseEvent;
import java.awt.font.FontRenderContext;
import java.awt.font.GraphicAttribute;
import java.awt.font.LineMetrics;
import java.awt.font.TextAttribute;
import java.awt.font.TextLayout;
import java.awt.font.TextMeasurer;
import java.awt.geom.AffineTransform;
import java.awt.geom.Area;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.Rectangle2D;
import java.awt.geom.RoundRectangle2D;
import java.io.InputStream;
import java.text.AttributedString;
import java.text.BreakIterator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JPanel;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.WindowConstants;
import javax.swing.plaf.basic.BasicButtonUI;

/**
 * One installer window: an icon and a title, blocks of text, links and buttons. InstallerWindows has the texts.
 * All sizes are in pixels at 96 dpi. The downloader JAR contains this class too, but not JNA.
 */
final class InstallerDialog {
    /** Escape and the close button answer CANCEL. NO_WINDOW: no window could open, so the text went to stdout. */
    enum Answer { OK, CANCEL, UNINSTALL, SKIP, RETRY, NO_WINDOW }

    private static final String RING =
        "M18.2 10 c0 4.53-3.67 8.2-8.2 8.2 -4.53 0-8.2-3.67-8.2-8.2 0-4.53 3.67-8.2 8.2-8.2 4.53 0 8.2 3.67 8.2 8.2 z ";

    /** Line icons in a square of 20, in the notation of SVG paths. */
    enum Icon {
        OK(0x4cc38a, RING + "M6.4 10.3 l2.5 2.5 4.7-5.2"),
        BAD(0xf0626c, RING + "M7.3 7.3 l5.4 5.4 M12.7 7.3 l-5.4 5.4"),
        INFO(0xe0a63a, RING + "M10 5.8 v5 M10 13.9 v.1"),
        SHIELD(0xe0a63a, "M10 1.9 l6.6 2.4 v5 c0 4.1-2.7 7.2-6.6 8.8 -3.9-1.6-6.6-4.7-6.6-8.8 v-5 z M10 6.4 v4 M10 13.2 v.1"),
        FOLDER(0xe0a63a, "M2 5.2 c0-.8.6-1.4 1.4-1.4 h3.9 l2 2.3 h7.3 c.8 0 1.4.6 1.4 1.4 v7.3 c0 .8-.6 1.4-1.4 1.4 "
            + "H3.4 c-.8 0-1.4-.6-1.4-1.4 z"),
        BIN(0xf0626c, "M3.4 5.3 h13.2 M7.6 5.1 V3.2 h4.8 v1.9 M5 5.5 l.8 11.3 h8.4 L15 5.5 M8.4 8.8 v4.8 M11.6 8.8 v4.8"),
        DOWN(0x6ea2ec, RING + "M10 6 v7.4 M6.9 10.5 l3.1 3.1 3.1-3.1"),
        AGAIN(0x6ea2ec, "M16.2 6.6 c-1.85-3.12-5.74-4.38-9.07-2.93 -3.33 1.45-5.06 5.15-4.03 8.63 1.02 3.48 4.48 5.66 8.07 5.07 "
            + "3.58-.58 6.17-3.75 6.04-7.38 M16.6 2.9 v4 h-4");

        final Color colour;
        final Path2D shape;

        Icon(int colour, String path) {
            this.colour = new Color(colour);
            this.shape = svgPath(path);
        }
    }

    enum Kind {
        GO(0xe6e6ea, 0xf3f3f5, 0xcfcfd4, 0xe6e6ea, 0x151619),
        PLAIN(0x24252a, 0x2e2f35, 0x1d1e22, 0x383a41, 0xf1f1f3),
        DELETE(0xc83a45, 0xd54b56, 0xb1313b, 0xc83a45, 0xffffff);

        final Color fill;
        final Color hover;
        final Color pressed;
        final Color border;
        final Color text;

        Kind(int fill, int hover, int pressed, int border, int text) {
            this.fill = new Color(fill);
            this.hover = new Color(hover);
            this.pressed = new Color(pressed);
            this.border = new Color(border);
            this.text = new Color(text);
        }
    }

    private static final Color BACKGROUND = new Color(0x151619);
    private static final Color INK = new Color(0xf1f1f3);
    private static final Color MUTED = new Color(0xa9aab1);
    private static final Color DIM = new Color(0x8f9098);
    private static final Color UNDERLINE = new Color(0x4a4b53);
    private static final Color TRACK = new Color(0x2b2c32);
    private static final Color FOCUS = new Color(0x8ab4f8);

    private static final int WINDOW_WIDTH = 460;
    private static final int SIDE = 20;
    private static final int INNER = WINDOW_WIDTH - 2 * SIDE;
    private static final int TOP = 10;
    private static final int GAP = 10;
    private static final int ICON = 20;
    private static final int ICON_GAP = 9;
    private static final int FOOTER_TOP = 16;
    private static final int FOOTER_BOTTOM = 18;
    private static final int LINK_GAP = 16;
    private static final int BUTTON_GAP = 8;
    private static final int BUTTON_HEIGHT = 32;
    /** Room around a button for the focus ring. */
    private static final int RING_ROOM = 4;

    private enum Style {
        TITLE("SemiBold", 18, 1.3f, INK),
        TEXT("Regular", 14, 1.45f, MUTED),
        SMALL("Regular", 13, 1.45f, MUTED),
        PATH("Regular", 13, 1.45f, DIM),
        VALUE("Regular", 13, 1.45f, INK),
        LINK("Regular", 13.5f, 1.45f, MUTED),
        BUTTON("Medium", 13.5f, 1.45f, INK);

        final Font font;
        final float lineHeight;
        final Color colour;

        Style(String weight, float size, float lineHeight, Color colour) {
            this.font = figtree(weight).deriveFont(size);
            this.lineHeight = size * lineHeight;
            this.colour = colour;
        }
    }

    private static final FontRenderContext METRICS = new FontRenderContext(null, true, true);
    /** The fonts of Windows for other scripts. Java uses Dialog for those that this PC does not have. */
    private static final String[] FALLBACK_FONTS = {
        "Segoe UI", "Microsoft YaHei UI", "Malgun Gothic", "Leelawadee UI", "Nirmala UI", "Segoe UI Symbol", Font.DIALOG
    };
    private static final char MENU_DOTS = '\u22ee';

    // The focus ring shows only while the keyboard is used, also in the next window.
    private static boolean keyboardUsed;

    private final String caption;
    private final Icon icon;
    private final String title;
    // Made when the window opens: without a screen, fonts and buttons can fail, but the text must still reach stdout.
    private final List<Supplier<Block>> blocks = new ArrayList<Supplier<Block>>();
    private final List<Supplier<Control>> links = new ArrayList<Supplier<Control>>();
    private final List<Supplier<Control>> buttons = new ArrayList<Supplier<Control>>();
    private final StringBuilder plainText;
    private boolean onTop;
    private long closeAfterMs;
    private Progress progress;
    private JDialog dialog;
    private Answer answer = Answer.CANCEL;

    InstallerDialog(String caption, Icon icon, String title) {
        this.caption = caption;
        this.icon = icon;
        this.title = title;
        this.plainText = new StringBuilder(title);
    }

    /** Every second part is something filled in, such as the name of the instance, and is brighter. */
    InstallerDialog text(String... parts) {
        return add(String.join("", parts), () -> new Paragraph(Style.TEXT, false, parts));
    }

    InstallerDialog small(String text) {
        return add(text, () -> new Paragraph(Style.SMALL, false, text));
    }

    InstallerDialog path(String path) {
        return add(path, () -> new Paragraph(Style.PATH, true, path));
    }

    /** On one line: folders in the middle are left out if the path does not fit. */
    InstallerDialog shortPath(String path) {
        return add(path, () -> new Paragraph(Style.PATH, true,
            shortenPath(path, text -> new Paragraph(Style.PATH, true, text).width() <= INNER)));
    }

    InstallerDialog detail(String text) {
        return add(text, () -> new Paragraph(Style.PATH, false, text));
    }

    /** Each row is a label and a path. */
    InstallerDialog rows(String[]... rows) {
        return grid(14, rows);
    }

    /** Each row is two pairs of a label and a value. */
    InstallerDialog pairs(String[]... rows) {
        return grid(12, rows);
    }

    private InstallerDialog grid(int gap, String[][] rows) {
        StringBuilder text = new StringBuilder();
        for (String[] row : rows) text.append(text.length() > 0 ? "\n" : "").append(String.join(" ", row));
        return add(text.toString(), () -> new Grid(gap, rows));
    }

    /** A bar and, unless the amount is null, a line that says how much is done. */
    InstallerDialog progress(String amount) {
        blocks.add(() -> progress = new Progress(amount));
        return this;
    }

    private InstallerDialog add(String text, Supplier<Block> block) {
        plainText.append("\n\n").append(text);
        blocks.add(block);
        return this;
    }

    InstallerDialog link(String label, Answer answer) {
        links.add(() -> new Control(label, null, () -> close(answer)));
        return this;
    }

    /** Opens a web page. The window stays. */
    InstallerDialog link(String label, String url) {
        links.add(() -> new Control(label, null, () -> openUrl(url)));
        return this;
    }

    InstallerDialog button(Kind kind, String label, Answer answer) {
        return button(kind, label, () -> close(answer));
    }

    /** The window stays. */
    InstallerDialog button(Kind kind, String label, Runnable action) {
        buttons.add(() -> new Control(label, kind, action));
        return this;
    }

    InstallerDialog onTop() {
        onTop = true;
        return this;
    }

    /** The window answers CANCEL by itself then. */
    InstallerDialog closeAfter(long milliseconds) {
        closeAfterMs = milliseconds;
        return this;
    }

    /** Shows the window and waits for the answer. Must not be called on the event thread. */
    Answer show() {
        answer = Answer.CANCEL;
        KeyEventDispatcher keys = event -> {
            if (event.getID() == KeyEvent.KEY_PRESSED && event.getKeyCode() == KeyEvent.VK_TAB) keyboardUsed = true;
            return false;
        };
        try {
            SwingUtilities.invokeAndWait(() -> {
                KeyboardFocusManager.getCurrentKeyboardFocusManager().addKeyEventDispatcher(keys);
                JDialog window = create(true);
                Timer timer = closeAfterMs > 0 ? new Timer((int) closeAfterMs, event -> close(Answer.CANCEL)) : null;
                if (timer != null) timer.start();
                try {
                    window.setVisible(true);
                } finally {
                    if (timer != null) timer.stop();
                    KeyboardFocusManager.getCurrentKeyboardFocusManager().removeKeyEventDispatcher(keys);
                }
            });
            return answer;
        } catch (Throwable e) {
            printToConsole();
            return Answer.NO_WINDOW;
        }
    }

    /** Shows a window without buttons that stays until close(). */
    void open() {
        try {
            SwingUtilities.invokeAndWait(() -> create(false).setVisible(true));
        } catch (Throwable e) {
            printToConsole();
        }
    }

    void close() {
        SwingUtilities.invokeLater(() -> {
            if (dialog != null) dialog.dispose();
        });
    }

    private void close(Answer answer) {
        this.answer = answer;
        dialog.dispose();
    }

    /** The fraction is from 0 to 1. */
    void setProgress(double fraction, String amount) {
        SwingUtilities.invokeLater(() -> {
            if (dialog == null) return;
            progress.update(fraction, amount);
            dialog.getContentPane().repaint();
        });
    }

    static void openUrl(String url) {
        try {
            java.awt.Desktop.getDesktop().browse(new java.net.URI(url));
        } catch (Throwable e) {
            System.err.println("Could not open browser. URL: " + url);
        }
    }

    /** The window as plain text, for screen readers and for a PC without a screen. */
    String plainText() {
        return plainText.toString();
    }

    private void printToConsole() {
        System.out.println("=======================================================");
        System.out.println("  " + caption);
        System.out.println("=======================================================");
        System.out.println();
        System.out.println(plainText());
        System.out.println();
    }

    private JDialog create(boolean modal) {
        dialog = new JDialog((Frame) null, caption, modal);
        dialog.setResizable(false);
        dialog.setAlwaysOnTop(onTop);
        dialog.setDefaultCloseOperation(modal ? WindowConstants.DISPOSE_ON_CLOSE : WindowConstants.DO_NOTHING_ON_CLOSE);
        Content content = new Content(screenScale());
        dialog.setContentPane(content);
        dialog.getAccessibleContext().setAccessibleDescription(plainText());
        if (modal) {
            dialog.getRootPane().registerKeyboardAction(e -> close(Answer.CANCEL),
                KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), JComponent.WHEN_IN_FOCUSED_WINDOW);
        }
        dialog.pack();
        if (OsCheck.isWindows()) {
            try {
                TitleBar.colour(dialog);
            } catch (Throwable e) {
                // No JNA, or an old Windows. The title bar keeps its colours.
            }
        }
        dialog.setLocationRelativeTo(null);
        content.focusDefaultButton();
        return dialog;
    }

    /** Java 8 gives a window real pixels. Newer versions scale it themselves. */
    private static double screenScale() {
        boolean java8 = System.getProperty("java.specification.version", "").startsWith("1.");
        return java8 && OsCheck.isWindows() ? Toolkit.getDefaultToolkit().getScreenResolution() / 96.0 : 1;
    }

    /** Paints the window. The links and buttons are its children. */
    final class Content extends JPanel {
        private final double scale;
        private final Paragraph heading = new Paragraph(Style.TITLE, false, title);
        private final List<Block> body = make(blocks);
        private final List<Control> links = make(InstallerDialog.this.links);
        private final List<Control> buttons = make(InstallerDialog.this.buttons);

        Content(double scale) {
            super(null);
            this.scale = scale;
            setBackground(BACKGROUND);
            float y = TOP + heading.layout(INNER - ICON - ICON_GAP);
            for (Block block : body) y += GAP + block.layout(INNER);

            y = (float) Math.ceil(y);
            if (!buttons.isEmpty()) {
                y += FOOTER_TOP;
                boolean oneLine = links.isEmpty() || width(links, LINK_GAP) + LINK_GAP + width(buttons, BUTTON_GAP) <= INNER;
                if (!oneLine) {
                    place(links, SIDE, y, LINK_GAP);
                    y += links.get(0).height() + 12;
                }
                float buttonsLeft = WINDOW_WIDTH - SIDE - width(buttons, BUTTON_GAP);
                if (oneLine && !links.isEmpty()) place(links, SIDE, y + (BUTTON_HEIGHT - links.get(0).height()) / 2, LINK_GAP);
                place(buttons, buttonsLeft, y, BUTTON_GAP);
                y += BUTTON_HEIGHT;
            }
            setPreferredSize(new Dimension((int) Math.round(WINDOW_WIDTH * scale), (int) Math.round((y + FOOTER_BOTTOM) * scale)));
        }

        private <T> List<T> make(List<Supplier<T>> parts) {
            List<T> made = new ArrayList<T>();
            for (Supplier<T> part : parts) made.add(part.get());
            return made;
        }

        /** The main button. A question about deleting has none, so there it is the one that cancels. */
        void focusDefaultButton() {
            for (Kind kind : new Kind[] { Kind.GO, Kind.PLAIN }) {
                for (Control button : buttons) {
                    if (button.kind == kind) {
                        button.requestFocusInWindow();
                        return;
                    }
                }
            }
        }

        private float width(List<Control> controls, int gap) {
            float width = -gap;
            for (Control control : controls) width += control.width() + gap;
            return width;
        }

        private void place(List<Control> controls, float x, float y, int gap) {
            for (Control control : controls) {
                control.place(x, y, scale);
                add(control);
                x += control.width() + gap;
            }
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = smooth(graphics);
            g.scale(scale, scale);
            Graphics2D icons = (Graphics2D) g.create();
            icons.translate(SIDE, TOP + (Style.TITLE.lineHeight - ICON) / 2);
            icons.setColor(icon.colour);
            icons.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            icons.draw(icon.shape);
            icons.dispose();

            float y = TOP;
            heading.paint(g, SIDE + ICON + ICON_GAP, y);
            y += heading.height();
            for (Block block : body) {
                y += GAP;
                block.paint(g, SIDE, y);
                y += block.height();
            }
            g.dispose();
        }
    }

    /** A button, or a link if the kind is null. */
    private static final class Control extends JButton {
        private final Kind kind;
        private final Paragraph label;
        private float left;
        private float top;
        private double scale;

        Control(String text, Kind kind, Runnable action) {
            super(text);
            this.kind = kind;
            this.label = new Paragraph(kind == null ? Style.LINK : Style.BUTTON, false, text);
            this.label.layout(INNER);
            setUI(new BasicButtonUI());
            setOpaque(false);
            setBorder(null);
            setRolloverEnabled(true);
            if (kind == null) setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            enableEvents(AWTEvent.FOCUS_EVENT_MASK | AWTEvent.MOUSE_EVENT_MASK);
            addActionListener(e -> action.run());
        }

        float width() {
            float text = (float) Math.ceil(label.width());
            return kind == null ? text : Math.max(80, text + 2 * (14 + 1));
        }

        float height() {
            return kind == null ? 24 : BUTTON_HEIGHT;
        }

        void place(float x, float y, double scale) {
            left = x;
            top = y;
            this.scale = scale;
            setBounds(new Rectangle2D.Double((x - RING_ROOM) * scale, (y - RING_ROOM) * scale,
                (width() + 2 * RING_ROOM) * scale, (height() + 2 * RING_ROOM) * scale).getBounds());
        }

        /** Without the room for the focus ring. */
        @Override
        public boolean contains(int x, int y) {
            return new Rectangle2D.Double(left * scale, top * scale, width() * scale, height() * scale)
                .contains(getX() + x + 0.5, getY() + y + 0.5);
        }

        @Override
        protected void processFocusEvent(FocusEvent e) {
            // Enter presses the default button.
            if (e.getID() == FocusEvent.FOCUS_GAINED) getRootPane().setDefaultButton(this);
            super.processFocusEvent(e);
        }

        @Override
        protected void processMouseEvent(MouseEvent e) {
            if (e.getID() == MouseEvent.MOUSE_PRESSED) keyboardUsed = false;
            super.processMouseEvent(e);
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            Graphics2D g = smooth(graphics);
            g.translate(-getX(), -getY());
            g.scale(scale, scale);
            boolean hover = getModel().isRollover();
            float textLeft = left + (width() - label.width()) / 2;
            float textTop = top + (height() - label.height()) / 2;
            if (kind == null) {
                g.setColor(UNDERLINE);
                fill(g, textLeft, label.baseline(textTop) + 4, label.width(), 1, 0);
                g.setColor(hover ? INK : MUTED);
            } else {
                boolean pressed = getModel().isArmed() && getModel().isPressed();
                Rectangle2D line = new Rectangle2D.Float(left, top, width(), height());
                g.setColor(kind.border);
                fillRounded(g, line, 0, 6);
                g.setColor(pressed ? kind.pressed : hover ? kind.hover : kind.fill);
                fillRounded(g, line, kind.border.equals(kind.fill) ? 0 : 1, 6);
                g.setColor(kind.text);
            }
            label.paintIn(g, textLeft, textTop);
            if (keyboardUsed && isFocusOwner()) {
                g.setColor(FOCUS);
                g.setStroke(new BasicStroke(2));
                g.draw(new RoundRectangle2D.Float(left - 3, top - 3, width() + 6, height() + 6, 17, 17));
            }
            g.dispose();
        }
    }

    private abstract static class Block {
        /** Returns the height. */
        abstract float layout(float width);

        abstract float height();

        abstract void paint(Graphics2D g, float x, float y);
    }

    /** Text of one style that wraps. Characters that Figtree does not have come from another font. */
    private static final class Paragraph extends Block {
        private final String text;
        private final Style style;
        private final boolean path;
        private final TextMeasurer measurer;
        private final List<int[]> inkRanges = new ArrayList<int[]>();
        private final List<TextLayout> lines = new ArrayList<TextLayout>();
        /** The areas of the lines that are ink. */
        private final List<Area> ink = new ArrayList<Area>();

        /** Every second part is ink. A path wraps after its separators. */
        Paragraph(Style style, boolean path, String... parts) {
            this.style = style;
            this.path = path;
            this.text = String.join("", parts);
            AttributedString styled = new AttributedString(text.isEmpty() ? " " : text);
            styled.addAttribute(TextAttribute.RUN_DIRECTION, TextAttribute.RUN_DIRECTION_LTR);
            styled.addAttribute(TextAttribute.FONT, style.font);
            Font font = style.font;
            for (int i = 0, next; i < text.length(); i = next) {
                int character = text.codePointAt(i);
                next = i + Character.charCount(character);
                if (character == MENU_DOTS) {
                    styled.addAttribute(TextAttribute.CHAR_REPLACEMENT, menuDots(), i, next);
                    continue;
                }
                if (!joinsPrevious(character)) font = fontFor(character, style.font);
                if (font != style.font) styled.addAttribute(TextAttribute.FONT, font, i, next);
            }
            int start = 0;
            for (int i = 0; i < parts.length; i++) {
                int end = start + parts[i].length();
                if (i % 2 == 1) inkRanges.add(new int[] { start, end });
                start = end;
            }
            this.measurer = new TextMeasurer(styled.getIterator(), METRICS);
        }

        private static boolean joinsPrevious(int character) {
            int type = Character.getType(character);
            return type == Character.FORMAT || type == Character.NON_SPACING_MARK || type == Character.ENCLOSING_MARK
                || type == Character.COMBINING_SPACING_MARK || type == Character.MODIFIER_SYMBOL && character > 0xffff;
        }

        /** The menu button of the Modrinth App. */
        private static GraphicAttribute menuDots() {
            return new GraphicAttribute(GraphicAttribute.ROMAN_BASELINE) {
                @Override
                public float getAscent() {
                    return 11;
                }

                @Override
                public float getDescent() {
                    return 2;
                }

                @Override
                public float getAdvance() {
                    return 9;
                }

                @Override
                public Shape getOutline(AffineTransform transform) {
                    Path2D dots = new Path2D.Float();
                    for (float y = -10.25f; y < 0; y += 4.5f) dots.append(new Ellipse2D.Float(2.75f, y, 2.5f, 2.5f), false);
                    return transform == null ? dots : transform.createTransformedShape(dots);
                }

                @Override
                public void draw(Graphics2D g, float x, float y) {
                    g.fill(getOutline(AffineTransform.getTranslateInstance(x, y)));
                }
            };
        }

        float width() {
            return text.isEmpty() ? 0 : measurer.getLayout(0, text.length()).getAdvance();
        }

        @Override
        float layout(float width) {
            lines.clear();
            ink.clear();
            for (int start = 0; start < text.length(); ) {
                int end = lineEnd(text, start, measurer.getLineBreakIndex(start, width), path);
                TextLayout line = measurer.getLayout(start, end);
                Area lineInk = new Area();
                for (int[] range : inkRanges) {
                    int from = Math.max(start, range[0]);
                    int to = Math.min(end, range[1]);
                    if (from < to) lineInk.add(new Area(line.getLogicalHighlightShape(from - start, to - start)));
                }
                lines.add(line);
                ink.add(lineInk);
                start = end;
            }
            return height();
        }

        @Override
        float height() {
            return Math.max(1, lines.size()) * style.lineHeight;
        }

        float baseline(float y) {
            LineMetrics font = style.font.getLineMetrics("x", METRICS);
            return y + (style.lineHeight - font.getAscent() - font.getDescent()) / 2 + font.getAscent();
        }

        @Override
        void paint(Graphics2D g, float x, float y) {
            g.setColor(style.colour);
            paintIn(g, x, y);
        }

        /**
         * In the colour that is set, except for the ink. Java puts each letter on a whole pixel, which makes the gaps
         * between small letters uneven, so this fills the outlines instead.
         */
        void paintIn(Graphics2D g, float x, float y) {
            AffineTransform transform = g.getTransform();
            for (int i = 0; i < lines.size(); i++) {
                double pixel = Math.round(baseline(y) * transform.getScaleY() + transform.getTranslateY());
                Graphics2D lineGraphics = (Graphics2D) g.create();
                lineGraphics.translate(x, (pixel - transform.getTranslateY()) / transform.getScaleY());
                Shape outline = lines.get(i).getOutline(null);
                if (!ink.get(i).isEmpty()) {
                    Area others = new Area(new Rectangle2D.Float(-WINDOW_WIDTH, -WINDOW_WIDTH, 2 * WINDOW_WIDTH, 2 * WINDOW_WIDTH));
                    others.subtract(ink.get(i));
                    Graphics2D inkGraphics = (Graphics2D) lineGraphics.create();
                    inkGraphics.clip(ink.get(i));
                    inkGraphics.setColor(INK);
                    inkGraphics.fill(outline);
                    inkGraphics.dispose();
                    lineGraphics.clip(others);
                }
                lineGraphics.fill(outline);
                lineGraphics.dispose();
                y += style.lineHeight;
            }
        }
    }

    /** All columns are as wide as their text, except the second one, which gets the rest. */
    private static final class Grid extends Block {
        private static final int ROW_GAP = 5;
        private final Paragraph[][] cells;
        private final int gap;
        private final float[] left;
        private float height;

        Grid(int gap, String[][] rows) {
            this.gap = gap;
            this.left = new float[rows[0].length];
            this.cells = new Paragraph[rows.length][left.length];
            for (int row = 0; row < rows.length; row++) {
                for (int column = 0; column < left.length; column++) {
                    boolean label = column % 2 == 0;
                    cells[row][column] = new Paragraph(label ? Style.SMALL : Style.VALUE, !label, rows[row][column]);
                }
            }
        }

        @Override
        float layout(float width) {
            float[] widths = new float[left.length];
            float rest = width - gap * (left.length - 1);
            for (int column = 0; column < left.length; column++) {
                if (column == 1) continue;
                for (Paragraph[] row : cells) widths[column] = Math.max(widths[column], (float) Math.ceil(row[column].width()));
                rest -= widths[column];
            }
            widths[1] = rest;
            for (int column = 1; column < left.length; column++) left[column] = left[column - 1] + widths[column - 1] + gap;

            height = -ROW_GAP;
            for (Paragraph[] row : cells) {
                for (int column = 0; column < left.length; column++) row[column].layout(widths[column]);
                height += rowHeight(row) + ROW_GAP;
            }
            return height;
        }

        private static float rowHeight(Paragraph[] row) {
            float height = 0;
            for (Paragraph cell : row) height = Math.max(height, cell.height());
            return height;
        }

        @Override
        float height() {
            return height;
        }

        @Override
        void paint(Graphics2D g, float x, float y) {
            for (Paragraph[] row : cells) {
                for (int column = 0; column < left.length; column++) row[column].paint(g, x + left[column], y);
                y += rowHeight(row) + ROW_GAP;
            }
        }
    }

    private static final class Progress extends Block {
        private static final int BAR = 6;
        private Paragraph amount;
        private double fraction;

        Progress(String amount) {
            update(0, amount);
        }

        void update(double fraction, String amount) {
            this.fraction = Math.max(0, Math.min(1, fraction));
            this.amount = amount == null ? null : new Paragraph(Style.SMALL, false, amount);
            if (amount != null) this.amount.layout(INNER);
        }

        @Override
        float layout(float width) {
            return height();
        }

        @Override
        float height() {
            return amount == null ? BAR : BAR + GAP + amount.height();
        }

        @Override
        void paint(Graphics2D g, float x, float y) {
            g.setColor(TRACK);
            fill(g, x, y, INNER, BAR, 3);
            if (fraction > 0) {
                g.setColor(Kind.GO.fill);
                fill(g, x, y, Math.max(BAR, (float) fraction * INNER), BAR, 3);
            }
            if (amount != null) amount.paint(g, x, y + BAR + GAP);
        }
    }

    /** Where a line ends that starts at start and has room up to limit. */
    static int lineEnd(String text, int start, int limit, boolean path) {
        if (limit >= text.length()) return text.length();
        if (!path) {
            // Spaces at the end of a line need no room.
            while (limit < text.length() && text.charAt(limit) == ' ') limit++;
            if (limit == text.length()) return limit;
            BreakIterator words = BreakIterator.getLineInstance(Locale.ROOT);
            words.setText(text);
            int end = words.isBoundary(limit) ? limit : words.preceding(limit);
            // Java would also separate C: from the rest of a path.
            while (end > start && text.charAt(end) == '\\') end = words.preceding(end);
            if (end > start) return end;
        }
        for (int end = limit; end > start + 1; end--) {
            if (text.charAt(end - 1) == '\\' || text.charAt(end - 1) == '/') return end;
        }
        return Math.max(limit, start + 1);
    }

    /** Leaves out folders in the middle until the path fits, but not the drive and the last two parts. */
    static String shortenPath(String path, Predicate<String> fits) {
        if (fits.test(path)) return path;
        String separator = path.indexOf('\\') >= 0 ? "\\" : "/";
        Matcher root = Pattern.compile("^(\\\\\\\\[^\\\\]+\\\\[^\\\\]+\\\\|[A-Za-z]:\\\\|/)").matcher(path);
        String start = root.find() ? root.group() : "";
        List<String> parts = new ArrayList<String>();
        for (String part : path.substring(start.length()).split(Pattern.quote(separator))) {
            if (!part.isEmpty()) parts.add(part);
        }
        String name = parts.isEmpty() ? "" : parts.remove(parts.size() - 1);
        String parent = parts.isEmpty() ? "" : parts.remove(parts.size() - 1);
        for (int kept = parts.size() - 1; kept >= 0; kept--) {
            StringBuilder shorter = new StringBuilder(start);
            for (String part : parts.subList(0, kept)) shorter.append(part).append(separator);
            shorter.append('\u2026').append(separator).append(parent).append(separator).append(name);
            if (fits.test(shorter.toString())) return shorter.toString();
        }
        // The two names alone are too long.
        String prefix = start + (parts.isEmpty() ? "" : "\u2026" + separator);
        for (int length = Math.max(parent.length(), name.length()); length > 4; length--) {
            String shorter = prefix + (parent.isEmpty() ? "" : shortenName(parent, length) + separator) + shortenName(name, length);
            if (fits.test(shorter)) return shorter;
        }
        return name;
    }

    private static String shortenName(String name, int length) {
        if (name.length() <= length) return name;
        int half = (length - 1) / 2;
        return name.substring(0, length - 1 - half) + '\u2026' + name.substring(name.length() - half);
    }

    private static Font figtree(String weight) {
        try (InputStream in = InstallerDialog.class.getResourceAsStream("/fonts/Figtree-" + weight + ".ttf")) {
            Font font = Font.createFont(Font.TRUETYPE_FONT, in);
            return font.deriveFont(Collections.singletonMap(TextAttribute.KERNING, TextAttribute.KERNING_ON));
        } catch (Exception e) {
            return new Font("Segoe UI", weight.equals("Regular") ? Font.PLAIN : Font.BOLD, 1);
        }
    }

    /** The font itself, or one that has the character. */
    static Font fontFor(int character, Font font) {
        if (font.canDisplay(character)) return font;
        for (String name : FALLBACK_FONTS) {
            Font other = new Font(name, Font.PLAIN, 1).deriveFont(font.getSize2D());
            if (other.canDisplay(character)) return other;
        }
        for (Font other : GraphicsEnvironment.getLocalGraphicsEnvironment().getAllFonts()) {
            if (other.canDisplay(character)) return other.deriveFont(font.getSize2D());
        }
        return font;
    }

    private static Graphics2D smooth(Graphics graphics) {
        Graphics2D g = (Graphics2D) graphics.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        return g;
    }

    private static void fill(Graphics2D g, float x, float y, float width, float height, float radius) {
        fillRounded(g, new Rectangle2D.Float(x, y, width, height), 0, radius);
    }

    /** The edges are on whole pixels of the screen, also at 125 and 150 percent. */
    private static void fillRounded(Graphics2D g, Rectangle2D area, int border, float radius) {
        AffineTransform transform = g.getTransform();
        double scale = transform.getScaleX();
        Rectangle2D pixels = transform.createTransformedShape(area).getBounds2D();
        double inset = border == 0 ? 0 : Math.max(1, Math.round(border * scale));
        double x = Math.round(pixels.getX()) + inset;
        double y = Math.round(pixels.getY()) + inset;
        double width = Math.round(pixels.getMaxX()) - inset - x;
        double height = Math.max(1, Math.round(pixels.getHeight()) - 2 * inset);
        double arc = 2 * Math.max(0, radius * scale - inset);
        g.setTransform(new AffineTransform());
        g.fill(new RoundRectangle2D.Double(x, y, width, height, arc, arc));
        g.setTransform(transform);
    }

    /** Reads the parts of the SVG path notation that the icons use. */
    private static Path2D svgPath(String data) {
        Path2D path = new Path2D.Double();
        Matcher tokens = Pattern.compile("[A-Za-z]|-?\\d*\\.?\\d+").matcher(data);
        double[] n = new double[6];
        int count = 0;
        char command = 'M';
        double x = 0;
        double y = 0;
        while (tokens.find()) {
            String token = tokens.group();
            if (Character.isLetter(token.charAt(0))) {
                command = token.charAt(0);
                if (command == 'z') path.closePath();
                continue;
            }
            n[count++] = Double.parseDouble(token);
            boolean relative = Character.isLowerCase(command);
            double fromX = relative ? x : 0;
            double fromY = relative ? y : 0;
            switch (Character.toLowerCase(command)) {
                case 'h':
                    path.lineTo(x = fromX + n[0], y);
                    break;
                case 'v':
                    path.lineTo(x, y = fromY + n[0]);
                    break;
                case 'c':
                    if (count < 6) continue;
                    path.curveTo(fromX + n[0], fromY + n[1], fromX + n[2], fromY + n[3], x = fromX + n[4], y = fromY + n[5]);
                    break;
                default:
                    if (count < 2) continue;
                    x = fromX + n[0];
                    y = fromY + n[1];
                    if (command == 'M') path.moveTo(x, y);
                    else path.lineTo(x, y);
            }
            count = 0;
        }
        return path;
    }

    /** A class of its own, because it needs JNA. */
    private static final class TitleBar {
        interface Dwm extends StdCallLibrary {
            int DwmSetWindowAttribute(Pointer window, int attribute, int[] value, int size);
        }

        static void colour(Dialog dialog) {
            Dwm dwm = Native.load("dwmapi", Dwm.class);
            Pointer window = Native.getWindowPointer(dialog);
            // Dark mode is 19 in the first versions of Windows 10 that have it. The colours need Windows 11.
            if (dwm.DwmSetWindowAttribute(window, 20, new int[] { 1 }, 4) != 0) {
                dwm.DwmSetWindowAttribute(window, 19, new int[] { 1 }, 4);
            }
            dwm.DwmSetWindowAttribute(window, 34, colour(TRACK), 4);
            dwm.DwmSetWindowAttribute(window, 35, colour(BACKGROUND), 4);
            dwm.DwmSetWindowAttribute(window, 36, colour(DIM), 4);
        }

        private static int[] colour(Color colour) {
            return new int[] { colour.getBlue() << 16 | colour.getGreen() << 8 | colour.getRed() };
        }
    }
}
