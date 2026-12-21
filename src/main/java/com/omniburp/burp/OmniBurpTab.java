package com.omniburp.burp;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.Desktop;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.URI;
import java.util.function.Supplier;

/** Minimal Burp suite tab: shows the dashboard URL with Open / Copy buttons and live counters. */
public class OmniBurpTab extends JPanel {
    private final JLabel stats = new JLabel(" ");

    public OmniBurpTab(String url, Supplier<String> statsLine) {
        super(new BorderLayout());
        JPanel box = new JPanel();
        box.setLayout(new BoxLayout(box, BoxLayout.Y_AXIS));
        box.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));

        JLabel title = new JLabel("OmniBurp");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 20f));
        box.add(title);
        box.add(Box.createVerticalStrut(6));
        box.add(new JLabel("API collection · OpenAPI export · ffuf fuzzing · IDOR · Flow · Nuclei · SSTImap"));
        box.add(Box.createVerticalStrut(18));
        box.add(new JLabel("Dashboard (loopback only, token protected):"));

        JTextField field = new JTextField(url);
        field.setEditable(false);
        field.setMaximumSize(new java.awt.Dimension(900, 30));
        field.setAlignmentX(LEFT_ALIGNMENT);
        box.add(field);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 8));
        buttons.setAlignmentX(LEFT_ALIGNMENT);
        JButton open = new JButton("Open in browser");
        open.addActionListener(e -> {
            try {
                Desktop.getDesktop().browse(URI.create(url));
            } catch (Exception ex) {
                stats.setText("Could not open a browser: " + ex.getMessage() + " — copy the URL instead.");
            }
        });
        JButton copy = new JButton("Copy URL");
        copy.addActionListener(e -> Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(url), null));
        buttons.add(open);
        buttons.add(Box.createHorizontalStrut(8));
        buttons.add(copy);
        box.add(buttons);
        box.add(Box.createVerticalStrut(12));
        stats.setAlignmentX(LEFT_ALIGNMENT);
        box.add(stats);

        add(box, BorderLayout.NORTH);
        javax.swing.Timer timer = new javax.swing.Timer(2000, e -> stats.setText(statsLine.get()));
        timer.start();
    }
}
