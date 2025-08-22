package crp;

import javax.swing.*;
import java.awt.*;
import java.awt.event.*;
import java.security.SecureRandom;
import java.util.Base64;

public class SecureEmailUI {
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new SecureEmailUI().createUI());
    }

    private void createUI() {
        JFrame frame = new JFrame("Secure Email Client");
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setSize(650, 500);

        JTabbedPane tabs = new JTabbedPane();

        // Encryption & Send Panel
        JPanel sendPanel = new JPanel();
        sendPanel.setLayout(new GridLayout(10, 1, 10, 10));
        sendPanel.setBackground(new Color(240, 250, 255));

        JTextField fromField = new JTextField("adigaadiga965@gmail.com");
        JTextField appPassField = new JTextField("dodiqlcdwdeltvmd");
        JTextField toField = new JTextField("kraghavendra.cs23@bmsce.ac.in");
        JTextArea messageArea = new JTextArea("Cryptography is an interesting subject to learn");

        JButton sendButton = new JButton("Encrypt & Send");

        sendPanel.add(new JLabel("From Email:")); sendPanel.add(fromField);
        sendPanel.add(new JLabel("App Password:")); sendPanel.add(appPassField);
        sendPanel.add(new JLabel("To Email:")); sendPanel.add(toField);
        sendPanel.add(new JLabel("Message:")); sendPanel.add(new JScrollPane(messageArea));
        sendPanel.add(sendButton);

        sendButton.addActionListener(e -> {
            String from = fromField.getText();
            String password = appPassField.getText();
            String to = toField.getText();
            String message = messageArea.getText();

            ChaCha20 cipher = new ChaCha20();
            byte[] key = new byte[32];
            byte[] nonce = new byte[12];
            new SecureRandom().nextBytes(key);
            new SecureRandom().nextBytes(nonce);

            byte[] encrypted = cipher.encrypt(message.getBytes(), key, nonce);

            String encryptedB64 = Base64.getEncoder().encodeToString(encrypted);
            String keyB64 = Base64.getEncoder().encodeToString(key);
            String nonceB64 = Base64.getEncoder().encodeToString(nonce);

            String emailBody = "Encrypted Message:\n" + encryptedB64 + "\n\nKey (Base64):\n" + keyB64 + "\n\nNonce (Base64):\n" + nonceB64;

            boolean sent = EmailSender.sendEmail(from, password, to, "Secure Email", emailBody);
            JOptionPane.showMessageDialog(frame, sent ? "Email sent!" : "Failed to send.");
        });

        // Decryption Panel
        JPanel decryptPanel = new JPanel();
        decryptPanel.setLayout(new GridLayout(8, 1, 10, 10));
        decryptPanel.setBackground(new Color(255, 245, 245));

        JTextArea encArea = new JTextArea();
        JTextField keyField = new JTextField();
        JTextField nonceField = new JTextField();
        JButton decryptButton = new JButton("Decrypt Message");

        decryptPanel.add(new JLabel("Encrypted Message (Base64):")); decryptPanel.add(new JScrollPane(encArea));
        decryptPanel.add(new JLabel("Key (Base64):")); decryptPanel.add(keyField);
        decryptPanel.add(new JLabel("Nonce (Base64):")); decryptPanel.add(nonceField);
        decryptPanel.add(decryptButton);

        decryptButton.addActionListener(e -> {
            try {
                byte[] encrypted = Base64.getDecoder().decode(encArea.getText().trim());
                byte[] key = Base64.getDecoder().decode(keyField.getText().trim());
                byte[] nonce = Base64.getDecoder().decode(nonceField.getText().trim());

                ChaCha20 cipher = new ChaCha20();
                byte[] decrypted = cipher.decrypt(encrypted, key, nonce);
                String decryptedMessage = new String(decrypted);
                JOptionPane.showMessageDialog(frame, "Decrypted Message:\n" + decryptedMessage);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(frame, "Invalid input or decryption failed.");
            }
        });

        tabs.add("Send Encrypted Mail", sendPanel);
        tabs.add("Decrypt Message", decryptPanel);

        frame.add(tabs);
        frame.setVisible(true);
    }
}
