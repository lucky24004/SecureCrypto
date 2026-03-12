package com.securecrypto.controller;

import com.securecrypto.encryption.AesUtil;
import com.securecrypto.encryption.DesUtil;
import com.securecrypto.encryption.RsaUtil;
import com.securecrypto.model.Message;
import com.securecrypto.model.User;
import com.securecrypto.repository.MessageRepository;
import com.securecrypto.repository.UserRepository;
import com.securecrypto.service.HybridCryptoService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;
import java.util.List;

@Controller
@RequestMapping("/inbox")
public class InboxController {

    @Autowired
    private MessageRepository messageRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private HybridCryptoService hybridCryptoService;

    @GetMapping
    public String inboxPage(Principal principal, Model model) {
        if (principal == null) return "redirect:/login";
        
        User user = userRepository.findByUsername(principal.getName()).orElseThrow();
        List<Message> receivedMessages = messageRepository.findByReceiverOrderByTimestampDesc(user);
        
        model.addAttribute("messages", receivedMessages);
        model.addAttribute("activeMenu", "inbox");
        model.addAttribute("username", principal.getName());
        return "inbox";
    }

    @PostMapping("/decrypt")
    public String decryptMessage(@RequestParam("messageId") Long messageId,
                                 @RequestParam(value = "privateKeyPassword", required = false) String privateKeyPassword,
                                 @RequestParam(value = "symmetricKey", required = false) String symmetricKey,
                                 Principal principal, Model model) {
        if (principal == null) return "redirect:/login";

        try {
            User user = userRepository.findByUsername(principal.getName()).orElseThrow();
            Message message = messageRepository.findById(messageId).orElseThrow();

            // Ensure the user owns this message
            if (!message.getReceiver().getId().equals(user.getId())) {
                throw new Exception("Unauthorized to decrypt this message.");
            }

            String decryptedText = "";

            if (message.getAlgorithm().contains("Hybrid")) {
                if (privateKeyPassword == null || privateKeyPassword.isEmpty()) {
                    throw new Exception("Your login password is required to unlock your private key.");
                }
                // Decrypt the user's private key using their password
                String privateKey = RsaUtil.decryptPrivateKeyWithPassword(user.getEncryptedPrivateKey(), privateKeyPassword);
                
                // Decrypt the hybrid message
                decryptedText = hybridCryptoService.decryptHybrid(message, privateKey);
            } else if ("RSA".equals(message.getAlgorithm())) {
                if (privateKeyPassword == null || privateKeyPassword.isEmpty()) {
                    throw new Exception("Your login password is required to unlock your private key.");
                }
                String privateKey = RsaUtil.decryptPrivateKeyWithPassword(user.getEncryptedPrivateKey(), privateKeyPassword);
                decryptedText = RsaUtil.decrypt(message.getEncryptedMessage(), privateKey);
            } else if ("AES".equals(message.getAlgorithm())) {
                if (symmetricKey == null || symmetricKey.isEmpty()) {
                    throw new Exception("AES symmetric key is required.");
                }
                decryptedText = AesUtil.decrypt(message.getEncryptedMessage(), symmetricKey);
            } else if ("DES".equals(message.getAlgorithm())) {
                if (symmetricKey == null || symmetricKey.isEmpty()) {
                    throw new Exception("DES symmetric key is required.");
                }
                decryptedText = DesUtil.decrypt(message.getEncryptedMessage(), symmetricKey);
            } else {
                throw new Exception("Unknown Algorithm");
            }

            // Simple demo handling for file vs text
            if (decryptedText.startsWith("FILE:")) {
                String[] parts = decryptedText.split(":");
                String filename = parts[1];
                String base64Content = parts[2];
                model.addAttribute("decryptedFileBase64", base64Content);
                model.addAttribute("decryptedFilename", filename);
            } else {
                model.addAttribute("decryptedText", decryptedText);
            }

        } catch (Exception e) {
            model.addAttribute("error", "Decryption failed: " + e.getMessage());
        }

        // Reload inbox
        User user = userRepository.findByUsername(principal.getName()).orElseThrow();
        model.addAttribute("messages", messageRepository.findByReceiverOrderByTimestampDesc(user));
        model.addAttribute("activeMenu", "inbox");
        model.addAttribute("username", principal.getName());
        return "inbox";
    }
}
