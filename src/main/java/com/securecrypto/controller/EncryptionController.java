package com.securecrypto.controller;

import com.securecrypto.encryption.AesUtil;
import com.securecrypto.encryption.DesUtil;
import com.securecrypto.encryption.EccUtil;
import com.securecrypto.encryption.RsaUtil;
import com.securecrypto.model.Message;
import com.securecrypto.model.User;
import com.securecrypto.repository.MessageRepository;
import com.securecrypto.repository.UserRepository;
import com.securecrypto.service.HybridCryptoService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import java.security.Principal;
import java.util.Base64;
import java.util.List;

@Controller
@RequestMapping("/encrypt")
public class EncryptionController {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private MessageRepository messageRepository;

    @Autowired
    private HybridCryptoService hybridCryptoService;

    @GetMapping
    public String encryptPage(Principal principal, Model model) {
        if (principal == null) return "redirect:/login";
        
        User currentUser = userRepository.findByUsername(principal.getName()).orElse(null);
        List<User> allUsers = userRepository.findAll();
        allUsers.remove(currentUser); // don't encrypt to self usually, but can keep if wanted. Let's remove for clarity.

        model.addAttribute("username", principal.getName());
        model.addAttribute("users", allUsers);
        model.addAttribute("activeMenu", "encrypt");
        return "dashboard";
    }

    @PostMapping
    public String handleEncryption(@RequestParam("recipientId") Long recipientId,
                                   @RequestParam("algorithm") String algorithm,
                                   @RequestParam("messageType") String messageType,
                                   @RequestParam(value = "textMessage", required = false) String textMessage,
                                   @RequestParam(value = "fileUpload", required = false) MultipartFile fileUpload,
                                   @RequestParam(value = "encryptionKey", required = false) String encryptionKey,
                                   Principal principal, Model model) {

        if (principal == null) return "redirect:/login";

        try {
            User sender = userRepository.findByUsername(principal.getName()).orElseThrow();
            User receiver = userRepository.findById(recipientId).orElseThrow(() -> new Exception("Receiver not found"));

            String plainText = "";
            if ("text".equals(messageType)) {
                plainText = textMessage;
            } else if ("file".equals(messageType) && fileUpload != null && !fileUpload.isEmpty()) {
                // Determine it's a file by encoding it to Base64 to store in DB as string for this demo
                byte[] fileBytes = fileUpload.getBytes();
                plainText = "FILE:" + fileUpload.getOriginalFilename() + ":" + Base64.getEncoder().encodeToString(fileBytes);
            } else {
                throw new Exception("No message or file provided.");
            }

            Message msg = new Message();
            msg.setSender(sender);
            msg.setReceiver(receiver);

            long startTime = System.nanoTime();
            String encryptedData = "";

            if ("AES".equals(algorithm)) {
                if (encryptionKey == null || encryptionKey.isEmpty()) throw new Exception("AES Key required");
                encryptedData = AesUtil.encrypt(plainText, encryptionKey);
                msg.setAlgorithm("AES");
            } else if ("DES".equals(algorithm)) {
                if (encryptionKey == null || encryptionKey.isEmpty()) throw new Exception("DES Key required");
                encryptedData = DesUtil.encrypt(plainText, encryptionKey);
                msg.setAlgorithm("DES");
            } else if ("RSA".equals(algorithm)) {
                // For pure RSA, encrypt with receiver's public key
                encryptedData = RsaUtil.encrypt(plainText, receiver.getPublicKey());
                msg.setAlgorithm("RSA");
            } else if ("ECC".equals(algorithm)) {
                 // For ECC demo, we'd need ECC keys. Since user only has RSA in model, let's treat ECC as pure demo 
                 // by generating an ephemeral one or we can use hybrid. Let's do hybrid for ECC:
                 throw new Exception("ECC not fully configured for users yet. Please use Hybrid/RSA/AES.");
            } else if ("HYBRID".equals(algorithm)) {
                hybridCryptoService.encryptHybrid(plainText, receiver, msg);
                // Hybrid service sets alg, enc data, and enc key inside.
            }

            if (!"HYBRID".equals(algorithm)) {
                long endTime = System.nanoTime();
                msg.setEncryptedMessage(encryptedData);
                msg.setEncryptionTimeMs((endTime - startTime) / 1000000); // ms
                
                // If AES/DES, we don't store the key in the message entity because it's symmetric and sender must share out of band.
                // However, to make it work in the demo UI without out-of-band sharing, we can optionally store it in 'encryptedKey' field for demo purposes, 
                // but real-world wouldn't do this. We'll leave it null for AES/DES requiring user to enter it to decrypt.
            }

            messageRepository.save(msg);
            
            return "redirect:/encrypt?success=Message encrypted and sent successfully!";

        } catch (Exception e) {
            e.printStackTrace();
            return "redirect:/encrypt?error=" + e.getMessage();
        }
    }
}
