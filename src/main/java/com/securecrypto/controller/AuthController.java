package com.securecrypto.controller;

import com.securecrypto.model.User;
import com.securecrypto.repository.UserRepository;
import com.securecrypto.encryption.RsaUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

import java.security.KeyPair;
import java.util.Base64;

@Controller
public class AuthController {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @GetMapping("/login")
    public String loginPage() {
        return "login";
    }

    @GetMapping("/register")
    public String registerPage(Model model) {
        model.addAttribute("user", new User());
        return "register";
    }

    @PostMapping("/register")
    public String registerUser(@ModelAttribute("user") User user, Model model) {
        if (userRepository.findByUsername(user.getUsername()).isPresent()) {
            model.addAttribute("error", "Username already exists.");
            return "register";
        }
        if (user.getPassword().length() < 6) {
            model.addAttribute("error", "Password must be at least 6 characters.");
            return "register";
        }
        
        try {
            // Generate RSA Key pair for hybrid encryption
            KeyPair kp = RsaUtil.generateKeyPair();
            String publicKeyStr = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
            String privateKeyStr = Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded());
            
            // Encrypt the private key with the user's password (using AES) for secure storage
            // This ensures only the user can access their private key by supplying their login password
            // For simplicity in this demo, we'll store it directly, but in a real-world scenario it should be encrypted.
            // Let's encrypt it with a derivative of their password!
            
            String encryptedPrivKey = RsaUtil.encryptPrivateKeyWithPassword(privateKeyStr, user.getPassword());

            user.setPublicKey(publicKeyStr);
            user.setEncryptedPrivateKey(encryptedPrivKey);
            
            user.setPassword(passwordEncoder.encode(user.getPassword()));
            userRepository.save(user);
        } catch (Exception e) {
            model.addAttribute("error", "Error generating encryption keys.");
            return "register";
        }

        return "redirect:/login?registered";
    }
}
