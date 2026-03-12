package com.securecrypto.controller;

import com.securecrypto.encryption.RsaUtil;
import com.securecrypto.model.User;
import com.securecrypto.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;

@Controller
@RequestMapping("/keys")
public class KeyManagementController {

    @Autowired
    private UserRepository userRepository;

    @GetMapping
    public String keyManagementPage(Principal principal, Model model) {
        if (principal == null) return "redirect:/login";

        User user = userRepository.findByUsername(principal.getName()).orElseThrow();
        model.addAttribute("publicKey", user.getPublicKey());
        model.addAttribute("activeMenu", "keys");
        model.addAttribute("username", principal.getName());
        return "key-management";
    }

    @PostMapping("/download")
    public ResponseEntity<byte[]> downloadPrivateKey(
            @RequestParam("password") String password,
            Principal principal) {
        
        try {
            User user = userRepository.findByUsername(principal.getName()).orElseThrow();
            
            // Verify password and decrypt private key
            String privateKey = RsaUtil.decryptPrivateKeyWithPassword(user.getEncryptedPrivateKey(), password);
            
            byte[] fileContent = privateKey.getBytes();
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"private_key.txt\"")
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(fileContent);
                    
        } catch (Exception e) {
            // In a real app, handle error flash attributes.
            // For simple response, returning bad request. 
            // A better way is redirecting with an error flash attribute.
            return ResponseEntity.badRequest().body("Invalid password or error decrypting key.".getBytes());
        }
    }
}
