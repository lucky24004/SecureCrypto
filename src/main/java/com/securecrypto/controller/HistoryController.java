package com.securecrypto.controller;

import com.securecrypto.model.Message;
import com.securecrypto.model.User;
import com.securecrypto.repository.MessageRepository;
import com.securecrypto.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import java.security.Principal;
import java.util.List;

@Controller
@RequestMapping("/history")
public class HistoryController {

    @Autowired
    private MessageRepository messageRepository;

    @Autowired
    private UserRepository userRepository;

    @GetMapping
    public String historyPage(Principal principal, Model model) {
        if (principal == null) return "redirect:/login";

        User user = userRepository.findByUsername(principal.getName()).orElseThrow();
        
        // History represents messages sent by the current user
        List<Message> sentMessages = messageRepository.findBySenderOrderByTimestampDesc(user);
        
        model.addAttribute("messages", sentMessages);
        model.addAttribute("activeMenu", "history");
        model.addAttribute("username", principal.getName());
        return "history";
    }
}
