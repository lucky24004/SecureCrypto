package com.securecrypto.model;

import jakarta.persistence.*;
import lombok.Data;
import java.time.LocalDateTime;

@Entity
@Table(name = "messages")
@Data
public class Message {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "sender_id", nullable = false)
    private User sender;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "receiver_id", nullable = false)
    private User receiver;

    @Column(nullable = false)
    private String algorithm; // AES, DES, RSA, ECC

    @Column(columnDefinition = "LONGTEXT", nullable = false)
    private String encryptedMessage;

    @Column(columnDefinition = "TEXT")
    private String encryptedKey; // Used for Hybrid Encryption

    @Column(nullable = false)
    private LocalDateTime timestamp;
    
    // To track the time taken to encrypt the message
    @Column
    private Long encryptionTimeMs;

    @PrePersist
    protected void onCreate() {
        timestamp = LocalDateTime.now();
    }
}
