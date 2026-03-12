package com.securecrypto.service;

import com.securecrypto.encryption.AesUtil;
import com.securecrypto.encryption.RsaUtil;
import com.securecrypto.model.Message;
import com.securecrypto.model.User;
import org.springframework.stereotype.Service;

@Service
public class HybridCryptoService {

    /**
     * Encrypts a message using Hybrid Encryption (AES + RSA).
     *
     * 1. Generate random AES key
     * 2. Encrypt message using AES
     * 3. Encrypt AES key using receiver's RSA public key
     *
     * @param plainText The text to encrypt
     * @param receiver  The recipient user containing the public key
     * @param message   The message object to populate
     */
    public void encryptHybrid(String plainText, User receiver, Message message) throws Exception {
        long startTime = System.nanoTime();

        // 1. Generate AES Key
        String aesKey = AesUtil.generateKey();

        // 2. Encrypt Message with AES
        String encryptedMessage = AesUtil.encrypt(plainText, aesKey);

        // 3. Encrypt AES Key with Receiver's RSA Public Key
        String encryptedAesKey = RsaUtil.encrypt(aesKey, receiver.getPublicKey());

        long endTime = System.nanoTime();

        message.setAlgorithm("Hybrid (AES+RSA)");
        message.setEncryptedMessage(encryptedMessage);
        message.setEncryptedKey(encryptedAesKey);
        message.setEncryptionTimeMs((endTime - startTime) / 1000000); // Convert ns to ms
    }

    /**
     * Decrypts a Hybrid Encrypted message.
     *
     * 1. Decrypt AES key using receiver's RSA private key
     * 2. Decrypt message using AES key
     *
     * @param message        The encrypted message entity
     * @param privateKeyBase64 The receiver's unencrypted private key
     * @return The plain text message
     */
    public String decryptHybrid(Message message, String privateKeyBase64) throws Exception {
        // 1. Decrypt AES Key using RSA Private Key
        String aesKey = RsaUtil.decrypt(message.getEncryptedKey(), privateKeyBase64);

        // 2. Decrypt the message with the AES key
        return AesUtil.decrypt(message.getEncryptedMessage(), aesKey);
    }
}
