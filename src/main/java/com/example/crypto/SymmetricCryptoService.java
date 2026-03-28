package com.example.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

public class SymmetricCryptoService {
    private static final String AES = "AES";
    private static final String DES = "DES";
    private static final String ECB = "ECB";
    private static final int AES_KEY_SIZE = 128;
    private static final int DES_KEY_SIZE = 56;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static byte[] generateKey(String algorithm) throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(algorithm);

        if (AES.equals(algorithm)) {
            keyGenerator.init(AES_KEY_SIZE);
        } else if (DES.equals(algorithm)) {
            keyGenerator.init(DES_KEY_SIZE);
        }

        return keyGenerator.generateKey().getEncoded();
    }

    public static byte[] generateIv(String algorithm, String mode) throws GeneralSecurityException {
        if (ECB.equals(mode)) {
            return null;
        }

        Cipher cipher = Cipher.getInstance(CryptoConfig.transformation(algorithm, mode));
        byte[] iv = new byte[cipher.getBlockSize()];
        SECURE_RANDOM.nextBytes(iv);
        return iv;
    }

    public static byte[] encrypt(String text, CryptoConfig config) throws GeneralSecurityException {
        Cipher cipher = createCipher(Cipher.ENCRYPT_MODE, config);
        return cipher.doFinal(text.getBytes(StandardCharsets.UTF_8));
    }

    public static String decrypt(byte[] cipherText, CryptoConfig config) throws GeneralSecurityException {
        Cipher cipher = createCipher(Cipher.DECRYPT_MODE, config);
        byte[] plainText = cipher.doFinal(cipherText);
        return new String(plainText, StandardCharsets.UTF_8);
    }

    private static Cipher createCipher(int operationMode, CryptoConfig config) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(config.transformation());
        SecretKeySpec keySpec = new SecretKeySpec(config.key(), config.algorithm());

        if (config.usesIv()) {
            cipher.init(operationMode, keySpec, new IvParameterSpec(config.iv()));
        } else {
            cipher.init(operationMode, keySpec);
        }

        return cipher;
    }
}
