package com.example.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Scanner;

public class Main {
    private static final String AES = "AES";
    private static final String DES = "DES";
    private static final String ECB = "ECB";
    private static final String CBC = "CBC";
    private static final int AES_BLOCK_SIZE = 16;

    public static void main(String[] args) {
        try (Scanner scanner = new Scanner(System.in)) {
            runMainScenario(scanner);
            runDifferentIvDemo();
            runModeComparisonDemo();
            runEcbVsCbcDemo();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private static void runMainScenario(Scanner scanner) throws GeneralSecurityException {
        String algorithm = askAlgorithm(scanner);
        String mode = askMode(scanner);
        CryptoConfig config = askConfig(scanner, algorithm, mode);
        String sourceText = askSourceText(scanner);

        byte[] encryptedText = SymmetricCryptoService.encrypt(sourceText, config);
        String decryptedText = SymmetricCryptoService.decrypt(encryptedText, config);

        printScenarioResult(config, encryptedText, decryptedText);
    }

    private static String askAlgorithm(Scanner scanner) {
        System.out.print("Algorithm (1=AES, 2=DES): ");
        String option = scanner.nextLine().trim();
        return "2".equals(option) ? DES : AES;
    }

    private static String askMode(Scanner scanner) {
        System.out.print("Mode (1=ECB, 2=CBC): ");
        String option = scanner.nextLine().trim();
        return "1".equals(option) ? ECB : CBC;
    }

    private static CryptoConfig askConfig(Scanner scanner, String algorithm, String mode) throws GeneralSecurityException {
        System.out.print("Use existing key and IV? (y/n): ");
        String option = scanner.nextLine().trim().toLowerCase(Locale.ROOT);

        if ("y".equals(option)) {
            return readExistingConfig(scanner, algorithm, mode);
        }

        byte[] key = SymmetricCryptoService.generateKey(algorithm);
        byte[] iv = SymmetricCryptoService.generateIv(algorithm, mode);
        return new CryptoConfig(algorithm, mode, key, iv);
    }

    private static CryptoConfig readExistingConfig(Scanner scanner, String algorithm, String mode) {
        System.out.print("Key (Base64): ");
        byte[] key = Base64.getDecoder().decode(scanner.nextLine().trim());

        byte[] iv = null;
        if (!ECB.equals(mode)) {
            System.out.print("IV (Base64): ");
            iv = Base64.getDecoder().decode(scanner.nextLine().trim());
        }

        return new CryptoConfig(algorithm, mode, key, iv);
    }

    private static String askSourceText(Scanner scanner) {
        System.out.print("Text: ");
        return scanner.nextLine();
    }

    private static void printScenarioResult(CryptoConfig config, byte[] encryptedText, String decryptedText) {
        System.out.println("Algorithm: " + config.algorithm() + ", Mode: " + config.mode());
        System.out.println("Key: " + toBase64(config.key()));
        System.out.println("IV: " + formatIv(config));
        System.out.println("Cipher text: " + toBase64(encryptedText));
        System.out.println("Decrypted: " + decryptedText);
        System.out.println();
    }

    private static void runDifferentIvDemo() throws GeneralSecurityException {
        String text = "Same text, same key, different IV values.";
        byte[] key = SymmetricCryptoService.generateKey(AES);
        byte[] iv1 = SymmetricCryptoService.generateIv(AES, CBC);
        byte[] iv2 = SymmetricCryptoService.generateIv(AES, CBC);

        byte[] cipher1 = SymmetricCryptoService.encrypt(text, new CryptoConfig(AES, CBC, key, iv1));
        byte[] cipher2 = SymmetricCryptoService.encrypt(text, new CryptoConfig(AES, CBC, key, iv2));

        System.out.println("Same key, different IV values (AES/CBC)");
        System.out.println("Cipher 1 equals cipher 2: " + Arrays.equals(cipher1, cipher2));
        System.out.println();
    }

    private static void runModeComparisonDemo() throws GeneralSecurityException {
        String text = "Compare two modes of the same algorithm.";
        byte[] key = SymmetricCryptoService.generateKey(AES);
        byte[] iv = SymmetricCryptoService.generateIv(AES, CBC);

        byte[] ecbCipher = SymmetricCryptoService.encrypt(text, new CryptoConfig(AES, ECB, key, null));
        byte[] cbcCipher = SymmetricCryptoService.encrypt(text, new CryptoConfig(AES, CBC, key, iv));

        System.out.println("AES: ECB vs CBC");
        System.out.println("ECB: " + toBase64(ecbCipher));
        System.out.println("CBC: " + toBase64(cbcCipher));
        System.out.println();
    }

    private static void runEcbVsCbcDemo() throws GeneralSecurityException {
        String repeatedBlock = "BLOCK-1234567890";
        String text = repeatedBlock + repeatedBlock + repeatedBlock;
        byte[] key = SymmetricCryptoService.generateKey(AES);
        byte[] iv = SymmetricCryptoService.generateIv(AES, CBC);

        byte[] ecbCipher = SymmetricCryptoService.encrypt(text, new CryptoConfig(AES, ECB, key, null));
        byte[] cbcCipher = SymmetricCryptoService.encrypt(text, new CryptoConfig(AES, CBC, key, iv));

        System.out.println("Repeated blocks: ECB vs CBC");
        System.out.println("ECB block 1 equals block 2: " + equalBlock(ecbCipher, 0, 1, AES_BLOCK_SIZE));
        System.out.println("ECB block 2 equals block 3: " + equalBlock(ecbCipher, 1, 2, AES_BLOCK_SIZE));
        System.out.println("CBC block 1 equals block 2: " + equalBlock(cbcCipher, 0, 1, AES_BLOCK_SIZE));
        System.out.println("CBC block 2 equals block 3: " + equalBlock(cbcCipher, 1, 2, AES_BLOCK_SIZE));
    }

    private static String formatIv(CryptoConfig config) {
        if (!config.usesIv()) {
            return "n/a";
        }
        return toBase64(config.iv());
    }

    private static String toBase64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    private static boolean equalBlock(byte[] data, int first, int second, int blockSize) {
        int firstStart = first * blockSize;
        int secondStart = second * blockSize;
        byte[] firstBlock = Arrays.copyOfRange(data, firstStart, firstStart + blockSize);
        byte[] secondBlock = Arrays.copyOfRange(data, secondStart, secondStart + blockSize);
        return Arrays.equals(firstBlock, secondBlock);
    }
}
