package com.example.crypto;

import java.util.Locale;
import java.util.Objects;

public record CryptoConfig(String algorithm, String mode, byte[] key, byte[] iv) {
    private static final String AES = "AES";
    private static final String DES = "DES";
    private static final String ECB = "ECB";
    private static final String CBC = "CBC";
    private static final String PADDING = "PKCS5Padding";

    public CryptoConfig {
        algorithm = Objects.requireNonNull(algorithm, "Algorithm must not be null").toUpperCase(Locale.ROOT);
        mode = Objects.requireNonNull(mode, "Mode must not be null").toUpperCase(Locale.ROOT);
        Objects.requireNonNull(key, "Key must not be null");

        validateAlgorithm(algorithm);
        validateMode(mode);

        if (usesIv(mode) && iv == null) {
            throw new IllegalArgumentException("IV is required for mode " + mode);
        }

        if (!usesIv(mode) && iv != null) {
            throw new IllegalArgumentException("IV must not be set for mode " + mode);
        }
    }

    public boolean usesIv() {
        return usesIv(mode);
    }

    public String transformation() {
        return transformation(algorithm, mode);
    }

    public static String transformation(String algorithm, String mode) {
        return algorithm + "/" + mode + "/" + PADDING;
    }

    private static boolean usesIv(String mode) {
        return !ECB.equals(mode);
    }

    private static void validateAlgorithm(String algorithm) {
        if (!AES.equals(algorithm) && !DES.equals(algorithm)) {
            throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        }
    }

    private static void validateMode(String mode) {
        if (!ECB.equals(mode) && !CBC.equals(mode)) {
            throw new IllegalArgumentException("Unsupported mode: " + mode);
        }
    }
}
