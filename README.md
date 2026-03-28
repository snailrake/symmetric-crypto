# Symmetric Crypto Demo

A small Java console application that demonstrates symmetric encryption with standard JCA classes.

## Features

- Generate a key and IV
- Choose an algorithm: `AES` or `DES`
- Choose a mode: `ECB` or `CBC`
- Reuse an existing key and IV in Base64
- Encrypt plain text and decrypt it back
- Show why different IV values change the ciphertext
- Compare `ECB` and `CBC`
- Show repeated-block behavior in `ECB` vs `CBC`

## Requirements

- Java 17 or newer

## Run

On Windows:

```powershell
.\gradlew.bat run
```

If the `run` task is not available, compile and run directly:

```powershell
New-Item -ItemType Directory -Force tmp-classes | Out-Null
javac -encoding UTF-8 -d tmp-classes src\main\java\com\example\crypto\*.java
java -cp tmp-classes com.example.crypto.Main
```

## Project Structure

- `src/main/java/com/example/crypto/Main.java` - console flow and demos
- `src/main/java/com/example/crypto/SymmetricCryptoService.java` - key, IV, encrypt, decrypt
- `src/main/java/com/example/crypto/CryptoConfig.java` - encryption settings

## Notes

- This project is a demo, not a production encryption library.
- `DES` is included for comparison and learning purposes.
