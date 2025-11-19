package dave.deltaforge;

import dave.deltaforge.crypto.AESEncryption;
import dave.deltaforge.crypto.KeyDerivation;

import java.nio.charset.StandardCharsets;

public class Main {
    public static void main(String[] args) throws Exception {
        System.out.println("Hello, World!");
        byte[] keyBytes = "fcgvhbj".getBytes(); // from PBKDF2 result
        byte[] plaintext = "secret-data".getBytes(StandardCharsets.UTF_8);

         AESEncryption.EncryptedData ed = AESEncryption.encrypt(keyBytes, plaintext);

        byte[] recovered = AESEncryption.decrypt(keyBytes, ed);
        String original = new String(recovered, StandardCharsets.UTF_8);

    }
}