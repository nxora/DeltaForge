package dave.deltaforge.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

public class AESEncryption {
    private static final int IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private static final SecureRandom random = new SecureRandom();

    public static EncryptedData encrypt(byte[] key, byte[] plaintext) throws Exception {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("Key must be 16, 24, or 32 bytes for AES-128/192/256.");
        }

        byte[] iv = new byte[IV_LENGTH_BYTES];
        random.nextBytes(iv);

        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);

        byte[] ciphertextWithTag = cipher.doFinal(plaintext);

        return new EncryptedData(iv, ciphertextWithTag);
    }

    public static byte[] decrypt(byte[] key, EncryptedData data) throws Exception {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("Key must be 16, 24, or 32 bytes for AES-128/192/256.");
        }
        if (data == null || data.iv == null || data.ciphertext == null) {
            throw new IllegalArgumentException("EncryptedData, iv and ciphertext must not be null.");
        }

        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, data.iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);

        byte[] plaintext = cipher.doFinal(data.ciphertext);
        return plaintext;
    }

    public static class EncryptedData {
        public final byte[] iv;
        public final byte[] ciphertext;

        public EncryptedData(byte[] iv, byte[] ciphertext) {
            this.iv = iv;
            this.ciphertext = ciphertext;
        }
    }
}
