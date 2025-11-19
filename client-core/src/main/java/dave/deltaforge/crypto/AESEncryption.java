package dave.deltaforge.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

public class AESEncryption {
    // Recommended IV length for AES-GCM is 12 bytes (96 bits).
    private static final int IV_LENGTH_BYTES = 12;
    // GCM authentication tag length in bits (128 is recommended).
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private static final SecureRandom random = new SecureRandom();

    public static EncryptedData encrypt(byte[] key, byte[] plaintext) throws Exception {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("Key must be 16, 24, or 32 bytes for AES-128/192/256.");
        }

        // 1) Generate a fresh random IV for every encryption.
        byte[] iv = new byte[IV_LENGTH_BYTES];
        random.nextBytes(iv);

        // 2) Prepare key + cipher
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        // 3) Initialize cipher for encryption with key and IV (GCM params)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);

        // 4) Encrypt. For GCM the output contains ciphertext || authenticationTag (tag appended).
        byte[] ciphertextWithTag = cipher.doFinal(plaintext);

        // 5) Return iv + ciphertext (ciphertext already includes the auth tag).
        //    Caller must store both IV and ciphertextWithTag to be able to decrypt.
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

        // Initialize cipher for decryption with same key/IV.
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);

        // decrypt. If authentication fails (tag mismatch / tampering), this throws AEADBadTagException.
        byte[] plaintext = cipher.doFinal(data.ciphertext);
        return plaintext;
    }

    public static class EncryptedData {
        public final byte[] iv;          // 12 bytes recommended
        public final byte[] ciphertext;  // includes GCM authentication tag at the end

        public EncryptedData(byte[] iv, byte[] ciphertext) {
            this.iv = iv;
            this.ciphertext = ciphertext;
        }
    }
}
