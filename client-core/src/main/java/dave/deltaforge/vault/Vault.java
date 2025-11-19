package dave.deltaforge.vault;

import com.fasterxml.jackson.databind.ObjectMapper;
 import dave.deltaforge.crypto.AESEncryption;
import dave.deltaforge.crypto.KeyDerivation;

import java.io.File;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.security.SecureRandom;
import java.util.Arrays;


public class Vault {

        private static final SecureRandom random = new SecureRandom();
        private final ObjectMapper mapper = new ObjectMapper();

        private final File vaultFile;
        private byte[] key;   // derived key bytes for current session (kept in memory while vault is open)
        private byte[] salt;  // stored salt (read from file or generated at create)

        // PBKDF2 parameters (change carefully — higher = slower but safer)
        private static final int PBKDF2_ITERATIONS = 100_000;
        private static final int KEY_LENGTH_BITS = 256; // 256-bit AES key

        public Vault(File vaultFile) {
                this.vaultFile = vaultFile;
        }

        /**
         * Create a fresh vault file using the provided master password.
         * Generates a fresh salt, derives the key, creates an empty VaultData,
         * encrypts it and writes {salt, iv, ciphertext} as Base64 JSON to disk.
         */
        public void createNew(char[] masterPassword) throws Exception {
                 byte[] newSalt = new byte[16];
                random.nextBytes(newSalt);

                 byte[] derivedKey = KeyDerivation.deriveKey(masterPassword, newSalt, PBKDF2_ITERATIONS, KEY_LENGTH_BITS);

                 VaultData initial = new VaultData();
                byte[] plaintext = mapper.writeValueAsString(initial).getBytes(StandardCharsets.UTF_8);

                try {
                         AESEncryption.EncryptedData enc = AESEncryption.encrypt(derivedKey, plaintext);

                        Map<String, String> wrapper = new HashMap<>();
                        wrapper.put("salt", Base64.getEncoder().encodeToString(newSalt));
                        wrapper.put("iv", Base64.getEncoder().encodeToString(enc.iv));
                        wrapper.put("ciphertext", Base64.getEncoder().encodeToString(enc.ciphertext));
                        wrapper.put("kdfIterations", Integer.toString(PBKDF2_ITERATIONS));
                        wrapper.put("kdfAlgo", "PBKDF2WithHmacSHA256");
                        wrapper.put("cipher", "AES/GCM/NoPadding");

                         byte[] out = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(wrapper);
                        Files.write(vaultFile.toPath(), out);

                         this.key = derivedKey;
                        this.salt = newSalt;
                } finally {
                        // 8) Sanitize plaintext bytes (reduce time sensitive data remains in memory)
                        Arrays.fill(plaintext, (byte) 0);
                        // Note: we intentionally DO NOT clear derivedKey here because we keep it for session;
                        // if you want to immediately forget the key, uncomment the next line:
                        // Arrays.fill(derivedKey, (byte)0);
                }
        }

        /**
         * Open an existing vault file using the provided master password.
         * Reads salt+iv+ciphertext, derives the key, decrypts and returns VaultData.
         */
        public VaultData open(char[] masterPassword) throws Exception {
                // 1) Read file bytes and parse wrapper JSON
                if (!vaultFile.exists()) {
                        throw new IllegalStateException("Vault file does not exist: " + vaultFile.getAbsolutePath());
                }
                byte[] fileBytes = Files.readAllBytes(vaultFile.toPath());
                @SuppressWarnings("unchecked")
                Map<String, Object> wrapper = mapper.readValue(fileBytes, Map.class);

                // 2) Extract Base64 fields
                String saltB64 = (String) wrapper.get("salt");
                String ivB64 = (String) wrapper.get("iv");
                String ctB64 = (String) wrapper.get("ciphertext");

                if (saltB64 == null || ivB64 == null || ctB64 == null) {
                        throw new IllegalStateException("Vault file missing required fields.");
                }

                byte[] fileSalt = Base64.getDecoder().decode(saltB64);
                byte[] iv = Base64.getDecoder().decode(ivB64);
                byte[] ciphertext = Base64.getDecoder().decode(ctB64);

                // 3) Derive key with the same params
                // Optionally read iterations/keyLength from wrapper; using constants here
                byte[] derivedKey = KeyDerivation.deriveKey(masterPassword, fileSalt, PBKDF2_ITERATIONS, KEY_LENGTH_BITS);

                // 4) Decrypt
                AESEncryption.EncryptedData enc = new AESEncryption.EncryptedData(iv, ciphertext);
                byte[] plaintext = AESEncryption.decrypt(derivedKey, enc);

                try {
                        // 5) Parse JSON into VaultData
                        String json = new String(plaintext, StandardCharsets.UTF_8);
                        VaultData data = mapper.readValue(json, VaultData.class);

                        // 6) Keep key and salt in memory for session use
                        this.key = derivedKey;
                        this.salt = fileSalt;

                        return data;
                } finally {
                        // 7) Sanitize plaintext bytes
                        Arrays.fill(plaintext, (byte) 0);
                }
        }

        /**
         * Save the given VaultData to the existing vault file.
         * Requires the vault to be created or opened in this Vault instance so key & salt are present.
         */
        public void save(VaultData data) throws Exception {
                if (this.key == null || this.salt == null) {
                        throw new IllegalStateException("Vault not initialized. Call createNew() or open() first.");
                }

                byte[] plaintext = mapper.writeValueAsString(data).getBytes(StandardCharsets.UTF_8);
                try {
                        AESEncryption.EncryptedData enc = AESEncryption.encrypt(this.key, plaintext);

                        Map<String, String> wrapper = new HashMap<>();
                        wrapper.put("salt", Base64.getEncoder().encodeToString(this.salt));
                        wrapper.put("iv", Base64.getEncoder().encodeToString(enc.iv));
                        wrapper.put("ciphertext", Base64.getEncoder().encodeToString(enc.ciphertext));
                        wrapper.put("kdfIterations", Integer.toString(PBKDF2_ITERATIONS));
                        wrapper.put("kdfAlgo", "PBKDF2WithHmacSHA256");
                        wrapper.put("cipher", "AES/GCM/NoPadding");

                        byte[] out = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(wrapper);
                        Files.write(vaultFile.toPath(), out);
                } finally {
                        Arrays.fill(plaintext, (byte) 0);
                }
        }

        /**
         * Optional: call to forget the derived key from memory (logout).
         * Note: Java can't guarantee immediate wiping from underlying memory, but this reduces exposure.
         */
        public void forgetKey() {
                if (this.key != null) {
                        Arrays.fill(this.key, (byte) 0);
                        this.key = null;
                }
                if (this.salt != null) {
                        Arrays.fill(this.salt, (byte) 0);
                        this.salt = null;
                }
        }
}



