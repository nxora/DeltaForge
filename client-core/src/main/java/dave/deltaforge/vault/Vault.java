package dave.deltaforge.vault;

import com.fasterxml.jackson.databind.ObjectMapper;
 import dave.deltaforge.crypto.AESEncryption;
import dave.deltaforge.crypto.KeyDerivation;

import javax.crypto.AEADBadTagException;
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
        private byte[] key;
        private byte[] salt;

        private int kdfIterations = 100_000;
        private int keyLengthBits = 256;



        public Vault(File vaultFile, int iterations, int keyLenBits) {
                this.vaultFile = vaultFile;
                this.kdfIterations = iterations;
                this.keyLengthBits = keyLenBits;
        }




        public void createNew(char[] masterPassword) throws Exception {
                 byte[] newSalt = new byte[16];
                random.nextBytes(newSalt);

                 byte[] derivedKey = KeyDerivation.deriveKey(masterPassword, newSalt, kdfIterations, keyLengthBits);

                 VaultData initial = new VaultData();
                byte[] plaintext = mapper.writeValueAsString(initial).getBytes(StandardCharsets.UTF_8);

                try {
                         AESEncryption.EncryptedData enc = AESEncryption.encrypt(derivedKey, plaintext);

                        Map<String, String> wrapper = new HashMap<>();
                        wrapper.put("salt", Base64.getEncoder().encodeToString(newSalt));
                        wrapper.put("iv", Base64.getEncoder().encodeToString(enc.iv));
                        wrapper.put("ciphertext", Base64.getEncoder().encodeToString(enc.ciphertext));
                        wrapper.put("kdfIterations", Integer.toString(kdfIterations));
                        wrapper.put("kdfAlgo", "PBKDF2WithHmacSHA256");
                        wrapper.put("cipher", "AES/GCM/NoPadding");

                         byte[] out = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(wrapper);
                        Files.write(vaultFile.toPath(), out);

                         this.key = derivedKey;
                        this.salt = newSalt;
                } finally {
                         Arrays.fill(plaintext, (byte) 0);
                }
        }

        public VaultData open(char[] masterPassword) throws Exception {
                if (!vaultFile.exists()) {
                        throw new IllegalStateException("Vault file does not exist: " + vaultFile.getAbsolutePath());
                }
                byte[] fileBytes = Files.readAllBytes(vaultFile.toPath());
                @SuppressWarnings("unchecked")
                Map<String, Object> wrapper = mapper.readValue(fileBytes, Map.class);

                String saltB64 = (String) wrapper.get("salt");
                String ivB64 = (String) wrapper.get("iv");
                String ctB64 = (String) wrapper.get("ciphertext");

                if (saltB64 == null || ivB64 == null || ctB64 == null) {
                        throw new IllegalStateException("Vault file missing required fields.");
                }

                byte[] fileSalt = Base64.getDecoder().decode(saltB64);
                byte[] iv = Base64.getDecoder().decode(ivB64);
                byte[] ciphertext = Base64.getDecoder().decode(ctB64);

                byte[] derivedKey = KeyDerivation.deriveKey(masterPassword, fileSalt, kdfIterations, keyLengthBits);

                AESEncryption.EncryptedData enc = new AESEncryption.EncryptedData(iv, ciphertext);
                byte[] plaintext = AESEncryption.decrypt(derivedKey, enc);

                try {
                        String json = new String(plaintext, StandardCharsets.UTF_8);
                        VaultData data = mapper.readValue(json, VaultData.class);

                        this.key = derivedKey;
                        this.salt = fileSalt;

                        return data;
//                }catch (AEADBadTagException e) {
//                        throw new AEADBadTagException("Wrong password or vault modified.");
//                }
                } finally {
                        Arrays.fill(plaintext, (byte) 0);
                }
        }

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
                        wrapper.put("kdfIterations", Integer.toString(kdfIterations));
                        wrapper.put("kdfAlgo", "PBKDF2WithHmacSHA256");
                        wrapper.put("cipher", "AES/GCM/NoPadding");

                        byte[] out = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(wrapper);
                        Files.write(vaultFile.toPath(), out);
                } finally {
                        Arrays.fill(plaintext, (byte) 0);
                }
        }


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

        public static class Builder {
                private File file;
                private int iterations = 100_000;
                private int keyLen = 256;

                public Builder file(File file) {
                        this.file = file;
                        return this;
                }

                public Builder kdfIterations(int i) {
                        this.iterations = i;
                        return this;
                }

                public Builder keyLength(int bits) {
                        this.keyLen = bits;
                        return this;
                }

                public Vault build() {
                        return new Vault(file, iterations, keyLen);
                }
        }

        public static Builder builder() {
                return new Builder();
        }

}



