package dave.deltaforge.vault;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.security.SecureRandom;

public class Vault {
        private static final SecureRandom random = new SecureRandom();
        private final ObjectMapper mapper = new ObjectMapper();

        private File vaultFile;
        private byte[] key;
        private byte[] salt;

        public Vault(File vaultFile) {
            this.vaultFile = vaultFile;
        }

        public void createNew(char[] masterPassword) throws Exception {
            // YOU
        }

        public VaultData open(char[] masterPassword) throws Exception {
            // YOU
            return null;
        }

        public void save(VaultData data) throws Exception {
            // YOU
        }
    }


