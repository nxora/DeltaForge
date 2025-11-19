package dave.deltaforge.crypto;


import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class KeyDerivation {

    // bytes - recommended for GCM
    private static final int KEY_LENGTH_BITS = 256;     // 256 => AES-256 (requires JCE support)
    private static final int GCM_TAG_LENGTH_BITS = 128; // authentication tag length
    private static final int PBKDF2_ITERATIONS = 100_000;

    public static SecretKey deriveKey(char[] materpassword, byte[] salt, int iterations, int keyLength) throws Exception{
        PBEKeySpec spec = new PBEKeySpec(materpassword, salt, PBKDF2_ITERATIONS,KEY_LENGTH_BITS);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }
}
