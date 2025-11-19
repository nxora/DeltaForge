package dave.deltaforge.crypto;

public class AESEncryption {
    public static EncryptedData encrypt (byte[] key, byte[] plaintext){
        return null;
    }
    public static  byte[] decrypt(byte[] key, EncryptedData data){
        return null;
    }

    public static class EncryptedData{
        public byte[] iv;
        public byte[] ciphertext;

        public EncryptedData(byte[] iv, byte[] ciphertext) {
            this.iv = iv;
            this.ciphertext = ciphertext;
        }
    }
}
