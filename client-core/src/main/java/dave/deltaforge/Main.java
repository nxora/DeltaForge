package dave.deltaforge;

import dave.deltaforge.vault.Vault;
import dave.deltaforge.vault.VaultData;

import java.io.File;

public class Main {
    public static void main(String[] args) throws Exception {
        Vault vault = Vault.builder()
                .file(new File("vault.json"))
                .kdfIterations(150_000)
                .keyLength(256)
                .build();

        char[] password = "secret123".toCharArray();

        vault.createNew(password);
        System.out.println("Vault created!");

        VaultData data = vault.open(password);
        data.addEntry("gmail", "dave@gmail.com", "superpass123");

        vault.save(data);

        System.out.println("Saved. Done!");
    }
}
