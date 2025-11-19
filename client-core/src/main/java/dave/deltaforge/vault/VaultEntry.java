package dave.deltaforge.vault;

public class VaultEntry {
    public String site;
    public String username;
    public String password; // Stored decrypted only in memory

    public VaultEntry() {}

    public VaultEntry(String site, String username, String password) {
        this.site = site;
        this.username = username;
        this.password = password;
    }
}
