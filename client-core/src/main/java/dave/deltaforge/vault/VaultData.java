package dave.deltaforge.vault;

import java.util.ArrayList;
import java.util.List;

public class VaultData {
    public List<VaultEntry> entries = new ArrayList<>();

    public List<VaultEntry> getEntries() {
        return entries;
    }
    public void addEntry(String site, String username, String password){
        entries.add(new VaultEntry(site,password,username));
    }
}
