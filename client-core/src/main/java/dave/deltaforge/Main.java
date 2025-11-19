package dave.deltaforge;

import dave.deltaforge.vault.Vault;
import dave.deltaforge.vault.VaultData;
import dave.deltaforge.vault.VaultEntry;

import javax.crypto.AEADBadTagException;
import java.io.File;
import java.util.Scanner;

public class Main {
        public static void main(String[] args) {
            Scanner scanner = new Scanner(System.in);
            File vaultFile = new File("vault.json");

            try {
                System.out.print("Enter master password: ");
                char[] masterPassword = scanner.nextLine().toCharArray();

                Vault vault = new Vault(vaultFile);
                VaultData data;

                if (!vaultFile.exists()) {
                    System.out.println("No vault found. Creating new vault...");
                    vault.createNew(masterPassword);
                    data = new VaultData();
                } else {
                    try {
                        data = vault.open(masterPassword);
                        System.out.println("Vault opened successfully!");
                    } catch (AEADBadTagException e) {
                        System.out.println("\n❌ Incorrect password or vault has been tampered with.");
                        return;
                    }
                }

                System.out.print("Service name: ");
                String service = scanner.nextLine();

                System.out.print("Username: ");
                String username = scanner.nextLine();

                System.out.print("Password: ");
                String password = scanner.nextLine();

                VaultEntry entry = new VaultEntry(service, username, password);
                data.getEntries().add(entry);

                vault.save(data);
                System.out.println("\nSaved to vault successfully!");

                // Optional: wipe password from memory
                vault.forgetKey();

            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }


