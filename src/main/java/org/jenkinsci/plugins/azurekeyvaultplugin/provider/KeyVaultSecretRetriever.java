package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.models.KeyVaultSecret;
import com.cloudbees.plugins.credentials.CredentialsScope;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import hudson.util.Secret;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import org.jenkinsci.plugins.azurekeyvaultplugin.AzureKeyVaultException;

public class KeyVaultSecretRetriever implements Supplier<Secret> {

    private final transient SecretClient client;
    private final String secretId;
    private final CredentialsScope scope;
    @CheckForNull
    private final List<String> expectedFolders;

    public KeyVaultSecretRetriever(SecretClient secretClient, String secretId) {
        this(secretClient, secretId, null, null);
    }

    /**
     * @param expectedFolders the {@value FolderScope#TAG} folders the credential was scoped to when the vault was
     *     listed. A fetched version tagged differently is rejected, as the credential cache can be older than the
     *     latest version. {@code null} skips the check.
     */
    public KeyVaultSecretRetriever(
            SecretClient secretClient, String secretId, CredentialsScope scope, @CheckForNull List<String> expectedFolders) {
        this.client = secretClient;
        this.secretId = secretId;
        this.scope = scope;
        this.expectedFolders = expectedFolders;
    }

    public String retrieveSecret() {
        int NAME_POSITION = 2;
        int VERSION_POSITION = 3;
        URL secretIdentifierUrl;
        try {
            secretIdentifierUrl = new URL(secretId);
        } catch (MalformedURLException e) {
            throw new RuntimeException(e);
        }

        // old SDK supports secret identifier which is a full URI to the secret
        // the new SDK doesn't seem to support it to we parse it to get the values we need
        // https://mine.vault.azure.net/secrets/<name>/<version>
        String[] split = secretIdentifierUrl.getPath().split("/");

        KeyVaultSecret secret = split.length == NAME_POSITION + 1
                ? client.getSecret(split[NAME_POSITION])
                : client.getSecret(split[NAME_POSITION], split[VERSION_POSITION]);
        checkFolders(split[NAME_POSITION], secret);
        return secret.getValue();
    }

    private void checkFolders(String name, KeyVaultSecret secret) {
        if (expectedFolders == null) {
            return;
        }
        Map<String, String> tags = secret.getProperties().getTags();
        List<String> folders;
        try {
            folders = FolderScope.foldersOf(tags == null ? Map.of() : tags, scope);
        } catch (IllegalArgumentException e) {
            throw new AzureKeyVaultException("Secret " + name + " has an invalid " + FolderScope.TAG + " tag: " + e.getMessage());
        }
        if (!Set.copyOf(folders).equals(Set.copyOf(expectedFolders))) {
            throw new AzureKeyVaultException("Secret " + name + " changed its " + FolderScope.TAG
                    + " tag since the credentials were loaded, try again after the credentials refresh");
        }
    }

    @Override
    public Secret get() {
        return Secret.fromString(retrieveSecret());
    }
}
