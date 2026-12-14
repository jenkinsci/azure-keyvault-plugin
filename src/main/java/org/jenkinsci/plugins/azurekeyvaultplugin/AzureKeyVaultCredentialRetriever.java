package org.jenkinsci.plugins.azurekeyvaultplugin;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ManagedIdentityCredentialBuilder;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.models.KeyVaultSecret;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.microsoft.azure.util.AzureBaseCredentials;
import com.microsoft.azure.util.AzureCredentials;
import com.microsoft.azure.util.AzureImdsCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import hudson.model.Item;
import hudson.model.Run;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.FolderScope;

import static java.lang.String.format;

public class AzureKeyVaultCredentialRetriever {
    private static final Logger LOGGER = Logger.getLogger(AzureKeyVaultStep.class.getName());

    @CheckForNull
    public static TokenCredential getCredentialById(String credentialID, Run<?, ?> build) {
        TokenCredential credential;
        AzureBaseCredentials cred = CredentialsProvider.findCredentialById(credentialID, AzureBaseCredentials.class, build);

        if (cred == null) {
            throw new AzureKeyVaultException(String.format("Credential: %s was not found", credentialID));
        }

        if (cred instanceof AzureCredentials) {
            LOGGER.log(Level.FINE, format("Fetched %s as AzureCredentials", credentialID));
            CredentialsProvider.track(build, cred);
            // Handles both a client secret and a certificate (certificateId)
            credential = AzureCredentials.getTokenCredential(cred);
        } else if (cred instanceof AzureImdsCredentials) {
            credential = new ManagedIdentityCredentialBuilder().build();
        } else {
            throw new AzureKeyVaultException("Could not determine the type for Secret id "
                    + credentialID +
                    " only 'Azure Service Principal' and 'Azure Managed Identity' are supported");
        }

        return credential;
    }

    static KeyVaultSecret getSecretBundle(SecretClient client, AzureKeyVaultSecret secret) {
        try {
            if (StringUtils.isEmpty(secret.getVersion())) {
                return client.getSecret(secret.getName());
            }
            return client.getSecret(secret.getName(), secret.getVersion());
        } catch (Exception e) {
            throw new AzureKeyVaultException(
                    format(
                            "Failed to retrieve secret %s from vault %s, error message: %s",
                            secret.getName(),
                            client.getVaultUrl(),
                            e.getMessage()
                    ), e);
        }
    }

    static void requireAvailableTo(KeyVaultSecret secret, Item item) {
        if (!FolderScope.visibleTo(secret.getProperties().getTags(), FolderScope.contextPath(item))) {
            throw new AzureKeyVaultException(format("Secret %s is not available to %s", secret.getName(), item.getFullName()));
        }
    }

}
