package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.azure.core.http.rest.PagedIterable;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.models.KeyVaultSecret;
import com.azure.security.keyvault.secrets.models.SecretProperties;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.jenkinsci.plugins.azurekeyvaultplugin.AzureKeyVaultException;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class KeyVaultCredentialsLoaderTest {

    private static final String VAULT_URL = "https://myvault.vault.azure.net/";
    private static final String SECRET_VALUE = "s3cr3t-xyz";

    @Test
    void testGenerateKeyvaultItemName_wrong_pattern() {
        Throwable exception = assertThrows(AzureKeyVaultException.class, () ->
            KeyVaultCredentialsLoader.getSecretName("pattern"));
        assertTrue(exception.getMessage().contains("Wrong pattern for key vault item id."));
    }

    @Test
    void testGenerateKeyvaultItemName() {
        String secretItemName = KeyVaultCredentialsLoader.getSecretName("https://myvault.vault.azure" +
                ".net/secrets/mysecret");
        assertEquals("mysecret", secretItemName);
        String certificateItemName = KeyVaultCredentialsLoader.getSecretName("https://myvault.vault.azure.net/certificates/mycertificate");
        assertEquals("mycertificate", certificateItemName);
    }

    @Test
    @WithJenkins
    void valueIsReturnedWhenFetchedVersionHasSameFolders(JenkinsRule j) {
        SecretClient client = vault(Map.of(FolderScope.TAG, "team-a, other"), Map.of(FolderScope.TAG, "other,/team-a/"));
        assertEquals(SECRET_VALUE, loadSingle(client).getSecret().getPlainText());
    }

    static Stream<Arguments> changedFolders() {
        return Stream.of(
                Arguments.of(Map.of(FolderScope.TAG, "team-a"), Map.of(FolderScope.TAG, "team-b")),
                Arguments.of(Map.of(FolderScope.TAG, "team-a"), Map.of()),
                Arguments.of(Map.of(), Map.of(FolderScope.TAG, "team-b")));
    }

    @ParameterizedTest
    @MethodSource("changedFolders")
    @WithJenkins
    void valueIsNotReturnedWhenFetchedVersionHasOtherFolders(
            Map<String, String> listedTags, Map<String, String> fetchedTags, JenkinsRule j) {
        assertRejected(loadSingle(vault(listedTags, fetchedTags)));
    }

    @Test
    @WithJenkins
    void valueIsNotReturnedWhenFetchedVersionHasInvalidTag(JenkinsRule j) {
        SecretClient client = vault(Map.of(FolderScope.TAG, "team-a"), Map.of(FolderScope.TAG, ","));
        assertRejected(loadSingle(client));
    }

    private static void assertRejected(StringCredentials credential) {
        AzureKeyVaultException e = assertThrows(AzureKeyVaultException.class, credential::getSecret);
        assertTrue(e.getMessage().contains("my-secret"), e.getMessage());
        assertFalse(e.getMessage().contains(SECRET_VALUE), e.getMessage());
    }

    private static StringCredentials loadSingle(SecretClient client) {
        List<VaultCredential> loaded = KeyVaultCredentialsLoader.load(client, VAULT_URL);
        assertEquals(1, loaded.size());
        return (StringCredentials) loaded.get(0).credential();
    }

    @SuppressWarnings("unchecked")
    private static SecretClient vault(Map<String, String> listedTags, Map<String, String> fetchedTags) {
        SecretProperties listed = mock(SecretProperties.class);
        when(listed.getId()).thenReturn(VAULT_URL + "secrets/my-secret");
        when(listed.getTags()).thenReturn(listedTags);
        PagedIterable<SecretProperties> page = mock(PagedIterable.class);
        when(page.iterator()).thenAnswer(invocation -> List.of(listed).iterator());

        KeyVaultSecret fetched = new KeyVaultSecret("my-secret", SECRET_VALUE);
        fetched.getProperties().setTags(fetchedTags);

        SecretClient client = mock(SecretClient.class);
        when(client.listPropertiesOfSecrets()).thenReturn(page);
        when(client.getSecret("my-secret")).thenReturn(fetched);
        return client;
    }
}
