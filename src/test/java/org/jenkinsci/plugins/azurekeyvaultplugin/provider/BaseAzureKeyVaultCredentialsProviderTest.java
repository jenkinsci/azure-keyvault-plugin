package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.cloudbees.plugins.credentials.CredentialsScope;
import com.github.benmanes.caffeine.cache.CacheLoader;
import hudson.util.Secret;
import java.util.List;
import org.jenkinsci.plugins.azurekeyvaultplugin.credentials.string.AzureSecretStringCredentials;
import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

class BaseAzureKeyVaultCredentialsProviderTest {

    private static final CacheLoader<String, VaultIndex> FAILING =
            BaseAzureKeyVaultCredentialsProvider.credentialsLoader(key -> {
                throw new IllegalStateException("vault unavailable");
            });

    @Test
    void failedFirstLoadLoadsNoCredentials() throws Exception {
        assertThat(FAILING.load("key").all(), is(empty()));
    }

    @Test
    void failedRefreshIsRethrownSoTheCacheKeepsTheOldCredentials() {
        VaultIndex old = VaultIndex.of(List.of(new VaultCredential(
                new AzureSecretStringCredentials(CredentialsScope.GLOBAL, "id", "", () -> Secret.fromString("value")), List.of(), "id")));

        assertThrows(IllegalStateException.class, () -> FAILING.reload("key", old));
    }
}
