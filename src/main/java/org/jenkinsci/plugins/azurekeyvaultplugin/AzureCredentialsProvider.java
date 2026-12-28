package org.jenkinsci.plugins.azurekeyvaultplugin;

import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsStore;
import com.cloudbees.plugins.credentials.common.IdCredentials;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.github.benmanes.caffeine.cache.LoadingCache;
import com.google.common.annotations.VisibleForTesting;
import com.microsoft.jenkins.keyvault.SecretClientCache;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import edu.umd.cs.findbugs.annotations.Nullable;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import hudson.Extension;
import hudson.model.Item;
import hudson.model.ItemGroup;
import hudson.model.ModelObject;
import hudson.security.ACL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.logging.Level;
import java.util.logging.Logger;
import jenkins.model.GlobalConfiguration;
import jenkins.model.Jenkins;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.BaseAzureKeyVaultCredentialsProvider;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.FolderScope;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.KeyVaultCredentialsLoader;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.VaultCredential;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.VaultIndex;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.springframework.security.core.Authentication;


@Extension
public class AzureCredentialsProvider extends BaseAzureKeyVaultCredentialsProvider {
    private static final Logger LOG = Logger.getLogger(AzureCredentialsProvider.class.getName());

    private static final String CACHE_KEY = "key";

    /**
     * Reads the credentials from the vault, replaced in tests so they don't need a real Key Vault.
     */
    @VisibleForTesting
    @Restricted(NoExternalUse.class)
    @SuppressFBWarnings(value = "MS_SHOULD_BE_FINAL", justification = "replaced in tests")
    public static BiFunction<String, String, List<VaultCredential>> vaultLoader = (credentialID, keyVaultURL) ->
            KeyVaultCredentialsLoader.load(SecretClientCache.get(credentialID, keyVaultURL), keyVaultURL);

    private final AzureCredentialsStore store = new AzureCredentialsStore(this);

    private final LoadingCache<String, VaultIndex> cache = newCacheBuilder(1L)
            .build(credentialsLoader(key -> fetchCredentials()));

    public void refreshCredentials() {
        cache.invalidateAll();
    }

    @Override
    @CheckForNull
    public <C extends IdCredentials> C getCredentialByIdInItem(
            @NonNull String id,
            @NonNull Class<C> type,
            @NonNull Item item,
            @NonNull Authentication authentication,
            @NonNull List<DomainRequirement> domainRequirements) {
        return getCredentialsById(id, type, item, authentication);
    }

    @Override
    @CheckForNull
    public <C extends IdCredentials> C getCredentialByIdInItemGroup(
            @NonNull String id,
            @NonNull Class<C> type,
            @NonNull ItemGroup<?> itemGroup,
            @NonNull Authentication authentication,
            @NonNull List<DomainRequirement> domainRequirements) {
        return getCredentialsById(id, type, itemGroup, authentication);
    }

    private <C extends IdCredentials> C getCredentialsById(
            String id, Class<C> type, ModelObject context, Authentication authentication) {
        if (ACL.SYSTEM2.equals(authentication) && isLookupSupported(type)) {
            try {
                IdCredentials credential = FolderScope.resolve(
                        cache.get(CACHE_KEY).candidates(id), FolderScope.contextPath(context), context instanceof Jenkins);
                if (credential == null) {
                    return null;
                }
                if (type.isAssignableFrom(credential.getClass())) {
                    return type.cast(credential);
                }
                LOG.log(Level.FINEST, "getCredentialById {0} does not match", credential.getId());
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Error retrieving secrets from Azure KeyVault: " + e.getMessage(), e);
                return null;
            }
        }

        return null;
    }

    @NonNull
    @Override
    public <C extends Credentials> List<C> getCredentialsInItemGroup(
            @NonNull Class<C> aClass,
            @Nullable ItemGroup itemGroup,
            @Nullable Authentication authentication,
            @NonNull List<DomainRequirement> domainRequirements) {
        return getCredentials(aClass, itemGroup, authentication);
    }

    @Override
    @NonNull
    public <C extends Credentials> List<C> getCredentialsInItem(
            @NonNull Class<C> type,
            @NonNull Item item,
            @Nullable Authentication authentication,
            @NonNull List<DomainRequirement> domainRequirements) {
        // SYSTEM credentials are never visible to items, not even to a root job whose parent is Jenkins
        Objects.requireNonNull(item);
        return getCredentials(type, item, authentication);
    }

    private <C extends Credentials> List<C> getCredentials(
            Class<C> type, @Nullable ModelObject context, @Nullable Authentication authentication) {
        if (ACL.SYSTEM2.equals(authentication) && isLookupSupported(type)) {
            final ArrayList<C> list = new ArrayList<>();
            try {
                Map<String, IdCredentials> visible = FolderScope.visibleIn(
                        cache.get(CACHE_KEY), FolderScope.contextPath(context), context instanceof Jenkins);
                for (IdCredentials credential : visible.values()) {
                    if (type.isAssignableFrom(credential.getClass())) {
                        list.add(type.cast(credential));
                    } else {
                        LOG.log(Level.FINEST, "getCredentials {0} does not match", credential.getId());
                    }
                }
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Error retrieving secrets from Azure KeyVault: " + e.getMessage(), e);
                return Collections.emptyList();
            }
            return list;
        }

        return Collections.emptyList();
    }

    private static List<VaultCredential> fetchCredentials() {
        AzureKeyVaultGlobalConfiguration azureKeyVaultGlobalConfiguration = GlobalConfiguration.all()
                .get(AzureKeyVaultGlobalConfiguration.class);
        if (azureKeyVaultGlobalConfiguration == null) {
            return List.of();
        }
        String credentialID = azureKeyVaultGlobalConfiguration.getCredentialID();
        if (StringUtils.isEmpty(credentialID)) {
            return List.of();
        }
        String keyVaultURL = KeyVaultCredentialsLoader.normalizeKeyVaultURL(azureKeyVaultGlobalConfiguration.getKeyVaultURL());
        if (keyVaultURL == null) {
            return List.of();
        }
        List<VaultCredential> credentials = vaultLoader.apply(credentialID, keyVaultURL);
        // only the global vault applies the tag, so only its ties are resolved by secret name
        FolderScope.warnAboutTies(VaultIndex.of(credentials));
        return credentials;
    }

    @Override
    public CredentialsStore getStore(ModelObject object) {
        return object == Jenkins.get() ? store : null;
    }
}
