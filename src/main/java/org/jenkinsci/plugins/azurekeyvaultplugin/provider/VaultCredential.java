package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.cloudbees.plugins.credentials.common.IdCredentials;
import java.util.List;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * A credential loaded from a vault, with the folders its secret is restricted to.
 *
 * @param credential the credential
 * @param folders full names of the folders the credential is visible in, empty when it is visible everywhere
 * @param secretName the name of the secret in the vault, which picks one credential when several share an ID
 */
@Restricted(NoExternalUse.class)
public record VaultCredential(IdCredentials credential, List<String> folders, String secretName) {
}
