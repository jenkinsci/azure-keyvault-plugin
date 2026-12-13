package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import edu.umd.cs.findbugs.annotations.NonNull;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * The credentials of one vault load, indexed by credential ID so a lookup by ID only resolves the secrets that
 * provide that ID.
 */
@Restricted(NoExternalUse.class)
public final class VaultIndex {
    public static final VaultIndex EMPTY = new VaultIndex(List.of());

    private final List<VaultCredential> all;
    private final Map<String, List<VaultCredential>> byId;

    private VaultIndex(List<VaultCredential> all) {
        this.all = List.copyOf(all);
        this.byId = Collections.unmodifiableMap(this.all.stream().collect(Collectors.groupingBy(
                candidate -> candidate.credential().getId(), LinkedHashMap::new, Collectors.toUnmodifiableList())));
    }

    @NonNull
    public static VaultIndex of(@NonNull List<VaultCredential> all) {
        return new VaultIndex(all);
    }

    /**
     * @return the credentials in listing order
     */
    @NonNull
    public List<VaultCredential> all() {
        return all;
    }

    @NonNull
    Set<String> ids() {
        return byId.keySet();
    }

    /**
     * @return the credentials with this ID in listing order, which {@link FolderScope} ties depend on
     */
    @NonNull
    public List<VaultCredential> candidates(@NonNull String id) {
        return byId.getOrDefault(id, List.of());
    }
}
