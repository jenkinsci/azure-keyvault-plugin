package org.jenkinsci.plugins.azurekeyvaultplugin;

import com.cloudbees.hudson.plugins.folder.Folder;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.common.IdCredentials;
import com.cloudbees.plugins.credentials.domains.Domain;
import hudson.ExtensionList;
import hudson.model.FreeStyleProject;
import hudson.model.Item;
import hudson.security.ACL;
import hudson.util.Secret;
import java.util.List;
import java.util.function.BiFunction;
import jenkins.model.Jenkins;
import org.jenkinsci.plugins.azurekeyvaultplugin.credentials.string.AzureSecretStringCredentials;
import org.jenkinsci.plugins.azurekeyvaultplugin.provider.VaultCredential;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

@WithJenkins
class AzureCredentialsProviderTest {

    private List<VaultCredential> vault = List.of();
    private BiFunction<String, String, List<VaultCredential>> originalLoader;

    @BeforeEach
    void setUp() {
        originalLoader = AzureCredentialsProvider.vaultLoader;
        AzureCredentialsProvider.vaultLoader = (credentialID, keyVaultURL) -> vault;
    }

    @AfterEach
    void tearDown() {
        AzureCredentialsProvider.vaultLoader = originalLoader;
    }

    @Test
    void scopedSecretIsVisibleOnlyInItsFolderAndSubFolders(JenkinsRule j) throws Exception {
        configureVault(scoped("scoped", "team-a-value", "team-a"));
        Folder teamA = j.jenkins.createProject(Folder.class, "team-a");
        Folder sub = teamA.createProject(Folder.class, "sub");
        Folder teamB = j.jenkins.createProject(Folder.class, "team-b");
        Folder teamAb = j.jenkins.createProject(Folder.class, "team-ab");

        assertThat(resolvedThroughCredentialsProvider(teamA.createProject(FreeStyleProject.class, "job"), "scoped"), is("team-a-value"));
        assertThat(resolvedThroughCredentialsProvider(sub.createProject(FreeStyleProject.class, "job"), "scoped"), is("team-a-value"));
        assertThat(resolvedThroughCredentialsProvider(teamB.createProject(FreeStyleProject.class, "job"), "scoped"), nullValue());
        assertThat(resolvedThroughCredentialsProvider(teamAb.createProject(FreeStyleProject.class, "job"), "scoped"), nullValue());
        assertThat(resolvedThroughCredentialsProvider(j.createFreeStyleProject("job"), "scoped"), nullValue());

        AzureCredentialsProvider provider = provider();
        assertThat(provider.getCredentialByIdInItemGroup("scoped", StringCredentials.class, teamA, ACL.SYSTEM2, List.of()),
                is(vault.get(0).credential()));
        assertThat(provider.getCredentialByIdInItemGroup("scoped", StringCredentials.class, j.jenkins, ACL.SYSTEM2, List.of()),
                nullValue());
        assertThat(provider.getCredentialsInItemGroup(StringCredentials.class, teamA, Jenkins.ANONYMOUS2, List.of()), empty());
    }

    @Test
    void rootStoreDoesNotListScopedSecrets(JenkinsRule j) {
        configureVault(global("global", "g"), scoped("scoped", "s", "team-a"));

        List<Credentials> listed = provider().getStore(j.jenkins).getCredentials(Domain.global());

        assertThat(listed.stream().map(c -> ((IdCredentials) c).getId()).toList(), containsInAnyOrder("global"));
    }

    @Test
    void deepestFolderWinsForTheSameId(JenkinsRule j) throws Exception {
        configureVault(
                global("shared", "global"),
                scoped("shared", "team-a", "team-a"),
                scoped("shared", "sub", "team-a/sub"));
        Folder teamA = j.jenkins.createProject(Folder.class, "team-a");
        Folder sub = teamA.createProject(Folder.class, "sub");
        Folder teamB = j.jenkins.createProject(Folder.class, "team-b");

        assertThat(resolvedThroughCredentialsProvider(sub.createProject(FreeStyleProject.class, "x"), "shared"), is("sub"));
        assertThat(resolvedThroughCredentialsProvider(teamA.createProject(FreeStyleProject.class, "y"), "shared"), is("team-a"));
        assertThat(resolvedThroughCredentialsProvider(teamB.createProject(FreeStyleProject.class, "z"), "shared"), is("global"));
        assertThat(resolvedThroughCredentialsProvider(j.createFreeStyleProject("root"), "shared"), is("global"));
    }

    @Test
    void lastListedUntaggedSecretWinsForTheSameId(JenkinsRule j) throws Exception {
        configureVault(global("shared", "first"), global("shared", "later"));

        assertThat(resolvedThroughCredentialsProvider(j.createFreeStyleProject("job"), "shared"), is("later"));
        assertThat(provider().getCredentialByIdInItemGroup("shared", StringCredentials.class, j.jenkins, ACL.SYSTEM2, List.of()),
                is(vault.get(1).credential()));
    }

    @Test
    void systemScopedSecretsAreVisibleOnlyToJenkins(JenkinsRule j) throws Exception {
        configureVault(new VaultCredential(
                new AzureSecretStringCredentials(CredentialsScope.SYSTEM, "system", "", () -> Secret.fromString("s")),
                List.of(), "system"));
        FreeStyleProject atRoot = j.createFreeStyleProject("job");
        AzureCredentialsProvider provider = provider();

        assertThat(resolvedThroughCredentialsProvider(atRoot, "system"), nullValue());
        assertThat(provider.getCredentialsInItem(StringCredentials.class, atRoot, ACL.SYSTEM2, List.of()), empty());
        assertThat(provider.getCredentialByIdInItem("system", StringCredentials.class, atRoot, ACL.SYSTEM2, List.of()), nullValue());
        assertThat(provider.getCredentialsInItemGroup(StringCredentials.class, j.jenkins, ACL.SYSTEM2, List.of())
                .stream().map(StringCredentials::getId).toList(), containsInAnyOrder("system"));
        assertThat(provider.getCredentialByIdInItemGroup("system", StringCredentials.class, j.jenkins, ACL.SYSTEM2, List.of()),
                is(vault.get(0).credential()));
    }

    @Test
    void pipelineInFolderCanBindScopedSecret(JenkinsRule j) throws Exception {
        configureVault(scoped("scoped", "team-a-value", "team-a"));
        WorkflowJob job = j.jenkins.createProject(Folder.class, "team-a").createProject(WorkflowJob.class, "pipeline");
        job.setDefinition(new CpsFlowDefinition("""
                node {
                    withCredentials([string(credentialsId: 'scoped', variable: 'SECRET')]) {
                        echo "length ${SECRET.length()}"
                    }
                }""", true));

        WorkflowRun run = j.buildAndAssertSuccess(job);

        j.assertLogContains("length " + "team-a-value".length(), run);
    }

    private void configureVault(VaultCredential... credentials) {
        vault = List.of(credentials);
        AzureKeyVaultGlobalConfiguration global = AzureKeyVaultGlobalConfiguration.get();
        global.setCredentialID("azure-sp");
        global.setKeyVaultURL("https://global.vault.azure.net/");
        provider().refreshCredentials();
    }

    private static AzureCredentialsProvider provider() {
        return ExtensionList.lookupSingleton(AzureCredentialsProvider.class);
    }

    static String resolvedThroughCredentialsProvider(Item item, String id) {
        StringCredentials byId = CredentialsProvider.findCredentialByIdInItem(id, StringCredentials.class, item, ACL.SYSTEM2, List.of());
        StringCredentials first = CredentialsMatchers.firstOrNull(
                CredentialsProvider.lookupCredentialsInItem(StringCredentials.class, item, ACL.SYSTEM2, List.of()),
                CredentialsMatchers.withId(id));
        assertThat("lookup by id and the first listed should agree for " + id, first, is(byId));
        return byId == null ? null : byId.getSecret().getPlainText();
    }

    private static VaultCredential global(String id, String value) {
        return new VaultCredential(secret(id, value), List.of(), id + "-" + value);
    }

    private static VaultCredential scoped(String id, String value, String folder) {
        return new VaultCredential(secret(id, value), List.of(folder), id + "-" + value);
    }

    private static IdCredentials secret(String id, String value) {
        return new AzureSecretStringCredentials(CredentialsScope.GLOBAL, id, "", () -> Secret.fromString(value));
    }
}
