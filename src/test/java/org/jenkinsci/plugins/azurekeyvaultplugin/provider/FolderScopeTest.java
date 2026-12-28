package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.common.IdCredentials;
import hudson.model.FreeStyleProject;
import hudson.util.Secret;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.jenkinsci.plugins.azurekeyvaultplugin.credentials.string.AzureSecretStringCredentials;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockFolder;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.anEmptyMap;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FolderScopeTest {

    @Test
    void untaggedSecretIsGlobal() {
        assertThat(FolderScope.foldersOf(Map.of(), CredentialsScope.GLOBAL), empty());
        assertThat(FolderScope.foldersOf(Map.of(), CredentialsScope.SYSTEM), empty());
    }

    @Test
    void tagIsSplitAndNormalized() {
        assertThat(FolderScope.foldersOf(Map.of(FolderScope.TAG, " team-a , /a//b/ ,,platform/team-b"), CredentialsScope.GLOBAL),
                contains("team-a", "a/b", "platform/team-b"));
    }

    @Test
    void tagWithoutFolderIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> FolderScope.foldersOf(Map.of(FolderScope.TAG, ""), CredentialsScope.GLOBAL));
        assertThrows(IllegalArgumentException.class,
                () -> FolderScope.foldersOf(Map.of(FolderScope.TAG, " , / ,//"), CredentialsScope.GLOBAL));
    }

    @Test
    void systemSecretWithTagIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> FolderScope.foldersOf(Map.of(FolderScope.TAG, "team-a"), CredentialsScope.SYSTEM));
    }

    @Test
    void secretIsVisibleInItsFolderAndSubFolders() {
        List<VaultCredential> all = List.of(scoped("id", "secret", "team-a"));

        assertThat(valueIn(all, "team-a", "id"), is("secret"));
        assertThat(valueIn(all, "team-a/sub", "id"), is("secret"));
        assertThat(FolderScope.visibleIn(VaultIndex.of(all), "team-b", false), anEmptyMap());
    }

    @Test
    void folderPrefixIsNotAMatch() {
        List<VaultCredential> all = List.of(scoped("id", "secret", "team-a"));

        assertThat(FolderScope.visibleIn(VaultIndex.of(all), "team-ab", false), anEmptyMap());
        assertThat(FolderScope.visibleIn(VaultIndex.of(all), "team-ab/job", false), anEmptyMap());
    }

    @Test
    void rootSeesOnlyGlobalSecrets() {
        List<VaultCredential> all = List.of(global("global", "g"), scoped("scoped", "s", "team-a"));

        Map<String, IdCredentials> visible = FolderScope.visibleIn(VaultIndex.of(all), null, true);
        assertThat(visible, hasKey("global"));
        assertThat(visible, not(hasKey("scoped")));
    }

    @Test
    void secretOfAnyListedFolderIsVisible() {
        List<VaultCredential> all = List.of(scoped("id", "secret", "team-a", "platform/team-b"));

        assertThat(valueIn(all, "platform/team-b/job", "id"), is("secret"));
        assertThat(FolderScope.visibleIn(VaultIndex.of(all), "platform", false), anEmptyMap());
    }

    @Test
    void deepestFolderWins() {
        List<VaultCredential> all = List.of(
                scoped("id", "sub", "team-a/sub"),
                global("id", "global"),
                scoped("id", "team-a", "team-a"));

        assertThat(valueIn(all, "team-a/sub/x", "id"), is("sub"));
        assertThat(valueIn(all, "team-a/y", "id"), is("team-a"));
        assertThat(valueIn(all, "team-b", "id"), is("global"));
        assertThat(valueIn(all, null, "id"), is("global"));
    }

    @Test
    void taggedTieKeepsLowestSecretNameAndWarnsOnlyWhenAsked() {
        VaultCredential a = new VaultCredential(credential("id", "a"), List.of("team-a"), "secret-a");
        VaultCredential b = new VaultCredential(credential("id", "b"), List.of("team-a", "team-b"), "secret-b");
        VaultCredential otherFolder = new VaultCredential(credential("id", "c"), List.of("team-c"), "secret-c");
        VaultCredential global = new VaultCredential(credential("id", "g"), List.of(), "secret-g");

        List<LogRecord> warnings = warningsDuring(() -> {
            assertThat(valueIn(List.of(a, b), "team-a", "id"), is("a"));
            assertThat(valueIn(List.of(b, a), "team-a", "id"), is("a"));
        });
        assertThat(warnings, empty());

        warnings = warningsDuring(() -> FolderScope.warnAboutTies(VaultIndex.of(List.of(b, otherFolder, global, a))));
        assertThat(warnings.size(), is(1));
        assertThat(warnings.get(0).getParameters()[0], is("secret-a"));
    }

    @Test
    void untaggedTieKeepsLastListedSecretWithoutWarning() {
        VaultCredential a = new VaultCredential(credential("id", "a"), List.of(), "secret-a");
        VaultCredential b = new VaultCredential(credential("id", "b"), List.of(), "secret-b");

        assertThat(valueIn(List.of(a, b), null, "id"), is("b"));
        assertThat(valueIn(List.of(b, a), null, "id"), is("a"));
        assertThat(valueIn(List.of(b, a), "team-a", "id"), is("a"));
        assertThat(warningsDuring(() -> FolderScope.warnAboutTies(VaultIndex.of(List.of(a, b)))), empty());
    }

    private static List<LogRecord> warningsDuring(Runnable action) {
        List<LogRecord> warnings = new ArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord logRecord) {
                if (logRecord.getLevel() == Level.WARNING) {
                    warnings.add(logRecord);
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger(FolderScope.class.getName());
        logger.addHandler(handler);
        try {
            action.run();
        } finally {
            logger.removeHandler(handler);
        }
        return warnings;
    }

    @Test
    void systemCredentialsAreVisibleOnlyWhenIncluded() {
        VaultCredential system = new VaultCredential(
                new AzureSecretStringCredentials(CredentialsScope.SYSTEM, "id", "", () -> Secret.fromString("s")),
                List.of(), "id");

        assertThat(FolderScope.visibleIn(VaultIndex.of(List.of(system)), null, false), anEmptyMap());
        assertThat(FolderScope.visibleIn(VaultIndex.of(List.of(system)), null, true), hasKey("id"));
    }

    @Test
    void systemCredentialResolvesAtRootOnlyWhenIncluded() {
        VaultCredential system = new VaultCredential(
                new AzureSecretStringCredentials(CredentialsScope.SYSTEM, "id", "", () -> Secret.fromString("s")),
                List.of(), "id");
        List<VaultCredential> candidates = VaultIndex.of(List.of(system)).candidates("id");

        assertThat(FolderScope.resolve(candidates, null, true), sameInstance(system.credential()));
        assertThat(FolderScope.resolve(candidates, null, false), nullValue());
    }

    @Test
    void visibleToMatchesTagsAgainstTheContext() {
        Map<String, String> scoped = Map.of(FolderScope.TAG, "team-a");

        assertThat(FolderScope.visibleTo(scoped, "team-a"), is(true));
        assertThat(FolderScope.visibleTo(scoped, "team-a/sub"), is(true));
        assertThat(FolderScope.visibleTo(scoped, "team-ab"), is(false));
        assertThat(FolderScope.visibleTo(scoped, null), is(false));
        assertThat(FolderScope.visibleTo(Map.of(), null), is(true));
        assertThat(FolderScope.visibleTo(null, null), is(true));
        assertThat(FolderScope.visibleTo(Map.of(FolderScope.TAG, " , "), "team-a"), is(false));
    }

    @Test
    @WithJenkins
    void contextPathIsTheFolderOfTheContext(JenkinsRule j) throws Exception {
        MockFolder folder = j.createFolder("team-a");
        MockFolder sub = folder.createProject(MockFolder.class, "sub");
        FreeStyleProject inSub = sub.createProject(FreeStyleProject.class, "job");
        FreeStyleProject atRoot = j.createFreeStyleProject("job");

        assertThat(FolderScope.contextPath(folder), is("team-a"));
        assertThat(FolderScope.contextPath(sub), is("team-a/sub"));
        assertThat(FolderScope.contextPath(inSub), is("team-a/sub"));
        assertThat(FolderScope.contextPath(atRoot), nullValue());
        assertThat(FolderScope.contextPath(j.jenkins), nullValue());
        assertThat(FolderScope.contextPath(null), nullValue());
    }

    private static String valueIn(List<VaultCredential> all, String contextPath, String id) {
        IdCredentials credential = FolderScope.resolve(VaultIndex.of(all).candidates(id), contextPath, false);
        return ((AzureSecretStringCredentials) credential).getSecret().getPlainText();
    }

    private static VaultCredential global(String id, String value) {
        return new VaultCredential(credential(id, value), List.of(), id + "-" + value);
    }

    private static VaultCredential scoped(String id, String value, String... folders) {
        return new VaultCredential(credential(id, value), List.of(folders), id + "-" + value);
    }

    private static IdCredentials credential(String id, String value) {
        return new AzureSecretStringCredentials(CredentialsScope.GLOBAL, id, "", () -> Secret.fromString(value));
    }
}
