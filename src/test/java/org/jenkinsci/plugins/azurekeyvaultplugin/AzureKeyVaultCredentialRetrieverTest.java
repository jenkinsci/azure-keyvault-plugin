package org.jenkinsci.plugins.azurekeyvaultplugin;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ClientCertificateCredential;
import com.azure.identity.ClientSecretCredential;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SecretBytes;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.impl.CertificateCredentialsImpl;
import com.microsoft.azure.util.AzureCredentials;
import hudson.model.FreeStyleBuild;
import hudson.util.Secret;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

@WithJenkins
class AzureKeyVaultCredentialRetrieverTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000000";

    @Test
    void getCredentialByIdWithClientSecret(JenkinsRule j) throws Exception {
        AzureCredentials servicePrincipal = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", "subscription", "client", Secret.fromString("secret"));
        servicePrincipal.setTenant(TENANT);
        SystemCredentialsProvider.getInstance().getCredentials().add(servicePrincipal);
        SystemCredentialsProvider.getInstance().save();

        FreeStyleBuild build = j.buildAndAssertSuccess(j.createFreeStyleProject());
        TokenCredential credential = AzureKeyVaultCredentialRetriever.getCredentialById("sp", build);

        assertInstanceOf(ClientSecretCredential.class, credential);
    }

    @Test
    void getCredentialByIdWithCertificate(JenkinsRule j) throws Exception {
        String pfx = IOUtils.toString(getClass().getResourceAsStream("cert.pfx.b64"), StandardCharsets.UTF_8);
        CertificateCredentialsImpl certificate = new CertificateCredentialsImpl(
                CredentialsScope.GLOBAL,
                "cert",
                "",
                "123456",
                new CertificateCredentialsImpl.UploadedKeyStoreSource(
                        null, SecretBytes.fromRawBytes(Base64.getMimeDecoder().decode(pfx))));

        AzureCredentials servicePrincipal = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", "subscription", "client", Secret.fromString(""));
        servicePrincipal.setTenant(TENANT);
        servicePrincipal.setCertificateId("cert");

        SystemCredentialsProvider.getInstance().getCredentials().add(certificate);
        SystemCredentialsProvider.getInstance().getCredentials().add(servicePrincipal);
        SystemCredentialsProvider.getInstance().save();

        FreeStyleBuild build = j.buildAndAssertSuccess(j.createFreeStyleProject());
        TokenCredential credential = AzureKeyVaultCredentialRetriever.getCredentialById("sp", build);

        assertInstanceOf(ClientCertificateCredential.class, credential);
    }
}
