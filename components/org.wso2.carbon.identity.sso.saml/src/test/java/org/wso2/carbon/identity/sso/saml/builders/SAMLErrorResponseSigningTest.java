/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.sso.saml.builders;

import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.signature.support.SignatureValidator;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.common.model.FederatedAuthenticatorConfig;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.Property;
import org.wso2.carbon.identity.application.common.util.IdentityApplicationConstants;
import org.wso2.carbon.identity.core.model.SAMLSSOServiceProviderDO;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.sso.saml.SAMLSSOConstants;
import org.wso2.carbon.identity.sso.saml.TestConstants;
import org.wso2.carbon.identity.sso.saml.TestUtils;
import org.wso2.carbon.identity.sso.saml.util.SAMLSSOUtil;
import org.wso2.carbon.idp.mgt.IdentityProviderManager;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.tenant.TenantManager;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;

import java.io.File;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;

import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;

/**
 * Integration level tests for signing SAML error responses sent back to the service provider.
 * <p>
 * The signing stack is not stubbed here. The error response is built by the real {@link ErrorResponseBuilder},
 * signed by the real {@code DefaultSSOSigner} with a real key pair loaded from the test key store, and the
 * resulting signature is verified cryptographically. Only {@link SignKeyDataHolder} is substituted, so that the key
 * material is read from the test key store instead of the server key store manager.
 */
public class SAMLErrorResponseSigningTest {

    private static final String DEFAULT_SSO_SIGNER =
            "org.wso2.carbon.identity.sso.saml.builders.signature.DefaultSSOSigner";
    private static final String IN_RESPONSE_TO = "_inResponseToId";
    private static final String STATUS_MESSAGE = "Invalid Assertion Consumer URL value";
    private static final String DESTINATION = "https://localhost:8080/acs";

    @Mock
    private RealmService realmService;

    @Mock
    private TenantManager tenantManager;

    @Mock
    private IdentityProviderManager identityProviderManager;

    @Mock
    private IdentityProvider identityProvider;

    @Mock
    private FederatedAuthenticatorConfig federatedAuthenticatorConfig;

    private AutoCloseable openMocks;
    private BasicX509Credential credential;

    @BeforeMethod
    public void setUp() throws Exception {

        String testResources = System.getProperty("user.dir") + File.separator + "src" + File.separator + "test"
                + File.separator + "resources";
        System.setProperty("carbon.home", testResources);
        System.setProperty("carbon.config.dir.path", testResources + File.separator + "conf");

        openMocks = MockitoAnnotations.openMocks(this);
        TestUtils.startTenantFlow(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        TestUtils.doBootstrap();

        KeyStore keyStore = TestUtils.loadKeyStoreFromFileSystem(
                TestUtils.getFilePath(TestConstants.KEY_STORE_NAME), TestConstants.WSO2_CARBON, "JKS");
        X509Certificate certificate =
                (X509Certificate) TestUtils.getCertificate(keyStore, TestConstants.WSO2_CARBON);
        PrivateKey privateKey =
                TestUtils.getPrivateKey(keyStore, TestConstants.WSO2_CARBON, TestConstants.WSO2_CARBON);
        credential = new BasicX509Credential(certificate, privateKey);
    }

    @AfterMethod
    public void tearDown() throws Exception {

        if (openMocks != null) {
            openMocks.close();
        }
        Mockito.framework().clearInlineMocks();
    }

    @Test
    public void testErrorResponseIsSignedWhenConfigAndServiceProviderBothAllowIt() throws Exception {

        Response response = buildSignedErrorResponse(serviceProvider(true), true);

        assertNotNull(response.getSignature(), "Error response was not signed although signing is enabled for " +
                "both the server and the service provider.");
        assertEquals(response.getSignature().getSignatureAlgorithm(), TestConstants.RSA_SHA1_SIG_ALGO,
                "Error response was not signed with the signing algorithm configured for the service provider.");
        SignatureValidator.validate(response.getSignature(), credential);

        assertTrue(SAMLSSOUtil.marshall(response).contains("SignatureValue"),
                "Marshalled error response does not carry a signature value.");
    }

    @Test
    public void testSignedErrorResponseRetainsStatusAndDestination() throws Exception {

        Response response = buildSignedErrorResponse(serviceProvider(true), true);

        assertEquals(response.getDestination(), DESTINATION,
                "Signing the error response changed its destination.");
        assertEquals(response.getStatus().getStatusCode().getValue(),
                SAMLSSOConstants.StatusCodes.REQUESTOR_ERROR,
                "Signing the error response changed its status code.");
        assertEquals(response.getStatus().getStatusMessage().getMessage(), STATUS_MESSAGE,
                "Signing the error response changed its status message.");
        assertEquals(response.getInResponseTo(), IN_RESPONSE_TO,
                "Signing the error response changed the InResponseTo value.");
    }

    @Test
    public void testErrorResponseIsNotSignedWhenConfigIsDisabled() throws Exception {

        Response response = buildSignedErrorResponse(serviceProvider(true), false);

        assertNull(response.getSignature(), "Error response was signed although " +
                SAMLSSOConstants.ENABLE_SAML_ERROR_RESPONSE_SIGNING + " is disabled.");
    }

    @Test
    public void testErrorResponseIsNotSignedWhenServiceProviderDoesNotSignResponses() throws Exception {

        Response response = buildSignedErrorResponse(serviceProvider(false), true);

        assertNull(response.getSignature(), "Error response was signed although response signing is disabled for " +
                "the service provider.");
    }

    @Test
    public void testErrorResponseIsNotSignedWhenServiceProviderIsNotResolved() throws Exception {

        Response response = buildSignedErrorResponse(null, true);

        assertNull(response.getSignature(), "Error response was signed although the service provider could not " +
                "be resolved.");
    }

    @Test
    public void testUnsignedBuilderNeverSignsEvenWhenSigningIsEnabled() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<IdentityProviderManager> idPManager = mockStatic(IdentityProviderManager.class);
             MockedConstruction<SignKeyDataHolder> ignored = mockSignKeyDataHolder()) {

            prepare(identityUtil, idPManager, true);
            Response response = new ErrorResponseBuilder().buildResponse(IN_RESPONSE_TO, statusCodes(),
                    STATUS_MESSAGE, DESTINATION);

            assertNull(response.getSignature(), "The unsigned error response API signed the response.");
        }
    }

    private Response buildSignedErrorResponse(SAMLSSOServiceProviderDO serviceProviderDO, boolean signingEnabled)
            throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<IdentityProviderManager> idPManager = mockStatic(IdentityProviderManager.class);
             MockedConstruction<SignKeyDataHolder> ignored = mockSignKeyDataHolder()) {

            prepare(identityUtil, idPManager, signingEnabled);
            return new ErrorResponseBuilder().buildSignedResponse(serviceProviderDO, IN_RESPONSE_TO, statusCodes(),
                    STATUS_MESSAGE, DESTINATION);
        }
    }

    /**
     * Feeds the real signer with key material from the test key store, so that a genuine signature is produced
     * without a server key store manager.
     */
    private MockedConstruction<SignKeyDataHolder> mockSignKeyDataHolder() {

        return mockConstruction(SignKeyDataHolder.class, (mock, context) -> {
            X509Certificate certificate = credential.getEntityCertificate();
            when(mock.getEntityCertificate()).thenReturn(certificate);
            when(mock.getEntityCertificateChain()).thenReturn(Collections.singletonList(certificate));
            when(mock.getPrivateKey()).thenReturn(credential.getPrivateKey());
            when(mock.getPublicKey()).thenReturn(credential.getPublicKey());
        });
    }

    private void prepare(MockedStatic<IdentityUtil> identityUtil,
                         MockedStatic<IdentityProviderManager> idPManager, boolean signingEnabled) throws Exception {

        identityUtil.when(() -> IdentityUtil.getProperty(SAMLSSOConstants.SAMLSSO_SIGNER_CLASS_NAME))
                .thenReturn(DEFAULT_SSO_SIGNER);
        identityUtil.when(() -> IdentityUtil.getProperty(SAMLSSOConstants.ENABLE_SAML_ERROR_RESPONSE_SIGNING))
                .thenReturn(Boolean.toString(signingEnabled));
        identityUtil.when(() -> IdentityUtil.getServerURL(anyString(), anyBoolean(), anyBoolean()))
                .thenReturn(TestConstants.SAMPLE_SERVER_URL);

        when(tenantManager.getTenantId(anyString())).thenReturn(MultitenantConstants.SUPER_TENANT_ID);
        when(tenantManager.getDomain(anyInt())).thenReturn(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        when(realmService.getTenantManager()).thenReturn(tenantManager);
        IdentityTenantUtil.setRealmService(realmService);
        SAMLSSOUtil.setRealmService(realmService);

        Property property = new Property();
        property.setName(IdentityApplicationConstants.Authenticator.SAML2SSO.IDP_ENTITY_ID);
        property.setValue(TestConstants.LOACALHOST_DOMAIN);
        when(federatedAuthenticatorConfig.getProperties()).thenReturn(new Property[]{property});
        when(federatedAuthenticatorConfig.getName())
                .thenReturn(IdentityApplicationConstants.Authenticator.SAML2SSO.NAME);
        when(identityProvider.getFederatedAuthenticatorConfigs())
                .thenReturn(new FederatedAuthenticatorConfig[]{federatedAuthenticatorConfig});

        idPManager.when(IdentityProviderManager::getInstance).thenReturn(identityProviderManager);
        when(identityProviderManager.getResidentIdP(anyString())).thenReturn(identityProvider);
    }

    private SAMLSSOServiceProviderDO serviceProvider(boolean doSignResponse) {

        SAMLSSOServiceProviderDO serviceProviderDO = new SAMLSSOServiceProviderDO();
        serviceProviderDO.setIssuer(TestConstants.LOACALHOST_DOMAIN);
        serviceProviderDO.setDoSignResponse(doSignResponse);
        serviceProviderDO.setSigningAlgorithmUri(TestConstants.RSA_SHA1_SIG_ALGO);
        serviceProviderDO.setDigestAlgorithmUri(TestConstants.SHA1_DIGEST_ALGO);
        return serviceProviderDO;
    }

    private List<String> statusCodes() {

        return Collections.singletonList(SAMLSSOConstants.StatusCodes.REQUESTOR_ERROR);
    }
}
