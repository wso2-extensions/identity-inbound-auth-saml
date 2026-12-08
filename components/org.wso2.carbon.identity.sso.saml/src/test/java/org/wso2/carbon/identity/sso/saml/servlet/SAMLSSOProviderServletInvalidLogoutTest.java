/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.sso.saml.servlet;

import org.mockito.MockedStatic;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.core.model.SAMLSSOServiceProviderDO;
import org.wso2.carbon.identity.sso.saml.SAMLSSOConstants;
import org.wso2.carbon.identity.sso.saml.util.SAMLSSOUtil;

import java.lang.reflect.Method;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.testng.Assert.assertEquals;

/**
 * Tests the error response built by {@link SAMLSSOProviderServlet} for an invalid logout request. An invalid logout
 * request may carry no issuer, in which case there is no service provider to look up and the response is not signed.
 */
public class SAMLSSOProviderServletInvalidLogoutTest {

    private static final String TENANT_DOMAIN = "carbon.super";
    private static final String INVALID_LOGOUT_MESSAGE = "Invalid Logout Request";

    @DataProvider(name = "blankIssuers")
    public Object[][] blankIssuers() {

        return new Object[][]{{null}, {""}, {" "}};
    }

    @Test(dataProvider = "blankIssuers")
    public void testInvalidLogoutErrorResponseWithoutIssuer(String issuer) throws Exception {

        try (MockedStatic<SAMLSSOUtil> samlSSOUtil = mockStatic(SAMLSSOUtil.class)) {
            samlSSOUtil.when(() -> SAMLSSOUtil.buildSignedErrorResponse(isNull(),
                    eq(SAMLSSOConstants.StatusCodes.REQUESTOR_ERROR), eq(INVALID_LOGOUT_MESSAGE), isNull()))
                    .thenReturn("unsignedErrorResponse");

            assertEquals(buildInvalidLogoutErrorResponse(TENANT_DOMAIN, issuer), "unsignedErrorResponse");
            // With no issuer there is no service provider to look up, so the lookup must not run.
            samlSSOUtil.verify(() -> SAMLSSOUtil.getSPConfig(any(), any()), never());
        }
    }

    @Test
    public void testInvalidLogoutErrorResponseWithIssuer() throws Exception {

        SAMLSSOServiceProviderDO serviceProviderDO = new SAMLSSOServiceProviderDO();
        try (MockedStatic<SAMLSSOUtil> samlSSOUtil = mockStatic(SAMLSSOUtil.class)) {
            samlSSOUtil.when(() -> SAMLSSOUtil.splitAppendedTenantDomain("travelocity.com@carbon.super"))
                    .thenReturn("travelocity.com");
            samlSSOUtil.when(() -> SAMLSSOUtil.getSPConfig(TENANT_DOMAIN, "travelocity.com"))
                    .thenReturn(serviceProviderDO);
            samlSSOUtil.when(() -> SAMLSSOUtil.buildSignedErrorResponse(eq(serviceProviderDO),
                    eq(SAMLSSOConstants.StatusCodes.REQUESTOR_ERROR), eq(INVALID_LOGOUT_MESSAGE), isNull()))
                    .thenReturn("signedErrorResponse");

            assertEquals(buildInvalidLogoutErrorResponse(TENANT_DOMAIN, "travelocity.com@carbon.super"),
                    "signedErrorResponse");
            samlSSOUtil.verify(() -> SAMLSSOUtil.getSPConfig(TENANT_DOMAIN, "travelocity.com"), times(1));
        }
    }

    private String buildInvalidLogoutErrorResponse(String tenantDomain, String issuer) throws Exception {

        Method method = SAMLSSOProviderServlet.class.getDeclaredMethod("buildInvalidLogoutErrorResponse",
                String.class, String.class);
        method.setAccessible(true);
        return (String) method.invoke(new SAMLSSOProviderServlet(), tenantDomain, issuer);
    }
}
