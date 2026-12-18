/*
 * Teragrep SSLContextProvider for Java on Microsoft Azure
 * Copyright (C) 2026 Suomen Kanuuna Oy
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 *
 * Additional permission under GNU Affero General Public License version 3
 * section 7
 *
 * If you modify this Program, or any covered work, by linking or combining it
 * with other code, such other code is not for that reason alone subject to any
 * of the requirements of the GNU Affero GPL version 3 as long as this Program
 * is the same Program as licensed from Suomen Kanuuna Oy without any additional
 * modifications.

 * The licensors reserve the right to revoke any or all additional
 * permissions granted under this section, with immediate effect
 * upon written notice to the affected licensee.
 *
 * Upon such revocation, the affected licensee shall retain all
 * rights granted under the GNU Affero General Public License
 * version 3, without the benefit of the revoked additional permissions.

 * Supplemented terms under GNU Affero General Public License version 3
 * section 7
 *
 * Origin of the software must be attributed to Suomen Kanuuna Oy. Any modified
 * versions must be marked as "Modified version of" The Program.
 *
 * Names of the licensors and authors may not be used for publicity purposes.
 *
 * No rights are granted for use of trade names, trademarks, or service marks
 * which are in The Program if any.
 *
 * Licensee must indemnify licensors and authors for any liability that these
 * contractual assumptions impose on licensors and authors.
 *
 * To the extent this program is licensed as part of the Commercial versions of
 * Teragrep, the applicable Commercial License may apply to this file if you as
 * a licensee so wish it.
 */
package com.teragrep.ats_01;

import com.teragrep.cnf_01.EnvironmentConfiguration;
import com.teragrep.cnf_01.PropertiesConfiguration;
import com.teragrep.ssl_01.SSLContextProvider;
import com.azure.security.keyvault.jca.*;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.security.*;
import java.security.cert.CertificateException;

public class AzureSSLContextProvider implements SSLContextProvider {

    private final Configuration configuration;

    public AzureSSLContextProvider() {
        this(new StackedConfiguration(new PropertiesConfiguration().asMap(), new EnvironmentConfiguration().asMap()));
    }

    public AzureSSLContextProvider(Configuration configuration) {
        this.configuration = configuration;
    }

    @Override
    public SSLContext get() {
        final SSLContext sslContext;
        final KeyVaultJcaProvider jca = new KeyVaultJcaProvider();
        Security.addProvider(jca);
        try {
            final KeyVaultLoadStoreParameter loadStoreParameter = new KeyVaultLoadStoreParameter(
                    configuration.keyVaultUri(),
                    configuration.tenantId(),
                    configuration.clientId(),
                    configuration.clientSecret(),
                    configuration.managedIdentity()
            );
            final KeyStore keyStore = KeyStore.getInstance(KeyVaultJcaProvider.PROVIDER_NAME);
            keyStore.load(loadStoreParameter);
            final KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, "".toCharArray());

            final KeyStore trustStore = KeyStore.getInstance(KeyVaultJcaProvider.PROVIDER_NAME);
            keyStore.load(loadStoreParameter);
            final TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);

            sslContext = SSLContext.getInstance(configuration.protocol());
            final SecureRandom secureRandom = new SecureRandom();
            sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), secureRandom);
        }
        catch (final CertificateException | KeyStoreException | NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException("Error retrieving KeyStore from KeyVault: ", e);
        }
        catch (final UnrecoverableKeyException | KeyManagementException e) {
            throw new RuntimeException("Error creating SSLContext: ", e);
        }
        return sslContext;
    }

    @Override
    public boolean isStub() {
        return false;
    }
}
