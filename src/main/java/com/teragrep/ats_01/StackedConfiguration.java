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

import java.util.Map;

public class StackedConfiguration implements Configuration {

    private final Map<String, String> primaryConf;
    private final Map<String, String> secondaryConf;

    public StackedConfiguration(Map<String, String> primaryConf, Map<String, String> secondaryConf) {
        this.primaryConf = primaryConf;
        this.secondaryConf = secondaryConf;
    }

    @Override
    public String keyVaultUri() {
        final String rv;
        if (primaryConf.containsKey("keyVaultUri")) {
            rv = primaryConf.get("keyVaultUri");
        }
        else {
            rv = secondaryConf.get("keyVaultUri");
        }
        return rv;
    }

    @Override
    public String tenantId() {
        final String rv;
        if (primaryConf.containsKey("tenantId")) {
            rv = primaryConf.get("tenantId");
        }
        else {
            rv = secondaryConf.get("tenantId");
        }
        return rv;
    }

    @Override
    public String clientId() {
        final String rv;
        if (primaryConf.containsKey("clientId")) {
            rv = primaryConf.get("clientId");
        }
        else {
            rv = secondaryConf.get("clientId");
        }
        return rv;
    }

    @Override
    public String clientSecret() {
        final String rv;
        if (primaryConf.containsKey("clientSecret")) {
            rv = primaryConf.get("clientSecret");
        }
        else {
            rv = secondaryConf.get("clientSecret");
        }
        return rv;
    }

    @Override
    public String managedIdentity() {
        final String rv;
        if (primaryConf.containsKey("managedIdentity")) {
            rv = primaryConf.get("managedIdentity");
        }
        else {
            rv = secondaryConf.get("managedIdentity");
        }
        return rv;
    }

    @Override
    public String protocol() {
        final String rv;
        if (primaryConf.containsKey("protocol")) {
            rv = primaryConf.get("protocol");
        }
        else {
            rv = secondaryConf.getOrDefault("protocol", "TLSv1.3");
        }
        return rv;
    }
}
