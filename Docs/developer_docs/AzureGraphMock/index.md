# Test Microsoft sign-in locally with AzureGraphMock

AzureGraphMock provides a local OpenID Connect server for Microsoft sign-in and a mock Microsoft Graph API for testing user and group lookups. You do not need an Azure tenant or Microsoft credentials.

The sign-in example uses the bundled test identity **Max Mustermann** and an existing local PowerUI account. Signing in does not require a Graph connection, PHP code changes, or a database migration.

## Sign in as Max Mustermann

### 1. Install and enable the local facade

Start WAMP and open your local PowerUI test installation. Sign in with your usual local admin account and keep that browser window open. Use a separate test installation and test database, not a shared or production environment.

From the PowerUI installation root, run `.\vendor\bin\action.bat axenox.PackageManager:InstallApp axenox.Microsoft365Connector`. This registers `api/azuregraphmock`. No separate PHP server or launcher is needed. The mock remains disabled until explicitly enabled.

#### Allow anonymous requests to the facade

The browser and the OAuth client call the mock without a PowerUI session. PowerUI therefore needs a policy that permits anonymous requests to this facade. The app does **not** ship this policy, so it is never installed on other environments by accident. Create it manually in each local test installation:

1. Open **Administration > User & Security > Permissions > Policies** and add a new policy.
2. Fill in these fields and leave all others empty:

   | Field | Value |
   |---|---|
   | Policy name | `Azure Graph mock facade for local requests` |
   | Description | `Allows browser and OAuth client requests without a PowerUI session. The facade enforces its local-only installation and request checks.` |
   | Effect | Permit |
   | Authorization point | Access via HTTP request |
   | Facade | `AzureGraphMockFacade.php` |
   | User role | *empty* - the policy must also apply to anonymous requests |
   | Is part of app | ***empty*** |

3. Save the policy.

**Leave _Is part of app_ empty.** If the policy belongs to an app, the next model export writes it into that app's `Model` folder. It would then be committed and installed on every environment, including production. Keeping it unassigned keeps the policy local to your test installation. It is an additional safeguard on top of `AZURE_GRAPH_MOCK.ENABLED` and the local-only checks of the facade.

Without this policy, requests to `api/azuregraphmock` are denied and the Microsoft sign-in fails.

Bind the local development site to loopback and access it directly, not through a reverse proxy or tunnel. Set the first `SERVER.BASE_URLS` entry in the installation's `config\System.config.json` to the exact local PowerUI base URL, including its port and install path. Set `DEBUG.SHOW_REQUEST_DUMP` to `false` there to keep OAuth request details out of Workbench request dumps. Do not enable tracing or configure Apache to log query strings for the mock or OAuth callback.

Create a dedicated local directory outside all web roots and Apache aliases. For example, use a subdirectory under `%LOCALAPPDATA%\AzureGraphMock` for this installation. Set its Windows ACL before use: allow only the test administrator, the Apache/PHP service identity, and required OS administrators. On Unix, use an owner-only directory (`0700`) owned by the PHP service account. Use a local filesystem, not a shared drive.

Set these options in the installation's `config\axenox.Microsoft365Connector.config.json` (not in `vendor`). Substitute the actual absolute path; environment variables in the value are not expanded.

```json
{
  "AZURE_GRAPH_MOCK.ENABLED": true,
  "AZURE_GRAPH_MOCK.RUNTIME_PATH_ABSOLUTE": "C:\\private\\AzureGraphMock\\dev"
}
```

For `http://localhost/exface/exface/`, the mock is at `http://localhost/exface/exface/api/azuregraphmock/` and its only callback is `http://localhost/exface/exface/api/oauth2client`. Use the same scheme, host, port, and installation path for the browser and connectors, and make sure Apache can handle concurrent local requests: PowerUI calls discovery, token and JWKS endpoints on its own site.

Open the mock's `/jwks` URL. The first accepted request initializes the private runtime files. Read `client-secret.txt` from the configured directory, not from an old launcher. Keep `profile` set to `"old"` in the runtime copy of `fixture.json` for the first login. When migrating, copy only custom fixtures into the new directory, not old secrets, keys or codes.

### 2. Add the mock authenticator to PowerUI

Back up `config\System.config.json` from your PowerUI installation directory to a protected location outside the web root. Then add the following object to the `SECURITY.AUTHENTICATORS` list in that **installation-local** file. Replace the placeholder with the generated mock secret. Do not use real Microsoft credentials. The example uses the mock's fixed, synthetic tenant and client IDs; leave those values as shown.

**Keep the existing list entries, especially the password authenticator.** If the list does not exist in your local file, copy the existing default list from `vendor\exface\core\Config\System.config.json` into your local file first. The local list replaces the default list rather than adding to it. Do not edit the file under `vendor`.

```json
{
  "class": "\\axenox\\Microsoft365Connector\\AzureGraphMock\\LocalMicrosoftOAuth2Authenticator",
  "id": "AZURE_AD_LOCAL_MOCK",
  "name": "Microsoft 365 (local mock)",
  "tenant": "35070000-0000-4000-8000-000000000010",
  "client_id": "35070000-0000-4000-8000-000000000020",
  "client_secret": "<mock secret from client-secret.txt>",
  "create_new_users": false
}
```

Leave token sharing and role synchronization at sign-in unconfigured for this test.

### 3. Map the mock identity to the existing user

In the admin window, go to **Administration → Users & Security → Users**. Open the local test account you want to use, for example **Max Mustermann** (`max.mustermann`). Create a local test account first if you do not have one. Open its **Authentication** tab and select **Add**. If the mapping already exists, check it instead of creating a duplicate.

| Field | Value |
|---|---|
| Authenticator | **Microsoft 365 (local mock)**, ID `AZURE_AD_LOCAL_MOCK` |
| Authenticator username | `max.mustermann@example.com` |
| Disabled | No |

Save the mapping. `max.mustermann@example.com` is the external sign-in name (UPN) supplied by the mock. `max.mustermann` is the existing local PowerUI username. You do not need an external UID field for this test.

### 4. Sign in and confirm the result

Open PowerUI at the base URL you used for the callback, in a **private browser window**, and click **Sign in with Microsoft 365** (or **Anmelden mit Microsoft 365** in the German UI). The browser briefly visits the mock and returns to PowerUI. No Microsoft password is requested.

You should now be signed in as the existing `max.mustermann` account. In the admin window, you can check that **Last authenticated on** (`LAST_AUTHENTICATED_ON`) was updated on the mapping. With `create_new_users: false`, a missing mapping causes the sign-in to fail instead of creating another account.

#### Optional: Check what happens when the external sign-in name changes

1. Open `fixture.json` in the configured private runtime directory, not the original under `vendor`.
2. Near the top of the file, change `"profile": "old",` to `"profile": "new",` and save. Leave the `profiles` section alone. The change takes effect without restarting the mock.
3. Keep the PowerUI mapping unchanged: **Authenticator username** stays `max.mustermann@example.com`. Close all private browser windows, open a new one, and try **Sign in with Microsoft 365** again.
4. After the test, change `"profile": "new",` back to `"profile": "old",` in the same file and save.

The `new` profile keeps the same external user ID but sends `max.mustermann-renamed@example.com` as the sign-in name. With a username-only mapping, sign-in fails because the stored name no longer matches. If your installation supports lookup by external ID and the ID is already mapped, the same user should still be found.

A profile may also contain an `identity` object. Its values (e.g. `id` or `mail`) replace the global `identity` for this profile, so one fixture can simulate several Entra accounts. The ID token, the `/users` list and `memberOf` all use the merged identity. The [Devman-3507 profile tests](ManualTest_profiles.md) use this.

## Check the mock without changing PowerUI

For these checks, Apache and PowerUI must be running, but no PowerUI login or mock authenticator is needed. The examples assume the local installation URL above.

| URL | Expected result |
|---|---|
| `/{tenant}/v2.0/.well-known/openid-configuration` | Discovery with local issuer and endpoint URLs. Use tenant `35070000-0000-4000-8000-000000000010`. |
| `/jwks` | A public RSA key (`kty: RSA`, `alg: RS256`). |
| `/v1.0/users` | A `value` array containing Max Mustermann and another test account. |
| `/v1.0/users/35070000-0000-4000-8000-000000000001/memberOf/` | The group `Mock Alt` for Max. |
| `/v1.0/users/35070000-0000-4000-8000-000000000001/memberOf/$count` | Plain-text group count (`1` on the bundled `old` profile). |

To check the active-user lookup used by the current sync, run this in a second PowerShell window:

```powershell
$filter = [uri]::EscapeDataString("accountEnabled eq true and userPrincipalName eq 'max.mustermann@example.com'")
$url = 'http://localhost/exface/exface/api/azuregraphmock/v1.0/users?$filter=' + $filter
(Invoke-RestMethod -Uri $url).value | Format-Table displayName, userPrincipalName, accountEnabled
```

The query should return exactly one row for Max. Edit the **copied** `fixture.json` in the configured runtime directory, not the file under `vendor`. Changes take effect on the next request.

| Change | Expected result |
|---|---|
| Set `profile` to `"new"`. | The old UPN no longer matches. The new UPN is `max.mustermann-renamed@example.com`, and the group changes to `Mock Neu`. The user ID and email stay the same. |
| Restore `profile` to `"old"` and set `accountEnabled` to `false`. | The active-user lookup returns no rows. The unfiltered list still shows Max with `accountEnabled: false`. |
| Restore `accountEnabled` to `true` and set `graphUnavailable` to `true`. | Graph returns HTTP `503`, not an empty result. |

Restore `profile: "old"`, `accountEnabled: true`, and `graphUnavailable: false` before testing sign-in or sync. `graph.ndjson` in the runtime directory records paths, filters, and query option names, not OAuth codes, tokens, or credentials.

## Optional: Test background synchronization

In the local test installation only, create a connection using `exface\UrlDataConnector\DataConnectors\OData4Connector` with `http://localhost/exface/exface/api/azuregraphmock/v1.0/` as the base URL (or your equivalent local URL). Update any existing mock connection to that URL. If you copy the Graph connection template, remove its `authentication` configuration entirely. Do not use `AzureAppRegistrationAuth`: it targets the real Microsoft token endpoint. Point the data source used by `axenox.Microsoft365Connector.users` and `axenox.Microsoft365Connector.userGroups` at the test connection.

Run `SyncEntraIdRoles` for **Max only**, with profile `"old"` and the following options:

```json
{
  "authenticator_id": "AZURE_AD_LOCAL_MOCK",
  "use_user_mail_as_fallback": false,
  "disabled_azure_authenticated_users": false,
  "sync_user_mail": false
}
```

In `graph.ndjson`, check how the action looks up the active user and then requests Max's groups. A username-based sync filters by `userPrincipalName` and `accountEnabled`. If the mapping has a saved `AUTHENTICATOR_USER_ID` and the authenticator uses a fixed tenant, the sync filters by `id` instead. Until the `id` attribute has `filter_remote` in the model, this filter is applied in memory and `graph.ndjson` shows `"filter":null` (see Devman-3507 `Status.md`). For PowerUI to assign a role, map a local test role to the external group ID of `Mock Alt` for the mock authenticator. Keep the existing OData4 query builder so that the test exercises the same filter generation as the real sync.

The mock handles `eq`, `in`, `and`, `or`, parentheses, string and Boolean literals, and basic paging and counts. Unsupported filters return HTTP `400` rather than silently matching nothing. `$select` is accepted without projecting the response. The mock does not provide `$metadata`, `/v1.0/me/memberOf`, `@odata.nextLink`, or an app-only `client_credentials` flow.

## How OpenID Connect works in the mock

`LocalMicrosoftOAuth2Authenticator` points the existing Azure provider from `thenetworg/oauth2-azure` at the local mock. The regular authenticator is unchanged. Setting only `url_authorize` and `url_access_token` is not enough because the Azure provider gets its endpoint URLs from discovery.

| Mock route | Purpose |
|---|---|
| `GET /{test-tenant}/v2.0/.well-known/openid-configuration` | Returns the local issuer and endpoint URLs. The client adds `?appid=…`. |
| `GET /{test-tenant}/oauth2/v2.0/authorize` | Sends the browser back to the configured callback with a single-use code and the original `state`. PowerUI performs its normal state check. |
| `POST /{test-tenant}/oauth2/v2.0/token` | Exchanges the code for an access token and a signed ID token. The code expires after two minutes; the ID token lasts one hour. No refresh token is issued. |
| `GET /jwks` | Returns the public RSA signing key. Its `kid` matches the header of the ID token. |

PowerUI reads the identity from the ID token, not from Graph. The token uses the discovery issuer, the mock client ID as its audience, and a stable `oid`, `tid`, and `sub`. `preferred_username` changes with the profile. The client also fetches the signing key when restoring a stored token, so keep the mock running for the whole test session. This setup does not test Azure app registration, Microsoft consent, or tenant policies.

## Troubleshooting and cleanup

| Symptom | What to check |
|---|---|
| The mock returns `404`. | Check route installation, the explicit enable flag, `DEBUG.SHOW_REQUEST_DUMP`, the exact local authority, and the private runtime path. Request dumps must be off both in the initial system configuration and after all Workbench configuration overrides are loaded. The request and server addresses must both be loopback. Requests with forwarding headers are rejected. |
| `/jwks` returns `500`. | Check the Workbench log, runtime permissions and the OpenSSL configuration of Apache's PHP (not CLI PHP). On WAMP, if `OPENSSL_CONF` is unset, the mock also looks for `extras\ssl\openssl.cnf` in the PHP installation identified by the absolute `extension_dir` in Apache's `php.ini`. |
| Only the password form appears. | Check that the local `SECURITY.AUTHENTICATORS` list is valid JSON and that PowerUI shows the mock authenticator under **Login Types**. Reload the page and check the Workbench log if needed. |
| The login dialog shows `Failed to initialize authenticator` for the mock. | Known limitation: PowerUI checks the mock provider while rendering the sign-in button. If the facade is disabled or unavailable (for example, because the runtime path is invalid), the configured mock authenticator shows an error instead of hiding its button. Password sign-in remains available. If you are not using the mock, remove its authenticator entry from the local `SECURITY.AUTHENTICATORS` list. |
| The mock returns `invalid_request` or `invalid_client`. | For `invalid_request`, compare the exact callback URL. For `invalid_client`, check the mock client ID and the secret from the currently running instance. |
| PowerUI cannot match a user. | Check that the copied fixture uses profile `"old"` and that the active `AZURE_AD_LOCAL_MOCK` mapping uses `max.mustermann@example.com`. |

When finished, remove the test authenticator and the mapping you created. Restore the original Graph connection if you changed it; do not export the test connection into the app model. Disable `AZURE_GRAPH_MOCK.ENABLED` and confirm `/jwks` returns `404`. Delete the private runtime directory if you no longer need it.

To reset the secret, disable the mock, let active requests finish, and delete `client-secret.txt` and `codes.json` from the runtime directory. Re-enable the facade, open `/jwks`, and update the local authenticator with the new secret.

Never enable the mock in production or on a shared site. A local reverse proxy that rewrites the host and strips forwarding headers can look like a direct request to PHP; do not expose the loopback site through any proxy or tunnel. Do not map the runtime directory into Apache or commit runtime files, credentials or configuration overrides.

From the connector app root, run `phpunit --configuration phpunit.xml.dist --testsuite unit` with the host installation's PHPUnit runner.