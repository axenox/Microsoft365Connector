# Manual tests with several mock profiles

These tests check the user lookup by external ID with different username combinations. They use the local setup from the [AzureGraphMock guide](index.md). The external ID lookup must be installed (column `AUTHENTICATOR_USER_ID` in `exface.Core.USER_AUTHENTICATOR`).

## Prepare

1. Enable the local mock facade and configure the authenticator `AZURE_AD_LOCAL_MOCK` with `"create_new_users": false` as described in the [AzureGraphMock guide](index.md).
2. Make sure the user `max.mustermann` exists and has a mapping for `AZURE_AD_LOCAL_MOCK` (see [Map the mock identity to the existing user](index.md#3-map-the-mock-identity-to-the-existing-user)). Then sign in once with profile `"old"`. This stores the external ID `35070000-0000-4000-8000-000000000001` in the mapping. Check that the mapping's `AUTHENTICATOR_USER_ID` is filled before you continue.
3. Run [ManualTest_profiles.mysql.sql](ManualTest_profiles.mysql.sql) on the local MySQL database. It adds 4 extra mappings to `max.mustermann` and creates 3 separate test users. It can be run again at any time to reset the test data. Max himself and his own mapping with the ID `...0001` are never deleted.
4. To switch a profile, edit `"profile"` in `fixture.json` in the configured private runtime directory. The mock reads it on every request. The file under `vendor` is only the template.
5. Sign in from a fresh private browser window for every test.

The separate test users have no roles. A successful sign-in may therefore show an almost empty start page. This is fine: the test is about which user and mapping are used.

## Profiles

All IDs start with `35070000-0000-4000-8000-000000000`.

### Several mappings on `max.mustermann`

After the SQL script, the table "User authentication" of `max.mustermann` shows 5 mappings of "Microsoft 365 (local mock)" (`AZURE_AD_LOCAL_MOCK`): his own one plus M1-M4.

| Mapping | Authenticator username | External user ID | Disabled | Last authenticated |
|---|---|---|---|---|
| Max' own | `max.mustermann@example.com` | `...0001` | no | date of his last sign-in |
| M1 | `max.fallback@example.com` | empty | no | empty |
| M2 | `max.before-rename@example.com` | `...0012` | no | empty |
| M3 | `max.reused@example.com` | `...0013` | no | empty |
| M4 | `max.disabled@example.com` | `...0015` | yes | empty |

"Sync mail flag" is set for all mappings. This is the default value and is not part of these tests.

| Profile | Token user ID | Token username (UPN) | Mapping from SQL script |
|---|---|---|---|
| `old` | `...0001` | `max.mustermann@example.com` | Max' own mapping |
| `new` | `...0001` | `max.mustermann-renamed@example.com` | Max' own mapping |
| `fallback` | `...0011` | `max.fallback@example.com` | M1: same username, no ID |
| `renamed` | `...0012` | `max.after-rename@example.com` | M2: username `max.before-rename@example.com`, ID `...0012` |
| `reused` | `...0014` | `max.reused@example.com` | M3: same username, ID `...0013` |
| `disabledMapping` | `...0015` | `max.disabled@example.com` | M4: same username and ID, mapping disabled |

### Separate users

| Profile | Token user ID | Token username (UPN) | Test user from SQL script |
|---|---|---|---|
| `firstLogin` | `...0031` | `mocktest.first@example.com` | S1: user `mocktest.first@example.com` without any mapping |
| `disabledUser` | `...0032` | `mocktest.disabled@example.com` | S2: user `mocktest.disabled` (disabled), mapping with the same username and ID |
| `leaverSuccessor` | `...0022` | `mocktest.leaver@example.com` | S3: user `mocktest.leaver@example.com`, mapping with the same username and ID `...0021` |

## Expected results

| Profile | Expected result | What to check |
|---|---|---|
| `fallback` | Sign-in works as `max.mustermann`. | M1 now has the ID `...0011` and a new `last_authenticated_on`. No new mapping exists. Sign in again: Max is now found by ID. |
| `renamed` | Sign-in works as `max.mustermann`. | M2 keeps ID `...0012`. Its username is now `max.after-rename@example.com`. The log has an info entry about the username change. |
| `reused` | Sign-in fails with "no workbench user `max.reused@example.com` exists". | The token is a different Entra account. M3 has another ID, so the username fallback must not take it. M3 stays unchanged. |
| `disabledMapping` | Sign-in fails: authenticator disabled for this user. | M4 is found by ID and has `DISABLED_FLAG` set. `OAuth2Authenticator` checks it before the user search (`checkAuthenticatorDisabledForUsername()` with the ID). M4 stays unchanged (no new `last_authenticated_on`). |
| `firstLogin` | Sign-in works as `mocktest.first@example.com`. | The user is found by the workbench username (`USERNAME`). A new mapping with username `mocktest.first@example.com` and ID `...0031` is created. Sign in again: no further mapping is created. |
| `disabledUser` | Sign-in fails because the user is disabled. | The user is found by ID `...0032`, but `disable_date` is in the past. The mapping stays unchanged. |
| `leaverSuccessor` | Sign-in fails: the user is already bound to another external account. | The token is a different Entra account. The mapping is skipped because of its other ID, and the user is found by the workbench username `mocktest.leaver@example.com`. Because S3 already has a mapping with another ID (`...0021`), `checkUserNotBoundToOtherAuthenticatorUserId()` stops the sign-in. No second mapping with ID `...0022` is created. |

After the tests, restore `"profile": "old"` in the copied fixture.

## Check the result in the database

```sql
SELECT u.username, ua.authenticator_username, ua.authenticator_user_id, ua.disabled_flag, ua.last_authenticated_on
FROM exf_user_authenticator ua
JOIN exf_user u ON u.oid = ua.user_oid
WHERE ua.authenticator_id = 'AZURE_AD_LOCAL_MOCK'
ORDER BY u.username, ua.authenticator_username;
```

## Notes

- The local database may still have the old unique key on (`authenticator_username`, `authenticator_id`). The test data avoids equal usernames per authenticator for this reason. A test that renames a mapping to a username another mapping already has would fail with a database error locally.
- Remove the test data with the cleanup block at the top of the SQL script. It does not touch Max' own mapping.
