# Role sync cases and conflicts

This page explains, how Microsoft Entra ID (Azure) accounts are linked with PowerUI users and lists the normal cases and
edge cases, that can occur when roles are synchronized in the background by the [SyncEntraIdRoles action](SyncEntraIdRoles_documentation.md).
For every case, it explains when it happens, how PowerUI reacts and what an admin can do.

## Basics

The general rules for linking users with external accounts and all login cases are described in the Core documentation:
[Login cases and conflicts](https://github.com/ExFace/Core/blob/1.x-dev/Docs/Security/Authentication/Login_cases_and_conflicts.md).
They apply to the Microsoft authenticators as follows:

- `Authenticator username` is the username in Azure: the `userPrincipalName` (UPN). It can change in Azure, e.g. after marriage.
- `Authenticator user id` is the stable Azure user id: the object id (`oid`). It is the same id as `users.id` in Microsoft Graph.
It is saved automatically by the login and by the role sync.
- A typical leaver/successor case (login case 10 in the Core documentation): an employee leaves, a successor gets the same
mail address and thus the same UPN, but a new Azure account with a new `oid`.

## Role sync (SyncEntraIdRoles)

The role sync is no login. It reads the Azure account of each selected user via Microsoft Graph, synchronizes his roles
and optionally his mail address. Users without an active Azure account can be disabled automatically
(`disabled_azure_authenticated_users`).

The Azure user id is only used and saved if the authenticator has a fixed tenant (`tenant` is not `common`, `organizations`
or `consumers`). Otherwise, the id of the login could differ from the id in Graph (e.g. for guests).

If a user has several mappings for the authenticator, enabled mappings are preferred. Among them, the most recently used one
is taken.

The result of every user is shown in the action column of the logbook.

| # | Case | When does it happen? | How does PowerUI react? | What can the admin do? |
|---|---|---|---|---|
| S1 | User without mapping | The user never logged in via this authenticator and has no mapping for it. | Skipped (`no Azure Authenticator`). The user is not controlled by Azure. | - |
| S2 | Only disabled mappings | All mappings of the user for this authenticator are disabled (e.g. by hand). | Skipped (`Azure Authenticator disabled`): no roles, no mail, the user is not disabled. | Remove the flag only if the mapping is correct. |
| S3 | No search value | The mapping has neither an id nor a username, and the mail fallback is off (or there is no mail). | Skipped. | Fill in the `Authenticator username`. |
| S4 | Regular sync with id | The mapping has an id (fixed tenant). The account is searched by this id only. | Roles are synced. | - |
| S5 | UPN changed in Azure | Like S4, but the UPN in Azure differs from the username in the mapping. | The username of the mapping is updated - like a login would do it. Not for guests (`#EXT#` in the UPN) and not if the authenticator uses `username_resource_owner_field`. Roles are synced. | - |
| S6 | Id not found in Azure | The account with the saved id was deleted or disabled in Azure. There is no fallback to the username or mail, because they might belong to another person by now. | `not found in Azure`. The user is disabled (if `disabled_azure_authenticated_users` is on) or skipped. | **Same person with a new Azure account:** empty the `Authenticator user id` of the mapping or delete it, enable the user. The next sync or login links the new account. |
| S7 | Old mapping without id | Found by the username (UPN). | The id is saved in the mapping (`id saved`). Roles are synced. | - |
| S8 | Id already used by another mapping | Like S7, but the found id is already saved in another mapping of this authenticator (of any user). This can only happen after manual changes. | The id is not saved. The logbook shows the username of the other user. The roles are synced anyway, nothing is disabled. A stricter handling may follow in a later update. | Decide, which user owns the Azure account. **This user:** empty the id at the other mapping - the next sync or login saves it here. **The other user:** delete the mapping of this user or set it to `Disabled`. |
| S9 | Found by mail only | No id, the UPN is not found, but the mail fallback finds exactly one account. | Roles are synced. No id is saved, because the login never matches users by mail. | - |
| S10 | Several accounts with the same mail | The mail fallback finds more than one account. | Skipped (`found multiple Accounts`) - it is not clear, which one is correct. | Fix the `Authenticator username` of the mapping, so the account can be found by UPN. |
| S11 | Account not found | Neither UPN nor mail find an active account. | `not found in Azure`. The user is disabled or skipped - see S6. If the user was disabled before, nothing happens. | If the user should have access, check the UPN in the mapping and the account in Azure. |
| S12 | No fixed tenant | The authenticator uses `common`, `organizations` or `consumers`. | Saved ids are ignored, the user is searched by UPN or mail. Nothing is written to the mapping. | - |
| S13 | Writing the mapping fails | E.g. the mapping was changed at the same time. | The error is logged, the roles are still synced. The next sync tries again. | If it happens again, check the error in the logs. |
