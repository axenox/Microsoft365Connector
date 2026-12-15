# Connector for Microsoft Azure and Microsoft Graph

This app provides tools to connect to Microsoft Azure.

- Authentication in Azure 
  - Authenticating users via Single-sign-on (SSO) with Azure - easy secure login option with Azure credentials
      - [SSO via OAuth 2.0](Single-Sign-On_with_Azure_via_OAuth.md)
      - [SSO via SAML](Single-Sign-On_with_Azure_via_SAML.md)
  - [Authenticating APIs (web services) in Azure](Authenticating_APIs_in_Azure.md)
  - [Accessing other services in Azure](Accessing_other_services_and_APIs_in_Azure.md)
  - [Access Azure data via Microsoft Graph API](Microsoft_Graph_as_data_source.md)
- [Remote control user roles via Azure AD groups](Synchronizing_roles_with_Azure_groups.md)
	- [User role sync via OAuth token claims](Synchronizing_roles_via_OAuth2_token.md)
	- [User role sync via Microsoft Graph API](Synchronizing_roles_via_Graph_API.md)
- [Role sync cases and conflicts](Role_sync_cases_and_conflicts.md) - how Azure accounts are linked with users, what happens in normal and edge cases when syncing roles, and how to resolve conflicts
	- Login cases for all authenticators: [Login cases and conflicts](https://github.com/ExFace/Core/blob/1.x-dev/Docs/Security/Authentication/Login_cases_and_conflicts.md)
- [Troubleshooting](Troubleshooting.md)
- [Developer documentation](developer_docs/index.md)