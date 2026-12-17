<?php
namespace axenox\Microsoft365Connector\Actions;

use axenox\Microsoft365Connector\CommonLogic\Security\Authenticators\MicrosoftOAuth2Authenticator;
use Exception;
use exface\Core\CommonLogic\AbstractAction;
use exface\Core\CommonLogic\DataSheets\DataCollector;
use exface\Core\CommonLogic\DataSheets\DataSheet;
use exface\Core\CommonLogic\Security\AuthenticationToken\RememberMeAuthToken;
use exface\Core\CommonLogic\Security\SecurityManager;
use exface\Core\CommonLogic\UxonObject;
use exface\Core\DataTypes\BooleanDataType;
use exface\Core\DataTypes\ComparatorDataType;
use exface\Core\DataTypes\DateTimeDataType;
use exface\Core\Exceptions\Actions\ActionConfigurationError;
use exface\Core\Factories\DataSheetFactory;
use exface\Core\Factories\ResultFactory;
use exface\Core\Factories\UserFactory;
use exface\Core\Interfaces\DataSources\DataTransactionInterface;
use exface\Core\Interfaces\Debug\LogBookInterface;
use exface\Core\Interfaces\Tasks\ResultInterface;
use exface\Core\Interfaces\Tasks\TaskInterface;

/**
 * It synchronizes the Azure EntraID roles and the mail of given users with the PowerUI.
 * If the user is not found or has the flag "accountEnabled" set to false in Azure, the action can either disable the user in PowerUI or just skip disabling.
 * 
 * Like a login, the action also keeps the USER_AUTHENTICATOR entry up to date if the authenticator has a fixed tenant:
 * it saves the Azure user id for users found by their Authenticator username and updates the Authenticator
 * username of users found by their Azure user id.
 *
 * For detailed documentation please visit the [SyncEntraIdRoles documentation](https://github.com/axenox/Microsoft365Connector/blob/1.x-dev/Docs/SyncEntraIdRoles_documentation.md).
 * 
 * @author Andrej Kabachnik and Sergej Riel
 */
class SyncEntraIdRoles extends AbstractAction
{
    private ?string $authenticatorId = null;
    private bool $disabledAzureAuthenticatedUsers = false;
    private bool $useUserMailAsFallback = false;
    private bool $syncUserMail = false;
    
    // How a user was found in Azure. This decides, what may be written back to the USER_AUTHENTICATOR entry.
    private const FOUND_BY_ID = 'id';
    private const FOUND_BY_UPN = 'userPrincipalName';
    private const FOUND_BY_MAIL = 'mail';
    
    // Results of syncUserAuthenticatorData()
    private const AUTH_DATA_UNCHANGED = 'unchanged';
    private const AUTH_DATA_UPDATED = 'updated';

    /**
     * @inheritDoc
     */
    protected function perform(TaskInterface $task, DataTransactionInterface $transaction): ResultInterface
    {
        $authenticator = SecurityManager::loadAuthenticatorsFromConfig($this->getWorkbench())[$this->getAuthenticatorId()];

        if (! $authenticator instanceof MicrosoftOAuth2Authenticator) {
            throw new ActionConfigurationError($this, 'Invalid authenticator selected to sync EntraID roles');
        }
        
        // DataSheet with user UID per row
        $usersData = $this->getInputDataSheet($task);
        
        // Make sure, the data has the username as column
        $collector = new DataCollector($usersData->getMetaObject());
        $collector->addAttributeAlias('USERNAME');
        $collector->addAttributeAlias('EMAIL');
        $collector->addAttributeAlias('DISABLED_FLAG');
        $collector->addAttributeAlias('COMMENTS');
        $collector->enrich($usersData);
        
        $usersCount = $usersData->countRows();
        $usersSynced = 0;
        $userMailSynced = 0;
        $userMailSyncSkipped = 0;
        $userAuthDataUpdated = 0;
        
        $usersDisabledOrSkippedDisabling = 0;
        
        $useUserMailAsFallback = $this->getUseUserMailAsFallback();
        $trySyncUserMail = $this->getSyncUserMail();
        
        // Read USER_AUTHENTICATOR entries directly, filtered to the authenticator configured for this
        // action. This makes sure information like the Azure username or the sync_mail_flag is never
        // taken from a different authenticator the user might have used more recently.
        $userAuthByUserUid = $this->getUserAuthenticatorDataByUserUid($usersData->getUidColumn()->getValues());
        
        // The saved Azure user id (`oid`) only matches the Graph `users.id` if the authenticator is bound
        // to a fixed tenant. Otherwise, it might be the id from the home tenant of a guest user.
        $useAzureUserId = $authenticator->hasFixedTenant();
        
        $logbook = $this->getLogBook($task);
        if ($useAzureUserId) {
            $logbook->addLine('Users with a saved Azure user id are searched by this id only. Users without it are searched as described below.');
            $logbook->addLine('Like a login, the sync saves the Azure user id for users found by their Authenticator username and updates the Authenticator username for users found by their Azure user id.');
        } else {
            $logbook->addLine('The authenticator has no fixed tenant, so saved Azure user ids are ignored and the Authenticator data (Azure user id, Authenticator username) is not updated.');
        }
        $logbook->addLine('Using Azure Authenticator to search for each user by their Authenticator username.' 
            . ($useUserMailAsFallback ? ' If the username is missing or not found, using their in PowerUI saved email address as fallback.' : '') 
            . ' Then, sync roles' . ($trySyncUserMail ? ' and email (if the sync_mail_flag at the user authenticator is set to true' : '') . ' based on Azure groups or disable them if no active Azure user is found.');

        $logbook->addLine('Used settings:');
        $logbook->addIndent(1);
        $logbook->addLine('Using PowerUI Email as fallback: `' . ($useUserMailAsFallback ? 'TRUE' : 'FALSE') . '`');
        $logbook->addLine('Syncing PowerUI Email with Azure: `' . ($trySyncUserMail ? 'TRUE' : 'FALSE') . '`');
        $logbook->addLine('Strategy for missing active Azure account: `' . ($this->getDisabledAzureAuthenticatedUsers() ? 'DISABLING' : 'SKIP DISABLING') . '`');
        $logbook->addIndent(-1);
        
        $logbook->addLine('Syncing roles for `' . $usersCount . '` users:');
        $logbook->addLine('| PowerUI Username | Auth. Username'. (($useUserMailAsFallback || $trySyncUserMail)? ' / PowerUI Email' : '') . ' | Active Azure account ID | Action |');
        $logbook->continueLine("\n" . '| -------- | ----- | ------------- | ------ |');
        
        foreach ($usersData->getRows() as $row) {
            $username = $row['USERNAME'];
            
            if ($username === null) {
                $logbook->continueLine("\n" . '| no username found | | | **skipping** |');
                continue;
            }
            
            $logbook->continueLine("\n" . '| `' . $username . '` |');
            $user = UserFactory::createFromUsername($this->getWorkbench(), $username);
            $fakeToken = new RememberMeAuthToken($username);
            
            $azureUserSheet = DataSheetFactory::createFromObjectIdOrAlias($this->getWorkbench(), 'axenox.Microsoft365Connector.users');
            $azureUserSheet->getColumns()->addFromExpression('id');
            $azureUserSheet->getColumns()->addFromExpression('userPrincipalName');
            $azureUserSheet->getColumns()->addFromExpression('mail');
            $azureUserSheet->getColumns()->addFromExpression('accountEnabled');

            $userMailsRaw = $row['EMAIL'];
            $userMails = is_array($userMailsRaw) ? $userMailsRaw : [$userMailsRaw];
            
            $userMails = array_filter($userMails, function($userMail) {
                return !empty($userMail);
            });

            // Sync only users, that have a USER_AUTHENTICATOR entry for the authenticator of this action.
            // This will give us ONLY users, that are remote-controlled by EntraID. Any user, that was created locally
            // (= does not have a corresponding USER_AUTHENTICATOR entry for this authenticator) will be ignored
            // because these users are controlled by the workbench or another authenticator. In particular, users,
            // that were created automatically when logging in via Azure will always have the USER_AUTHENTICATOR
            // entry with the authenticator id, that created them.
            $userAuthRow = $userAuthByUserUid[$row['UID']] ?? null;
            if ($userAuthRow === null) {
                $logbook->continueLine(' | no Azure Authenticator | skipping |');
                continue;
            }
            // A disabled entry is no valid link to an Azure account - so no roles may be taken from it.
            // The selected entry is only disabled, if the user has no enabled entries for this authenticator.
            if (BooleanDataType::cast($userAuthRow['DISABLED_FLAG']) === true) {
                $logbook->continueLine(' | Azure Authenticator disabled | skipping |');
                continue;
            }
            $userAzureAuthUsername = $userAuthRow['AUTHENTICATOR_USERNAME'];
            $userAzureAuthSyncMailFlag = $userAuthRow['SYNC_MAIL_FLAG'];
            $savedAzureUserId = $useAzureUserId && ! empty($userAuthRow['AUTHENTICATOR_USER_ID']) ? $userAuthRow['AUTHENTICATOR_USER_ID'] : null;

            // If no Authenticator Username (called userPrincipalName in Azure) is given and mail fallback is disabled,
            // we have no way to find the user in Azure - unless we have a saved Azure user id.
            // With mail fallback enabled, at least one mail address is needed or the sync will be skipped.
            if ($savedAzureUserId === null && empty($userAzureAuthUsername) && (! $useUserMailAsFallback || empty($userMails))) {
                $logbook->continueLine(($useUserMailAsFallback ? 'no Auth. Username, UUID or Email address' : 'no Auth. Username') . ' | | skipping |');
                continue;
            }

            // Auth. Username / PowerUI Email (or the saved Azure user id)
            if ($savedAzureUserId !== null) {
                $userLookupValue = 'ID `' . $savedAzureUserId . '`' . (! empty($userAzureAuthUsername) ? ' (`' . $userAzureAuthUsername . '`)' : '');
            } else {
                $userLookupValue = !empty($userAzureAuthUsername) ? '`' . $userAzureAuthUsername . '`' : '';
                $userLookupValue .= (($useUserMailAsFallback || $trySyncUserMail) && !empty($userMails)) ? ' / `' . implode(', ', $userMails) . '`' : '';
            }
            $logbook->continueLine($userLookupValue . ' |');

            // First, we need to find the user in Azure Graph.
            // With a saved Azure user id, we search by this id ONLY. A user found by name or mail
            // could be a different person, who got the old name later.
            // Remember, how the user was found - this decides later, what may be written back to the
            // USER_AUTHENTICATOR entry.
            $foundBy = null;
            if ($savedAzureUserId !== null) {
                $this->readActiveAzureUserDataByFilterCondition($azureUserSheet, 'id', $savedAzureUserId, false);
                $foundBy = self::FOUND_BY_ID;
            } elseif (! empty($userAzureAuthUsername)) {
                // Otherwise, we search by the Authenticator Username (userPrincipalName).
                $this->readActiveAzureUserDataByFilterCondition($azureUserSheet,'userPrincipalName', $userAzureAuthUsername, false);
                $foundBy = self::FOUND_BY_UPN;
            }
            
            // If nothing is found, we try again with the user email (if $useUserMailAsFallback set to true).
            if ($savedAzureUserId === null && $useUserMailAsFallback && ($azureUserSheet->countRows() <= 0) && !empty($userMails)) {
                // Trying again with the mail:
                $this->readActiveAzureUserDataByFilterCondition($azureUserSheet,'mail', $userMails, true);
                $foundBy = self::FOUND_BY_MAIL;

                // This case may happen, if one person has multiple accounts with the same email address AND the userPrincipalNames are wrong (maybe got changed in Azure).
                // In this case, we cannot be sure which one is the right one, so we skip syncing to avoid mistakes.
                if ($azureUserSheet->countRows() > 1) {
                    $logbook->continueLine(' **found multiple Accounts** | skipping |');
                    Continue;
                }
            }
            $azureUserId = $azureUserSheet->getCellValue('id', 0);
            
            if (empty($azureUserId)) {
                $logbook->continueLine(' **not found in Azure** |');
                if ($row['DISABLED_FLAG']) {
                    $logbook->continueLine(' disabled previously |');
                } else {
                    if ($this->getDisabledAzureAuthenticatedUsers()) {
                        $logbook->continueLine(' **DISABLING** |');
                        $disableSheet = DataSheetFactory::createFromObject($usersData->getMetaObject());
                        $disableSheet->addRow([
                            'UID' => $row['UID'],
                            'DISABLE_DATE' => DateTimeDataType::now(),
                            'MODIFIED_ON' => $row['MODIFIED_ON']
                        ]);
                        $disableSheet->dataUpdate(false);
                        $usersSynced++;
                    } else {
                        $logbook->continueLine(' **SKIP DISABLING** |');
                    }
                    $usersDisabledOrSkippedDisabling++;
                }
                continue;
            } else {
                $logbook->continueLine(' ' . $azureUserId . ' |');
            }
            
            // Keep the USER_AUTHENTICATOR entry up to date - the same way a login would do it. This is only
            // possible with a fixed tenant, because otherwise the Graph id may differ from the `oid` of the login.
            // Problems here are logged, but never stop syncing roles for this user.
            if ($useAzureUserId) {
                $userAuthDataResult = $this->syncUserAuthenticatorData(
                    $authenticator,
                    $userAuthRow,
                    $foundBy,
                    $azureUserId,
                    $azureUserSheet->getCellValue('userPrincipalName', 0),
                    $logbook
                );
                if ($userAuthDataResult === self::AUTH_DATA_UPDATED) {
                    $userAuthDataUpdated++;
                }
            }
            
            // If the sync_user_mail (uxon property here) and the sync_mail_flag (attribute oh the exface.Core.USER_AUTHENTICATOR) is enabled,
            // syncing user mail with the mail in Azure.
            $azureUserMail = $azureUserSheet->getCellValue('mail', 0);
            if (!in_array($azureUserMail, $userMails)) {
                if ($trySyncUserMail && $userAzureAuthSyncMailFlag) {
                    
                    $this->syncUserMail($usersData, $azureUserMail, $row);
                    $logbook->continueLine(' **mail & **');
                    $userMailSynced++;
                } else {
                    $logbook->continueLine(' mail sync skipped, ');
                    $userMailSyncSkipped++;
                }
            }
            
            // azureUserId can now be used to fetch the user roles and sync them.
            $authenticator->importUxonObject(new UxonObject([
                "sync_roles_with_data_sheet" => [
                    "object_alias" => "axenox.Microsoft365Connector.userGroups",
                    "columns" => [
                        [
                            "attribute_alias" => "id"
                        ]
                    ],
                    "filters" => [
                        "operator" => EXF_LOGICAL_AND,
                        "conditions" => [
                            [
                                "attribute_alias" => "user_id",
                                "comparator" => ComparatorDataType::EQUALS,
                                "value" => $azureUserId
                            ]
                        ]
                    ]
                ]
            ]));
            $authenticator->syncUserRoles($user, $fakeToken);
            $logbook->continueLine(' **roles synced** |');
            $usersSynced++;
        }
        // Logbook and Result Summary
        $logbook->addLine('Synchronized roles for `' . $usersSynced . ' / ' . $usersCount . '` users.');
        $resultSummary = 'Synchronized roles for ' . $usersSynced . ' / ' . $usersCount . ' users. ';
        
        if ($userAuthDataUpdated > 0) {
            $logbook->addLine('Updated the Authenticator data (Azure user id or Authenticator username) for `' . $userAuthDataUpdated . '` users.');
            $resultSummary .= 'Updated the Authenticator data for ' . $userAuthDataUpdated . ' users. ';
        }
        if ($userMailSynced > 0) {
            $logbook->addLine('Synchronized mails for `' . $userMailSynced . '` users.');
            $resultSummary .= 'Synchronized mails for ' . $userMailSynced . ' users. ';
        }
        if ($userMailSyncSkipped > 0) {
            $logbook->addLine('Email synchronisation was skipped for `' . $userMailSyncSkipped . '` users.');
            $resultSummary .= 'Email synchronisation was skipped for ' . $userMailSyncSkipped . ' users. ';
        }
        $logbook->addLine(($this->getDisabledAzureAuthenticatedUsers() ? 'Disabled' : 'Disabling was skipped for') . ' `' . $usersDisabledOrSkippedDisabling . '` of the users.');
        $resultSummary .= ($this->getDisabledAzureAuthenticatedUsers() ? 'Disabled ' : 'Disabling was skipped for ') . $usersDisabledOrSkippedDisabling . ' of the users.';
        
        return ResultFactory::createDataResult($task, $usersData, $resultSummary);
    }

    /**
     * Reads USER_AUTHENTICATOR entries for the given users, filtered to the authenticator of this action,
     * and returns one entry per USER uid.
     * 
     * A user can have more than one entry for the same authenticator - e.g. for two different
     * Azure accounts. Enabled entries always win over disabled ones, because a disabled entry is no
     * valid link to an Azure account. Among them, the most recently used entry wins - even if other
     * entries have a (different) Azure user id. This is the account, the user actually logs in with.
     * A disabled entry is only returned if the user has no enabled ones - the caller skips such users.
     * 
     * The rows include the UID and all system columns (e.g. `MODIFIED_ON`), so they can be
     * updated later without problems with the `TimeStampingBehavior`.
     *
     * @param string[] $userUids
     * @return array<string, array<string, mixed>>
     */
    private function getUserAuthenticatorDataByUserUid(array $userUids) : array
    {
        $userAuthSheet = DataSheetFactory::createFromObjectIdOrAlias($this->getWorkbench(), 'exface.Core.USER_AUTHENTICATOR');
        $userAuthSheet->getColumns()->addFromSystemAttributes();
        $userAuthSheet->getColumns()->addFromExpression('USER');
        $userAuthSheet->getColumns()->addFromExpression('AUTHENTICATOR_USERNAME');
        $userAuthSheet->getColumns()->addFromExpression('AUTHENTICATOR_USER_ID');
        $userAuthSheet->getColumns()->addFromExpression('SYNC_MAIL_FLAG');
        $userAuthSheet->getColumns()->addFromExpression('LAST_AUTHENTICATED_ON');
        $userAuthSheet->getColumns()->addFromExpression('DISABLED_FLAG');
        $userAuthSheet->getFilters()->addConditionFromValueArray('USER', $userUids);
        $userAuthSheet->getFilters()->addConditionFromString('AUTHENTICATOR', $this->getAuthenticatorId(), ComparatorDataType::EQUALS);
        $userAuthSheet->dataRead();
        
        $userAuthByUserUid = [];
        foreach ($userAuthSheet->getRows() as $authRow) {
            $selected = $userAuthByUserUid[$authRow['USER']] ?? null;
            if ($selected === null) {
                $userAuthByUserUid[$authRow['USER']] = $authRow;
                continue;
            }
            $isDisabled = BooleanDataType::cast($authRow['DISABLED_FLAG']) === true;
            $selectedIsDisabled = BooleanDataType::cast($selected['DISABLED_FLAG']) === true;
            // Prefer enabled entries over disabled ones
            if ($isDisabled !== $selectedIsDisabled) {
                if ($selectedIsDisabled) {
                    $userAuthByUserUid[$authRow['USER']] = $authRow;
                }
                continue;
            }
            // Otherwise keep the most recently used entry
            if ($authRow['LAST_AUTHENTICATED_ON'] > $selected['LAST_AUTHENTICATED_ON']) {
                $userAuthByUserUid[$authRow['USER']] = $authRow;
            }
        }
        return $userAuthByUserUid;
    }
    
    /**
     * Updates the USER_AUTHENTICATOR entry of a synced user the same way a login would do it.
     * 
     * What is written depends on how the user was found in Azure:
     * 
     * - **by Azure user id**: the Authenticator username is replaced by the current `userPrincipalName`
     * if it differs (ignoring case). This is skipped for guests (UPN contains `#EXT#`) and if the
     * authenticator uses a custom `username_resource_owner_field`, because the login would not use
     * the UPN as username in these cases.
     * - **by Authenticator username (UPN)**: the Azure user id is saved. The username stays as it is,
     * because it was just used to find the user. If the id already belongs to another entry of this
     * authenticator (of this or any other user), the id is not saved and the username of the other user
     * is written to the logbook. The roles are synced anyway. Other entries of the user with a different
     * id do not matter - one user may be linked to multiple Azure accounts.
     * - **by mail**: nothing is written - the login never matches users by mail.
     * 
     * Uniqueness rules of USER_AUTHENTICATOR (unique DB keys + `PreventDuplicatesBehavior`s):
     * - entries without id: `AUTHENTICATOR` + `AUTHENTICATOR_USERNAME`
     * - entries with id: `AUTHENTICATOR` + `AUTHENTICATOR_USER_ID`
     * 
     * The behaviors move an existing entry to another user only when creating new entries. The sync
     * only updates existing entries, so a duplicate would make the update fail. That is why the sync
     * checks for duplicates itself and skips them instead of moving entries between users. For the same
     * reason an entry without an Azure user id is never renamed alone.
     * 
     * Must only be called if the authenticator has a fixed tenant - otherwise the id in Graph may differ
     * from the `oid` saved by the login.
     * 
     * Errors are logged and never thrown, so the roles of the user are synced in any case.
     * 
     * Every written change, skipped write or error is added to the current line of the logbook.
     * 
     * @param MicrosoftOAuth2Authenticator $authenticator
     * @param array<string, mixed> $userAuthRow the most recently used entry of the user
     * @param string|null $foundBy one of the FOUND_BY_xxx constants
     * @param string $azureUserId
     * @param string|null $azureUserPrincipalName
     * @param LogBookInterface $logbook
     * @return string one of the AUTH_DATA_xxx constants
     */
    private function syncUserAuthenticatorData(
        MicrosoftOAuth2Authenticator $authenticator,
        array $userAuthRow,
        ?string $foundBy,
        string $azureUserId,
        ?string $azureUserPrincipalName,
        LogBookInterface $logbook
    ) : string
    {
        $azureUserId = $this->normalizeAzureUserId($azureUserId);
        $currentUsername = $userAuthRow['AUTHENTICATOR_USERNAME'];
        
        try {
            switch ($foundBy) {
                // Found by the saved Azure user id - keep the Authenticator username up to date
                case self::FOUND_BY_ID:
                    if ($azureUserPrincipalName === null || $azureUserPrincipalName === '') {
                        return self::AUTH_DATA_UNCHANGED;
                    }
                    // Guests get UPNs like `john_example.com#EXT#@tenant.onmicrosoft.com`. The login uses
                    // other values for them, so we must not replace the username here.
                    if (mb_stripos($azureUserPrincipalName, '#EXT#') !== false) {
                        return self::AUTH_DATA_UNCHANGED;
                    }
                    // The login takes the username from a custom field - not from the UPN.
                    if ($authenticator->hasUsernameResourceOwnerField()) {
                        return self::AUTH_DATA_UNCHANGED;
                    }
                    // Nothing to do if the name did not change (Azure ignores the case of UPNs too)
                    if ($currentUsername !== null && mb_strtolower($currentUsername) === mb_strtolower($azureUserPrincipalName)) {
                        return self::AUTH_DATA_UNCHANGED;
                    }
                    // Update the Authenticator username to the current UPN. This is the same as a login would do it.
                    $this->updateUserAuthRow($userAuthRow, 'AUTHENTICATOR_USERNAME', $azureUserPrincipalName);
                    $this->logAuthenticatorUsernameChange($azureUserId, $currentUsername, $azureUserPrincipalName);
                    $logbook->continueLine(' username updated,');
                    return self::AUTH_DATA_UPDATED;
                    
                // Found by the Authenticator username - save the Azure user id
                case self::FOUND_BY_UPN:
                    // The id must be unique per authenticator - across all users. If another entry (of this
                    // or any other user) already has it, saving would violate the unique key. This can only
                    // happen after manual changes, so we do not move entries between users here. We only
                    // skip saving the id and name the other user in the logbook, so an admin can check it.
                    // TODO: The roles are still synced! This may be a problem if the other user has different roles. Maybe we should skip syncing roles in this case too.
                    $otherUsername = $this->findUsernameOfOtherUserAuthRowWithAzureUserId($azureUserId, $userAuthRow['UID']);
                    if ($otherUsername !== null) {
                        $logbook->continueLine(' **id not saved: id is already used by another user: `' . $otherUsername . '`**,');
                        return self::AUTH_DATA_UNCHANGED;
                    }
                    $this->updateUserAuthRow($userAuthRow, 'AUTHENTICATOR_USER_ID', $azureUserId);
                    $logbook->continueLine(' **id saved**,');
                    return self::AUTH_DATA_UPDATED;
                    
                // Found by mail or not at all - the login never matches users by mail, so we do not write anything
                default:
                    $logbook->continueLine(' **id not saved: found by mail**,');
                    return self::AUTH_DATA_UNCHANGED;
            }
        } catch (\Throwable $e) {
            // E.g. a unique key violation of USER_AUTHENTICATOR caused by a concurrent change. Log the
            // error and continue syncing the roles of this user.
            $this->getWorkbench()->getLogger()->logException($e);
            $logbook->continueLine(' **updating Authenticator data failed: ' . $e->getMessage() . '**,');
            return self::AUTH_DATA_UNCHANGED;
        }
    }
    
    /**
     * Returns the PowerUI username of another USER_AUTHENTICATOR entry of this authenticator, that already
     * has the given Azure user id - or NULL if there is no such entry.
     * 
     * All users are checked here - not only the synced ones. The username is written to the logbook,
     * so an admin knows, which user to look at.
     * 
     * @param string $azureUserId
     * @param string $userAuthUid
     * @return string|null
     */
    private function findUsernameOfOtherUserAuthRowWithAzureUserId(string $azureUserId, string $userAuthUid) : ?string
    {
        $checkSheet = DataSheetFactory::createFromObjectIdOrAlias($this->getWorkbench(), 'exface.Core.USER_AUTHENTICATOR');
        $checkSheet->getColumns()->addFromUidAttribute();
        $usernameCol = $checkSheet->getColumns()->addFromExpression('USER__USERNAME');
        $checkSheet->getFilters()->addConditionFromString('AUTHENTICATOR', $this->getAuthenticatorId(), ComparatorDataType::EQUALS);
        $checkSheet->getFilters()->addConditionFromString('AUTHENTICATOR_USER_ID', $azureUserId, ComparatorDataType::EQUALS);
        $checkSheet->dataRead();
        
        foreach ($checkSheet->getRows() as $row) {
            if ($row[$checkSheet->getUidColumnName()] !== $userAuthUid) {
                return (string) $row[$usernameCol->getName()];
            }
        }
        return null;
    }
    
    /**
     * Updates a single column of the given USER_AUTHENTICATOR entry by its UID.
     * 
     * The update sheet only contains the UID, the system columns (needed by the `TimeStampingBehavior`)
     * and the changed column, so no other data of the entry is touched.
     * 
     * @param array<string, mixed> $userAuthRow
     * @param string $columnName
     * @param string|int $value
     * @return void
     */
    private function updateUserAuthRow(array $userAuthRow, string $columnName, $value) : void
    {
        $updateSheet = DataSheetFactory::createFromObjectIdOrAlias($this->getWorkbench(), 'exface.Core.USER_AUTHENTICATOR');
        $updateSheet->getColumns()->addFromSystemAttributes();
        $updateRow = [];
        foreach ($updateSheet->getColumns()->getAll() as $col) {
            $updateRow[$col->getName()] = $userAuthRow[$col->getName()] ?? null;
        }
        $updateRow[$columnName] = $value;
        $updateSheet->addRow($updateRow);
        $updateSheet->dataUpdate(false);
    }
    
    /**
     * Writes a log entry if the Authenticator username of an entry was changed - the same way the login does it.
     * 
     * @see \exface\Core\CommonLogic\Security\Authenticators\AbstractAuthenticator::logAuthenticatorUsernameChange()
     * 
     * @param string $azureUserId
     * @param string|null $oldUsername
     * @param string $newUsername
     * @return void
     */
    private function logAuthenticatorUsernameChange(string $azureUserId, ?string $oldUsername, string $newUsername) : void
    {
        $this->getWorkbench()->getLogger()->info(
            'Action "' . $this->getAliasWithNamespace() . '" renamed the mapping of external user id "' . $azureUserId . '" for authenticator "' . $this->getAuthenticatorId() . '" from "' . $oldUsername . '" to "' . $newUsername . '".',
            [
                'authenticator' => $this->getAuthenticatorId(),
                'authenticator_user_id' => $azureUserId,
                'old_authenticator_username' => $oldUsername,
                'new_authenticator_username' => $newUsername
            ]
        );
    }
    
    /**
     * Returns the Azure user id in the same normalized form, the login saves it (trimmed, lower case).
     * 
     * @see MicrosoftOAuth2Authenticator::normalizeEntraIdUserId()
     * 
     * @param string $azureUserId
     * @return string
     */
    private function normalizeAzureUserId(string $azureUserId) : string
    {
        return MicrosoftOAuth2Authenticator::normalizeEntraIdUserId($azureUserId) ?? '';
    }

    /**
     * Reads active Azure user data with given search values and flush filter if needed.
     *
     * @param DataSheet $azureUserSheet
     * @param string $azureValue
     * @param array|string $searchValueList
     * @param bool $flushFilter
     */
    private function readActiveAzureUserDataByFilterCondition(
        DataSheet $azureUserSheet,
        string $azureValue,
        array | string $searchValueList,
        bool $flushFilter
    ) : void
    {
        if ($flushFilter) {
            $azureUserSheet->getFilters()->removeAll();
        }

        $conditionGroup = $azureUserSheet->getFilters()->addNestedAND();
        $conditionGroup->addConditionFromString('accountEnabled', 'true', ComparatorDataType::EQUALS);
        $conditionGroup->addConditionFromValueArray($azureValue, $searchValueList);
        $azureUserSheet->dataRead();
    }

    /**
     * Syncs powerUI Email with the Azure mail.
     *
     * @param $usersData
     * @param $azureUserMail
     * @param $row
     * @return void
     * @throws Exception
     */
    private function syncUserMail($usersData, $azureUserMail, $row) : void
    {
        $userMailUpdateSheet = DataSheetFactory::createFromObject($usersData->getMetaObject());
        $userMailUpdateSheet->addRow([
            'UID' => $row['UID'],
            'EMAIL' => $azureUserMail,
            'MODIFIED_ON' => $row['MODIFIED_ON']
        ]);
        $userMailUpdateSheet->dataUpdate(false);
    }

    /**
     * Id of the authenticator in System.config.json
     * 
     * @uxon-property authenticator_id
     * @uxon-type string
     * 
     * @param string $id
     * @return $this
     */
    protected function setAuthenticatorId(string $id) : SyncEntraIdRoles
    {
        $this->authenticatorId = $id;
        return $this;
    }

    /**
     * @return string
     */
    protected function getAuthenticatorId() : string
    {
        return $this->authenticatorId;
    }

    /**
     * @return bool
     */
    protected function getDisabledAzureAuthenticatedUsers() : bool
    {
        return $this->disabledAzureAuthenticatedUsers;
    }

    /**
     * Set to TRUE to disable workbench users with Azure Authenticator if no active Azure account could be found!
     * Set to FALSE to just skip disabling in PowerUI. In this case, PowerUI users with present authentication entries, that can not be found in Azure or are disabled in Azure will remain active in PowerUI.
     * You can also set this property to false for testing purposes to see which users would be affected without actually disabling them.
     * 
     * @uxon-property disabled_azure_authenticated_users
     * @uxon-type boolean
     * @uxon-default false
     * 
     * @param bool $trueOrFalse
     * @return $this
     */
    protected function setDisabledAzureAuthenticatedUsers(bool $trueOrFalse) : SyncEntraIdRoles
    {
        $this->disabledAzureAuthenticatedUsers = $trueOrFalse;
        return $this;
    }

    /**
     * @return bool
     */
    protected function getUseUserMailAsFallback() : bool
    {
        return $this->useUserMailAsFallback;
    }

    /**
     * Set to TRUE to use the workbench user mail as fallback to find the user in Azure if the Authenticator Username (userPrincipalName) is missing or not found in Azure.
     * 
     * @uxon-property use_user_mail_as_fallback
     * @uxon-type boolean
     * @uxon-default false
     * 
     * @param bool $trueOrFalse
     * @return $this
     */
    protected function setUseUserMailAsFallback(bool $trueOrFalse) : SyncEntraIdRoles
    {
        $this->useUserMailAsFallback = $trueOrFalse;
        return $this;
    }

    /**
     * @return bool
     */
    protected function getSyncUserMail() : bool
    {
        return $this->syncUserMail;
    }

    /**
     * Set to TRUE to sync the user mail in PowerUI with the mail in Azure. 
     * If the mail in Azure is different from the one in PowerUI, it will be updated in PowerUI.
     * 
     * @uxon-property sync_user_mail
     * @uxon-type boolean
     * @uxon-default false
     * 
     * @param bool $trueOrFalse
     * @return $this
     */
    protected function setSyncUserMail(bool $trueOrFalse) : SyncEntraIdRoles
    {
        $this->syncUserMail = $trueOrFalse;
        return $this;
    }
}