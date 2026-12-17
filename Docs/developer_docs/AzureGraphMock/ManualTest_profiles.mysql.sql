-- Test data for the AzureGraphMock profiles (local MySQL only!)
--
-- Part 1 adds 4 extra mappings of the authenticator AZURE_AD_LOCAL_MOCK to the existing user
-- max.mustermann. Max must exist already and must have signed in once with the mock
-- (see "Prepare" in ManualTest_profiles.md), otherwise part 1 inserts nothing.
-- Part 2 creates 3 separate test users for cases that need a user of their own.
-- Each case matches one profile in AzureGraphMock/fixture.json. See ManualTest_profiles.md.
-- The script can be run multiple times: it deletes its own rows first. Max' own mapping with
-- the ID ...0001 and Max himself are never deleted.
--
-- On max.mustermann:
-- M1 fallback:        no external ID, username matches the token -> ID must be saved at login
-- M2 renamed:         ID matches the token, old username        -> username must be updated at login
-- M3 reused:          username matches the token, other ID       -> login must fail (old account is protected)
-- M4 disabledMapping: username and ID match, mapping disabled   -> see ManualTest_profiles.md
--
-- Separate users:
-- S1 firstLogin:      user mocktest.first@example.com without any mapping -> mapping with ID is created
-- S2 disabledUser:    user mocktest.disabled is disabled                  -> login must fail
-- S3 leaverSuccessor: user mocktest.leaver@example.com, mapping with ID ...0021, the token has
--                     the same username but ID ...0022                    -> see ManualTest_profiles.md

-- Cleanup (also run this block alone to remove the test data)
DELETE FROM exf_user_authenticator
WHERE oid IN (
    UNHEX('11F1D3507000000000000000000000B1'),
    UNHEX('11F1D3507000000000000000000000B2'),
    UNHEX('11F1D3507000000000000000000000B3'),
    UNHEX('11F1D3507000000000000000000000B4'),
    UNHEX('11F1D3507000000000000000000000B5'),
    UNHEX('11F1D3507000000000000000000000B6')
)
OR (authenticator_id = 'AZURE_AD_LOCAL_MOCK' AND authenticator_username IN (
    'max.fallback@example.com',
    'max.before-rename@example.com',
    'max.after-rename@example.com',
    'max.reused@example.com',
    'max.disabled@example.com',
    'mocktest.first@example.com',
    'mocktest.disabled@example.com',
    'mocktest.leaver@example.com'
))
OR user_oid IN (
    UNHEX('11F1D3507000000000000000000000A1'),
    UNHEX('11F1D3507000000000000000000000A2'),
    UNHEX('11F1D3507000000000000000000000A3'),
    UNHEX('11F1D3507000000000000000000000A4')
);
DELETE FROM exf_user_role_users
WHERE user_oid IN (
    UNHEX('11F1D3507000000000000000000000A1'),
    UNHEX('11F1D3507000000000000000000000A2'),
    UNHEX('11F1D3507000000000000000000000A3'),
    UNHEX('11F1D3507000000000000000000000A4')
);
DELETE FROM exf_user
WHERE oid IN (
    UNHEX('11F1D3507000000000000000000000A1'),
    UNHEX('11F1D3507000000000000000000000A2'),
    UNHEX('11F1D3507000000000000000000000A3'),
    UNHEX('11F1D3507000000000000000000000A4')
);
-- End of cleanup

-- Part 1: extra mappings of max.mustermann
INSERT INTO exf_user_authenticator (oid, authenticator_id, user_oid, authenticator_username, authenticator_user_id, disabled_flag, created_on, modified_on)
SELECT m.oid, 'AZURE_AD_LOCAL_MOCK', u.oid, m.username, m.user_id, m.disabled, NOW(), NOW()
FROM exf_user u
JOIN (
    -- M1: profile "fallback" (token ID ...0011)
    SELECT UNHEX('11F1D3507000000000000000000000B1') AS oid, 'max.fallback@example.com' AS username, NULL AS user_id, 0 AS disabled
    -- M2: profile "renamed" (token ID ...0012, token username max.after-rename@example.com)
    UNION ALL SELECT UNHEX('11F1D3507000000000000000000000B2'), 'max.before-rename@example.com', '35070000-0000-4000-8000-000000000012', 0
    -- M3: profile "reused" (token ID ...0014, but the mapping belongs to the old account ...0013)
    UNION ALL SELECT UNHEX('11F1D3507000000000000000000000B3'), 'max.reused@example.com', '35070000-0000-4000-8000-000000000013', 0
    -- M4: profile "disabledMapping" (token ID ...0015)
    UNION ALL SELECT UNHEX('11F1D3507000000000000000000000B4'), 'max.disabled@example.com', '35070000-0000-4000-8000-000000000015', 1
) m
WHERE u.username = 'max.mustermann';

-- Part 2: separate test users
INSERT INTO exf_user (oid, username, first_name, last_name, email, locale, disable_date, created_on, modified_on)
VALUES
    -- S1: profile "firstLogin" - the workbench username equals the token username, no mapping yet
    (UNHEX('11F1D3507000000000000000000000A1'), 'mocktest.first@example.com', 'Mock', 'First', 'mocktest.first@example.com', 'en_US', NULL, NOW(), NOW()),
    -- S2: profile "disabledUser" - the user is disabled since yesterday
    (UNHEX('11F1D3507000000000000000000000A2'), 'mocktest.disabled', 'Mock', 'Disabled', 'mocktest.disabled@example.com', 'en_US', NOW() - INTERVAL 1 DAY, NOW(), NOW()),
    -- S3: profile "leaverSuccessor" - the old account of a person, who has left
    (UNHEX('11F1D3507000000000000000000000A3'), 'mocktest.leaver@example.com', 'Mock', 'Leaver', 'mocktest.leaver@example.com', 'en_US', NULL, NOW(), NOW());

INSERT INTO exf_user_authenticator (oid, authenticator_id, user_oid, authenticator_username, authenticator_user_id, disabled_flag, created_on, modified_on)
VALUES
    -- S2: profile "disabledUser" (token ID ...0032)
    (UNHEX('11F1D3507000000000000000000000B5'), 'AZURE_AD_LOCAL_MOCK', UNHEX('11F1D3507000000000000000000000A2'), 'mocktest.disabled@example.com', '35070000-0000-4000-8000-000000000032', 0, NOW(), NOW()),
    -- S3: profile "leaverSuccessor" (token ID ...0022, but the mapping belongs to the old account ...0021)
    (UNHEX('11F1D3507000000000000000000000B6'), 'AZURE_AD_LOCAL_MOCK', UNHEX('11F1D3507000000000000000000000A3'), 'mocktest.leaver@example.com', '35070000-0000-4000-8000-000000000021', 0, NOW(), NOW());

-- Check the result
SELECT u.username, ua.authenticator_username, ua.authenticator_user_id, ua.disabled_flag, ua.last_authenticated_on
FROM exf_user_authenticator ua
JOIN exf_user u ON u.oid = ua.user_oid
WHERE ua.authenticator_id = 'AZURE_AD_LOCAL_MOCK'
ORDER BY u.username, ua.authenticator_username;
