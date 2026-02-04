/*
Author: Kevin R.
Date: 02/03/2026
Description: This is a list of sql scripts that can be useful in a db security audit
*/


--USE [{DatabaseName}]
--GO 

--Shows who has access to the server and their role
SELECT 
    [sp].[name] AS [LoginName],
    [sp].[type_desc] AS [LoginType],
    [sl].[sysadmin],
    [sl].[securityadmin],
    [sl].[serveradmin],
    [sl].[setupadmin],
    [sl].[processadmin],
    [sl].[diskadmin],
    [sl].[dbcreator],
    [sl].[bulkadmin]
FROM [sys].[server_principals] [sp]
LEFT JOIN [sys].[syslogins] [sl]
    ON [sp].[sid] = [sl].[sid]
WHERE [sp].[type] IN ('S','U','G')
ORDER BY [sp].[name]

--Shows database level access
SELECT 
    [dp].[name] AS [UserName],
    [dp].[type_desc],
    [dr].[name] AS [RoleName]
FROM [sys].[database_principals] [dp]
LEFT JOIN [sys].[database_role_members] [drm] ON [dp].[principal_id] = [drm].[member_principal_id]
LEFT JOIN [sys].[database_principals] [dr] ON [drm].[role_principal_id] = [dr].[principal_id]
WHERE [dp].[type] IN ('S','U','G')
ORDER BY [dp].[name]

--Shows db level access
SELECT 
    [dp].[name] AS [UserName],
    [dp].[type_desc],
    [dr].[name] AS [RoleName]
FROM [sys].[database_principals] [dp]
LEFT JOIN [sys].[database_role_members] [drm] ON [dp].[principal_id] = [drm].[member_principal_id]
LEFT JOIN [sys].[database_principals] [dr] ON [drm].[role_principal_id] = [dr].[principal_id]
WHERE [dp].[type] IN ('S','U','G')
ORDER BY [dp].[name]

--quick security risk check. This finds all users who have total control over a database
SELECT 
    [dp].[name] AS [UserName]
FROM [sys].[database_role_members] [drm]
JOIN [sys].[database_principals] [dp] ON [drm].[member_principal_id] = [dp].[principal_id]
JOIN [sys].[database_principals] [dr] ON [drm].[role_principal_id] = [dr].[principal_id]
WHERE [dr].[name] = 'db_owner'

--Shows what users have access to tables and views
SELECT
    [dp].[name] AS [UserName],
    [o].[name] AS [ObjectName],
    [p].[permission_name],
    [p].[state_desc]
FROM [sys].[database_permissions] [p]
JOIN [sys].[objects] [o] ON [p].[major_id] = [o].[object_id]
JOIN [sys].[database_principals] [dp] ON [p].[grantee_principal_id] = [dp].[principal_id]
ORDER BY [dp].[name], [o].[name]

--Finds schema changes, ordered by most recent 
SELECT
    [name],
    [type_desc],
    [modify_date]
FROM [sys].[objects]
ORDER BY [modify_date] DESC

--This is useful for intrusion attempts
EXEC [xp_readerrorlog] 0, 1, 'Login failed'

--Tables with the most recent DATA changes

SELECT
    [t].[name] AS [TableName],
    MAX([ius].[last_user_update]) AS [LastUpdate]
FROM [sys].[dm_db_index_usage_stats] [ius]
JOIN [sys].[tables] [t] ON [ius].[object_id] = [t].[object_id]
WHERE [database_id] = DB_ID()
GROUP BY [t].[name]
ORDER BY [LastUpdate] DESC

--It finds users who were granted permissions directly on tables or views, instead of receiving access through roles
SELECT
    [dp].[name],
    [o].[name],
    [p].[permission_name]
FROM [sys].[database_permissions] [p]
JOIN [sys].[objects] [o] ON [p].[major_id] = [o].[object_id]
JOIN [sys].[database_principals] [dp] ON [p].[grantee_principal_id] = [dp].[principal_id]
WHERE [p].[class_desc] = 'OBJECT_OR_COLUMN'

--database users that are no longer linked to a valid server login

EXEC [sp_change_users_login] 'Report';

--Which databases are encrypted, whether encryption is in progress,and encryption progress percentage

SELECT 
    db_name([database_id]) AS [DatabaseName],
    [encryption_state],
    [percent_complete]
FROM [sys].[dm_database_encryption_keys]



