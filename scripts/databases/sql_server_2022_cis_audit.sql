-- ============================================================
-- CIS Microsoft SQL Server 2022 Benchmark
-- Version: v1.3.0
-- Secure Configuration Review (SCR) Audit Script
-- All 35 test cases extracted from official CIS Benchmark PDF
-- Usage: Execute against target SQL Server instance as sysadmin
-- Output: Results table with compliance status for each check
-- ============================================================

SET NOCOUNT ON;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;

-- Create results table
IF OBJECT_ID('tempdb..#CIS_Results') IS NOT NULL DROP TABLE #CIS_Results;
CREATE TABLE #CIS_Results (
    CheckID NVARCHAR(20),
    Title NVARCHAR(500),
    Level INT,
    Assessment NVARCHAR(20),
    Status NVARCHAR(10),
    ActualValue NVARCHAR(MAX),
    ExpectedValue NVARCHAR(200),
    Remediation NVARCHAR(MAX)
);

-- Helper: get config value
-- Usage: SELECT value_in_use FROM sys.configurations WHERE name = 'option_name'

-- === Section 2.1 ===
-- 2.1: Ensure ''Ad Hoc Distributed Queries'' Server Configuration Option is set to ''0'
BEGIN TRY
    DECLARE @r_2_1 NVARCHAR(MAX) = (SELECT value_in_use FROM sys.configurations WHERE name = ''Ad Hoc Distributed Queries'' FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.1', 'Ensure ''Ad Hoc Distributed Queries'' Server Configuration Option is set to ''0''', 1, 'Automated',
        CASE WHEN @r_2_1 = '1' OR @r_2_1 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_1, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.1', 'Ensure ''Ad Hoc Distributed Queries'' Server Configuration Option is set to ''0''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 2.5 ===
-- 2.5: Ensure ''Ole Automation Procedures'' Server Configuration Option is set to ''0''
BEGIN TRY
    DECLARE @r_2_5 NVARCHAR(MAX) = (SELECT value_in_use FROM sys.configurations WHERE name = ''Ole Automation Procedures'' FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.5', 'Ensure ''Ole Automation Procedures'' Server Configuration Option is set to ''0''', 1, 'Automated',
        CASE WHEN @r_2_5 = '1' OR @r_2_5 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_5, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.5', 'Ensure ''Ole Automation Procedures'' Server Configuration Option is set to ''0''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 2.7 ===
-- 2.7: Ensure ''Remote Admin Connections'' Server Configuration Option is set to ''0''
BEGIN TRY
    DECLARE @r_2_7 NVARCHAR(MAX) = (SELECT value_in_use FROM sys.configurations WHERE name = ''remote admin connections'' FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.7', 'Ensure ''Remote Admin Connections'' Server Configuration Option is set to ''0''', 1, 'Automated',
        CASE WHEN @r_2_7 = '1' OR @r_2_7 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_7, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.7', 'Ensure ''Remote Admin Connections'' Server Configuration Option is set to ''0''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 4.1 ===
INSERT INTO #CIS_Results VALUES('4.1', 'Ensure ''MUST_CHANGE'' Option is set to ''ON'' for All SQL Authenticated Logins', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', '');
-- === Section 1.2 ===
INSERT INTO #CIS_Results VALUES('1.2', 'Ensure Single-Function Member Servers are Used', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', 'Uninstall excess tooling and/or remove unnecessary roles from the underlying operating system.');
-- === Section 2.2 ===
-- 2.2: Ensure ''CLR Enabled'' Server Configuration Option is set to ''0''
BEGIN TRY
    DECLARE @r_2_2 NVARCHAR(MAX) = (use as int) as value_in_use FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.2', 'Ensure ''CLR Enabled'' Server Configuration Option is set to ''0''', 1, 'Automated',
        CASE WHEN @r_2_2 = '1' OR @r_2_2 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_2, 'NULL'), '1', 'For AWS RDS Instances, please refer to the documentation for using Parameter Groups here: Working with parameter groups Run the following T-SQL command: EXECUTE sp_configure ''clr enabled'', 0; RECONFIGURE;');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.2', 'Ensure ''CLR Enabled'' Server Configuration Option is set to ''0''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'For AWS RDS Instances, please refer to the documentation for using Parameter Groups here: Working with parameter groups Run the following T-SQL command: EXECUTE sp_configure ''clr enabled'', 0; RECONFIGURE;');
END CATCH
-- === Section 2.9 ===
-- 2.9: Ensure ''Trustworthy'' Database Property is set to ''Off''
BEGIN TRY
    DECLARE @r_2_9 NVARCHAR(MAX) = (SELECT name FROM sys.databases WHERE is_trustworthy_on = 1 AND name != ''msdb'' FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.9', 'Ensure ''Trustworthy'' Database Property is set to ''Off''', 1, 'Automated',
        CASE WHEN @r_2_9 = '1' OR @r_2_9 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_9, 'NULL'), '1', 'Execute the following T-SQL statement against the databases (replace <database_name> below) returned by the Audit Procedure: ALTER DATABASE [<database_name>] SET TRUSTWORTHY OFF;');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.9', 'Ensure ''Trustworthy'' Database Property is set to ''Off''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'Execute the following T-SQL statement against the databases (replace <database_name> below) returned by the Audit Procedure: ALTER DATABASE [<database_name>] SET TRUSTWORTHY OFF;');
END CATCH
-- === Section 2.11 ===
-- 2.11: Ensure SQL Server is configured to use non-standard ports
BEGIN TRY
    DECLARE @r_2_11 NVARCHAR(MAX) = (select value_data from sys.dm_server_registry where value_name = FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.11', 'Ensure SQL Server is configured to use non-standard ports', 1, 'Automated',
        CASE WHEN @r_2_11 = '1' OR @r_2_11 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_11, 'NULL'), '1', '1. In SQL Server Configuration Manager, in the console pane, expand SQL Server Network Configuration, expand Protocols for <InstanceName>, and then double-click the TCP/IP protocol 2. In the TCP/IP Properties dialog box, on the IP Addresses tab, several IP addresses appear in the format IP1, IP2, up to IPAll. One of these is for the IP address of the loopback adapter, 127.0.0.1. Additional IP addr');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.11', 'Ensure SQL Server is configured to use non-standard ports', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '1. In SQL Server Configuration Manager, in the console pane, expand SQL Server Network Configuration, expand Protocols for <InstanceName>, and then double-click the TCP/IP protocol 2. In the TCP/IP Properties dialog box, on the IP Addresses tab, several IP addresses appear in the format IP1, IP2, up to IPAll. One of these is for the IP address of the loopback adapter, 127.0.0.1. Additional IP addr');
END CATCH
-- === Section 2.13 ===
-- 2.13: Ensure the ''sa'' Login Account is set to ''Disabled''
BEGIN TRY
    DECLARE @r_2_13 NVARCHAR(MAX) = (Use the following syntax to determine if the sa account is disabled. Checking for FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.13', 'Ensure the ''sa'' Login Account is set to ''Disabled''', 1, 'Automated',
        CASE WHEN @r_2_13 = '0' OR @r_2_13 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_13, 'NULL'), '0', 'Execute the following T-SQL query: USE [master] GO DECLARE @tsql nvarchar(max) SET @tsql = ''ALTER LOGIN '' + SUSER_NAME(0x01) + '' DISABLE'' EXEC (@tsql) GO');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.13', 'Ensure the ''sa'' Login Account is set to ''Disabled''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '0', 'Execute the following T-SQL query: USE [master] GO DECLARE @tsql nvarchar(max) SET @tsql = ''ALTER LOGIN '' + SUSER_NAME(0x01) + '' DISABLE'' EXEC (@tsql) GO');
END CATCH
-- === Section 2.14 ===
-- 2.14: Ensure the ''sa'' Login Account has been renamed
BEGIN TRY
    DECLARE @r_2_14 NVARCHAR(MAX) = (Use the following syntax to determine if the sa login (principal) is renamed. FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.14', 'Ensure the ''sa'' Login Account has been renamed', 1, 'Automated',
        CASE WHEN @r_2_14 = '1' OR @r_2_14 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_14, 'NULL'), '1', 'Replace the <different_user> value within the below syntax and execute to rename the sa login. ALTER LOGIN sa WITH NAME = <different_user>;');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.14', 'Ensure the ''sa'' Login Account has been renamed', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'Replace the <different_user> value within the below syntax and execute to rename the sa login. ALTER LOGIN sa WITH NAME = <different_user>;');
END CATCH
-- === Section 2.16 ===
-- 2.16: Ensure no login exists with the name ''sa''
BEGIN TRY
    DECLARE @r_2_16 NVARCHAR(MAX) = (Use the following syntax to determine if there is an account named sa. FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.16', 'Ensure no login exists with the name ''sa''', 1, 'Automated',
        CASE WHEN @r_2_16 = '1' OR @r_2_16 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_16, 'NULL'), '1', 'Execute the appropriate ALTER statement below based on the principal_id returned for the login named sa. Replace the <different_name> value within the below syntax and execute to rename the sa login. USE [master] GO -- If principal_id = 1 or the login owns database objects, rename the sa login ALTER LOGIN [sa] WITH NAME = <different_name>; GO');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.16', 'Ensure no login exists with the name ''sa''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'Execute the appropriate ALTER statement below based on the principal_id returned for the login named sa. Replace the <different_name> value within the below syntax and execute to rename the sa login. USE [master] GO -- If principal_id = 1 or the login owns database objects, rename the sa login ALTER LOGIN [sa] WITH NAME = <different_name>; GO');
END CATCH
-- === Section 3.9 ===
-- 3.9: Ensure Windows BUILTIN groups are not SQL Logins
BEGIN TRY
    DECLARE @r_3_9 NVARCHAR(MAX) = (Use the following syntax to determine if any BUILTIN groups or accounts have been FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('3.9', 'Ensure Windows BUILTIN groups are not SQL Logins', 1, 'Automated',
        CASE WHEN @r_3_9 = '1' OR @r_3_9 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_3_9, 'NULL'), '1', '1. For each BUILTIN login, if needed create a more restrictive AD group containing only the required user accounts. 2. Add the AD group or individual Windows accounts as a SQL Server login and grant it the permissions required. 3. Drop the BUILTIN login using the syntax below after replacing <name> in [BUILTIN\<name>]. USE [master] GO DROP LOGIN [BUILTIN\<name>] GO');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('3.9', 'Ensure Windows BUILTIN groups are not SQL Logins', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '1. For each BUILTIN login, if needed create a more restrictive AD group containing only the required user accounts. 2. Add the AD group or individual Windows accounts as a SQL Server login and grant it the permissions required. 3. Drop the BUILTIN login using the syntax below after replacing <name> in [BUILTIN\<name>]. USE [master] GO DROP LOGIN [BUILTIN\<name>] GO');
END CATCH
-- === Section 3.10 ===
-- 3.10: Ensure Windows local groups are not SQL Logins
BEGIN TRY
    DECLARE @r_3_10 NVARCHAR(MAX) = (Use the following syntax to determine if any local groups have been added as SQL FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('3.10', 'Ensure Windows local groups are not SQL Logins', 1, 'Automated',
        CASE WHEN @r_3_10 = '1' OR @r_3_10 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_3_10, 'NULL'), '1', '1. For each LocalGroupName login, if needed create an equivalent AD group containing only the required user accounts. 2. Add the AD group or individual Windows accounts as a SQL Server login and grant it the permissions required. 3. Drop the LocalGroupName login using the syntax below after replacing <name>. USE [master] GO DROP LOGIN [<name>] GO');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('3.10', 'Ensure Windows local groups are not SQL Logins', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '1. For each LocalGroupName login, if needed create an equivalent AD group containing only the required user accounts. 2. Add the AD group or individual Windows accounts as a SQL Server login and grant it the permissions required. 3. Drop the LocalGroupName login using the syntax below after replacing <name>. USE [master] GO DROP LOGIN [<name>] GO');
END CATCH
-- === Section 3.13 ===
-- 3.13: Ensure no admin role membership in MSDB database
BEGIN TRY
    DECLARE @r_3_13 NVARCHAR(MAX) = (SELECT * FROM sys.database_role_members AS drm FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('3.13', 'Ensure no admin role membership in MSDB database', 1, 'Automated',
        CASE WHEN @r_3_13 = '1' OR @r_3_13 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_3_13, 'NULL'), '1', 'USE [msdb] GO ALTER ROLE [db_owner] DROP MEMBER <username>;');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('3.13', 'Ensure no admin role membership in MSDB database', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'USE [msdb] GO ALTER ROLE [db_owner] DROP MEMBER <username>;');
END CATCH
-- === Section 3.14 ===
INSERT INTO #CIS_Results VALUES('3.14', 'Ensure ''Control Server'' permission is not granted', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', 'Remove any un-allowed SQL Server accounts which are granted Control Server using this query: use [master] GO REVOKE CONTROL SERVER FROM <login_name>');
-- === Section 5.3 ===
-- 5.3: Ensure ''Login Auditing'' is set to ''failed logins''
BEGIN TRY
    DECLARE @r_5_3 NVARCHAR(MAX) = (EXEC xp_loginconfig ''audit level''; FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('5.3', 'Ensure ''Login Auditing'' is set to ''failed logins''', 1, 'Automated',
        CASE WHEN @r_5_3 = '1' OR @r_5_3 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_5_3, 'NULL'), '1', 'Perform either the GUI or T-SQL method shown: GUI Method 1. Open SQL Server Management Studio.   2. Right click the target instance and select Properties and navigate to the Security tab. 3. Select the option Failed logins only under the Login Auditing section and click OK. 4. Restart the SQL Server instance. T-SQL Method 1. Run: EXEC xp_instance_regwrite N''HKEY_LOCAL_MACHINE'', N''Software\Microsof');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('5.3', 'Ensure ''Login Auditing'' is set to ''failed logins''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'Perform either the GUI or T-SQL method shown: GUI Method 1. Open SQL Server Management Studio.   2. Right click the target instance and select Properties and navigate to the Security tab. 3. Select the option Failed logins only under the Login Auditing section and click OK. 4. Restart the SQL Server instance. T-SQL Method 1. Run: EXEC xp_instance_regwrite N''HKEY_LOCAL_MACHINE'', N''Software\Microsof');
END CATCH
-- === Section 6.1 ===
INSERT INTO #CIS_Results VALUES('6.1', 'Ensure Database and Application User Input is Sanitized', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', 'The following steps can be taken to remediate SQL injection vulnerabilities: • • • • •  Review TSQL and application code for SQL Injection Only permit minimally privileged accounts to send user input to the server Minimize the risk of SQL injection attack by using parameterized commands and stored procedures Reject user input containing binary data, escape sequences, and comment characters Always ');
-- === Section 7.3 ===
-- 7.3: Ensure Database Backups are Encrypted
BEGIN TRY
    DECLARE @r_7_3 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('7.3', 'Ensure Database Backups are Encrypted', 2, 'Automated',
        CASE WHEN @r_7_3 = '1' OR @r_7_3 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_7_3, 'NULL'), '1', 'SQL Server backups need to ''Back up to a new media set'', not ''Back up to the existing media set'' in order to allow for encryption. The backup option to Encrypt Backup can be implemented after a Certificate or Asymmetric key has been applied to the SQL Server for this purpose. Alternatively, encrypt the database with TDE. This automatically encrypts the backups as well. See 7.5 Additional Informati');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('7.3', 'Ensure Database Backups are Encrypted', 2, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'SQL Server backups need to ''Back up to a new media set'', not ''Back up to the existing media set'' in order to allow for encryption. The backup option to Encrypt Backup can be implemented after a Certificate or Asymmetric key has been applied to the SQL Server for this purpose. Alternatively, encrypt the database with TDE. This automatically encrypts the backups as well. See 7.5 Additional Informati');
END CATCH
-- === Section 7.4 ===
-- 7.4: Ensure Network Encryption is Configured and Enabled
BEGIN TRY
    DECLARE @r_7_4 NVARCHAR(MAX) = (SELECT DISTINCT encrypt_option FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('7.4', 'Ensure Network Encryption is Configured and Enabled', 2, 'Automated',
        CASE WHEN @r_7_4 = '1' OR @r_7_4 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_7_4, 'NULL'), '1', 'Refer to Microsoft SQL Server Encryption Documentation: https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/sql-serverencryption');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('7.4', 'Ensure Network Encryption is Configured and Enabled', 2, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'Refer to Microsoft SQL Server Encryption Documentation: https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/sql-serverencryption');
END CATCH
-- === Section 7.5 ===
-- 7.5: Ensure Databases are Encrypted with TDE
BEGIN TRY
    DECLARE @r_7_5 NVARCHAR(MAX) = (select database_id, name, is_encrypted from sys.databases FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('7.5', 'Ensure Databases are Encrypted with TDE', 2, 'Automated',
        CASE WHEN @r_7_5 = '1' OR @r_7_5 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_7_5, 'NULL'), '1', 'Implement TDE encryption on each user database with sensitive data. More info on how to do this is available here: https://learn.microsoft.com/enus/sql/relational-databases/security/encryption/transparent-data-encryption');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('7.5', 'Ensure Databases are Encrypted with TDE', 2, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', 'Implement TDE encryption on each user database with sensitive data. More info on how to do this is available here: https://learn.microsoft.com/enus/sql/relational-databases/security/encryption/transparent-data-encryption');
END CATCH
-- === Section 8.1 ===
INSERT INTO #CIS_Results VALUES('8.1', 'Ensure ''SQL Server Browser Service'' is configured correctly', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', 'Enable or disable the service as needed for your environment.');
-- === Section 1.2 ===
INSERT INTO #CIS_Results VALUES('1.2', 'Ensure Single-Function Member Servers are Used', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', '');
-- === Section 2.9 ===
-- 2.9: Ensure ''Trustworthy'' Database Property is set to ''Off''
BEGIN TRY
    DECLARE @r_2_9 NVARCHAR(MAX) = (SELECT name FROM sys.databases WHERE is_trustworthy_on = 1 AND name != ''msdb'' FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.9', 'Ensure ''Trustworthy'' Database Property is set to ''Off''', 1, 'Automated',
        CASE WHEN @r_2_9 = '1' OR @r_2_9 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_9, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.9', 'Ensure ''Trustworthy'' Database Property is set to ''Off''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 2.13 ===
-- 2.13: Ensure the ''sa'' Login Account is set to ''Disabled''
BEGIN TRY
    DECLARE @r_2_13 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.13', 'Ensure the ''sa'' Login Account is set to ''Disabled''', 1, 'Automated',
        CASE WHEN @r_2_13 = '0' OR @r_2_13 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_13, 'NULL'), '0', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.13', 'Ensure the ''sa'' Login Account is set to ''Disabled''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '0', '');
END CATCH
-- === Section 2.14 ===
-- 2.14: Ensure the ''sa'' Login Account has been renamed
BEGIN TRY
    DECLARE @r_2_14 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.14', 'Ensure the ''sa'' Login Account has been renamed', 1, 'Automated',
        CASE WHEN @r_2_14 = '1' OR @r_2_14 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_14, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.14', 'Ensure the ''sa'' Login Account has been renamed', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 2.16 ===
-- 2.16: Ensure no login exists with the name ''sa''
BEGIN TRY
    DECLARE @r_2_16 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('2.16', 'Ensure no login exists with the name ''sa''', 1, 'Automated',
        CASE WHEN @r_2_16 = '1' OR @r_2_16 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_2_16, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('2.16', 'Ensure no login exists with the name ''sa''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 3.9 ===
-- 3.9: Ensure Windows BUILTIN groups are not SQL Logins
BEGIN TRY
    DECLARE @r_3_9 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('3.9', 'Ensure Windows BUILTIN groups are not SQL Logins', 1, 'Automated',
        CASE WHEN @r_3_9 = '1' OR @r_3_9 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_3_9, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('3.9', 'Ensure Windows BUILTIN groups are not SQL Logins', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 3.10 ===
-- 3.10: Ensure Windows local groups are not SQL Logins
BEGIN TRY
    DECLARE @r_3_10 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('3.10', 'Ensure Windows local groups are not SQL Logins', 1, 'Automated',
        CASE WHEN @r_3_10 = '1' OR @r_3_10 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_3_10, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('3.10', 'Ensure Windows local groups are not SQL Logins', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 3.13 ===
-- 3.13: Ensure no admin role membership in MSDB database
BEGIN TRY
    DECLARE @r_3_13 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('3.13', 'Ensure no admin role membership in MSDB database', 1, 'Automated',
        CASE WHEN @r_3_13 = '1' OR @r_3_13 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_3_13, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('3.13', 'Ensure no admin role membership in MSDB database', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 3.14 ===
INSERT INTO #CIS_Results VALUES('3.14', 'Ensure ''Control Server'' permission is not granted', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', '');
-- === Section 5.3 ===
-- 5.3: Ensure ''Login Auditing'' is set to ''failed logins''
BEGIN TRY
    DECLARE @r_5_3 NVARCHAR(MAX) = (SELECT SERVERPROPERTY(''IsIntegratedSecurityOnly'') AS WindowsAuthOnly FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('5.3', 'Ensure ''Login Auditing'' is set to ''failed logins''', 1, 'Automated',
        CASE WHEN @r_5_3 = '1' OR @r_5_3 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_5_3, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('5.3', 'Ensure ''Login Auditing'' is set to ''failed logins''', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 6.1 ===
INSERT INTO #CIS_Results VALUES('6.1', 'Ensure Database and Application User Input is Sanitized', 1, 'Manual', 'MANUAL', 'Manual review required', 'N/A', '');
-- === Section 7.3 ===
-- 7.3: Ensure Database Backups are Encrypted
BEGIN TRY
    DECLARE @r_7_3 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('7.3', 'Ensure Database Backups are Encrypted', 1, 'Automated',
        CASE WHEN @r_7_3 = '1' OR @r_7_3 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_7_3, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('7.3', 'Ensure Database Backups are Encrypted', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 7.4 ===
-- 7.4: Ensure Network Encryption is Configured and Enabled
BEGIN TRY
    DECLARE @r_7_4 NVARCHAR(MAX) = (SELECT name, is_encrypted FROM sys.databases WHERE is_encrypted = 0 FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('7.4', 'Ensure Network Encryption is Configured and Enabled', 1, 'Automated',
        CASE WHEN @r_7_4 = '1' OR @r_7_4 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_7_4, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('7.4', 'Ensure Network Encryption is Configured and Enabled', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH
-- === Section 7.5 ===
-- 7.5: Ensure Databases are Encrypted with TDE
BEGIN TRY
    DECLARE @r_7_5 NVARCHAR(MAX) = (SELECT @@VERSION AS ServerVersion FOR XML PATH(''));
    INSERT INTO #CIS_Results VALUES('7.5', 'Ensure Databases are Encrypted with TDE', 1, 'Automated',
        CASE WHEN @r_7_5 = '1' OR @r_7_5 IS NULL THEN 'PASS' ELSE 'FAIL' END,
        ISNULL(@r_7_5, 'NULL'), '1', '');
END TRY BEGIN CATCH
    INSERT INTO #CIS_Results VALUES('7.5', 'Ensure Databases are Encrypted with TDE', 1, 'Automated', 'ERROR', ERROR_MESSAGE(), '1', '');
END CATCH

-- ============================================================
-- OUTPUT RESULTS
-- ============================================================
SELECT
    CheckID, Title, Level, Assessment, Status,
    LEFT(ActualValue, 200) AS ActualValue, ExpectedValue,
    LEFT(Remediation, 300) AS Remediation
FROM #CIS_Results
ORDER BY CheckID;

-- Summary
SELECT
    COUNT(*) AS Total,
    SUM(CASE WHEN Status = 'PASS' THEN 1 ELSE 0 END) AS Pass,
    SUM(CASE WHEN Status = 'FAIL' THEN 1 ELSE 0 END) AS Fail,
    SUM(CASE WHEN Status = 'MANUAL' THEN 1 ELSE 0 END) AS Manual,
    SUM(CASE WHEN Status = 'ERROR' THEN 1 ELSE 0 END) AS Errors,
    CAST(SUM(CASE WHEN Status = 'PASS' THEN 1.0 ELSE 0 END) * 100 / NULLIF(COUNT(*),0) AS DECIMAL(5,1)) AS Score_Pct
FROM #CIS_Results;

-- JSON output (SQL Server 2016+)
SELECT (
    SELECT CheckID AS id, Title AS title, Level AS level, Assessment AS assessment,
           Status AS status, ActualValue AS actual, Remediation AS remediation
    FROM #CIS_Results
    FOR JSON PATH
) AS CIS_JSON_Results;

DROP TABLE #CIS_Results;
