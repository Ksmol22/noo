/*==============================================================================
  02_vigilancia_desde_ahora.sql   (OPCIONAL - SÍ MODIFICA EL SERVIDOR)

  SQL Server no guarda por defecto los errores de sintaxis ni las consultas que
  deja un intento de inyección. Este script empieza a registrarlos:

    A. Sesión de Extended Events  [Vigilancia_Seguridad]        (hasta 1 GB)
    B. Auditoría de servidor      [Auditoria_Seguridad]         (hasta 2 GB)

  - Requiere sysadmin y SQL Server 2012 o posterior.
  - Los archivos se guardan en la carpeta del ERRORLOG. Comprueba el espacio.
  - Los textos capturados pueden contener datos sensibles: limita quién los lee.
  - Ejecuta los bloques A y B. El C es para consultar y el D para deshacer.
==============================================================================*/
USE master;
GO

/*------------------------- A. EXTENDED EVENTS -------------------------------*/
IF NOT EXISTS (SELECT 1 FROM sys.server_event_sessions WHERE name = N'Vigilancia_Seguridad')
CREATE EVENT SESSION [Vigilancia_Seguridad] ON SERVER
    -- Errores típicos de alguien probando inyecciones, y accesos fallidos:
    -- 102/105/156 sintaxis, 205 UNION, 207/208 nombres inexistentes,
    -- 245/8114 conversión, 229 permiso denegado, 15281 opción bloqueada, 18456 login
    ADD EVENT sqlserver.error_reported
    (   ACTION (sqlserver.client_app_name, sqlserver.client_hostname, sqlserver.database_name,
                sqlserver.server_principal_name, sqlserver.session_id, sqlserver.sql_text)
        WHERE ( [error_number] = (102)  OR [error_number] = (105)   OR [error_number] = (156)
             OR [error_number] = (205)  OR [error_number] = (207)   OR [error_number] = (208)
             OR [error_number] = (229)  OR [error_number] = (245)   OR [error_number] = (8114)
             OR [error_number] = (15281) OR [error_number] = (18456) )
    ),
    ADD EVENT sqlserver.sql_batch_completed
    (   ACTION (sqlserver.client_app_name, sqlserver.client_hostname, sqlserver.database_name,
                sqlserver.server_principal_name, sqlserver.session_id)
        WHERE ( [sqlserver].[like_i_sql_unicode_string]([batch_text], N'%xp_cmdshell%')
             OR [sqlserver].[like_i_sql_unicode_string]([batch_text], N'%sp_OACreate%')
             OR [sqlserver].[like_i_sql_unicode_string]([batch_text], N'%xp_dirtree%')
             OR [sqlserver].[like_i_sql_unicode_string]([batch_text], N'%WAITFOR%DELAY%')
             OR [sqlserver].[like_i_sql_unicode_string]([batch_text], N'% or 1=1%')
             OR [sqlserver].[like_i_sql_unicode_string]([batch_text], N'%union%select%null%')
             OR [sqlserver].[like_i_sql_unicode_string]([batch_text], N'%password_hash%') )
    ),
    ADD EVENT sqlserver.rpc_completed
    (   ACTION (sqlserver.client_app_name, sqlserver.client_hostname, sqlserver.database_name,
                sqlserver.server_principal_name, sqlserver.session_id)
        WHERE ( [sqlserver].[like_i_sql_unicode_string]([statement], N'%xp_cmdshell%')
             OR [sqlserver].[like_i_sql_unicode_string]([statement], N'%sp_OACreate%')
             OR [sqlserver].[like_i_sql_unicode_string]([statement], N'%xp_dirtree%')
             OR [sqlserver].[like_i_sql_unicode_string]([statement], N'%WAITFOR%DELAY%')
             OR [sqlserver].[like_i_sql_unicode_string]([statement], N'% or 1=1%')
             OR [sqlserver].[like_i_sql_unicode_string]([statement], N'%union%select%null%')
             OR [sqlserver].[like_i_sql_unicode_string]([statement], N'%password_hash%') )
    )
    ADD TARGET package0.event_file
    (   SET filename = N'Vigilancia_Seguridad.xel', max_file_size = (100), max_rollover_files = (10) )
    WITH (MAX_MEMORY = 8192 KB, EVENT_RETENTION_MODE = ALLOW_SINGLE_EVENT_LOSS,
          MAX_DISPATCH_LATENCY = 10 SECONDS, STARTUP_STATE = ON);
GO
IF NOT EXISTS (SELECT 1 FROM sys.dm_xe_sessions WHERE name = N'Vigilancia_Seguridad')
    ALTER EVENT SESSION [Vigilancia_Seguridad] ON SERVER STATE = START;
GO

/*------------------------- B. AUDITORÍA DE SERVIDOR -------------------------*/
DECLARE @Log nvarchar(400) = CONVERT(nvarchar(400), SERVERPROPERTY('ErrorLogFileName'));
DECLARE @Carpeta nvarchar(400) = LEFT(@Log, LEN(@Log) - PATINDEX(N'%[\/]%', REVERSE(@Log)) + 1);
DECLARE @sql nvarchar(max) = N'
CREATE SERVER AUDIT [Auditoria_Seguridad]
TO FILE (FILEPATH = N''' + REPLACE(@Carpeta, N'''', N'''''') + N''', MAXSIZE = 100 MB,
         MAX_ROLLOVER_FILES = 20, RESERVE_DISK_SPACE = OFF)
WITH (QUEUE_DELAY = 1000, ON_FAILURE = CONTINUE);';
IF NOT EXISTS (SELECT 1 FROM sys.server_audits WHERE name = N'Auditoria_Seguridad')
    EXEC sys.sp_executesql @sql;
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name = N'Auditoria_Seguridad_Spec')
CREATE SERVER AUDIT SPECIFICATION [Auditoria_Seguridad_Spec]
FOR SERVER AUDIT [Auditoria_Seguridad]
    ADD (FAILED_LOGIN_GROUP),
    ADD (SUCCESSFUL_LOGIN_GROUP),          -- quítalo si genera demasiado volumen
    ADD (LOGIN_CHANGE_PASSWORD_GROUP),
    ADD (SERVER_PRINCIPAL_CHANGE_GROUP),
    ADD (SERVER_ROLE_MEMBER_CHANGE_GROUP),
    ADD (SERVER_PERMISSION_CHANGE_GROUP),
    ADD (SERVER_PRINCIPAL_IMPERSONATION_GROUP),
    ADD (DATABASE_PRINCIPAL_CHANGE_GROUP),
    ADD (DATABASE_ROLE_MEMBER_CHANGE_GROUP),
    ADD (DATABASE_PERMISSION_CHANGE_GROUP),
    ADD (DATABASE_CHANGE_GROUP),
    ADD (SCHEMA_OBJECT_CHANGE_GROUP),
    ADD (BACKUP_RESTORE_GROUP),
    ADD (SERVER_OPERATION_GROUP),
    ADD (AUDIT_CHANGE_GROUP)
WITH (STATE = ON);
GO
IF EXISTS (SELECT 1 FROM sys.server_audits WHERE name = N'Auditoria_Seguridad' AND is_state_enabled = 0)
    ALTER SERVER AUDIT [Auditoria_Seguridad] WITH (STATE = ON);
GO

/*------------------------- C. CONSULTAR LO CAPTURADO ------------------------*/
DECLARE @Archivo nvarchar(400) =
(   SELECT CAST(t.target_data AS xml).value('(EventFileTarget/File/@name)[1]', 'nvarchar(400)')
    FROM sys.dm_xe_sessions s
    JOIN sys.dm_xe_session_targets t ON t.event_session_address = s.address
    WHERE s.name = N'Vigilancia_Seguridad' AND t.target_name = N'event_file' );
SET @Archivo = LEFT(@Archivo, LEN(@Archivo) - PATINDEX(N'%[\/]%', REVERSE(@Archivo)) + 1)
             + N'Vigilancia_Seguridad*.xel';

SELECT TOP (1000)
       x.d.value('(event/@timestamp)[1]', 'datetime2(0)')                                        AS FechaUTC,
       x.d.value('(event/@name)[1]', 'nvarchar(60)')                                             AS Evento,
       x.d.value('(event/data[@name="error_number"]/value)[1]', 'int')                           AS Error,
       x.d.value('(event/action[@name="server_principal_name"]/value)[1]', 'nvarchar(256)')      AS Usuario,
       x.d.value('(event/action[@name="client_hostname"]/value)[1]', 'nvarchar(256)')            AS Equipo,
       x.d.value('(event/action[@name="client_app_name"]/value)[1]', 'nvarchar(256)')            AS Aplicacion,
       x.d.value('(event/action[@name="database_name"]/value)[1]', 'nvarchar(256)')              AS BaseDatos,
       x.d.value('(event/data[@name="message"]/value)[1]', 'nvarchar(max)')                      AS Mensaje,
       COALESCE(x.d.value('(event/data[@name="batch_text"]/value)[1]', 'nvarchar(max)'),
                x.d.value('(event/data[@name="statement"]/value)[1]', 'nvarchar(max)'),
                x.d.value('(event/action[@name="sql_text"]/value)[1]', 'nvarchar(max)'))         AS Texto
FROM sys.fn_xe_file_target_read_file(@Archivo, NULL, NULL, NULL) f
CROSS APPLY (SELECT CAST(f.event_data AS xml) AS d) x
ORDER BY FechaUTC DESC;
GO

/*------------------------- D. DESHACER (quitar los comentarios) --------------
DROP EVENT SESSION [Vigilancia_Seguridad] ON SERVER;
ALTER SERVER AUDIT SPECIFICATION [Auditoria_Seguridad_Spec] WITH (STATE = OFF);
DROP  SERVER AUDIT SPECIFICATION [Auditoria_Seguridad_Spec];
ALTER SERVER AUDIT [Auditoria_Seguridad] WITH (STATE = OFF);
DROP  SERVER AUDIT [Auditoria_Seguridad];
------------------------------------------------------------------------------*/
