/*==============================================================================
  01A_rapido.sql  -  Revisión rápida de las últimas 72 horas (SOLO LECTURA)
  SQL Server 2012 o posterior.

  - Muestra cada resultado en cuanto lo obtiene; no espera al final.
  - En la pestaña "Messages" verás qué sección está en curso y a qué hora empezó.
  - Si una sección tarda demasiado, detén: lo ya mostrado no se pierde.
  - NO incluye el ERRORLOG ni la búsqueda de inyecciones: eso está en 01B_pesado.sql
==============================================================================*/
USE master;
GO
SET NOCOUNT ON;
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;
SET DEADLOCK_PRIORITY LOW;
SET LOCK_TIMEOUT 5000;
IF OBJECT_ID('tempdb..#Param')    IS NOT NULL DROP TABLE #Param;
IF OBJECT_ID('tempdb..#Admins')   IS NOT NULL DROP TABLE #Admins;
IF OBJECT_ID('tempdb..#Objetos')  IS NOT NULL DROP TABLE #Objetos;
IF OBJECT_ID('tempdb..#Usuarios') IS NOT NULL DROP TABLE #Usuarios;
IF OBJECT_ID('tempdb..#Avisos')   IS NOT NULL DROP TABLE #Avisos;
IF OBJECT_ID('tempdb..#Traza')    IS NOT NULL DROP TABLE #Traza;
GO
CREATE TABLE #Param (Desde datetime);
INSERT #Param VALUES (DATEADD(HOUR, -72, GETDATE()));      -- <<< ventana en horas
GO

/*-------------------------------- 0. CONTEXTO -------------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  0. Contexto';
RAISERROR(@m, 0, 1) WITH NOWAIT;
SELECT N'0. CONTEXTO' AS Resultado, @@SERVERNAME AS Servidor,
       SERVERPROPERTY('ProductVersion') AS Version,
       IS_SRVROLEMEMBER('sysadmin') AS SoySysadmin,
       HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE') AS PuedoVerSesiones,
       (SELECT sqlserver_start_time FROM sys.dm_os_sys_info) AS InicioSQL,
       (SELECT Desde FROM #Param) AS AnalisisDesde;

-- Miembros de sysadmin sin consultar Active Directory (evita esperas al dominio)
SELECT p.name AS Nombre, p.sid AS Sid INTO #Admins
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id AND r.name = N'sysadmin'
JOIN sys.server_principals p ON p.principal_id = rm.member_principal_id;
GO

/*-------------------------------- 1. SESIONES -------------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  1. Sesiones';
RAISERROR(@m, 0, 1) WITH NOWAIT;
BEGIN TRY
    SELECT N'1. SESIONES' AS Resultado,
           CASE WHEN s.program_name LIKE N'%sqlmap%' OR s.program_name LIKE N'%metasploit%'
                  OR s.program_name LIKE N'%nmap%'   OR s.program_name LIKE N'%PowerUpSQL%'
                  OR s.host_name LIKE N'%kali%' THEN N'1 - CRÍTICA'
                WHEN a.Nombre IS NOT NULL THEN N'3 - Revisar (sysadmin directo)'
                ELSE N'4 - Normal' END AS Prioridad,
           s.login_name AS Usuario, s.host_name AS Equipo, c.client_net_address AS IP,
           s.program_name AS Programa, COUNT(*) AS Sesiones,
           MIN(s.login_time) AS PrimeraConexion, MAX(s.last_request_start_time) AS UltimaPeticion
    FROM sys.dm_exec_sessions s
    LEFT JOIN (SELECT session_id, MAX(client_net_address) AS client_net_address
               FROM sys.dm_exec_connections GROUP BY session_id) c ON c.session_id = s.session_id
    LEFT JOIN #Admins a ON a.Nombre = s.login_name
    WHERE s.is_user_process = 1
    GROUP BY s.login_name, s.host_name, c.client_net_address, s.program_name, a.Nombre
    ORDER BY Prioridad, Sesiones DESC;
END TRY
BEGIN CATCH SELECT N'1. SESIONES' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO

/*--------------------------------- 2. LOGINS --------------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  2. Logins';
RAISERROR(@m, 0, 1) WITH NOWAIT;
DECLARE @Desde datetime = (SELECT Desde FROM #Param);
BEGIN TRY
    SELECT N'2. LOGINS' AS Resultado,
           CASE WHEN p.create_date >= @Desde AND a.Nombre IS NOT NULL THEN N'1 - CRÍTICA: sysadmin nuevo'
                WHEN p.create_date >= @Desde THEN N'2 - ALTA: login nuevo'
                WHEN p.modify_date >= @Desde THEN N'2 - ALTA: login modificado'
                ELSE N'3 - Confirma que debe ser sysadmin' END AS Prioridad,
           p.name AS Usuario, p.type_desc AS Tipo, p.create_date AS Creado,
           p.modify_date AS Modificado, p.is_disabled AS Deshabilitado,
           CASE WHEN a.Nombre IS NOT NULL THEN 1 ELSE 0 END AS EsSysadmin
    FROM sys.server_principals p
    LEFT JOIN #Admins a ON a.Sid = p.sid
    WHERE p.type IN ('S','U','G','C','K') AND p.name NOT LIKE N'##%'
      AND (p.create_date >= @Desde OR p.modify_date >= @Desde OR a.Nombre IS NOT NULL)
    ORDER BY Prioridad, p.modify_date DESC;
END TRY
BEGIN CATCH SELECT N'2. LOGINS' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO

/*----------------------------- 3. CONFIGURACIÓN -----------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  3. Configuración';
RAISERROR(@m, 0, 1) WITH NOWAIT;
BEGIN TRY
    SELECT N'3. CONFIGURACIÓN' AS Resultado,
           CASE WHEN name = N'default trace enabled' THEN
                     CASE WHEN CONVERT(int, value_in_use) = 0 THEN N'2 - ALTA: rastro apagado' ELSE N'OK' END
                WHEN CONVERT(int, value_in_use) = 0 THEN N'OK'
                WHEN name IN (N'xp_cmdshell', N'Ole Automation Procedures') THEN N'2 - ALTA'
                ELSE N'3 - MEDIA' END AS Prioridad,
           name AS Opcion, CONVERT(int, value_in_use) AS ValorEnUso
    FROM sys.configurations
    WHERE name IN (N'xp_cmdshell', N'Ole Automation Procedures', N'Ad Hoc Distributed Queries',
                   N'clr enabled', N'cross db ownership chaining', N'external scripts enabled',
                   N'scan for startup procs', N'default trace enabled')
    ORDER BY Prioridad;
END TRY
BEGIN CATCH SELECT N'3. CONFIGURACIÓN' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO

/*------------------------------ 4. PERSISTENCIA -----------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  4. Trabajos, inicio, servidores vinculados';
RAISERROR(@m, 0, 1) WITH NOWAIT;
DECLARE @Desde datetime = (SELECT Desde FROM #Param);
BEGIN TRY
    SELECT N'4A. TRABAJOS DEL AGENTE' AS Resultado,
           CASE WHEN s.command LIKE N'%powershell%-enc%' OR s.command LIKE N'%DownloadString%'
                  OR s.command LIKE N'%DownloadFile%' OR s.command LIKE N'%certutil%'
                  OR s.command LIKE N'%bitsadmin%' THEN N'1 - CRÍTICA'
                WHEN s.subsystem IN (N'CmdExec', N'PowerShell') OR s.command LIKE N'%xp[_]cmdshell%'
                     THEN N'2 - ALTA' ELSE N'3 - MEDIA' END AS Prioridad,
           j.name AS Trabajo, j.enabled AS Activo, ISNULL(p.name, N'(no es login directo)') AS Propietario,
           j.date_created AS Creado, j.date_modified AS Modificado,
           s.step_id AS Paso, s.subsystem AS Tipo, s.command AS Comando
    FROM msdb.dbo.sysjobs j
    LEFT JOIN msdb.dbo.sysjobsteps s ON s.job_id = j.job_id
    LEFT JOIN sys.server_principals p ON p.sid = j.owner_sid
    WHERE j.date_created >= @Desde OR j.date_modified >= @Desde
       OR s.command LIKE N'%powershell%-enc%' OR s.command LIKE N'%DownloadString%'
       OR s.command LIKE N'%DownloadFile%' OR s.command LIKE N'%certutil%' OR s.command LIKE N'%bitsadmin%'
    ORDER BY Prioridad, j.date_modified DESC;
END TRY
BEGIN CATCH SELECT N'4A. TRABAJOS DEL AGENTE' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
BEGIN TRY
    SELECT N'4B. INICIO / TRIGGERS / VINCULADOS' AS Resultado, x.*
    FROM (SELECT N'Procedimiento de inicio' COLLATE DATABASE_DEFAULT AS Tipo,
                 name COLLATE DATABASE_DEFAULT AS Nombre, modify_date AS Modificado
          FROM sys.procedures WHERE OBJECTPROPERTY(object_id, 'ExecIsStartup') = 1
          UNION ALL
          SELECT N'Trigger de servidor', name COLLATE DATABASE_DEFAULT, modify_date
          FROM sys.server_triggers WHERE is_ms_shipped = 0
          UNION ALL
          SELECT N'Servidor vinculado', name COLLATE DATABASE_DEFAULT, modify_date
          FROM sys.servers WHERE is_linked = 1) x
    ORDER BY x.Modificado DESC;
END TRY
BEGIN CATCH SELECT N'4B. INICIO / TRIGGERS / VINCULADOS' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO

/*---------------------------- 5. BASES Y BACKUPS ----------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  5. Bases de datos y backups';
RAISERROR(@m, 0, 1) WITH NOWAIT;
DECLARE @Desde datetime = (SELECT Desde FROM #Param);
BEGIN TRY
    SELECT N'5A. BASES A REVISAR' AS Resultado, d.name AS BaseDatos, d.state_desc AS Estado,
           d.create_date AS Creada, d.is_trustworthy_on AS Trustworthy
    FROM sys.databases d
    WHERE d.name <> N'tempdb' AND (d.create_date >= @Desde OR d.state IN (3,4,5)
          OR (d.is_trustworthy_on = 1 AND d.name <> N'msdb'));
END TRY
BEGIN CATCH SELECT N'5A. BASES A REVISAR' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
BEGIN TRY
    SELECT TOP (300) N'5B. BACKUPS' AS Resultado, s.database_name AS BaseDatos, s.user_name AS Usuario,
           s.machine_name AS Equipo, s.is_copy_only AS SoloCopia, COUNT(*) AS Cantidad,
           MAX(s.backup_finish_date) AS Ultimo, MAX(f.physical_device_name) AS EjemploDestino
    FROM msdb.dbo.backupset s
    JOIN msdb.dbo.backupmediafamily f ON f.media_set_id = s.media_set_id
    WHERE s.backup_finish_date >= @Desde
    GROUP BY s.database_name, s.user_name, s.machine_name, s.is_copy_only
    ORDER BY s.is_copy_only DESC, MAX(s.backup_finish_date) DESC;
END TRY
BEGIN CATCH SELECT N'5B. BACKUPS' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO

/*-------------------------- 6. OBJETOS Y USUARIOS ---------------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  6. Objetos por base de datos';
RAISERROR(@m, 0, 1) WITH NOWAIT;
DECLARE @Desde datetime = (SELECT Desde FROM #Param), @BD sysname, @proc nvarchar(300), @sql nvarchar(max);
CREATE TABLE #Objetos  (BaseDatos nvarchar(128), Objeto nvarchar(300), Tipo nvarchar(60),
                        Creado datetime, Modificado datetime, Definicion nvarchar(4000));
CREATE TABLE #Usuarios (BaseDatos nvarchar(128), Usuario nvarchar(128), Tipo nvarchar(60), Creado datetime);
CREATE TABLE #Avisos   (BaseDatos nvarchar(128), Mensaje nvarchar(4000));
SET @sql = N'
    INSERT #Objetos (BaseDatos, Objeto, Tipo, Creado, Modificado, Definicion)
    SELECT TOP (500) DB_NAME(), ISNULL(s.name + N''.'', N'''') + o.name, o.type_desc,
           o.create_date, o.modify_date, LEFT(m.definition, 4000)
    FROM sys.objects o
    LEFT JOIN sys.schemas s ON s.schema_id = o.schema_id
    LEFT JOIN sys.sql_modules m ON m.object_id = o.object_id
    WHERE o.is_ms_shipped = 0
      AND ( (o.type IN (''P'',''PC'',''FN'',''IF'',''TF'',''FS'',''FT'',''TR'',''TA'',''V'',''X'',''SN'')
             AND o.modify_date >= @Desde) OR (o.type = ''U'' AND o.create_date >= @Desde) )
    ORDER BY o.modify_date DESC;
    INSERT #Usuarios (BaseDatos, Usuario, Tipo, Creado)
    SELECT DB_NAME(), name, type_desc, create_date FROM sys.database_principals
    WHERE type IN (''S'',''U'',''G'',''C'',''K'',''E'',''X'') AND principal_id > 4
      AND name NOT LIKE N''##%'' AND create_date >= @Desde;';
DECLARE c CURSOR LOCAL FAST_FORWARD FOR
    SELECT name FROM sys.databases WHERE state = 0 AND name <> N'tempdb' AND HAS_DBACCESS(name) = 1;
OPEN c; FETCH NEXT FROM c INTO @BD;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @m = CONVERT(nvarchar(8), GETDATE(), 108) + N'     - ' + @BD;
    RAISERROR(N'%s', 0, 1, @m) WITH NOWAIT;
    BEGIN TRY
        SET @proc = QUOTENAME(@BD) + N'.sys.sp_executesql';
        EXEC @proc @sql, N'@Desde datetime', @Desde;
    END TRY
    BEGIN CATCH INSERT #Avisos VALUES (@BD, ERROR_MESSAGE()); END CATCH;
    FETCH NEXT FROM c INTO @BD;
END;
CLOSE c; DEALLOCATE c;

SELECT N'6A. OBJETOS NUEVOS O MODIFICADOS' AS Resultado,
       CASE WHEN Definicion LIKE N'%xp[_]cmdshell%' OR Definicion LIKE N'%sp[_]OACreate%'
              OR Definicion LIKE N'%xp[_]dirtree%'  OR Definicion LIKE N'%powershell%'
              OR Definicion LIKE N'%OPENROWSET%'    THEN N'2 - ALTA'
            WHEN Tipo LIKE N'%TRIGGER%' THEN N'3 - MEDIA' ELSE N'4 - INFO' END AS Prioridad, *
FROM #Objetos ORDER BY Prioridad, Modificado DESC;
SELECT N'6B. USUARIOS DE BD NUEVOS' AS Resultado, * FROM #Usuarios ORDER BY Creado DESC;
IF EXISTS (SELECT 1 FROM #Avisos) SELECT N'6C. BASES NO LEÍDAS' AS Resultado, * FROM #Avisos;
GO

/*-------------------- 7. CONSULTAS QUE MÁS FILAS DEVUELVEN ------------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  7. Consultas con más filas';
RAISERROR(@m, 0, 1) WITH NOWAIT;
DECLARE @Desde datetime = (SELECT Desde FROM #Param);
BEGIN TRY
    SELECT N'7. MÁS FILAS DEVUELTAS' AS Resultado, q.max_rows AS MaxFilas, q.execution_count AS Ejecuciones,
           q.last_execution_time AS UltimaEjecucion, LEFT(t.text, 2000) AS Texto
    FROM (SELECT TOP (25) sql_handle, max_rows, execution_count, last_execution_time
          FROM sys.dm_exec_query_stats WHERE last_execution_time >= @Desde ORDER BY max_rows DESC) q
    OUTER APPLY sys.dm_exec_sql_text(q.sql_handle) t
    ORDER BY q.max_rows DESC;
END TRY
BEGIN CATCH SELECT N'7. MÁS FILAS DEVUELTAS' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO

/*------------------- 8. TRAZA PREDETERMINADA (quién cambió qué) -------------*/
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  8. Traza predeterminada';
RAISERROR(@m, 0, 1) WITH NOWAIT;
DECLARE @Desde datetime = (SELECT Desde FROM #Param);
DECLARE @Ruta nvarchar(300) = (SELECT TOP (1) path FROM sys.traces WHERE is_default = 1);
BEGIN TRY
    IF @Ruta IS NULL
        SELECT N'8. TRAZA' AS Resultado, N'La traza predeterminada está apagada.' AS NoLeido;
    ELSE
    BEGIN
        SET @Ruta = LEFT(@Ruta, LEN(@Ruta) - PATINDEX(N'%[\/]%', REVERSE(@Ruta)) + 1) + N'log.trc';
        SELECT StartTime, EventClass, EventSubClass, LoginName, HostName, ApplicationName,
               DatabaseName, ObjectName, TargetLoginName, TargetUserName, RoleName
        INTO #Traza
        FROM sys.fn_trace_gettable(@Ruta, DEFAULT)
        WHERE StartTime >= @Desde AND ISNULL(DatabaseID, 0) <> 2
          AND (EventClass IN (20,104,105,106,107,108,110,117,152)
               OR (EventClass IN (46,47,164) AND EventSubClass = 1 AND ISNULL(ObjectType, 0) <> 21587));

        SELECT TOP (1000) N'8A. CAMBIOS DE SEGURIDAD Y LOGINS FALLIDOS' AS Resultado,
               CASE WHEN t.EventClass = 108 THEN N'1 - CRÍTICA si no lo reconoces'
                    WHEN t.EventClass IN (104,107,117,152) THEN N'2 - ALTA' ELSE N'3 - MEDIA' END AS Prioridad,
               e.name AS Evento,
               CASE WHEN t.EventClass IN (104,108,110) THEN
                    CASE t.EventSubClass WHEN 1 THEN N'Agregar' WHEN 2 THEN N'Quitar' ELSE N'-' END
                    ELSE N'-' END AS Accion,
               t.LoginName AS Usuario, t.HostName AS Equipo, t.ApplicationName AS Programa,
               t.DatabaseName AS BaseDatos, COALESCE(t.TargetLoginName, t.TargetUserName) AS Afectado,
               t.RoleName AS Rol, COUNT(*) AS Veces, MIN(t.StartTime) AS Primero, MAX(t.StartTime) AS Ultimo
        FROM #Traza t JOIN sys.trace_events e ON e.trace_event_id = t.EventClass
        WHERE t.EventClass NOT IN (46,47,164)
        GROUP BY t.EventClass, t.EventSubClass, e.name, t.LoginName, t.HostName, t.ApplicationName,
                 t.DatabaseName, t.TargetLoginName, t.TargetUserName, t.RoleName
        ORDER BY Prioridad, Veces DESC;

        SELECT TOP (500) N'8B. OBJETOS CREADOS / ELIMINADOS / MODIFICADOS' AS Resultado,
               e.name AS Evento, t.LoginName AS Usuario, t.HostName AS Equipo,
               t.ApplicationName AS Programa, t.DatabaseName AS BaseDatos, COUNT(*) AS Veces,
               MIN(t.StartTime) AS Primero, MAX(t.StartTime) AS Ultimo, MAX(t.ObjectName) AS EjemploObjeto
        FROM #Traza t JOIN sys.trace_events e ON e.trace_event_id = t.EventClass
        WHERE t.EventClass IN (46,47,164)
        GROUP BY e.name, t.LoginName, t.HostName, t.ApplicationName, t.DatabaseName
        ORDER BY Veces DESC;
    END;
END TRY
BEGIN CATCH SELECT N'8. TRAZA' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
GO
DECLARE @m nvarchar(200) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  TERMINADO';
RAISERROR(@m, 0, 1) WITH NOWAIT;
GO
