/*==============================================================================
  01_deteccion_ataques_72h.sql
  Revisión forense rápida de una instancia SQL Server (últimas 72 horas)

  - SOLO LECTURA: no cambia configuración, logins ni datos. Solo crea tablas
    temporales (#) en su propia sesión.
  - Compatible con SQL Server 2012 o posterior (Windows o Linux).
    No sirve para Azure SQL Database.
  - Permisos: sysadmin recomendado. Con menos permisos se omiten secciones y
    queda indicado en el resultado 1 (Cobertura).
  - Ejecútalo completo (F5), sin seleccionar fragmentos.

  RESULTADOS
    1. Cobertura: qué fuentes se pudieron leer y desde qué fecha
    2. HALLAZGOS priorizados (1 = crítica, 2 = alta, 3 = media, 4 = informativa)
    3. Logins fallidos por IP y usuario
    4. Consultas con patrones de inyección o abuso
    5. Cambios de seguridad y de objetos (traza predeterminada)
    6. Objetos creados o modificados, por base de datos
    7. Sesiones conectadas ahora mismo
    8. Consultas que más filas devolvieron (posible extracción de datos)
    9. Eventos de SQL Server Audit (si existe una auditoría a archivo)
==============================================================================*/
USE master;
GO
SET NOCOUNT ON;
IF OBJECT_ID('tempdb..#Cobertura') IS NOT NULL DROP TABLE #Cobertura;
IF OBJECT_ID('tempdb..#Hallazgos') IS NOT NULL DROP TABLE #Hallazgos;
IF OBJECT_ID('tempdb..#Patrones')  IS NOT NULL DROP TABLE #Patrones;
IF OBJECT_ID('tempdb..#Archivos')  IS NOT NULL DROP TABLE #Archivos;
IF OBJECT_ID('tempdb..#ErrorLog')  IS NOT NULL DROP TABLE #ErrorLog;
IF OBJECT_ID('tempdb..#Accesos')   IS NOT NULL DROP TABLE #Accesos;
IF OBJECT_ID('tempdb..#Traza')     IS NOT NULL DROP TABLE #Traza;
IF OBJECT_ID('tempdb..#Consultas') IS NOT NULL DROP TABLE #Consultas;
IF OBJECT_ID('tempdb..#Objetos')   IS NOT NULL DROP TABLE #Objetos;
IF OBJECT_ID('tempdb..#Sesiones')  IS NOT NULL DROP TABLE #Sesiones;
IF OBJECT_ID('tempdb..#Auditoria') IS NOT NULL DROP TABLE #Auditoria;
IF OBJECT_ID('tempdb..#Backups')   IS NOT NULL DROP TABLE #Backups;
IF OBJECT_ID('tempdb..#BDQS')      IS NOT NULL DROP TABLE #BDQS;
GO

SET NOCOUNT ON;
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;
SET DEADLOCK_PRIORITY LOW;
SET LOCK_TIMEOUT 10000;

/*------------------------------ PARÁMETROS ----------------------------------*/
DECLARE @Horas             int = 72;   -- ventana de análisis (3 días)
DECLARE @UmbralFallos      int = 20;   -- logins fallidos por IP para alertar
DECLARE @UmbralUsuarios    int = 5;    -- usuarios distintos desde una misma IP
DECLARE @UmbralBorrados    int = 20;   -- objetos eliminados por un mismo login
DECLARE @HoraInicio        int = 7;    -- inicio del horario laboral
DECLARE @HoraFin           int = 20;   -- fin del horario laboral
DECLARE @RevisarPlanCache  bit = 1;    -- 0 = omitir (es la parte que más CPU usa)
DECLARE @RevisarQueryStore bit = 1;    -- 0 = omitir

/*------------------------------ PREPARACIÓN ---------------------------------*/
IF CONVERT(int, SERVERPROPERTY('EngineEdition')) = 5
BEGIN
    RAISERROR(N'Este script no es compatible con Azure SQL Database.', 16, 1);
    RETURN;
END;

DECLARE @Desde    datetime = DATEADD(HOUR, -@Horas, GETDATE());
DECLARE @DesdeUTC datetime = DATEADD(HOUR, -@Horas, GETUTCDATE());
DECLARE @DifUTC   int      = DATEDIFF(MINUTE, GETUTCDATE(), GETDATE());
DECLARE @VersionMayor int  =
        CONVERT(int, PARSENAME(CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')), 4));
DECLARE @sql nvarchar(max), @proc nvarchar(300), @BD sysname;
DECLARE @Inicio datetime = (SELECT sqlserver_start_time FROM sys.dm_os_sys_info);
DECLARE @MiHandle varbinary(64) =
        (SELECT sql_handle FROM sys.dm_exec_requests WHERE session_id = @@SPID);

CREATE TABLE #Cobertura
(   Id int IDENTITY PRIMARY KEY, Fuente nvarchar(100), DatosDesde datetime NULL,
    Estado nvarchar(30), Nota nvarchar(4000) );

CREATE TABLE #Hallazgos
(   Id int IDENTITY PRIMARY KEY, Prioridad tinyint, Categoria nvarchar(60),
    Hallazgo nvarchar(400), Fecha datetime NULL, Usuario nvarchar(256) NULL,
    Origen nvarchar(400) NULL, BaseDatos nvarchar(128) NULL,
    Evidencia nvarchar(4000) NULL, QueHacer nvarchar(600) NULL );

CREATE TABLE #Patrones
(   Patron nvarchar(200) COLLATE Latin1_General_CI_AI,
    Tecnica nvarchar(100), Prioridad tinyint );

INSERT #Patrones (Patron, Tecnica, Prioridad) VALUES
 (N'%xp[_]cmdshell%',                     N'Ejecución de comandos del sistema (xp_cmdshell)', 1),
 (N'%sp[_]OACreate%',                     N'Automatización OLE (sp_OACreate)',                1),
 (N'%sp[_]OAMethod%',                     N'Automatización OLE (sp_OAMethod)',                1),
 (N'%xp[_]regwrite%',                     N'Escritura en el registro de Windows',             1),
 (N'%powershell%',                        N'Llamada a PowerShell',                            1),
 (N'%certutil%',                          N'Descarga con certutil',                           1),
 (N'%WAITFOR%DELAY%''%',                  N'Inyección ciega por tiempo (WAITFOR DELAY)',      2),
 (N'%'' or ''%''=''%',                    N'Tautología (OR ''x''=''x'')',                     2),
 (N'%'' or 1=1%',                         N'Tautología (OR 1=1)',                             2),
 (N'% or 1=1%--%',                        N'Tautología con comentario',                       2),
 (N'%union%select%null,%null%',           N'Inyección UNION SELECT',                          2),
 (N'%convert(int%@@version%',             N'Inyección basada en errores',                     2),
 (N'%cast(%@@version%as int%',            N'Inyección basada en errores',                     2),
 (N'%char([0-9]%)+char([0-9]%)+char([0-9]%', N'Texto ofuscado con CHAR()',                    2),
 (N'%exec%(%cast(0x%',                    N'Carga hexadecimal ofuscada',                      1),
 (N'%declare%=cast(0x%exec%(%',           N'Carga hexadecimal ofuscada',                      1),
 (N'%''%;%drop table%--%',                N'Sentencia apilada (DROP TABLE)',                  3),
 (N'%xp[_]dirtree%',                      N'Exploración de disco o salida por red',           2),
 (N'%xp[_]subdirs%',                      N'Exploración de disco',                            2),
 (N'%xp[_]fileexist%',                    N'Exploración de disco',                            3),
 (N'%xp[_]regread%',                      N'Lectura del registro de Windows',                 3),
 (N'%openrowset%(%',                      N'Acceso externo (OPENROWSET)',                     3),
 (N'%opendatasource%(%',                  N'Acceso externo (OPENDATASOURCE)',                 2),
 (N'%bulk insert%',                       N'Lectura de archivos (BULK INSERT)',               3),
 (N'%password[_]hash%',                   N'Lectura de hashes de contraseñas',                2),
 (N'%sys.sql[_]logins%',                  N'Enumeración de logins',                           3),
 (N'%sp[_]addsrvrolemember%',             N'Escalada de privilegios',                         2),
 (N'%alter server role%add member%',      N'Escalada de privilegios',                         2),
 (N'%execute as login%',                  N'Suplantación de login',                           3),
 (N'%create login%',                      N'Creación de login',                               3),
 (N'%create assembly%',                   N'Carga de código CLR',                             2),
 (N'%trustworthy on%',                    N'Activación de TRUSTWORTHY',                       2),
 (N'%sp[_]add[_]jobstep%',                N'Persistencia con trabajos del Agente',            3),
 (N'%sp[_]procoption%startup%',           N'Persistencia con procedimiento de inicio',        2),
 (N'%disable trigger%',                   N'Desactivación de desencadenadores',               3),
 (N'%alter server audit%state%off%',      N'Desactivación de auditoría',                      1),
 (N'%information[_]schema.columns%',      N'Enumeración del esquema',                         4),
 (N'%information[_]schema.tables%',       N'Enumeración del esquema',                         4);

INSERT #Cobertura (Fuente, DatosDesde, Estado, Nota)
SELECT N'Instancia', @Inicio,
       CASE WHEN @Inicio > @Desde THEN N'ATENCIÓN' ELSE N'OK' END,
       N'Servidor: ' + @@SERVERNAME
       + N' | Versión: ' + CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion'))
       + N' | Análisis desde: ' + CONVERT(nvarchar(19), @Desde, 120)
       + CASE WHEN @Inicio > @Desde
              THEN N' | La instancia se reinició dentro de la ventana: lo que estaba en memoria antes se perdió.'
              ELSE N'' END;

IF ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) <> 1
    INSERT #Cobertura (Fuente, Estado, Nota)
    VALUES (N'Permisos', N'ATENCIÓN',
            N'No eres sysadmin: el resultado puede estar incompleto y la ausencia de hallazgos no es concluyente.');

IF @Inicio > @Desde
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Evidencia, QueHacer)
    VALUES (3, N'Disponibilidad', N'La instancia se reinició dentro de la ventana', @Inicio,
            N'Hora de inicio: ' + CONVERT(nvarchar(19), @Inicio, 120),
            N'Confirma si fue un reinicio planificado.');

/*----------------- 1. ERRORLOG: ACCESOS Y CAMBIOS DE CONFIGURACIÓN ----------*/
CREATE TABLE #Archivos (Num int, Fecha nvarchar(100), Tamano bigint);
CREATE TABLE #ErrorLog (Fecha datetime, Proceso nvarchar(100), Texto nvarchar(max));
CREATE TABLE #Accesos  (Fecha datetime, Exito bit, Usuario nvarchar(256), Cliente nvarchar(256),
                        Texto nvarchar(4000));

BEGIN TRY
    INSERT #Archivos EXEC master.dbo.xp_enumerrorlogs;

    DECLARE @Num int = (SELECT MIN(Num) FROM #Archivos), @Filas int;
    WHILE @Num IS NOT NULL
    BEGIN
        INSERT #ErrorLog (Fecha, Proceso, Texto)
        EXEC master.dbo.xp_readerrorlog @Num, 1, NULL, NULL, @Desde, NULL, N'asc';
        SET @Filas = @@ROWCOUNT;
        IF @Filas = 0 AND @Num > 0 BREAK;          -- ya no hay datos en la ventana
        SET @Num = (SELECT MIN(Num) FROM #Archivos WHERE Num > @Num);
    END;

    -- Mensajes en inglés y en español. Se toma la ÚLTIMA aparición de [CLIENT
    -- porque el nombre de usuario lo controla el atacante y podría falsearla.
    INSERT #Accesos (Fecha, Exito, Usuario, Cliente, Texto)
    SELECT e.Fecha, x.Exito,
           CASE WHEN q1.p > 0 AND q2.p > q1.p
                THEN LEFT(SUBSTRING(t.Texto, q1.p + 1, q2.p - q1.p - 1), 256) END,
           CASE WHEN c1.p > 0 AND c2.p > 0 AND c3.p > c2.p
                THEN LEFT(LTRIM(RTRIM(SUBSTRING(t.Texto, c2.p + 1, c3.p - c2.p - 1))), 256) END,
           t.Texto
    FROM #ErrorLog e
    CROSS APPLY (SELECT LEFT(e.Texto, 4000) AS Texto) t
    CROSS APPLY (SELECT CASE
                    WHEN t.Texto LIKE N'Login failed for%'                THEN 0
                    WHEN t.Texto LIKE N'Error de inicio de sesi_n%'       THEN 0
                    WHEN t.Texto LIKE N'Login succeeded for%'             THEN 1
                    WHEN t.Texto LIKE N'Inicio de sesi_n correcto%'       THEN 1
                 END AS Exito) x
    CROSS APPLY (SELECT CHARINDEX(N'''', t.Texto) AS p) q1
    CROSS APPLY (SELECT CASE WHEN q1.p > 0 THEN CHARINDEX(N'''', t.Texto, q1.p + 1) ELSE 0 END AS p) q2
    CROSS APPLY (SELECT CHARINDEX(N'TNEILC[', REVERSE(t.Texto)) AS r) cr
    CROSS APPLY (SELECT CASE WHEN cr.r > 0
                             THEN DATALENGTH(t.Texto) / 2 - cr.r - 5 ELSE 0 END AS p) c1
    CROSS APPLY (SELECT CASE WHEN c1.p > 0 THEN CHARINDEX(N':', t.Texto, c1.p) ELSE 0 END AS p) c2
    CROSS APPLY (SELECT CASE WHEN c2.p > 0 THEN CHARINDEX(N']', t.Texto, c2.p) ELSE 0 END AS p) c3
    WHERE x.Exito IS NOT NULL;

    INSERT #Cobertura (Fuente, DatosDesde, Estado, Nota)
    SELECT N'ERRORLOG', MIN(Fecha), N'OK',
           CONVERT(nvarchar(20), COUNT(*)) + N' líneas leídas dentro de la ventana.'
    FROM #ErrorLog;

    -- Fuerza bruta / barrido de usuarios
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Origen, Evidencia, QueHacer)
    SELECT CASE WHEN COUNT(*) >= @UmbralFallos * 5
                  OR COUNT(DISTINCT Usuario) >= @UmbralUsuarios THEN 2 ELSE 3 END,
           N'Acceso',
           CASE WHEN COUNT(DISTINCT Usuario) >= @UmbralUsuarios
                THEN N'Barrido de usuarios desde una misma IP'
                ELSE N'Posible fuerza bruta' END,
           MAX(Fecha), Cliente,
           CONVERT(nvarchar(20), COUNT(*)) + N' fallos, '
           + CONVERT(nvarchar(20), COUNT(DISTINCT Usuario)) + N' usuarios distintos, desde '
           + CONVERT(nvarchar(19), MIN(Fecha), 120) + N' hasta ' + CONVERT(nvarchar(19), MAX(Fecha), 120),
           N'Identifica la IP. Si no es una aplicación mal configurada, bloquéala en el firewall.'
    FROM #Accesos
    WHERE Exito = 0
    GROUP BY Cliente
    HAVING COUNT(*) >= @UmbralFallos OR COUNT(DISTINCT Usuario) >= @UmbralUsuarios;

    -- Éxito tras muchos fallos (solo si se auditan también los accesos correctos)
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, Evidencia, QueHacer)
    SELECT 1, N'Acceso', N'Acceso CORRECTO después de múltiples fallos',
           MIN(ok.Fecha), ok.Usuario, ok.Cliente,
           CONVERT(nvarchar(20), MAX(f.Fallos)) + N' fallos previos; primer acceso correcto: '
           + CONVERT(nvarchar(19), MIN(ok.Fecha), 120),
           N'Trata la cuenta como comprometida: deshabilítala, cambia la contraseña y revisa su actividad.'
    FROM #Accesos ok
    CROSS APPLY (SELECT COUNT(*) AS Fallos FROM #Accesos a
                 WHERE a.Exito = 0 AND a.Usuario = ok.Usuario AND a.Cliente = ok.Cliente
                   AND a.Fecha < ok.Fecha) f
    WHERE ok.Exito = 1 AND f.Fallos >= @UmbralFallos
    GROUP BY ok.Usuario, ok.Cliente;

    -- Eventos relevantes del registro
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Evidencia, QueHacer)
    SELECT v.Prioridad, v.Categoria, v.Hallazgo, e.Fecha, LEFT(e.Texto, 1000), v.QueHacer
    FROM #ErrorLog e
    CROSS APPLY (SELECT TOP (1) * FROM (VALUES
        (1, N'Configuración', N'Cambio en una opción peligrosa del servidor',
            N'Averigua quién hizo el cambio y por qué; reviértelo si no está justificado.',
            CASE WHEN (e.Texto LIKE N'%onfiguration option%' OR e.Texto LIKE N'%opci_n de configuraci_n%')
                  AND (e.Texto LIKE N'%xp[_]cmdshell%' OR e.Texto LIKE N'%Ole Automation%'
                       OR e.Texto LIKE N'%Ad Hoc Distributed%' OR e.Texto LIKE N'%clr %'
                       OR e.Texto LIKE N'%external scripts%' OR e.Texto LIKE N'%default trace%'
                       OR e.Texto LIKE N'%scan for startup%') THEN 1 ELSE 0 END),
        (3, N'Configuración', N'Cambio en la configuración del servidor',
            N'Confirma que fue un cambio autorizado.',
            CASE WHEN (e.Texto LIKE N'%onfiguration option%' OR e.Texto LIKE N'%opci_n de configuraci_n%')
                  AND e.Texto NOT LIKE N'%show advanced options%' THEN 1 ELSE 0 END),
        (2, N'Ejecución', N'Se cargó la biblioteca de automatización OLE',
            N'Señal de uso de sp_OACreate. Busca quién la ejecutó.',
            CASE WHEN e.Texto LIKE N'%odsole70%' THEN 1 ELSE 0 END),
        (3, N'Evasión', N'Se recicló el ERRORLOG',
            N'Puede ser mantenimiento normal o un intento de ocultar rastros. Verifica.',
            CASE WHEN e.Texto LIKE N'%errorlog has been reinitialized%' THEN 1 ELSE 0 END)
        ) AS r (Prioridad, Categoria, Hallazgo, QueHacer, Aplica)
        WHERE r.Aplica = 1 ORDER BY r.Prioridad) v;
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'ERRORLOG', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

BEGIN TRY
    DECLARE @AuditLevel int;
    EXEC master.dbo.xp_instance_regread N'HKEY_LOCAL_MACHINE',
         N'Software\Microsoft\MSSQLServer\MSSQLServer', N'AuditLevel', @AuditLevel OUTPUT;
    INSERT #Cobertura (Fuente, Estado, Nota)
    VALUES (N'Auditoría de logins',
            CASE WHEN @AuditLevel = 3 THEN N'OK' ELSE N'ATENCIÓN' END,
            CASE @AuditLevel
                 WHEN 0 THEN N'No se registra ningún acceso: la ausencia de fallos NO significa que no los hubo.'
                 WHEN 1 THEN N'Solo se registran accesos correctos; los fallidos no quedan en el ERRORLOG.'
                 WHEN 2 THEN N'Solo se registran fallos; no se puede saber si alguno terminó en acceso correcto.'
                 WHEN 3 THEN N'Se registran accesos correctos y fallidos.'
                 ELSE N'No se pudo determinar el nivel.' END);
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Auditoría de logins', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 2. TRAZA PREDETERMINADA: PERMISOS Y OBJETOS --------------*/
CREATE TABLE #Traza
(   Fecha datetime, EventoId int, Evento nvarchar(128), SubClase int, Usuario nvarchar(256),
    Equipo nvarchar(256), Aplicacion nvarchar(256), BaseDatos nvarchar(256), Objeto nvarchar(256),
    LoginAfectado nvarchar(256), UsuarioAfectado nvarchar(256), Rol nvarchar(256),
    Texto nvarchar(4000) );

BEGIN TRY
    DECLARE @Ruta nvarchar(300) = (SELECT TOP (1) path FROM sys.traces WHERE is_default = 1);
    IF @Ruta IS NULL
        INSERT #Cobertura (Fuente, Estado, Nota)
        VALUES (N'Traza predeterminada', N'NO LEÍDO',
                N'Está desactivada. Si antes estaba activa, alguien pudo apagarla para ocultar rastros.');
    ELSE
    BEGIN
        -- log_123.trc -> log.trc, para leer todos los archivos conservados
        SET @Ruta = LEFT(@Ruta, LEN(@Ruta) - PATINDEX(N'%[\/]%', REVERSE(@Ruta)) + 1) + N'log.trc';

        DECLARE @TrazaDesde datetime =
                (SELECT MIN(StartTime) FROM sys.fn_trace_gettable(@Ruta, DEFAULT));

        INSERT #Traza
        SELECT t.StartTime, t.EventClass, e.name, t.EventSubClass, t.LoginName, t.HostName,
               t.ApplicationName, t.DatabaseName, t.ObjectName, t.TargetLoginName,
               t.TargetUserName, t.RoleName, LEFT(CAST(t.TextData AS nvarchar(max)), 4000)
        FROM sys.fn_trace_gettable(@Ruta, DEFAULT) t
        JOIN sys.trace_events e ON e.trace_event_id = t.EventClass
        WHERE t.StartTime >= @Desde
          AND ( t.EventClass IN (102,103,104,105,106,107,108,109,110,111,115,117,152,153,175)
                OR ( t.EventClass IN (46,47,164)          -- crear, eliminar, modificar objeto
                     AND t.EventSubClass = 1              -- solo confirmados
                     AND ISNULL(t.DatabaseID, 0) <> 2     -- sin tempdb
                     AND ISNULL(t.ObjectType, 0) <> 21587 -- sin estadísticas automáticas
                   ) );

        INSERT #Cobertura (Fuente, DatosDesde, Estado, Nota)
        VALUES (N'Traza predeterminada', @TrazaDesde,
                CASE WHEN @TrazaDesde > @Desde THEN N'PARCIAL' ELSE N'OK' END,
                CASE WHEN @TrazaDesde > @Desde
                     THEN N'Los archivos ya rotaron: lo anterior a esta fecha no está disponible.'
                     ELSE N'Cubre toda la ventana.' END);

        INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, BaseDatos, Evidencia, QueHacer)
        SELECT CASE WHEN EventoId = 108 AND SubClase = 1
                     AND Rol IN (N'sysadmin', N'securityadmin', N'serveradmin') THEN 1
                    WHEN EventoId = 117 THEN 2
                    WHEN EventoId = 104 AND SubClase = 1 THEN 2
                    WHEN EventoId IN (105, 107, 108, 152) THEN 2
                    ELSE 3 END,
               N'Privilegios',
               CASE EventoId
                    WHEN 104 THEN CASE SubClase WHEN 1 THEN N'Login creado' ELSE N'Login eliminado' END
                    WHEN 105 THEN N'Permisos de login modificados'
                    WHEN 106 THEN N'Propiedades de login modificadas'
                    WHEN 107 THEN N'Contraseña de login cambiada'
                    WHEN 108 THEN CASE SubClase WHEN 1 THEN N'Login agregado a un rol de servidor'
                                                ELSE N'Login quitado de un rol de servidor' END
                    WHEN 110 THEN N'Cambio de miembros en un rol de base de datos'
                    WHEN 117 THEN N'Cambio en la auditoría del servidor'
                    WHEN 152 THEN N'Cambio de propietario de una base de datos'
                    ELSE Evento END,
               Fecha, Usuario, LEFT(ISNULL(Equipo, N'?') + N' / ' + ISNULL(Aplicacion, N'?'), 400),
               LEFT(BaseDatos, 128),
               LEFT(N'Afectado: ' + COALESCE(LoginAfectado, UsuarioAfectado, N'-')
               + N' | Rol: ' + ISNULL(Rol, N'-')
               + N' | ' + ISNULL(Texto, N''), 4000),
               N'Confirma con el usuario indicado que el cambio fue suyo y estaba autorizado.'
        FROM #Traza
        WHERE EventoId IN (104,105,106,107,108,110,117,152);

        INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, Evidencia, QueHacer)
        SELECT 2, N'Destrucción', N'Eliminación masiva de objetos', MAX(Fecha), Usuario, MAX(Equipo),
               CONVERT(nvarchar(20), COUNT(*)) + N' objetos eliminados en '
               + CONVERT(nvarchar(20), COUNT(DISTINCT BaseDatos)) + N' base(s) de datos',
               N'Verifica si fue un despliegue o una carga. Si no, protege los backups de inmediato.'
        FROM #Traza WHERE EventoId = 47
        GROUP BY Usuario HAVING COUNT(*) >= @UmbralBorrados;

        -- Cambios de seguridad fuera de horario o en fin de semana
        INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, Evidencia, QueHacer)
        SELECT 3, N'Comportamiento', N'Actividad administrativa fuera de horario', MAX(Fecha), Usuario,
               MAX(Equipo),
               CONVERT(nvarchar(20), COUNT(*)) + N' cambios entre ' + CONVERT(nvarchar(19), MIN(Fecha), 120)
               + N' y ' + CONVERT(nvarchar(19), MAX(Fecha), 120),
               N'Comprueba si corresponde a una ventana de mantenimiento o a un proceso automático.'
        FROM #Traza
        WHERE EventoId NOT IN (115, 175)   -- 175 también lo genera leer la traza
          AND ( DATEPART(HOUR, Fecha) < @HoraInicio OR DATEPART(HOUR, Fecha) >= @HoraFin
                OR (DATEPART(WEEKDAY, Fecha) + @@DATEFIRST) % 7 IN (0, 1) )
        GROUP BY Usuario;
    END;
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Traza predeterminada', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 3. CONSULTAS: INYECCIÓN Y ABUSO --------------------------*/
CREATE TABLE #Consultas
(   Id int IDENTITY PRIMARY KEY, Fuente nvarchar(30), BaseDatos nvarchar(128),
    UltimaEjecucion datetime, Ejecuciones bigint, Filas bigint NULL, Texto nvarchar(max),
    Prioridad tinyint NULL, Tecnicas nvarchar(2000) NULL );

IF @RevisarPlanCache = 1
BEGIN TRY
    INSERT #Consultas (Fuente, BaseDatos, UltimaEjecucion, Ejecuciones, Filas, Texto)
    SELECT N'Caché de planes', DB_NAME(COALESCE(t.dbid, a.dbid)), q.Ultima, q.Ejecuciones, q.Filas, t.text
    FROM (SELECT sql_handle, MAX(plan_handle) AS plan_handle, MAX(last_execution_time) AS Ultima,
                 MAX(execution_count) AS Ejecuciones, SUM(total_rows) AS Filas
          FROM sys.dm_exec_query_stats
          WHERE last_execution_time >= @Desde
          GROUP BY sql_handle) q
    CROSS APPLY sys.dm_exec_sql_text(q.sql_handle) t
    OUTER APPLY (SELECT TOP (1) TRY_CONVERT(int, pa.value) AS dbid
                 FROM sys.dm_exec_plan_attributes(q.plan_handle) pa
                 WHERE pa.attribute = N'dbid') a
    WHERE (@MiHandle IS NULL OR q.sql_handle <> @MiHandle)
      AND ISNULL(t.dbid, 0) <> 32767
      AND EXISTS (SELECT 1 FROM #Patrones p
                  WHERE t.text COLLATE Latin1_General_CI_AI LIKE p.Patron)
    OPTION (MAXDOP 1);

    INSERT #Cobertura (Fuente, DatosDesde, Estado, Nota)
    SELECT N'Caché de planes', MIN(creation_time), N'PARCIAL',
           N'Solo conserva lo que sigue en memoria; una consulta ausente aquí pudo haberse ejecutado.'
    FROM sys.dm_exec_query_stats;
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Caché de planes', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

IF @RevisarQueryStore = 1 AND @VersionMayor >= 13
BEGIN
    DECLARE @ConQS int = 0;
    CREATE TABLE #BDQS (Nombre sysname);
    BEGIN TRY
        EXEC sys.sp_executesql N'INSERT #BDQS (Nombre)
             SELECT name FROM sys.databases
             WHERE is_query_store_on = 1 AND state = 0 AND HAS_DBACCESS(name) = 1;';
    END TRY
    BEGIN CATCH
        INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Query Store', N'NO LEÍDO', ERROR_MESSAGE());
    END CATCH;

    SET @sql = N'
        INSERT #Consultas (Fuente, BaseDatos, UltimaEjecucion, Ejecuciones, Filas, Texto)
        SELECT N''Query Store'', DB_NAME(), DATEADD(MINUTE, @DifUTC, r.Ultima), r.Ejecuciones, r.Filas,
               t.query_sql_text
        FROM sys.query_store_query_text t
        JOIN (SELECT q.query_text_id, MAX(CAST(rs.last_execution_time AS datetime2(0))) AS Ultima,
                     SUM(rs.count_executions) AS Ejecuciones,
                     CONVERT(bigint, SUM(rs.avg_rowcount * rs.count_executions)) AS Filas
              FROM sys.query_store_query q
              JOIN sys.query_store_plan p ON p.query_id = q.query_id
              JOIN sys.query_store_runtime_stats rs ON rs.plan_id = p.plan_id
              WHERE rs.last_execution_time >= TODATETIMEOFFSET(@DesdeUTC, 0)
              GROUP BY q.query_text_id) r ON r.query_text_id = t.query_text_id
        WHERE EXISTS (SELECT 1 FROM #Patrones pt
                      WHERE t.query_sql_text COLLATE Latin1_General_CI_AI LIKE pt.Patron)
        OPTION (MAXDOP 1);';

    DECLARE cQS CURSOR LOCAL FAST_FORWARD FOR SELECT Nombre FROM #BDQS;
    OPEN cQS; FETCH NEXT FROM cQS INTO @BD;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY
            SET @proc = QUOTENAME(@BD) + N'.sys.sp_executesql';
            EXEC @proc @sql, N'@DesdeUTC datetime, @DifUTC int', @DesdeUTC, @DifUTC;
            SET @ConQS += 1;
        END TRY
        BEGIN CATCH
            INSERT #Cobertura (Fuente, Estado, Nota)
            VALUES (N'Query Store: ' + LEFT(@BD, 80), N'NO LEÍDO', ERROR_MESSAGE());
        END CATCH;
        FETCH NEXT FROM cQS INTO @BD;
    END;
    CLOSE cQS; DEALLOCATE cQS;
    DROP TABLE #BDQS;

    INSERT #Cobertura (Fuente, Estado, Nota)
    VALUES (N'Query Store', CASE WHEN @ConQS > 0 THEN N'OK' ELSE N'ATENCIÓN' END,
            CONVERT(nvarchar(10), @ConQS) + N' base(s) de datos leídas. Es la mejor fuente histórica de consultas.');
END;

BEGIN TRY
    UPDATE c
    SET Prioridad = CASE WHEN m.Fuertes >= 3 THEN 1 ELSE m.Minima END,
        Tecnicas  = LEFT(STUFF((SELECT DISTINCT N'; ' + p.Tecnica FROM #Patrones p
                           WHERE c.Texto COLLATE Latin1_General_CI_AI LIKE p.Patron
                           FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 2, N''), 2000)
    FROM #Consultas c
    CROSS APPLY (SELECT MIN(p.Prioridad) AS Minima,
                        COUNT(DISTINCT CASE WHEN p.Prioridad <= 2 THEN p.Tecnica END) AS Fuertes
                 FROM #Patrones p
                 WHERE c.Texto COLLATE Latin1_General_CI_AI LIKE p.Patron) m;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Origen, BaseDatos, Evidencia, QueHacer)
    SELECT TOP (200) Prioridad, N'Inyección / abuso', LEFT(Tecnicas, 400), UltimaEjecucion,
           Fuente, BaseDatos, LEFT(Texto, 1500),
           N'Revisa el texto completo en el resultado 4. Descarta primero scripts de administración y monitoreo.'
    FROM #Consultas
    WHERE Prioridad <= 3
    ORDER BY Prioridad, UltimaEjecucion DESC;
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Clasificación de consultas', N'ERROR', ERROR_MESSAGE());
END CATCH;

/*----------------- 4. CONFIGURACIÓN DE RIESGO -------------------------------*/
BEGIN TRY
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Evidencia, QueHacer)
    SELECT CASE WHEN name IN (N'xp_cmdshell', N'Ole Automation Procedures') THEN 2 ELSE 3 END,
           N'Configuración', N'Opción de riesgo activada: ' + name,
           N'Valor en uso: ' + CONVERT(nvarchar(20), value_in_use),
           N'Si ninguna aplicación la necesita, planifica desactivarla.'
    FROM sys.configurations
    WHERE CONVERT(int, value_in_use) = 1
      AND name IN (N'xp_cmdshell', N'Ole Automation Procedures', N'Ad Hoc Distributed Queries',
                   N'clr enabled', N'cross db ownership chaining', N'external scripts enabled',
                   N'scan for startup procs');

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Evidencia, QueHacer)
    SELECT 3, N'Configuración', N'Protección desactivada: ' + name, N'Valor en uso: 0',
           N'Vuelve a activarla salvo que haya una razón documentada.'
    FROM sys.configurations
    WHERE CONVERT(int, value_in_use) = 0 AND name IN (N'default trace enabled', N'clr strict security');

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, BaseDatos, Usuario, Evidencia, QueHacer)
    SELECT 2, N'Configuración', N'TRUSTWORTHY activo con propietario sysadmin', name,
           SUSER_SNAME(owner_sid), N'Un db_owner de esta base puede escalar a sysadmin.',
           N'Desactiva TRUSTWORTHY o cambia el propietario a una cuenta sin privilegios.'
    FROM sys.databases
    WHERE is_trustworthy_on = 1 AND name <> N'msdb'
      AND IS_SRVROLEMEMBER('sysadmin', SUSER_SNAME(owner_sid)) = 1;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, BaseDatos, Evidencia, QueHacer)
    SELECT 3, N'Bases de datos', N'Base de datos creada o restaurada en la ventana', create_date, name,
           N'Propietario: ' + ISNULL(SUSER_SNAME(owner_sid), N'desconocido'),
           N'Confirma que es esperada: puede usarse para copiar datos o dejar mensajes de extorsión.'
    FROM sys.databases WHERE create_date >= @Desde AND name <> N'tempdb';

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, BaseDatos, Evidencia, QueHacer)
    SELECT 2, N'Disponibilidad', N'Base de datos en estado anómalo', name, state_desc,
           N'Revisa el ERRORLOG. En SUSPECT o RECOVERY_PENDING descarta cifrado o borrado de archivos.'
    FROM sys.databases WHERE state IN (3, 4, 5);

    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Configuración y bases de datos', N'OK', NULL);
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Configuración y bases de datos', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 5. LOGINS Y PRIVILEGIOS ----------------------------------*/
BEGIN TRY
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Evidencia, QueHacer)
    SELECT CASE WHEN IS_SRVROLEMEMBER('sysadmin', name) = 1 THEN 1
                WHEN create_date >= @Desde THEN 2 ELSE 3 END,
           N'Logins',
           CASE WHEN create_date >= @Desde THEN N'Login creado en la ventana'
                ELSE N'Login modificado en la ventana' END
           + CASE WHEN IS_SRVROLEMEMBER('sysadmin', name) = 1 THEN N' (es sysadmin)' ELSE N'' END,
           modify_date, name,
           type_desc + N' | creado ' + CONVERT(nvarchar(19), create_date, 120)
           + N' | modificado ' + CONVERT(nvarchar(19), modify_date, 120)
           + N' | deshabilitado: ' + CONVERT(nvarchar(1), is_disabled),
           N'Si nadie lo reconoce, deshabilítalo (no lo borres: es evidencia).'
    FROM sys.server_principals
    WHERE type IN ('S','U','G','C','K','E','X') AND name NOT LIKE N'##%'
      AND (create_date >= @Desde OR modify_date >= @Desde);

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Usuario, Evidencia, QueHacer)
    SELECT 4, N'Logins', N'Miembro de sysadmin: confirma que debe serlo', p.name,
           p.type_desc + N' | creado ' + CONVERT(nvarchar(19), p.create_date, 120),
           N'Revisa la lista completa; cualquier nombre desconocido es crítico.'
    FROM sys.server_role_members rm
    JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id AND r.name = N'sysadmin'
    JOIN sys.server_principals p ON p.principal_id = rm.member_principal_id
    WHERE p.is_disabled = 0;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Usuario, Evidencia, QueHacer)
    SELECT 3, N'Logins', N'Permiso de servidor equivalente a administrador', p.name,
           sp.state_desc + N' ' + sp.permission_name, N'Retira el permiso si no está justificado.'
    FROM sys.server_permissions sp
    JOIN sys.server_principals p ON p.principal_id = sp.grantee_principal_id
    WHERE sp.state IN ('G','W') AND p.name NOT LIKE N'##%' AND p.name NOT LIKE N'NT %'
      AND sp.permission_name IN (N'CONTROL SERVER', N'ALTER ANY LOGIN', N'IMPERSONATE ANY LOGIN',
                                 N'IMPERSONATE', N'UNSAFE ASSEMBLY', N'ALTER ANY SERVER AUDIT');

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Usuario, Evidencia, QueHacer)
    SELECT CASE WHEN is_disabled = 1 THEN 4 ELSE 1 END, N'Logins',
           N'Contraseña vacía o igual al nombre de usuario', name,
           N'Deshabilitado: ' + CONVERT(nvarchar(1), is_disabled),
           N'Cambia la contraseña de inmediato.'
    FROM sys.sql_logins
    WHERE name NOT LIKE N'##%'
      AND (PWDCOMPARE(N'', password_hash) = 1 OR PWDCOMPARE(name, password_hash) = 1);

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Usuario, Evidencia, QueHacer)
    SELECT 3, N'Logins', N'La cuenta sa está habilitada', name, N'SID 0x01',
           N'Es el primer objetivo de la fuerza bruta. Planifica deshabilitarla.'
    FROM sys.server_principals WHERE sid = 0x01 AND is_disabled = 0;

    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Logins y privilegios', N'OK', NULL);
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Logins y privilegios', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 6. OBJETOS Y USUARIOS EN CADA BASE DE DATOS --------------*/
CREATE TABLE #Objetos
(   BaseDatos nvarchar(128), Objeto nvarchar(300), Tipo nvarchar(60), Creado datetime,
    Modificado datetime, Sospechoso bit, Definicion nvarchar(max) );

SET @sql = N'
    INSERT #Objetos (BaseDatos, Objeto, Tipo, Creado, Modificado, Sospechoso, Definicion)
    SELECT DB_NAME(), ISNULL(SCHEMA_NAME(o.schema_id) + N''.'', N'''') + o.name, o.type_desc,
           o.create_date, o.modify_date,
           CASE WHEN EXISTS (SELECT 1 FROM #Patrones p WHERE p.Prioridad <= 2
                AND m.definition COLLATE Latin1_General_CI_AI LIKE p.Patron) THEN 1 ELSE 0 END,
           m.definition
    FROM sys.objects o LEFT JOIN sys.sql_modules m ON m.object_id = o.object_id
    WHERE o.is_ms_shipped = 0
      AND ( (o.type IN (''P'',''PC'',''FN'',''IF'',''TF'',''FS'',''FT'',''TR'',''TA'',''V'',''X'',''SN'')
             AND o.modify_date >= @Desde)
            OR (o.type = ''U'' AND o.create_date >= @Desde) );

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, BaseDatos, Evidencia, QueHacer)
    SELECT 2, N''Persistencia'', N''Desencadenador DDL de base de datos nuevo o modificado'', modify_date,
           DB_NAME(), name + N'' | deshabilitado: '' + CONVERT(nvarchar(1), is_disabled),
           N''Revisa su código.''
    FROM sys.triggers WHERE parent_class = 0 AND is_ms_shipped = 0 AND modify_date >= @Desde;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, BaseDatos, Evidencia, QueHacer)
    SELECT 3, N''Usuarios de BD'', N''Usuario de base de datos creado en la ventana'', create_date, name,
           DB_NAME(), type_desc, N''Confirma que fue un alta autorizada.''
    FROM sys.database_principals
    WHERE type IN (''S'',''U'',''G'',''C'',''K'',''E'',''X'') AND principal_id > 4
      AND name NOT LIKE N''##%'' AND create_date >= @Desde;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, BaseDatos, Evidencia, QueHacer)
    SELECT CASE WHEN create_date >= @Desde THEN 1 ELSE 3 END, N''Persistencia'',
           N''Ensamblado CLR '' + CASE WHEN create_date >= @Desde THEN N''cargado en la ventana''
                                     ELSE N''con permisos elevados'' END,
           create_date, DB_NAME(), name + N'' | '' + permission_set_desc COLLATE DATABASE_DEFAULT,
           N''Verifica su origen: permite ejecutar código .NET dentro del servidor.''
    FROM sys.assemblies
    WHERE is_user_defined = 1 AND (create_date >= @Desde OR permission_set > 1);

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, BaseDatos, Evidencia, QueHacer)
    SELECT 2, N''Cifrado'', N''Clave simétrica creada en la ventana'', create_date, DB_NAME(), name,
           N''Si no es un cambio conocido, podría ser preparación de un secuestro de datos.''
    FROM sys.symmetric_keys WHERE create_date >= @Desde;

    IF DB_ID() > 4
        INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, BaseDatos, Evidencia, QueHacer)
        SELECT 3, N''Usuarios de BD'', N''El usuario guest tiene acceso'', DB_NAME(),
               N''Cualquier login puede entrar a esta base.'', N''Planifica REVOKE CONNECT FROM guest.''
        FROM sys.database_permissions
        WHERE grantee_principal_id = 2 AND type = ''CO'' AND state IN (''G'',''W'');';

DECLARE @BDLeidas int = 0;
DECLARE cBD CURSOR LOCAL FAST_FORWARD FOR
    SELECT name FROM sys.databases
    WHERE state = 0 AND name <> N'tempdb' AND HAS_DBACCESS(name) = 1;
OPEN cBD; FETCH NEXT FROM cBD INTO @BD;
WHILE @@FETCH_STATUS = 0
BEGIN
    BEGIN TRY
        SET @proc = QUOTENAME(@BD) + N'.sys.sp_executesql';
        EXEC @proc @sql, N'@Desde datetime', @Desde;
        SET @BDLeidas += 1;
    END TRY
    BEGIN CATCH
        INSERT #Cobertura (Fuente, Estado, Nota)
        VALUES (N'Objetos: ' + LEFT(@BD, 85), N'NO LEÍDO', ERROR_MESSAGE());
    END CATCH;
    FETCH NEXT FROM cBD INTO @BD;
END;
CLOSE cBD; DEALLOCATE cBD;

INSERT #Cobertura (Fuente, Estado, Nota)
SELECT N'Objetos por base de datos', CASE WHEN COUNT(*) > @BDLeidas THEN N'PARCIAL' ELSE N'OK' END,
       CONVERT(nvarchar(10), @BDLeidas) + N' de ' + CONVERT(nvarchar(10), COUNT(*)) + N' bases leídas.'
FROM sys.databases WHERE name <> N'tempdb';

INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, BaseDatos, Evidencia, QueHacer)
SELECT 2, N'Código', N'Objeto nuevo o modificado con código sospechoso', Modificado, BaseDatos,
       LEFT(Tipo + N' ' + Objeto + N' | ' + ISNULL(Definicion, N''), 1500),
       N'Compáralo con la versión de tu control de código.'
FROM #Objetos WHERE Sospechoso = 1;

INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, BaseDatos, Evidencia, QueHacer)
SELECT 3, N'Código', N'Objetos creados o modificados', MAX(Modificado), BaseDatos,
       CONVERT(nvarchar(20), COUNT(*)) + N' objetos (detalle en el resultado 6)',
       N'Contrasta con los despliegues de estos días. Presta atención a los desencadenadores.'
FROM #Objetos WHERE Sospechoso = 0 GROUP BY BaseDatos;

/*----------------- 7. PERSISTENCIA: AGENTE, INICIO, SERVIDORES VINCULADOS ---*/
BEGIN TRY
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, BaseDatos, Evidencia, QueHacer)
    SELECT CASE WHEN x.Descarga = 1 THEN 1
                WHEN x.Reciente = 1 AND (x.Externo = 1 OR x.Patron = 1) THEN 2 ELSE 3 END,
           N'Persistencia',
           CASE WHEN x.Descarga = 1 THEN N'Trabajo del Agente con comando de descarga u ofuscado'
                ELSE N'Trabajo del Agente creado o modificado' END,
           j.date_modified, SUSER_SNAME(j.owner_sid), s.database_name,
           LEFT(N'Trabajo: ' + j.name + N' | Paso ' + ISNULL(CONVERT(nvarchar(10), s.step_id), N'-')
           + N' (' + ISNULL(s.subsystem, N'-') + N'): ' + ISNULL(s.command, N''), 3000),
           N'Confirma quién lo creó. Si es ilegítimo, deshabilítalo y conserva su definición.'
    FROM msdb.dbo.sysjobs j
    LEFT JOIN msdb.dbo.sysjobsteps s ON s.job_id = j.job_id
    CROSS APPLY (SELECT
        CASE WHEN j.date_created >= @Desde OR j.date_modified >= @Desde THEN 1 ELSE 0 END AS Reciente,
        CASE WHEN s.subsystem IN (N'CmdExec', N'PowerShell', N'ActiveScripting') THEN 1 ELSE 0 END AS Externo,
        CASE WHEN EXISTS (SELECT 1 FROM #Patrones p WHERE p.Prioridad <= 2
                  AND s.command COLLATE Latin1_General_CI_AI LIKE p.Patron) THEN 1 ELSE 0 END AS Patron,
        CASE WHEN s.command LIKE N'%-enc%' AND s.command LIKE N'%powershell%' THEN 1
             WHEN s.command LIKE N'%DownloadString%' OR s.command LIKE N'%DownloadFile%' THEN 1
             WHEN s.command LIKE N'%certutil%' OR s.command LIKE N'%bitsadmin%' THEN 1
             ELSE 0 END AS Descarga) x
    WHERE x.Reciente = 1 OR x.Descarga = 1;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Evidencia, QueHacer)
    SELECT 2, N'Persistencia', N'Procedimiento que se ejecuta al iniciar SQL Server', modify_date, name,
           N'Revisa su código: es una técnica habitual para sobrevivir a reinicios.'
    FROM master.sys.procedures WHERE OBJECTPROPERTY(object_id, 'ExecIsStartup') = 1;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Evidencia, QueHacer)
    SELECT CASE WHEN modify_date >= @Desde THEN 1 ELSE 4 END, N'Persistencia',
           N'Desencadenador a nivel de servidor'
           + CASE WHEN modify_date >= @Desde THEN N' nuevo o modificado' ELSE N'' END,
           modify_date, name + N' | deshabilitado: ' + CONVERT(nvarchar(1), is_disabled),
           N'Revisa su código en sys.server_sql_modules.'
    FROM sys.server_triggers WHERE is_ms_shipped = 0;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Evidencia, QueHacer)
    SELECT CASE WHEN modify_date >= @Desde THEN 2 ELSE 4 END, N'Movimiento lateral',
           N'Servidor vinculado' + CASE WHEN modify_date >= @Desde THEN N' nuevo o modificado' ELSE N'' END,
           modify_date, LEFT(name + N' -> ' + ISNULL(data_source, N'-') + N' | RPC out: '
           + CONVERT(nvarchar(1), is_rpc_out_enabled), 1000),
           N'Confirma que se usa. Si hubo intrusión, revisa también el servidor de destino.'
    FROM sys.servers WHERE is_linked = 1;

    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Agente y persistencia', N'OK', NULL);
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Agente y persistencia', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 8. BACKUPS Y RESTAURACIONES (EXTRACCIÓN DE DATOS) --------*/
CREATE TABLE #Backups
(   Fecha datetime, BaseDatos nvarchar(128), Usuario nvarchar(128), Equipo nvarchar(128),
    SoloCopia bit, Destino nvarchar(300), Carpeta nvarchar(300) );

BEGIN TRY
    INSERT #Backups (Fecha, BaseDatos, Usuario, Equipo, SoloCopia, Destino, Carpeta)
    SELECT s.backup_finish_date, s.database_name, s.user_name, s.machine_name, s.is_copy_only,
           f.physical_device_name,
           CASE WHEN PATINDEX(N'%[\/]%', f.physical_device_name) > 0
                THEN LEFT(f.physical_device_name, LEN(f.physical_device_name)
                     - PATINDEX(N'%[\/]%', REVERSE(f.physical_device_name))) END
    FROM msdb.dbo.backupset s
    JOIN msdb.dbo.backupmediafamily f ON f.media_set_id = s.media_set_id
    WHERE ISNULL(f.device_type, 0) NOT IN (7, 107);        -- sin dispositivos virtuales

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, BaseDatos, Evidencia, QueHacer)
    SELECT CASE WHEN n.Nuevo = 1 THEN 2 ELSE 3 END, N'Extracción de datos',
           CASE WHEN n.Nuevo = 1 THEN N'Backup hacia una ubicación no usada antes'
                ELSE N'Backup de solo copia (COPY_ONLY)' END,
           MAX(b.Fecha), b.Usuario, b.Equipo, b.BaseDatos,
           LEFT(CONVERT(nvarchar(10), COUNT(*)) + N' backup(s). Último destino: ' + MAX(b.Destino), 2000),
           N'Confirma quién lo hizo y quién tiene acceso al destino.'
    FROM #Backups b
    LEFT JOIN (SELECT Carpeta, MIN(Fecha) AS Primera FROM #Backups GROUP BY Carpeta) c
           ON c.Carpeta = b.Carpeta
    LEFT JOIN (SELECT BaseDatos, MIN(Fecha) AS Primera FROM #Backups GROUP BY BaseDatos) d
           ON d.BaseDatos = b.BaseDatos
    CROSS APPLY (SELECT CASE WHEN c.Primera >= @Desde AND d.Primera < @Desde
                             THEN 1 ELSE 0 END AS Nuevo) n
    WHERE b.Fecha >= @Desde AND (n.Nuevo = 1 OR b.SoloCopia = 1)
    GROUP BY n.Nuevo, b.Usuario, b.Equipo, b.BaseDatos;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, BaseDatos, Evidencia, QueHacer)
    SELECT 3, N'Bases de datos', N'Restauración en la ventana', restore_date, user_name,
           destination_database_name, N'Tipo: ' + ISNULL(restore_type, N'?'),
           N'Confirma que fue autorizada.'
    FROM msdb.dbo.restorehistory WHERE restore_date >= @Desde AND ISNULL(restore_type, '') <> 'L';

    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Historial de backups', N'OK', NULL);
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Historial de backups', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 9. SESIONES ACTUALES -------------------------------------*/
CREATE TABLE #Sesiones
(   Sesion int, Usuario nvarchar(256), EsSysadmin int, Equipo nvarchar(256), IP nvarchar(60),
    Programa nvarchar(256), BaseDatos nvarchar(128), Conectado datetime, UltimaPeticion datetime,
    Estado nvarchar(30), LecturasLogicas bigint, Cifrado nvarchar(40), Consulta nvarchar(max) );

BEGIN TRY
    INSERT #Sesiones
    SELECT s.session_id, s.login_name, IS_SRVROLEMEMBER('sysadmin', s.login_name), s.host_name,
           c.client_net_address, s.program_name, DB_NAME(r.database_id), s.login_time,
           s.last_request_start_time, s.status, s.logical_reads, c.encrypt_option, t.text
    FROM sys.dm_exec_sessions s
    OUTER APPLY (SELECT TOP (1) * FROM sys.dm_exec_connections x
                 WHERE x.session_id = s.session_id ORDER BY x.connect_time) c
    LEFT JOIN sys.dm_exec_requests r ON r.session_id = s.session_id
    OUTER APPLY sys.dm_exec_sql_text(COALESCE(r.sql_handle, c.most_recent_sql_handle)) t
    WHERE s.is_user_process = 1 AND s.session_id <> @@SPID;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, Evidencia, QueHacer)
    SELECT 1, N'Sesiones', N'Sesión con nombre de herramienta de ataque', Conectado, Usuario,
           LEFT(ISNULL(IP, N'?') + N' / ' + ISNULL(Equipo, N'?'), 400),
           N'Sesión ' + CONVERT(nvarchar(10), Sesion) + N' | Programa: ' + ISNULL(Programa, N'-'),
           N'Guarda la evidencia y corta la conexión.'
    FROM #Sesiones
    WHERE Programa LIKE N'%sqlmap%' OR Programa LIKE N'%metasploit%' OR Programa LIKE N'%nmap%'
       OR Programa LIKE N'%impacket%' OR Programa LIKE N'%hydra%' OR Programa LIKE N'%PowerUpSQL%'
       OR Equipo LIKE N'%kali%' OR Equipo LIKE N'%parrot%';

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Usuario, Evidencia, QueHacer)
    SELECT 3, N'Comportamiento', N'Login conectado desde varias IP a la vez', Usuario,
           CONVERT(nvarchar(10), COUNT(DISTINCT IP)) + N' IP distintas, '
           + CONVERT(nvarchar(10), COUNT(*)) + N' sesiones',
           N'Normal en cuentas de aplicación; sospechoso en cuentas personales.'
    FROM #Sesiones WHERE IP <> N'<local machine>'
    GROUP BY Usuario HAVING COUNT(DISTINCT IP) >= 3;

    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Usuario, Origen, Evidencia, QueHacer)
    SELECT 3, N'Sesiones', N'Sesión remota con privilegios de sysadmin', MAX(Conectado), Usuario,
           LEFT(ISNULL(IP, N'?') + N' / ' + ISNULL(Equipo, N'?'), 400),
           CONVERT(nvarchar(10), COUNT(*)) + N' sesión(es) | Programa: ' + ISNULL(MAX(Programa), N'-'),
           N'Confirma que esa persona o servicio está trabajando ahora desde ese equipo.'
    FROM #Sesiones WHERE EsSysadmin = 1 AND IP <> N'<local machine>'
    GROUP BY Usuario, IP, Equipo;

    INSERT #Cobertura (Fuente, Estado, Nota)
    VALUES (N'Sesiones', N'OK', N'Solo muestra las conexiones de este momento, no las de días anteriores.');
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'Sesiones', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*----------------- 10. SQL SERVER AUDIT (SI EXISTE) -------------------------*/
CREATE TABLE #Auditoria
(   Fecha datetime, Accion nvarchar(10), DescripcionAccion nvarchar(128), Exito bit,
    Usuario nvarchar(256), BaseDatos nvarchar(256), Objeto nvarchar(256), Sentencia nvarchar(4000) );

BEGIN TRY
    INSERT #Hallazgos (Prioridad, Categoria, Hallazgo, Fecha, Evidencia, QueHacer)
    SELECT CASE WHEN modify_date >= @Desde THEN 1 ELSE 3 END, N'Evasión',
           N'Auditoría de servidor deshabilitada', modify_date, name,
           N'Averigua quién la apagó y vuelve a activarla.'
    FROM sys.server_audits WHERE is_state_enabled = 0;

    IF NOT EXISTS (SELECT 1 FROM sys.server_file_audits)
        INSERT #Cobertura (Fuente, Estado, Nota)
        VALUES (N'SQL Server Audit', N'NO EXISTE',
                N'No hay auditoría a archivo. Para registrar a partir de ahora, usa el script 02.');
    ELSE
    BEGIN
        DECLARE @RutaAud nvarchar(400);
        DECLARE cAud CURSOR LOCAL FAST_FORWARD FOR
            SELECT DISTINCT log_file_path FROM sys.server_file_audits;
        OPEN cAud; FETCH NEXT FROM cAud INTO @RutaAud;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            BEGIN TRY
                SET @RutaAud = @RutaAud
                    + CASE WHEN RIGHT(@RutaAud, 1) IN (N'\', N'/') THEN N''
                           WHEN CHARINDEX(N'/', @RutaAud) > 0 THEN N'/' ELSE N'\' END
                    + N'*.sqlaudit';
                INSERT #Auditoria
                SELECT TOP (5000) DATEADD(MINUTE, @DifUTC, a.event_time), a.action_id,
                       (SELECT TOP (1) d.name FROM sys.dm_audit_actions d 
                        WHERE d.action_id COLLATE DATABASE_DEFAULT = a.action_id COLLATE DATABASE_DEFAULT),
                       a.succeeded, a.server_principal_name, a.database_name, a.object_name,
                       LEFT(a.statement, 4000)
                FROM sys.fn_get_audit_file(@RutaAud, DEFAULT, DEFAULT) a
                WHERE a.event_time >= @DesdeUTC
                ORDER BY a.succeeded, a.event_time DESC;
                INSERT #Cobertura (Fuente, Estado, Nota)
                VALUES (N'SQL Server Audit', N'OK',
                        N'Máximo 5000 eventos por ruta, primero los fallidos. Ruta: ' + @RutaAud);
            END TRY
            BEGIN CATCH
                INSERT #Cobertura (Fuente, Estado, Nota)
                VALUES (N'SQL Server Audit', N'NO LEÍDO', ERROR_MESSAGE());
            END CATCH;
            FETCH NEXT FROM cAud INTO @RutaAud;
        END;
        CLOSE cAud; DEALLOCATE cAud;
    END;
END TRY
BEGIN CATCH
    INSERT #Cobertura (Fuente, Estado, Nota) VALUES (N'SQL Server Audit', N'NO LEÍDO', ERROR_MESSAGE());
END CATCH;

/*============================== RESULTADOS ==================================*/
SELECT N'1. COBERTURA' AS Resultado, Fuente, Estado, DatosDesde, Nota
FROM #Cobertura ORDER BY Id;

SELECT N'2. HALLAZGOS' AS Resultado,
       CASE Prioridad WHEN 1 THEN N'1 - CRÍTICA' WHEN 2 THEN N'2 - ALTA'
                      WHEN 3 THEN N'3 - MEDIA' ELSE N'4 - INFORMATIVA' END AS Prioridad,
       Categoria, Hallazgo, Fecha, Usuario, Origen, BaseDatos, Evidencia, QueHacer
FROM #Hallazgos h ORDER BY h.Prioridad, h.Fecha DESC;

SELECT TOP (500) N'3. LOGINS FALLIDOS' AS Resultado, Cliente AS IP, Usuario, COUNT(*) AS Fallos,
       MIN(Fecha) AS Primero, MAX(Fecha) AS Ultimo, MAX(Texto) AS EjemploMensaje
FROM #Accesos WHERE Exito = 0
GROUP BY Cliente, Usuario ORDER BY COUNT(*) DESC;

SELECT TOP (500) N'4. CONSULTAS SOSPECHOSAS' AS Resultado, Prioridad, Tecnicas, Fuente, BaseDatos,
       UltimaEjecucion, Ejecuciones, Filas, Texto
FROM #Consultas ORDER BY Prioridad, UltimaEjecucion DESC;

SELECT TOP (2000) N'5. CAMBIOS (TRAZA)' AS Resultado, Fecha, Evento, Usuario, Equipo, Aplicacion,
       BaseDatos, Objeto, LoginAfectado, UsuarioAfectado, Rol, Texto
FROM #Traza ORDER BY Fecha DESC;

SELECT N'6. OBJETOS' AS Resultado, BaseDatos, Objeto, Tipo, Creado, Modificado, Sospechoso, Definicion
FROM #Objetos ORDER BY Sospechoso DESC, Modificado DESC;

SELECT N'7. SESIONES' AS Resultado, * FROM #Sesiones ORDER BY EsSysadmin DESC, LecturasLogicas DESC;

BEGIN TRY
    SELECT TOP (25) N'8. MÁS FILAS DEVUELTAS' AS Resultado, q.max_rows AS MaxFilasPorEjecucion,
           q.total_rows AS FilasTotales, q.execution_count AS Ejecuciones,
           q.last_execution_time AS UltimaEjecucion, DB_NAME(t.dbid) AS BaseDatosObjeto, t.text AS Texto
    FROM (SELECT TOP (25) sql_handle, max_rows, total_rows, execution_count, last_execution_time
          FROM sys.dm_exec_query_stats
          WHERE last_execution_time >= @Desde ORDER BY max_rows DESC) q
    OUTER APPLY sys.dm_exec_sql_text(q.sql_handle) t
    ORDER BY q.max_rows DESC;
END TRY
BEGIN CATCH
    SELECT N'8. MÁS FILAS DEVUELTAS' AS Resultado, ERROR_MESSAGE() AS Error;
END CATCH;

SELECT N'9. SQL SERVER AUDIT' AS Resultado, * FROM #Auditoria ORDER BY Fecha DESC;
GO
