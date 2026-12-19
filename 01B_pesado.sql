/*==============================================================================
  01B_pesado.sql  -  ERRORLOG y búsqueda de inyecciones, 72 horas (SOLO LECTURA)
  SQL Server 2012 o posterior. Ejecútalo DESPUÉS de 01A, con poca carga.

  Muestra cada parte en cuanto termina. El avance se ve en "Messages".
  Para ejecutar solo una parte, pon las otras en 0.
  Límites para que no se eternice:
    - Omite los ERRORLOG más grandes que MaxMB (te avisa cuáles).
    - Revisa las MaxConsultas más recientes, y de cada una los primeros y los
      últimos 4000 caracteres.
==============================================================================*/
USE master;
GO
SET NOCOUNT ON;
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;
SET DEADLOCK_PRIORITY LOW;
SET LOCK_TIMEOUT 5000;
IF OBJECT_ID('tempdb..#P')         IS NOT NULL DROP TABLE #P;
IF OBJECT_ID('tempdb..#Archivos')  IS NOT NULL DROP TABLE #Archivos;
IF OBJECT_ID('tempdb..#Log')       IS NOT NULL DROP TABLE #Log;
IF OBJECT_ID('tempdb..#Patrones')  IS NOT NULL DROP TABLE #Patrones;
IF OBJECT_ID('tempdb..#Textos')    IS NOT NULL DROP TABLE #Textos;
IF OBJECT_ID('tempdb..#BDQS')      IS NOT NULL DROP TABLE #BDQS;
GO
CREATE TABLE #P (Desde datetime, MaxMB int, MaxConsultas int,
                 HacerErrorlog bit, HacerCache bit, HacerQueryStore bit);
INSERT #P VALUES (DATEADD(HOUR, -72, GETDATE()),
                  200,       -- MaxMB por archivo ERRORLOG
                  3000,      -- MaxConsultas (caché, y por cada base en Query Store)
                  1, 1, 1);  -- ERRORLOG, caché de planes, Query Store (1 = sí, 0 = no)
GO

/*-------------------------------- 1. ERRORLOG -------------------------------*/
IF (SELECT HacerErrorlog FROM #P) = 1
BEGIN
    DECLARE @m nvarchar(300) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  1. ERRORLOG: lista de archivos';
    RAISERROR(@m, 0, 1) WITH NOWAIT;
    DECLARE @Desde datetime, @MaxMB int, @Num int;
    SELECT @Desde = Desde, @MaxMB = MaxMB FROM #P;
    CREATE TABLE #Archivos (Num int, Fecha nvarchar(100), Bytes bigint);
    CREATE TABLE #Log (Fecha datetime, Proceso nvarchar(100), Texto nvarchar(max));
    BEGIN TRY
        INSERT #Archivos EXEC master.dbo.xp_enumerrorlogs;
        SELECT N'1A. ARCHIVOS ERRORLOG' AS Resultado, Num, Fecha AS UltimaEscritura,
               CONVERT(decimal(18,1), Bytes / 1048576.0) AS MB,
               CASE WHEN Num > 0 AND TRY_CONVERT(datetime, Fecha, 101) < @Desde THEN N'Fuera de las 72 h'
                    WHEN Bytes / 1048576 > @MaxMB THEN N'OMITIDO por tamaño: revísalo aparte'
                    ELSE N'Se lee' END AS Estado
        FROM #Archivos ORDER BY Num;
        RAISERROR(N' ', 0, 1) WITH NOWAIT;

        DECLARE cL CURSOR LOCAL FAST_FORWARD FOR
            SELECT Num FROM #Archivos
            WHERE Bytes / 1048576 <= @MaxMB
              AND (Num = 0 OR TRY_CONVERT(datetime, Fecha, 101) IS NULL
                   OR TRY_CONVERT(datetime, Fecha, 101) >= @Desde)
            ORDER BY Num;
        OPEN cL; FETCH NEXT FROM cL INTO @Num;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @m = CONVERT(nvarchar(8), GETDATE(), 108) + N'     - archivo ' + CONVERT(nvarchar(10), @Num);
            RAISERROR(@m, 0, 1) WITH NOWAIT;
            -- Solo líneas con [CLIENT: ...] (accesos) y cambios de xp_cmdshell
            INSERT #Log EXEC master.dbo.xp_readerrorlog @Num, 1, N'CLIENT', NULL, @Desde, NULL, N'asc';
            INSERT #Log EXEC master.dbo.xp_readerrorlog @Num, 1, N'xp_cmdshell', NULL, @Desde, NULL, N'asc';
            FETCH NEXT FROM cL INTO @Num;
        END;
        CLOSE cL; DEALLOCATE cL;

        SELECT TOP (500) N'1B. ACCESOS' AS Resultado,
               CASE WHEN g.Tipo = N'Fallido' AND COUNT(*) >= 100 THEN N'2 - ALTA'
                    WHEN g.Tipo = N'Fallido' AND COUNT(*) >= 20  THEN N'3 - MEDIA' ELSE N'4 - INFO' END AS Prioridad,
               g.Tipo, g.Usuario, g.IP, COUNT(*) AS Veces,
               MIN(g.Fecha) AS Primero, MAX(g.Fecha) AS Ultimo
        FROM (SELECT l.Fecha,
                     CASE WHEN t.x LIKE N'Login failed%' OR t.x LIKE N'Error de inicio%' THEN N'Fallido'
                          WHEN t.x LIKE N'Login succeeded%' OR t.x LIKE N'Inicio de sesi_n correcto%'
                               THEN N'Correcto' ELSE N'Otro' END AS Tipo,
                     CASE WHEN a.p > 0 AND b.p > a.p
                          THEN LEFT(SUBSTRING(t.x, a.p + 1, b.p - a.p - 1), 256) END AS Usuario,
                     CASE WHEN c.r > 0 THEN LEFT(RIGHT(t.x, c.r + 6), 80) END AS IP
              FROM #Log l
              CROSS APPLY (SELECT LEFT(l.Texto, 3000) AS x) t
              CROSS APPLY (SELECT CHARINDEX(N'''', t.x) AS p) a
              CROSS APPLY (SELECT CASE WHEN a.p > 0 THEN CHARINDEX(N'''', t.x, a.p + 1) ELSE 0 END AS p) b
              CROSS APPLY (SELECT CHARINDEX(N'TNEILC[', REVERSE(t.x)) AS r) c
              WHERE c.r > 0) g
        GROUP BY g.Tipo, g.Usuario, g.IP
        ORDER BY CASE g.Tipo WHEN N'Fallido' THEN 0 ELSE 1 END, COUNT(*) DESC;

        SELECT TOP (100) N'1C. XP_CMDSHELL EN EL REGISTRO' AS Resultado, Fecha, LEFT(Texto, 1000) AS Texto
        FROM #Log WHERE Texto LIKE N'%xp[_]cmdshell%' ORDER BY Fecha DESC;
        RAISERROR(N' ', 0, 1) WITH NOWAIT;
    END TRY
    BEGIN CATCH SELECT N'1. ERRORLOG' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
END;
GO

/*------------------------- PATRONES (en minúsculas) -------------------------*/
CREATE TABLE #Patrones (Patron nvarchar(100) COLLATE Latin1_General_BIN2, Tecnica nvarchar(60), Prioridad tinyint);
INSERT #Patrones VALUES
 (N'%xp[_]cmdshell%',            N'Comandos del sistema (xp_cmdshell)', 1),
 (N'%sp[_]oacreate%',            N'Automatización OLE',                 1),
 (N'%xp[_]regwrite%',            N'Escritura en el registro',           1),
 (N'%powershell%',               N'PowerShell',                         1),
 (N'%waitfor%delay%''%',         N'Inyección por tiempo',               2),
 (N'%'' or ''%''=''%',           N'Tautología',                         2),
 (N'% or 1=1%',                  N'Tautología',                         2),
 (N'%union%select%null,%null%',  N'UNION SELECT',                       2),
 (N'%convert(int%@@version%',    N'Inyección por errores',              2),
 (N'%exec%(%cast(0x%',           N'Carga hexadecimal',                  1),
 (N'%=cast(0x%exec%(%',          N'Carga hexadecimal',                  1),
 (N'%char([0-9]%)+char([0-9]%)+char([0-9]%', N'Texto ofuscado con CHAR()', 2),
 (N'%xp[_]dirtree%',             N'Exploración de disco o red',         2),
 (N'%opendatasource%(%',         N'Acceso externo',                     2),
 (N'%password[_]hash%',          N'Lectura de hashes',                  2),
 (N'%sp[_]addsrvrolemember%',    N'Escalada de privilegios',            2),
 (N'%alter server role%add%',    N'Escalada de privilegios',            2),
 (N'%create assembly%',          N'Carga de código CLR',                2),
 (N'%openrowset%(%',             N'Acceso externo (OPENROWSET)',        3),
 (N'%create login%',             N'Creación de login',                  3);
CREATE TABLE #Textos (Fuente nvarchar(20), BaseDatos nvarchar(128), Ultima datetime, Ejecuciones bigint,
                      Ini nvarchar(4000) COLLATE Latin1_General_BIN2,
                      Fin nvarchar(4000) COLLATE Latin1_General_BIN2);
GO

/*---------------------------- 2. CACHÉ DE PLANES ----------------------------*/
IF (SELECT HacerCache FROM #P) = 1
BEGIN
    DECLARE @m nvarchar(300) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  2. Caché de planes';
    RAISERROR(@m, 0, 1) WITH NOWAIT;
    DECLARE @Desde datetime, @Max int;
    SELECT @Desde = Desde, @Max = MaxConsultas FROM #P;
    BEGIN TRY
        INSERT #Textos
        SELECT N'Caché', DB_NAME(t.dbid), q.Ultima, q.Ejecuciones,
               LOWER(LEFT(t.text, 4000)), LOWER(RIGHT(t.text, 4000))
        FROM (SELECT TOP (@Max) sql_handle, MAX(last_execution_time) AS Ultima, MAX(execution_count) AS Ejecuciones
              FROM sys.dm_exec_query_stats WHERE last_execution_time >= @Desde
              GROUP BY sql_handle ORDER BY MAX(last_execution_time) DESC) q
        CROSS APPLY sys.dm_exec_sql_text(q.sql_handle) t
        OPTION (MAXDOP 1);
    END TRY
    BEGIN CATCH SELECT N'2. CACHÉ' AS Resultado, ERROR_MESSAGE() AS NoLeido; END CATCH;
END;
GO

/*------------------------------ 3. QUERY STORE ------------------------------*/
IF (SELECT HacerQueryStore FROM #P) = 1
   AND CONVERT(int, PARSENAME(CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')), 4)) >= 13
BEGIN
    DECLARE @m nvarchar(300), @BD sysname, @proc nvarchar(300), @sql nvarchar(max), @Max int, @DesdeUTC datetime, @Dif int;
    SELECT @Max = MaxConsultas, @Dif = DATEDIFF(MINUTE, GETUTCDATE(), GETDATE()) FROM #P;
    SELECT @DesdeUTC = DATEADD(MINUTE, -@Dif, Desde) FROM #P;
    CREATE TABLE #BDQS (Nombre sysname);
    EXEC sys.sp_executesql N'INSERT #BDQS SELECT name FROM sys.databases
         WHERE is_query_store_on = 1 AND state = 0 AND HAS_DBACCESS(name) = 1;';
    SET @sql = N'
        INSERT #Textos
        SELECT N''Query Store'', DB_NAME(), DATEADD(MINUTE, @Dif, CAST(q.Ultima AS datetime2(0))), NULL,
               LOWER(LEFT(t.query_sql_text, 4000)), LOWER(RIGHT(t.query_sql_text, 4000))
        FROM (SELECT TOP (@Max) query_text_id, MAX(last_execution_time) AS Ultima
              FROM sys.query_store_query
              WHERE last_execution_time >= TODATETIMEOFFSET(@DesdeUTC, 0)
              GROUP BY query_text_id ORDER BY MAX(last_execution_time) DESC) q
        JOIN sys.query_store_query_text t ON t.query_text_id = q.query_text_id
        OPTION (MAXDOP 1);';
    DECLARE cQ CURSOR LOCAL FAST_FORWARD FOR SELECT Nombre FROM #BDQS;
    OPEN cQ; FETCH NEXT FROM cQ INTO @BD;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @m = CONVERT(nvarchar(8), GETDATE(), 108) + N'  3. Query Store: ' + @BD;
        RAISERROR(N'%s', 0, 1, @m) WITH NOWAIT;
        BEGIN TRY
            SET @proc = QUOTENAME(@BD) + N'.sys.sp_executesql';
            EXEC @proc @sql, N'@Max int, @DesdeUTC datetime, @Dif int', @Max, @DesdeUTC, @Dif;
        END TRY
        BEGIN CATCH SELECT N'3. QUERY STORE' AS Resultado, @BD AS BaseDatos, ERROR_MESSAGE() AS NoLeido; END CATCH;
        FETCH NEXT FROM cQ INTO @BD;
    END;
    CLOSE cQ; DEALLOCATE cQ;
END;
GO

/*------------------------ 4. CONSULTAS SOSPECHOSAS --------------------------*/
DECLARE @m nvarchar(300) = CONVERT(nvarchar(8), GETDATE(), 108) + N'  4. Comparando textos con los patrones';
RAISERROR(@m, 0, 1) WITH NOWAIT;
SELECT N'4A. TEXTOS REVISADOS' AS Resultado, Fuente, BaseDatos, COUNT(*) AS Revisados, MIN(Ultima) AS MasAntiguo
FROM #Textos GROUP BY Fuente, BaseDatos;

SELECT TOP (500) N'4B. CONSULTAS SOSPECHOSAS' AS Resultado,
       CASE WHEN t.Ini LIKE N'%#patrones%' OR t.Fin LIKE N'%#patrones%' OR t.Ini LIKE N'%[_]rapido.sql%'
            THEN N'Probable script de esta revisión' ELSE N'' END AS Nota,
       p.Prioridad, p.Tecnica, t.Fuente, t.BaseDatos, t.Ultima, t.Ejecuciones,
       t.Ini AS PrimerosCaracteres, CASE WHEN t.Fin <> t.Ini THEN t.Fin END AS UltimosCaracteres
FROM #Textos t
CROSS APPLY (SELECT TOP (1) x.Prioridad, x.Tecnica FROM #Patrones x
             WHERE t.Ini LIKE x.Patron OR t.Fin LIKE x.Patron ORDER BY x.Prioridad) p
ORDER BY Nota, p.Prioridad, t.Ultima DESC
OPTION (MAXDOP 1);

SET @m = CONVERT(nvarchar(8), GETDATE(), 108) + N'  TERMINADO';
RAISERROR(@m, 0, 1) WITH NOWAIT;
GO
