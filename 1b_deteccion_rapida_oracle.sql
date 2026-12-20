REM =====================================================================
REM  1b_deteccion_rapida_oracle.sql      Oracle 21c (tambien 19c reciente)
REM  Version ligera de la deteccion. SOLO LECTURA.
REM  Muestra en pantalla el paso en curso y deja la auditoria para el final.
REM
REM  Antes de ejecutar, entre en la PDB que quiera revisar:
REM     SHOW PDBS
REM     ALTER SESSION SET CONTAINER = NOMBRE_PDB;
REM     @1b_deteccion_rapida_oracle.sql
REM  Si un paso se atasca, Ctrl+C: lo anterior ya queda en el informe.
REM =====================================================================
DEFINE DIAS = 7
DEFINE INTERNOS = "'SYS','SYSTEM','DBSNMP','MDSYS','CTXSYS','XDB','WMSYS','ORDSYS','ORDDATA','OLAPSYS','LBACSYS','GSMADMIN_INTERNAL','AUDSYS','OUTLN','DVSYS','SYSMAN'"

WHENEVER SQLERROR CONTINUE
SET VERIFY OFF FEEDBACK ON PAGESIZE 5000 LINESIZE 400 TRIMSPOOL ON TAB OFF
SET SQLBLANKLINES ON LONG 2000 LONGCHUNKSIZE 2000
ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY-MM-DD HH24:MI:SS';

COLUMN hunt_ts NEW_VALUE HUNT_TS NOPRINT
SELECT TO_CHAR(SYSDATE,'YYYYMMDD_HH24MISS') AS hunt_ts FROM dual;

SET MARKUP HTML ON SPOOL ON ENTMAP ON PREFORMAT OFF
SPOOL deteccion_rapida_&HUNT_TS..html

PROMPT #### Paso 1 de 13. Base y contenedor analizados
SELECT /* HUNT_ORA */ i.instance_name, i.host_name, i.version, i.startup_time,
       SYS_CONTEXT('USERENV','CON_NAME') AS contenedor, SYSDATE AS fecha
FROM   v$instance i;

PROMPT #### Paso 2 de 13. Auditoria: politicas activas y tamano
SET TERMOUT OFF
SELECT /* HUNT_ORA */ policy_name, enabled_option, entity_name, success, failure
FROM   audit_unified_enabled_policies;
SELECT /* HUNT_ORA */ owner, segment_name, COUNT(*) AS particiones, ROUND(SUM(bytes)/1048576) AS mb
FROM   dba_segments
WHERE  owner = 'AUDSYS' AND segment_type LIKE 'TABLE%'
GROUP  BY owner, segment_name;

SET TERMOUT ON
PROMPT #### Paso 3 de 13. Sesiones conectadas ahora
SET TERMOUT OFF
SELECT /* HUNT_ORA */ username, osuser, machine, program, module, status,
       COUNT(*) AS sesiones, MIN(logon_time) AS mas_antigua, MAX(logon_time) AS mas_reciente
FROM   v$session
WHERE  type = 'USER' AND username IS NOT NULL
GROUP  BY username, osuser, machine, program, module, status
ORDER  BY sesiones DESC;

SET TERMOUT ON
PROMPT #### Paso 4 de 13. Cuentas: ultimo login, creacion y bloqueos
SET TERMOUT OFF
SELECT /* HUNT_ORA */ username, account_status, created, lock_date,
       TO_CHAR(last_login,'YYYY-MM-DD HH24:MI:SS') AS ultimo_login, profile,
       CASE WHEN created >= SYSDATE - &DIAS. THEN 'CREADA EN LA VENTANA'
            WHEN lock_date >= SYSDATE - &DIAS. THEN 'BLOQUEADA EN LA VENTANA' END AS aviso
FROM   dba_users
WHERE  oracle_maintained = 'N' OR account_status = 'OPEN'
ORDER  BY aviso NULLS LAST, last_login DESC NULLS LAST;

SET TERMOUT ON
PROMPT #### Paso 5 de 13. Cuentas propias con roles o privilegios muy potentes
SET TERMOUT OFF
SELECT /* HUNT_ORA */ r.grantee, r.granted_role AS permiso, r.admin_option
FROM   dba_role_privs r JOIN dba_users u ON u.username = r.grantee
WHERE  u.oracle_maintained = 'N'
AND    r.granted_role IN ('DBA','PDB_DBA','CDB_DBA','IMP_FULL_DATABASE','EXP_FULL_DATABASE',
                          'DATAPUMP_IMP_FULL_DATABASE','DATAPUMP_EXP_FULL_DATABASE','JAVASYSPRIV')
UNION ALL
SELECT p.grantee, p.privilege, p.admin_option
FROM   dba_sys_privs p JOIN dba_users u ON u.username = p.grantee
WHERE  u.oracle_maintained = 'N'
AND    p.privilege IN ('ALTER SYSTEM','ALTER USER','CREATE USER','BECOME USER','GRANT ANY PRIVILEGE',
                       'GRANT ANY ROLE','EXECUTE ANY PROCEDURE','CREATE ANY PROCEDURE',
                       'CREATE ANY TRIGGER','ADMINISTER DATABASE TRIGGER','SELECT ANY TABLE',
                       'CREATE EXTERNAL JOB','CREATE ANY JOB','CREATE LIBRARY','DROP ANY TABLE')
ORDER  BY 1, 2;

SET TERMOUT ON
PROMPT #### Paso 6 de 13. Codigo y objetos creados o cambiados en la ventana
SET TERMOUT OFF
SELECT /* HUNT_ORA */ owner, object_name, object_type, status, created, last_ddl_time
FROM   dba_objects
WHERE  last_ddl_time >= SYSDATE - &DIAS.
AND    oracle_maintained = 'N'
AND    object_type IN ('PROCEDURE','FUNCTION','PACKAGE','PACKAGE BODY','TRIGGER','JAVA CLASS',
                       'JAVA SOURCE','LIBRARY','DATABASE LINK','DIRECTORY','JOB','SYNONYM','VIEW')
ORDER  BY last_ddl_time DESC
FETCH FIRST 300 ROWS ONLY;

SET TERMOUT ON
PROMPT #### Paso 7 de 13. Triggers de base de datos y nombres usados por ransomware conocido
SET TERMOUT OFF
SELECT /* HUNT_ORA */ owner, trigger_name, triggering_event, status
FROM   dba_triggers
WHERE  base_object_type LIKE 'DATABASE%' AND owner NOT IN (&INTERNOS.);
SELECT /* HUNT_ORA */ owner, object_name, object_type, created
FROM   dba_objects
WHERE  oracle_maintained = 'N'
AND    (object_name LIKE 'DBMS_SUPPORT_INTERNA%' OR object_name LIKE 'DBMS_SYSTEM_INTERNA%'
     OR object_name LIKE 'DBMS_CORE_INTERNA%'    OR object_name LIKE 'DBMS_STANDARD_FUN9%');

SET TERMOUT ON
PROMPT #### Paso 8 de 13. Jobs programados no internos
SET TERMOUT OFF
SELECT /* HUNT_ORA */ owner, job_name, job_type, enabled, state,
       TO_CHAR(last_start_date,'YYYY-MM-DD HH24:MI:SS') AS ultima_ejecucion,
       SUBSTR(job_action,1,400) AS accion
FROM   dba_scheduler_jobs
WHERE  owner NOT IN (&INTERNOS.) OR job_type IN ('EXECUTABLE','EXTERNAL_SCRIPT')
ORDER  BY last_start_date DESC NULLS LAST;

SET TERMOUT ON
PROMPT #### Paso 9 de 13. SQL en memoria con firmas de inyeccion
SET TERMOUT OFF
SELECT /* HUNT_ORA */ *
FROM  (SELECT sql_id, parsing_schema_name, module, executions, rows_processed, last_active_time,
              CASE
                WHEN t LIKE '%utl_http.request%' OR t LIKE '%utl_inaddr.get_host%'
                  OR t LIKE '%httpuritype%' OR t LIKE '%dbms_ldap.init%'
                  OR t LIKE '%ctxsys.drithsx%' OR t LIKE '%extractvalue(xmltype%' THEN '1 Fuera de banda o por error'
                WHEN t LIKE '%dbms_java.%' OR t LIKE '%java.lang.runtime%'
                  OR t LIKE '%utl_file.fopen%' OR t LIKE '%dbms_export_extension%' THEN '2 Ejecucion SO o ficheros'
                WHEN t LIKE '%dbms_pipe.receive_message%' OR t LIKE '%dbms_lock.sleep%'
                  OR t LIKE '%dbms_session.sleep%' THEN '3 Ciega por tiempo'
                WHEN REGEXP_LIKE(t, 'chr\([0-9]+\) *\|\| *chr\([0-9]+\) *\|\| *chr\(') THEN '4 Ofuscada con CHR'
                WHEN REGEXP_LIKE(t, 'union +(all +)?select +null *, *null') THEN '5 UNION SELECT NULL'
                WHEN REGEXP_LIKE(t, ' or +''?([0-9a-z]+)''? *= *''?\1(''| |\)|$)') THEN '6 Tautologia'
                WHEN t LIKE '%all_tab_columns%' OR t LIKE '%dba_users%' OR t LIKE '%session_privs%'
                  OR t LIKE '%user_role_privs%' THEN '7 Reconocimiento del diccionario'
              END AS firma,
              sql_text
       FROM  (SELECT sql_id, parsing_schema_name, module, executions, rows_processed,
                     last_active_time, sql_text, LOWER(sql_text) AS t
              FROM   v$sql
              WHERE  parsing_schema_name NOT IN (&INTERNOS.)
              AND    sql_text NOT LIKE '%HUNT_ORA%'
              AND    last_active_time >= SYSDATE - &DIAS.))
WHERE  firma IS NOT NULL
ORDER  BY firma, last_active_time DESC
FETCH FIRST 200 ROWS ONLY;

SET TERMOUT ON
PROMPT #### Paso 10 de 13. Consultas que devolvieron mas filas y tablas con mas borrados
SET TERMOUT OFF
SELECT /* HUNT_ORA */ sql_id, parsing_schema_name, module, executions, rows_processed,
       last_active_time, SUBSTR(sql_text,1,400) AS texto_sql
FROM   v$sql
WHERE  command_type = 3 AND parsing_schema_name NOT IN (&INTERNOS.)
AND    last_active_time >= SYSDATE - &DIAS.
ORDER  BY rows_processed DESC
FETCH FIRST 30 ROWS ONLY;
SELECT /* HUNT_ORA */ table_owner, table_name, inserts, updates, deletes, truncated, timestamp
FROM   dba_tab_modifications
WHERE  timestamp >= SYSDATE - &DIAS. AND table_owner NOT IN (&INTERNOS.)
ORDER  BY deletes + updates DESC
FETCH FIRST 30 ROWS ONLY;

SET TERMOUT ON
PROMPT #### Paso 11 de 13. AUDITORIA. Logins: fallidos y exitosos por origen. Este paso puede tardar
SET TERMOUT OFF
SELECT /* HUNT_ORA */ dbusername, userhost, os_username, client_program_name,
       SUM(CASE WHEN return_code <> 0 THEN 1 ELSE 0 END) AS fallidos,
       SUM(CASE WHEN return_code = 0 THEN 1 ELSE 0 END) AS exitosos,
       TO_CHAR(MIN(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS primero,
       TO_CHAR(MAX(CASE WHEN return_code <> 0 THEN event_timestamp END),'YYYY-MM-DD HH24:MI:SS') AS ultimo_fallo,
       TO_CHAR(MAX(CASE WHEN return_code = 0 THEN event_timestamp END),'YYYY-MM-DD HH24:MI:SS') AS ultimo_exito
FROM   unified_audit_trail
WHERE  event_timestamp_utc >= SYS_EXTRACT_UTC(SYSTIMESTAMP) - INTERVAL '&DIAS.' DAY
AND    action_name = 'LOGON'
GROUP  BY dbusername, userhost, os_username, client_program_name
ORDER  BY fallidos DESC, exitosos DESC
FETCH FIRST 200 ROWS ONLY;

SET TERMOUT ON
PROMPT #### Paso 12 de 13. AUDITORIA. Cambios de usuarios, permisos, sistema y borrados
SET TERMOUT OFF
SELECT /* HUNT_ORA */ TO_CHAR(event_timestamp,'YYYY-MM-DD HH24:MI:SS') AS fecha, dbusername,
       os_username, userhost, client_program_name, action_name, return_code, object_schema, object_name,
       DBMS_LOB.SUBSTR(sql_text,300,1) AS texto_sql
FROM   unified_audit_trail
WHERE  event_timestamp_utc >= SYS_EXTRACT_UTC(SYSTIMESTAMP) - INTERVAL '&DIAS.' DAY
AND    action_name IN ('CREATE USER','ALTER USER','DROP USER','GRANT','REVOKE','CREATE ROLE',
                       'ALTER PROFILE','ALTER SYSTEM','ALTER DATABASE','DROP TABLE','TRUNCATE TABLE',
                       'CREATE TRIGGER','CREATE DATABASE LINK','CREATE DIRECTORY','CREATE LIBRARY',
                       'AUDIT','NOAUDIT','ALTER AUDIT POLICY','DROP AUDIT POLICY')
ORDER  BY event_timestamp DESC
FETCH FIRST 200 ROWS ONLY;

SET TERMOUT ON
PROMPT #### Paso 13 de 13. AUDITORIA. Resto de errores por usuario y origen
SET TERMOUT OFF
SELECT /* HUNT_ORA */ dbusername, userhost, client_program_name, action_name, return_code,
       COUNT(*) AS veces, COUNT(DISTINCT object_name) AS objetos_distintos,
       TO_CHAR(MAX(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS ultimo
FROM   unified_audit_trail
WHERE  event_timestamp_utc >= SYS_EXTRACT_UTC(SYSTIMESTAMP) - INTERVAL '&DIAS.' DAY
AND    return_code <> 0 AND action_name <> 'LOGON'
GROUP  BY dbusername, userhost, client_program_name, action_name, return_code
ORDER  BY veces DESC
FETCH FIRST 100 ROWS ONLY;

SET TERMOUT ON
PROMPT ======== FIN DEL INFORME ========
SPOOL OFF
SET MARKUP HTML OFF SPOOL OFF
PROMPT Informe generado: deteccion_rapida_&HUNT_TS..html
