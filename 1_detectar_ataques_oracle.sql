REM =====================================================================
REM  1_detectar_ataques_oracle.sql
REM  Busqueda de indicios de ataque en Oracle Database 12c o superior
REM
REM  SOLO LECTURA: no crea, modifica ni borra nada en la base.
REM  No usa AWR/ASH, por lo que no requiere licencia Diagnostics Pack.
REM
REM  USO:   sqlplus / as sysdba @1_detectar_ataques_oracle.sql
REM         (o un usuario con SELECT_CATALOG_ROLE y AUDIT_VIEWER)
REM  MULTITENANT: ejecutar en CDB$ROOT y tambien en cada PDB:
REM         ALTER SESSION SET CONTAINER = nombre_pdb
REM  SALIDA: deteccion_oracle_FECHA.html en el directorio actual
REM
REM  Si una seccion da ORA-00942 o ORA-00904, esa vista no existe en su
REM  version o falta permiso. El script continua con la siguiente.
REM =====================================================================

REM ---------- PARAMETROS AJUSTABLES ----------
REM DIAS = ventana a investigar. BASE = dias previos para comparar.
REM HINI/HFIN = horario laboral. UMBRAL = fallos de login sospechosos.
DEFINE DIAS   = 7
DEFINE BASE   = 30
DEFINE HINI   = 7
DEFINE HFIN   = 20
DEFINE UMBRAL = 10

REM ---------- ESQUEMAS INTERNOS QUE SE EXCLUYEN AL ANALIZAR SQL ----------
DEFINE INTERNOS = "'SYS','SYSTEM','DBSNMP','MDSYS','CTXSYS','XDB','WMSYS','ORDSYS','ORDDATA','OLAPSYS','LBACSYS','GSMADMIN_INTERNAL','AUDSYS','OUTLN','DVSYS','SYSMAN'"

REM ---------- FIRMAS DE INYECCION SQL ----------
DEFINE RX_TAUT  = "(^|[^[:alnum:]_])(or\s+'?([[:alnum:]]+)'?\s*=\s*'?\3'?|and\s+([0-9]{2,})\s*=\s*\4)([^[:alnum:]_.]|$)"
DEFINE RX_UNION = "union\s+(all\s+)?select\s+(null\s*,\s*null|chr\(|.{0,200}from\s+(sys\.)?(v\$version|all_tables|all_tab_columns|all_users|dba_users|user_tables))"
DEFINE RX_OOB   = "utl_http\.request|utl_inaddr\.get_host|httpuritype|dbms_ldap\.init|utl_tcp\.|utl_smtp\.|ctxsys\.drithsx|dbms_xmlgen\.getxml|extractvalue\s*\(\s*xmltype"
DEFINE RX_TIME  = "dbms_pipe\.receive_message|dbms_lock\.sleep|dbms_session\.sleep|all_users\s+t1\s*,\s*all_users\s+t2"
DEFINE RX_OS    = "dbms_java\.(grant_permission|runjava)|java\.lang\.runtime|utl_file\.(fopen|put)|dbms_advisor\.create_file|clob2file|dbms_export_extension|dbms_scheduler\.create_job"
DEFINE RX_CHR   = "chr\([0-9]+\)(\s*\|\|\s*chr\([0-9]+\)){3,}"

WHENEVER SQLERROR CONTINUE
WHENEVER OSERROR CONTINUE
SET VERIFY OFF FEEDBACK ON PAGESIZE 5000 LINESIZE 400 TRIMSPOOL ON
SET SQLBLANKLINES ON LONG 4000 LONGCHUNKSIZE 4000 TAB OFF
SET SERVEROUTPUT ON SIZE UNLIMITED

COLUMN hunt_ts NEW_VALUE HUNT_TS NOPRINT
SELECT TO_CHAR(SYSDATE,'YYYYMMDD_HH24MISS') AS hunt_ts FROM dual;

PROMPT Analizando. Puede tardar varios minutos...
SET TERMOUT OFF
SET MARKUP HTML ON SPOOL ON ENTMAP ON PREFORMAT OFF
SPOOL deteccion_oracle_&HUNT_TS..html

PROMPT ======== INFORME DE DETECCION DE ATAQUES EN ORACLE ========

REM =====================================================================
REM  0. CONTEXTO Y COBERTURA
REM =====================================================================
PROMPT #### 0.1 Instancia analizada
SELECT /* HUNT_ORA */ i.instance_name, i.host_name, i.version,
       TO_CHAR(i.startup_time,'YYYY-MM-DD HH24:MI') AS arranque,
       SYS_CONTEXT('USERENV','CON_NAME') AS contenedor,
       TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI') AS fecha_informe
FROM   v$instance i;

PROMPT #### 0.2 RESUMEN: [REVISAR] no confirma un ataque, indica donde mirar primero
DECLARE /* HUNT_ORA */
  PROCEDURE chk(p_desc VARCHAR2, p_sql VARCHAR2) IS
    n NUMBER;
  BEGIN
    EXECUTE IMMEDIATE p_sql INTO n;
    DBMS_OUTPUT.PUT_LINE(CASE WHEN n = 0 THEN '[sin hallazgos] ' ELSE '[REVISAR] ' END
                         || p_desc || ': ' || n);
  EXCEPTION
    WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE('[NO DISPONIBLE] ' || p_desc || ' (' || SUBSTR(SQLERRM,1,80) || ')');
  END chk;
BEGIN
  chk('1.x Logins fallidos',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM unified_audit_trail
         WHERE action_name = 'LOGON' AND return_code <> 0
         AND event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY~');
  chk('4.1 SQL en memoria con firma de inyeccion',
      q'~SELECT /* HUNT_ORA */ COUNT(DISTINCT sql_id) FROM gv$sql
         WHERE parsing_schema_name NOT IN (&INTERNOS.)
         AND sql_text NOT LIKE '%HUNT_ORA%'
         AND last_active_time >= SYSDATE - &DIAS.
         AND (REGEXP_LIKE(sql_fulltext, q'{&RX_TAUT.}', 'in')
           OR REGEXP_LIKE(sql_fulltext, q'{&RX_UNION.}', 'in')
           OR REGEXP_LIKE(sql_fulltext, q'{&RX_OOB.}', 'in')
           OR REGEXP_LIKE(sql_fulltext, q'{&RX_TIME.}', 'in')
           OR REGEXP_LIKE(sql_fulltext, q'{&RX_OS.}', 'in')
           OR REGEXP_LIKE(sql_fulltext, q'{&RX_CHR.}', 'in'))~');
  chk('5.1 Usuarios creados en la ventana',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM dba_users
         WHERE created >= SYSDATE - &DIAS.~');
  chk('6.1 Triggers de base de datos no propios de Oracle',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM dba_triggers t
         JOIN dba_objects o ON o.owner = t.owner AND o.object_name = t.trigger_name
          AND o.object_type = 'TRIGGER'
         WHERE t.base_object_type LIKE 'DATABASE%' AND o.oracle_maintained = 'N'~');
  chk('6.3 Objetos con nombres usados por ransomware Oracle conocido',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM dba_objects
         WHERE oracle_maintained = 'N'
         AND (object_name LIKE 'DBMS_SUPPORT_INTERNA%'
           OR object_name LIKE 'DBMS_SYSTEM_INTERNA%'
           OR object_name LIKE 'DBMS_CORE_INTERNA%'
           OR object_name LIKE 'DBMS_STANDARD_FUN9%')~');
  chk('6.4 Jobs que ejecutan programas del sistema operativo',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM dba_scheduler_jobs j
         JOIN dba_objects o ON o.owner = j.owner AND o.object_name = j.job_name
          AND o.object_type = 'JOB'
         WHERE j.job_type IN ('EXECUTABLE','EXTERNAL_SCRIPT') AND o.oracle_maintained = 'N'~');
  chk('8.2 Tablas con mas de 100000 borrados o truncadas',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM dba_tab_modifications
         WHERE timestamp >= SYSDATE - &DIAS.
         AND table_owner NOT IN (&INTERNOS.)
         AND (deletes > 100000 OR truncated = 'YES')~');
  chk('9.1 Cuentas abiertas con contrasena por defecto',
      q'~SELECT /* HUNT_ORA */ COUNT(*) FROM dba_users_with_defpwd d
         JOIN dba_users u ON u.username = d.username
         WHERE u.account_status = 'OPEN'~');
END;
/

PROMPT #### 0.3 Auditoria activa. SIN AUDITORIA, UNA SECCION VACIA NO SIGNIFICA QUE NO HUBO ATAQUE
SELECT /* HUNT_ORA */ 'Unified Auditing puro' AS elemento, value AS valor
FROM   v$option WHERE parameter = 'Unified Auditing'
UNION ALL
SELECT name, value FROM v$parameter
WHERE  name IN ('audit_trail','audit_sys_operations','audit_file_dest');

SELECT /* HUNT_ORA */ * FROM audit_unified_enabled_policies;

PROMPT #### 0.4 Eventos auditados por dia. Un hueco o caida brusca puede indicar borrado de huellas
SELECT /* HUNT_ORA */ TO_CHAR(event_timestamp,'YYYY-MM-DD') AS dia, COUNT(*) AS eventos,
       COUNT(DISTINCT dbusername) AS usuarios, COUNT(DISTINCT userhost) AS equipos,
       SUM(CASE WHEN return_code <> 0 THEN 1 ELSE 0 END) AS con_error
FROM   unified_audit_trail
WHERE  event_timestamp >= SYSTIMESTAMP - INTERVAL '&BASE.' DAY
GROUP  BY TO_CHAR(event_timestamp,'YYYY-MM-DD')
ORDER  BY 1;

REM =====================================================================
REM  1. FUERZA BRUTA Y CREDENCIALES
REM =====================================================================
PROMPT #### 1.1 Logins fallidos por usuario y equipo
SELECT /* HUNT_ORA */ dbusername, os_username, userhost, client_program_name, return_code,
       COUNT(*) AS fallos,
       TO_CHAR(MIN(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS primero,
       TO_CHAR(MAX(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS ultimo
FROM   unified_audit_trail
WHERE  action_name = 'LOGON' AND return_code <> 0
AND    event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
GROUP  BY dbusername, os_username, userhost, client_program_name, return_code
ORDER  BY fallos DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 1.2 Password spraying: un mismo equipo prueba 3 o mas usuarios
SELECT /* HUNT_ORA */ userhost, COUNT(DISTINCT dbusername) AS usuarios_probados, COUNT(*) AS fallos,
       TO_CHAR(MIN(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS primero,
       TO_CHAR(MAX(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS ultimo
FROM   unified_audit_trail
WHERE  action_name = 'LOGON' AND return_code <> 0
AND    event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
GROUP  BY userhost
HAVING COUNT(DISTINCT dbusername) >= 3
ORDER  BY usuarios_probados DESC, fallos DESC;

PROMPT #### 1.3 CRITICO: login exitoso tras muchos fallos en la hora previa
SELECT /* HUNT_ORA */ TO_CHAR(fecha,'YYYY-MM-DD HH24:MI:SS') AS login_exitoso,
       dbusername, userhost, os_username, client_program_name, fallos_previos_1h
FROM  (SELECT CAST(event_timestamp AS DATE) AS fecha, dbusername, userhost, os_username,
              client_program_name, return_code,
              SUM(CASE WHEN return_code <> 0 THEN 1 ELSE 0 END)
                OVER (PARTITION BY dbusername, userhost
                      ORDER BY CAST(event_timestamp AS DATE)
                      RANGE BETWEEN INTERVAL '1' HOUR PRECEDING AND CURRENT ROW) AS fallos_previos_1h
       FROM   unified_audit_trail
       WHERE  action_name = 'LOGON'
       AND    event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY)
WHERE  return_code = 0 AND fallos_previos_1h >= &UMBRAL.
ORDER  BY fecha DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 1.4 Logins fallidos, auditoria tradicional
SELECT /* HUNT_ORA */ username, os_username, userhost, returncode, COUNT(*) AS fallos,
       TO_CHAR(MIN(timestamp),'YYYY-MM-DD HH24:MI:SS') AS primero,
       TO_CHAR(MAX(timestamp),'YYYY-MM-DD HH24:MI:SS') AS ultimo
FROM   dba_audit_trail
WHERE  action_name = 'LOGON' AND returncode <> 0
AND    timestamp >= SYSDATE - &DIAS.
GROUP  BY username, os_username, userhost, returncode
ORDER  BY fallos DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 1.5 Cuentas bloqueadas en la ventana
SELECT /* HUNT_ORA */ username, account_status, profile,
       TO_CHAR(lock_date,'YYYY-MM-DD HH24:MI:SS') AS bloqueada
FROM   dba_users
WHERE  lock_date >= SYSDATE - &DIAS.
ORDER  BY lock_date DESC;

REM =====================================================================
REM  2. COMPORTAMIENTO EXTRANO DE USUARIOS
REM =====================================================================
PROMPT #### 2.1 Combinaciones usuario + equipo + programa nunca vistas en el periodo base
PROMPT Requiere auditar logins exitosos. Si la base tiene poco historial, todo parecera nuevo.
SELECT /* HUNT_ORA */ dbusername, userhost, client_program_name, COUNT(*) AS conexiones,
       TO_CHAR(MIN(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS primera_vez
FROM   unified_audit_trail
WHERE  action_name = 'LOGON' AND return_code = 0
AND    event_timestamp >= SYSTIMESTAMP - INTERVAL '&BASE.' DAY
GROUP  BY dbusername, userhost, client_program_name
HAVING MIN(event_timestamp) >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
ORDER  BY MIN(event_timestamp) DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT #### 2.2 Logins exitosos fuera de horario o en fin de semana
SELECT /* HUNT_ORA */ dbusername, userhost, os_username, client_program_name, COUNT(*) AS conexiones,
       TO_CHAR(MIN(fecha),'YYYY-MM-DD HH24:MI') AS primera,
       TO_CHAR(MAX(fecha),'YYYY-MM-DD HH24:MI') AS ultima
FROM  (SELECT dbusername, userhost, os_username, client_program_name,
              CAST(event_timestamp AS DATE) AS fecha
       FROM   unified_audit_trail
       WHERE  action_name = 'LOGON' AND return_code = 0
       AND    event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY)
WHERE  TO_NUMBER(TO_CHAR(fecha,'HH24')) < &HINI.
OR     TO_NUMBER(TO_CHAR(fecha,'HH24')) >= &HFIN.
OR     TRUNC(fecha) - TRUNC(fecha,'IW') >= 5
GROUP  BY dbusername, userhost, os_username, client_program_name
ORDER  BY conexiones DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 2.3 Usuarios conectados desde 4 o mas equipos. Posible credencial compartida o robada
SELECT /* HUNT_ORA */ dbusername, COUNT(DISTINCT userhost) AS equipos,
       COUNT(DISTINCT os_username) AS usuarios_so, COUNT(*) AS conexiones
FROM   unified_audit_trail
WHERE  action_name = 'LOGON' AND return_code = 0
AND    event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
GROUP  BY dbusername
HAVING COUNT(DISTINCT userhost) >= 4
ORDER  BY equipos DESC;

PROMPT #### 2.4 Ultimo login por cuenta, sin depender de la auditoria. Busque cuentas que deberian estar inactivas
SELECT /* HUNT_ORA */ username, account_status,
       TO_CHAR(created,'YYYY-MM-DD') AS creada,
       TO_CHAR(last_login,'YYYY-MM-DD HH24:MI:SS') AS ultimo_login
FROM   dba_users
WHERE  last_login IS NOT NULL
ORDER  BY last_login DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 2.5 Actividad con privilegios SYSDBA y similares
SELECT /* HUNT_ORA */ TO_CHAR(event_timestamp,'YYYY-MM-DD HH24:MI:SS') AS fecha, dbusername,
       os_username, userhost, client_program_name, action_name, return_code, object_name,
       DBMS_LOB.SUBSTR(sql_text,300,1) AS texto_sql
FROM   unified_audit_trail
WHERE  event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
AND    (dbusername IN ('SYS','SYSTEM') OR system_privilege_used LIKE '%SYSDBA%')
AND    action_name <> 'LOGOFF'
ORDER  BY event_timestamp DESC
FETCH FIRST 200 ROWS ONLY;

REM =====================================================================
REM  3. QUE ESTA PASANDO AHORA
REM =====================================================================
PROMPT #### 3.1 Sesiones de usuario conectadas, agrupadas por origen
SELECT /* HUNT_ORA */ inst_id, username, osuser, machine, program, module, COUNT(*) AS sesiones,
       SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) AS activas,
       TO_CHAR(MIN(logon_time),'YYYY-MM-DD HH24:MI:SS') AS mas_antigua
FROM   gv$session
WHERE  type = 'USER' AND username IS NOT NULL
GROUP  BY inst_id, username, osuser, machine, program, module
ORDER  BY sesiones DESC;

PROMPT #### 3.2 Sesiones desde herramientas interactivas o de scripting
SELECT /* HUNT_ORA */ s.inst_id, s.sid, s.serial#, s.username, s.osuser, s.machine, s.program,
       s.status, TO_CHAR(s.logon_time,'YYYY-MM-DD HH24:MI:SS') AS conexion,
       s.sql_id, SUBSTR(q.sql_text,1,300) AS texto_sql
FROM   gv$session s
LEFT   JOIN gv$sql q ON q.inst_id = s.inst_id AND q.sql_id = s.sql_id
                    AND q.child_number = s.sql_child_number
WHERE  s.type = 'USER'
AND    REGEXP_LIKE(s.program || ' ' || s.module,
       'sqlplus|sql developer|toad|dbeaver|python|perl|ruby|powershell|sqlmap|odat|metasploit|nmap|hydra|sqlcl','i')
ORDER  BY s.logon_time DESC;

PROMPT #### 3.3 Sesiones que mas datos enviaron al cliente. Posible exfiltracion
SELECT /* HUNT_ORA */ s.inst_id, s.sid, s.serial#, s.username, s.osuser, s.machine, s.program,
       ROUND(t.value/1048576,1) AS mb_enviados,
       TO_CHAR(s.logon_time,'YYYY-MM-DD HH24:MI:SS') AS conexion
FROM   gv$session s
JOIN   gv$sesstat t ON t.inst_id = s.inst_id AND t.sid = s.sid
JOIN   v$statname n ON n.statistic# = t.statistic#
WHERE  n.name = 'bytes sent via SQL*Net to client' AND s.type = 'USER'
ORDER  BY t.value DESC
FETCH FIRST 30 ROWS ONLY;

PROMPT #### 3.4 Uso de procesos y sesiones. Maximos cercanos al limite pueden indicar denegacion de servicio
SELECT /* HUNT_ORA */ inst_id, resource_name, current_utilization, max_utilization, limit_value
FROM   gv$resource_limit
WHERE  resource_name IN ('processes','sessions');

REM =====================================================================
REM  4. INYECCION SQL
REM =====================================================================
PROMPT #### 4.1 SQL en memoria con firmas de inyeccion
PROMPT Solo contiene lo que sigue en el shared pool. Con CURSOR_SHARING=FORCE los literales no se ven.
SELECT /* HUNT_ORA */ *
FROM  (SELECT inst_id, sql_id, parsing_schema_name, module, executions, rows_processed,
              TO_CHAR(last_active_time,'YYYY-MM-DD HH24:MI:SS') AS ultima_vez,
              CASE
                WHEN REGEXP_LIKE(sql_fulltext, q'{&RX_OS.}',    'in') THEN '1 Ejecucion SO o ficheros'
                WHEN REGEXP_LIKE(sql_fulltext, q'{&RX_OOB.}',   'in') THEN '2 Fuera de banda o por error'
                WHEN REGEXP_LIKE(sql_fulltext, q'{&RX_TIME.}',  'in') THEN '3 Ciega por tiempo'
                WHEN REGEXP_LIKE(sql_fulltext, q'{&RX_CHR.}',   'in') THEN '4 Ofuscada con CHR'
                WHEN REGEXP_LIKE(sql_fulltext, q'{&RX_UNION.}', 'in') THEN '5 UNION SELECT'
                WHEN REGEXP_LIKE(sql_fulltext, q'{&RX_TAUT.}',  'in') THEN '6 Tautologia'
              END AS firma,
              DBMS_LOB.SUBSTR(sql_fulltext,600,1) AS texto_sql
       FROM   gv$sql
       WHERE  parsing_schema_name NOT IN (&INTERNOS.)
       AND    sql_text NOT LIKE '%HUNT_ORA%'
       AND    last_active_time >= SYSDATE - &DIAS.)
WHERE  firma IS NOT NULL
ORDER  BY firma, ultima_vez DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT #### 4.2 Las mismas firmas en el SQL auditado de la ventana
SELECT /* HUNT_ORA */ TO_CHAR(event_timestamp,'YYYY-MM-DD HH24:MI:SS') AS fecha, dbusername,
       userhost, client_program_name, action_name, return_code,
       DBMS_LOB.SUBSTR(sql_text,600,1) AS texto_sql
FROM   unified_audit_trail
WHERE  event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
AND    sql_text IS NOT NULL
AND    NOT REGEXP_LIKE(sql_text, 'HUNT_ORA')
AND    (REGEXP_LIKE(sql_text, q'{&RX_TAUT.}',  'in')
     OR REGEXP_LIKE(sql_text, q'{&RX_UNION.}', 'in')
     OR REGEXP_LIKE(sql_text, q'{&RX_OOB.}',   'in')
     OR REGEXP_LIKE(sql_text, q'{&RX_TIME.}',  'in')
     OR REGEXP_LIKE(sql_text, q'{&RX_OS.}',    'in')
     OR REGEXP_LIKE(sql_text, q'{&RX_CHR.}',   'in'))
ORDER  BY event_timestamp DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT #### 4.3 Errores tipicos de sondeo: objeto inexistente, sin permiso, red denegada
PROMPT Oracle no audita las sentencias con error de sintaxis. Para esas, vea 10.1 y los logs de la aplicacion.
SELECT /* HUNT_ORA */ dbusername, userhost, client_program_name, return_code, COUNT(*) AS veces,
       COUNT(DISTINCT object_name) AS objetos_distintos,
       TO_CHAR(MIN(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS primero,
       TO_CHAR(MAX(event_timestamp),'YYYY-MM-DD HH24:MI:SS') AS ultimo
FROM   unified_audit_trail
WHERE  event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
AND    return_code IN (942,1031,904,1722,1789,1790,24247,29257,29273,6550,41900,41990)
GROUP  BY dbusername, userhost, client_program_name, return_code
ORDER  BY veces DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 4.4 Aplicaciones que consultan el diccionario. Tipico del reconocimiento tras una inyeccion
SELECT /* HUNT_ORA */ inst_id, sql_id, parsing_schema_name, module, executions,
       TO_CHAR(last_active_time,'YYYY-MM-DD HH24:MI:SS') AS ultima_vez,
       SUBSTR(sql_text,1,400) AS texto_sql
FROM   gv$sql
WHERE  parsing_schema_name NOT IN (&INTERNOS.)
AND    sql_text NOT LIKE '%HUNT_ORA%'
AND    last_active_time >= SYSDATE - &DIAS.
AND    REGEXP_LIKE(sql_text,
       'all_tab_columns|all_tables|dba_users|all_users|user_role_privs|session_privs|dba_sys_privs|v\$version|user_tab_privs','i')
ORDER  BY last_active_time DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 4.5 Superficie de ataque: SQL con literales concatenados en vez de bind variables
SELECT /* HUNT_ORA */ parsing_schema_name, module, force_matching_signature,
       COUNT(DISTINCT sql_id) AS variantes, SUBSTR(MIN(sql_text),1,400) AS ejemplo
FROM   gv$sql
WHERE  force_matching_signature <> 0
AND    parsing_schema_name NOT IN (&INTERNOS.)
AND    sql_text NOT LIKE '%HUNT_ORA%'
GROUP  BY parsing_schema_name, module, force_matching_signature
HAVING COUNT(DISTINCT sql_id) >= 20
ORDER  BY variantes DESC
FETCH FIRST 40 ROWS ONLY;

PROMPT #### 4.6 PL/SQL propio con EXECUTE IMMEDIATE concatenado. Codigo potencialmente vulnerable
SELECT /* HUNT_ORA */ s.owner, s.name, s.type, s.line, SUBSTR(TRIM(s.text),1,300) AS codigo
FROM   dba_source s
JOIN   dba_users u ON u.username = s.owner AND u.oracle_maintained = 'N'
WHERE  REGEXP_LIKE(s.text, 'execute\s+immediate.*\|\|', 'i')
ORDER  BY s.owner, s.name, s.line
FETCH FIRST 100 ROWS ONLY;

REM =====================================================================
REM  5. ESCALADA DE PRIVILEGIOS
REM =====================================================================
PROMPT #### 5.1 Usuarios creados o con contrasena cambiada en la ventana
SELECT /* HUNT_ORA */ u.name AS usuario, TO_CHAR(u.ctime,'YYYY-MM-DD HH24:MI:SS') AS creado,
       TO_CHAR(u.ptime,'YYYY-MM-DD HH24:MI:SS') AS cambio_contrasena, d.account_status, d.profile
FROM   sys.user$ u JOIN dba_users d ON d.user_id = u.user#
WHERE  u.ctime >= SYSDATE - &DIAS. OR u.ptime >= SYSDATE - &DIAS.
ORDER  BY GREATEST(u.ctime, NVL(u.ptime,u.ctime)) DESC;

PROMPT #### 5.2 Cambios de cuentas, roles y permisos auditados
SELECT /* HUNT_ORA */ TO_CHAR(event_timestamp,'YYYY-MM-DD HH24:MI:SS') AS fecha, dbusername,
       os_username, userhost, client_program_name, action_name, return_code, object_name,
       DBMS_LOB.SUBSTR(sql_text,400,1) AS texto_sql
FROM   unified_audit_trail
WHERE  event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
AND    action_name IN ('CREATE USER','ALTER USER','DROP USER','GRANT','REVOKE','CREATE ROLE',
                       'ALTER ROLE','DROP ROLE','CREATE PROFILE','ALTER PROFILE','DROP PROFILE')
ORDER  BY event_timestamp DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT #### 5.3 Cuentas propias con roles muy potentes. Confirme cada una con su responsable
SELECT /* HUNT_ORA */ r.grantee, r.granted_role, r.admin_option, u.account_status,
       TO_CHAR(u.created,'YYYY-MM-DD') AS creada
FROM   dba_role_privs r JOIN dba_users u ON u.username = r.grantee
WHERE  u.oracle_maintained = 'N'
AND    r.granted_role IN ('DBA','PDB_DBA','CDB_DBA','IMP_FULL_DATABASE','EXP_FULL_DATABASE',
                          'DATAPUMP_IMP_FULL_DATABASE','DATAPUMP_EXP_FULL_DATABASE',
                          'EXECUTE_CATALOG_ROLE','SELECT_CATALOG_ROLE','JAVASYSPRIV','AUDIT_ADMIN')
ORDER  BY r.granted_role, r.grantee;

PROMPT #### 5.4 Privilegios de sistema peligrosos en cuentas propias o PUBLIC
SELECT /* HUNT_ORA */ p.grantee, p.privilege, p.admin_option
FROM   dba_sys_privs p
WHERE  (p.grantee = 'PUBLIC'
        OR p.grantee IN (SELECT username FROM dba_users WHERE oracle_maintained = 'N'))
AND    p.privilege IN ('ALTER SYSTEM','ALTER USER','CREATE USER','BECOME USER','GRANT ANY PRIVILEGE',
                       'GRANT ANY ROLE','GRANT ANY OBJECT PRIVILEGE','EXECUTE ANY PROCEDURE',
                       'CREATE ANY PROCEDURE','ALTER ANY PROCEDURE','CREATE ANY TRIGGER',
                       'ADMINISTER DATABASE TRIGGER','SELECT ANY TABLE','SELECT ANY DICTIONARY',
                       'CREATE ANY JOB','CREATE EXTERNAL JOB','CREATE ANY DIRECTORY','CREATE LIBRARY',
                       'CREATE ANY LIBRARY','DROP ANY TABLE','DELETE ANY TABLE','AUDIT SYSTEM',
                       'EXEMPT ACCESS POLICY')
ORDER  BY p.grantee, p.privilege;

PROMPT #### 5.5 Usuarios del fichero de contrasenas
SELECT /* HUNT_ORA */ * FROM v$pwfile_users;

REM =====================================================================
REM  6. PERSISTENCIA Y PUERTAS TRASERAS
REM =====================================================================
PROMPT #### 6.1 Triggers a nivel de base de datos: logon, arranque, DDL
SELECT /* HUNT_ORA */ t.owner, t.trigger_name, t.triggering_event, t.status,
       TO_CHAR(o.created,'YYYY-MM-DD HH24:MI:SS') AS creado,
       TO_CHAR(o.last_ddl_time,'YYYY-MM-DD HH24:MI:SS') AS modificado
FROM   dba_triggers t
JOIN   dba_objects o ON o.owner = t.owner AND o.object_name = t.trigger_name
                    AND o.object_type = 'TRIGGER'
WHERE  t.base_object_type LIKE 'DATABASE%' AND o.oracle_maintained = 'N'
ORDER  BY o.last_ddl_time DESC;

PROMPT #### 6.2 Codigo y objetos sensibles creados o modificados en la ventana
SELECT /* HUNT_ORA */ owner, object_name, object_type, status,
       TO_CHAR(created,'YYYY-MM-DD HH24:MI:SS') AS creado,
       TO_CHAR(last_ddl_time,'YYYY-MM-DD HH24:MI:SS') AS modificado
FROM   dba_objects
WHERE  (created >= SYSDATE - &DIAS. OR last_ddl_time >= SYSDATE - &DIAS.)
AND    object_type IN ('PROCEDURE','FUNCTION','PACKAGE','PACKAGE BODY','TRIGGER','JAVA CLASS',
                       'JAVA SOURCE','LIBRARY','DATABASE LINK','DIRECTORY','JOB','SYNONYM','VIEW')
AND    (oracle_maintained = 'N' OR object_type IN ('LIBRARY','DIRECTORY'))
ORDER  BY last_ddl_time DESC
FETCH FIRST 300 ROWS ONLY;

PROMPT #### 6.3 CRITICO: nombres usados por ransomware Oracle conocido que imitan paquetes del sistema
SELECT /* HUNT_ORA */ owner, object_name, object_type,
       TO_CHAR(created,'YYYY-MM-DD HH24:MI:SS') AS creado
FROM   dba_objects
WHERE  oracle_maintained = 'N'
AND    (object_name LIKE 'DBMS_SUPPORT_INTERNA%' OR object_name LIKE 'DBMS_SYSTEM_INTERNA%'
     OR object_name LIKE 'DBMS_CORE_INTERNA%'    OR object_name LIKE 'DBMS_STANDARD_FUN9%');

PROMPT #### 6.4 Jobs programados no propios de Oracle
SELECT /* HUNT_ORA */ j.owner, j.job_name, j.job_type, j.enabled, j.state,
       TO_CHAR(o.created,'YYYY-MM-DD HH24:MI:SS') AS creado,
       TO_CHAR(j.last_start_date,'YYYY-MM-DD HH24:MI:SS') AS ultima_ejecucion,
       SUBSTR(j.job_action,1,400) AS accion
FROM   dba_scheduler_jobs j
JOIN   dba_objects o ON o.owner = j.owner AND o.object_name = j.job_name AND o.object_type = 'JOB'
WHERE  o.oracle_maintained = 'N'
ORDER  BY o.created DESC;

PROMPT #### 6.5 Codigo propio que accede a red, sistema operativo o ficheros
SELECT /* HUNT_ORA */ s.owner, s.name, s.type, s.line,
       TO_CHAR(o.last_ddl_time,'YYYY-MM-DD HH24:MI:SS') AS modificado,
       SUBSTR(TRIM(s.text),1,300) AS codigo
FROM   dba_source s
JOIN   dba_objects o ON o.owner = s.owner AND o.object_name = s.name AND o.object_type = s.type
WHERE  o.oracle_maintained = 'N'
AND    (REGEXP_LIKE(s.text, q'{&RX_OOB.}', 'i') OR REGEXP_LIKE(s.text, q'{&RX_OS.}', 'i'))
ORDER  BY o.last_ddl_time DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT #### 6.6 Enlaces a otras bases. Via de movimiento lateral
SELECT /* HUNT_ORA */ owner, db_link, username, host,
       TO_CHAR(created,'YYYY-MM-DD HH24:MI:SS') AS creado
FROM   dba_db_links ORDER BY created DESC;

REM =====================================================================
REM  7. EXFILTRACION DE DATOS
REM =====================================================================
PROMPT #### 7.1 Consultas que devolvieron mas filas
SELECT /* HUNT_ORA */ inst_id, sql_id, parsing_schema_name, module, executions, rows_processed,
       ROUND(rows_processed/NULLIF(executions,0)) AS filas_por_ejecucion,
       TO_CHAR(last_active_time,'YYYY-MM-DD HH24:MI:SS') AS ultima_vez,
       SUBSTR(sql_text,1,400) AS texto_sql
FROM   gv$sql
WHERE  command_type = 3 AND parsing_schema_name NOT IN (&INTERNOS.)
AND    last_active_time >= SYSDATE - &DIAS.
ORDER  BY rows_processed DESC
FETCH FIRST 40 ROWS ONLY;

PROMPT #### 7.2 Exportaciones Data Pump en curso o no finalizadas
SELECT /* HUNT_ORA */ owner_name, job_name, operation, job_mode, state, attached_sessions
FROM   dba_datapump_jobs;

PROMPT #### 7.3 Destinos de red a los que la base puede conectarse
SELECT /* HUNT_ORA */ host, lower_port, upper_port, principal, privilege, grant_type
FROM   dba_host_aces
ORDER  BY host, principal;

PROMPT #### 7.4 Directorios del sistema accesibles desde la base
SELECT /* HUNT_ORA */ d.directory_name, d.directory_path, p.grantee, p.privilege
FROM   dba_directories d
LEFT   JOIN dba_tab_privs p ON p.table_name = d.directory_name AND p.owner = d.owner
                           AND p.privilege IN ('READ','WRITE','EXECUTE')
ORDER  BY d.directory_name, p.grantee;

REM =====================================================================
REM  8. DESTRUCCION, RANSOMWARE Y BORRADO DE HUELLAS
REM =====================================================================
PROMPT #### 8.1 Borrado de objetos, cambios de sistema y cambios de auditoria
SELECT /* HUNT_ORA */ TO_CHAR(event_timestamp,'YYYY-MM-DD HH24:MI:SS') AS fecha, dbusername,
       userhost, client_program_name, action_name, return_code, object_schema, object_name,
       DBMS_LOB.SUBSTR(sql_text,400,1) AS texto_sql
FROM   unified_audit_trail
WHERE  event_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
AND    (action_name IN ('DROP TABLE','TRUNCATE TABLE','DROP TABLESPACE','ALTER SYSTEM',
                        'ALTER DATABASE','AUDIT','NOAUDIT','CREATE AUDIT POLICY',
                        'ALTER AUDIT POLICY','DROP AUDIT POLICY')
        OR object_name = 'DBMS_AUDIT_MGMT')
ORDER  BY event_timestamp DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT #### 8.2 Tablas con mas cambios. Busque borrados o UPDATE masivos inesperados
PROMPT Contadores desde la ultima recogida de estadisticas, no exactos de la ventana.
SELECT /* HUNT_ORA */ table_owner, table_name, inserts, updates, deletes, truncated,
       TO_CHAR(timestamp,'YYYY-MM-DD HH24:MI:SS') AS ultimo_registro
FROM   dba_tab_modifications
WHERE  timestamp >= SYSDATE - &DIAS.
AND    table_owner NOT IN (&INTERNOS.)
ORDER  BY (deletes + updates) DESC
FETCH FIRST 50 ROWS ONLY;

PROMPT #### 8.3 Limpiezas del registro de auditoria
SELECT /* HUNT_ORA */ * FROM dba_audit_mgmt_clean_events;

REM =====================================================================
REM  9. DEBILIDADES QUE FACILITAN UN ATAQUE
REM =====================================================================
PROMPT #### 9.1 Cuentas con contrasena por defecto
SELECT /* HUNT_ORA */ d.username, u.account_status
FROM   dba_users_with_defpwd d JOIN dba_users u ON u.username = d.username
ORDER  BY CASE WHEN u.account_status = 'OPEN' THEN 0 ELSE 1 END, d.username;

PROMPT #### 9.2 Paquetes de red y ficheros ejecutables por PUBLIC. Varios lo son de fabrica
SELECT /* HUNT_ORA */ table_name AS paquete, privilege
FROM   dba_tab_privs
WHERE  grantee = 'PUBLIC' AND owner = 'SYS' AND privilege = 'EXECUTE'
AND    table_name IN ('UTL_HTTP','UTL_TCP','UTL_SMTP','UTL_INADDR','UTL_FILE','DBMS_LDAP',
                      'DBMS_JAVA','DBMS_SCHEDULER','DBMS_ADVISOR','DBMS_XMLGEN','DBMS_LOB')
ORDER  BY table_name;

PROMPT #### 9.3 Parametros de seguridad
SELECT /* HUNT_ORA */ name, value, isdefault, ismodified
FROM   v$parameter
WHERE  name IN ('remote_login_passwordfile','remote_os_authent','remote_os_roles','os_authent_prefix',
                'os_roles','sql92_security','sec_max_failed_login_attempts','cursor_sharing',
                'sec_protocol_error_further_action','utl_file_dir','o7_dictionary_accessibility')
ORDER  BY name;

PROMPT #### 9.4 Limites de intentos fallidos por perfil. UNLIMITED permite fuerza bruta
SELECT /* HUNT_ORA */ profile, resource_name, limit
FROM   dba_profiles
WHERE  resource_name IN ('FAILED_LOGIN_ATTEMPTS','PASSWORD_LOCK_TIME','PASSWORD_VERIFY_FUNCTION')
ORDER  BY profile, resource_name;

PROMPT #### 9.5 Parches aplicados
SELECT /* HUNT_ORA */ patch_id, action, status, description,
       TO_CHAR(action_time,'YYYY-MM-DD') AS fecha
FROM   dba_registry_sqlpatch
ORDER  BY action_time DESC;

REM =====================================================================
REM  10. ALERT LOG
REM =====================================================================
PROMPT #### 10.1 Errores y avisos relevantes. Muchos parse errors seguidos pueden ser inyeccion automatizada
SELECT /* HUNT_ORA */ TO_CHAR(originating_timestamp,'YYYY-MM-DD HH24:MI:SS') AS fecha,
       SUBSTR(message_text,1,500) AS mensaje
FROM   v$diag_alert_ext
WHERE  originating_timestamp >= SYSTIMESTAMP - INTERVAL '&DIAS.' DAY
AND    REGEXP_LIKE(message_text,
       'too many parse errors|PARSE ERROR|ORA-00600|ORA-07445|ORA-00020|ORA-00018|ORA-28|ORA-01017|ORA-609|ORA-3136|ALTER SYSTEM','i')
ORDER  BY originating_timestamp DESC
FETCH FIRST 300 ROWS ONLY;

PROMPT ======== FIN DEL INFORME ========
SPOOL OFF
SET MARKUP HTML OFF SPOOL OFF
SET TERMOUT ON
PROMPT Informe generado: deteccion_oracle_&HUNT_TS..html
PROMPT El informe contiene datos sensibles. Guardelo en un lugar seguro.
