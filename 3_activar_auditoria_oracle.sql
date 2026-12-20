REM =====================================================================
REM  3_activar_auditoria_oracle.sql
REM  Activa auditoria reforzada para vigilar la base a partir de ahora.
REM
REM  ATENCION: ESTE SI MODIFICA LA BASE (crea 4 politicas de auditoria).
REM  Requiere Oracle 12c o superior y rol AUDIT_ADMIN o SYSDBA.
REM  Genera volumen: vigile el espacio de SYSAUX los primeros dias.
REM  En multitenant, ejecutar en cada PDB que quiera vigilar.
REM  Afecta a las sesiones nuevas. Para revertir, vea el final.
REM =====================================================================
WHENEVER SQLERROR CONTINUE
SET ECHO ON

REM Todos los logins, exitosos y fallidos
CREATE AUDIT POLICY hunt_logins ACTIONS LOGON;
AUDIT POLICY hunt_logins;

REM Cuentas, permisos, codigo y cambios de sistema
CREATE AUDIT POLICY hunt_cambios ACTIONS
  CREATE USER, ALTER USER, DROP USER, GRANT, REVOKE,
  CREATE ROLE, ALTER ROLE, DROP ROLE, CREATE PROFILE, ALTER PROFILE,
  CREATE TRIGGER, ALTER TRIGGER, CREATE PROCEDURE, CREATE FUNCTION,
  CREATE PACKAGE, CREATE PACKAGE BODY, CREATE LIBRARY, CREATE DIRECTORY,
  CREATE DATABASE LINK, ALTER SYSTEM, DROP TABLE, TRUNCATE TABLE;
AUDIT POLICY hunt_cambios;

REM Paquetes usados para sacar datos o tocar ficheros
CREATE AUDIT POLICY hunt_paquetes ACTIONS
  EXECUTE ON SYS.UTL_HTTP, EXECUTE ON SYS.UTL_TCP, EXECUTE ON SYS.UTL_SMTP,
  EXECUTE ON SYS.UTL_INADDR, EXECUTE ON SYS.UTL_FILE;
AUDIT POLICY hunt_paquetes;

REM Consultas y cambios que fallan: sondeo de tablas y falta de permisos
CREATE AUDIT POLICY hunt_fallos ACTIONS SELECT, INSERT, UPDATE, DELETE;
AUDIT POLICY hunt_fallos WHENEVER NOT SUCCESSFUL;

SELECT * FROM audit_unified_enabled_policies;
SET ECHO OFF

REM ---------- PARA REVERTIR, ejecute estas lineas sin el REM ----------
REM NOAUDIT POLICY hunt_logins;
REM NOAUDIT POLICY hunt_cambios;
REM NOAUDIT POLICY hunt_paquetes;
REM NOAUDIT POLICY hunt_fallos;
REM DROP AUDIT POLICY hunt_logins;
REM DROP AUDIT POLICY hunt_cambios;
REM DROP AUDIT POLICY hunt_paquetes;
REM DROP AUDIT POLICY hunt_fallos;
