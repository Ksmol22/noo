#!/usr/bin/env bash
# =====================================================================
#  2_revisar_servidor_oracle.sh
#  Busca indicios de ataque en el listener de Oracle y en el servidor Linux.
#
#  SOLO LECTURA: no cambia nada. Solo escribe su propio informe.
#
#  USO (preferible como root):
#     bash 2_revisar_servidor_oracle.sh
#     bash 2_revisar_servidor_oracle.sh -d 7 -l /ruta/listener.log -u oracle
#
#  -d  dias a revisar (7)
#  -l  ruta de listener.log (si no se indica, se busca bajo -b)
#  -b  ORACLE_BASE donde buscar logs ($ORACLE_BASE o /u01/app)
#  -u  usuario del sistema propietario de Oracle (oracle)
#  -o  fichero de salida
# =====================================================================
set -u
export LC_ALL=C

DIAS=7
LISTENER_LOG=""
BASE="${ORACLE_BASE:-/u01/app}"
ORAUSER="oracle"
OUT="revision_servidor_$(date +%Y%m%d_%H%M%S).txt"

while getopts "d:l:b:u:o:h" opt; do
  case "$opt" in
    d) DIAS="$OPTARG" ;;
    l) LISTENER_LOG="$OPTARG" ;;
    b) BASE="$OPTARG" ;;
    u) ORAUSER="$OPTARG" ;;
    o) OUT="$OPTARG" ;;
    *) sed -n '2,20p' "$0"; exit 0 ;;
  esac
done
case "$DIAS" in ''|*[!0-9]*) echo "El valor de -d debe ser un numero"; exit 1 ;; esac

DESDE=$(date -d "-${DIAS} days" +%Y%m%d)
umask 077

titulo() { printf '\n######## %s\n' "$1"; }
tiene()  { command -v "$1" >/dev/null 2>&1; }
nada()   { awk '{print; n++} END {if (!n) print "(sin resultados)"}'; }

# Normaliza listener.log a: AAAAMMDD|HH|IP|operacion|servicio|codigo|programa
# Admite 20-DEC-2026 10:11:12 (meses en ingles o espanol) y formato ISO.
normalizar() {
  awk -v desde="$DESDE" '
    BEGIN {
      split("JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC", a, " ")
      for (i = 1; i <= 12; i++) m[a[i]] = i
      m["ENE"] = 1; m["ABR"] = 4; m["AGO"] = 8; m["DIC"] = 12
    }
    function campo(s, clave,   p, r) {
      p = index(toupper(s), "(" clave "=")
      if (!p) return "-"
      r = substr(s, p + length(clave) + 2)
      sub(/\).*/, "", r)
      return (r == "" ? "-" : r)
    }
    {
      if ($0 ~ /^[0-9][0-9]-[A-Za-z][A-Za-z][A-Za-z]-[0-9][0-9][0-9][0-9] /) {
        mes = toupper(substr($0, 4, 3)); if (!(mes in m)) next
        f = sprintf("%s%02d%s", substr($0, 8, 4), m[mes], substr($0, 1, 2)); h = substr($0, 13, 2)
      } else if ($0 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) {
        f = substr($0, 1, 4) substr($0, 6, 2) substr($0, 9, 2); h = substr($0, 12, 2)
      } else next
      if (f < desde) next
      n = split($0, c, / \* /)
      if (n < 4) next
      cod = c[n]; gsub(/[^0-9]/, "", cod)
      ip = "-"; op = "-"; srv = "-"; prog = campo(c[2], "PROGRAM")
      if (n >= 6 && c[3] ~ /ADDRESS/) { ip = campo(c[3], "HOST"); op = c[4]; srv = c[5] }
      else if (c[2] !~ /^\(/)         { op = c[2]; srv = c[3] }
      else                            { op = c[3]; ip = campo(c[2], "HOST") }
      print f "|" h "|" ip "|" op "|" srv "|" cod "|" prog
    }' "$1"
}

informe() {
  echo "REVISION DE SERVIDOR ORACLE"
  echo "Equipo: $(hostname)   Fecha: $(date '+%Y-%m-%d %H:%M')   Ventana: ${DIAS} dias"
  [ "$(id -u)" -eq 0 ] || echo "AVISO: no se ejecuta como root; algunas secciones quedaran incompletas."

  # ---------------- LISTENER ----------------
  if [ -n "$LISTENER_LOG" ]; then
    LOGS="$LISTENER_LOG"
  else
    LOGS=$(find "$BASE" -type f -name 'listener*.log' -path '*trace*' -mtime "-${DIAS}" 2>/dev/null)
  fi
  if [ -z "$LOGS" ]; then
    titulo "LISTENER"
    echo "No se encontro listener.log bajo $BASE. Indique la ruta con -l (vea: lsnrctl status)."
  fi
  while IFS= read -r log; do
    [ -n "$log" ] || continue
    titulo "LISTENER: $log"
    if [ ! -r "$log" ]; then echo "No se puede leer."; continue; fi
    TMP=$(mktemp) || return 1
    normalizar "$log" > "$TMP"
    echo "Entradas en la ventana: $(wc -l < "$TMP")"

    titulo "L1. Conexiones por IP de origen: total, errores, primer y ultimo dia"
    awk -F'|' '$3 != "-" {
        t[$3]++; if ($6 + 0 != 0) e[$3]++
        if (!($3 in a) || $1 < a[$3]) a[$3] = $1
        if ($1 > z[$3]) z[$3] = $1
      } END { for (i in t) printf "%8d %8d  %s  %s  %s\n", t[i], e[i] + 0, a[i], z[i], i }' "$TMP" |
      sort -rn | head -50 | nada

    titulo "L2. IPs vistas por primera vez en las ultimas 48 horas"
    awk -F'|' -v corte="$(date -d '-2 days' +%Y%m%d)" '
      $3 != "-" { t[$3]++; if (!($3 in a) || $1 < a[$3]) a[$3] = $1 }
      END { for (i in t) if (a[i] >= corte) printf "%8d  %s  %s\n", t[i], a[i], i }' "$TMP" |
      sort -rn | head -50 | nada

    titulo "L3. Errores TNS. 12505 y 12514 repetidos pueden indicar busqueda de SID o servicios"
    awk -F'|' '$6 + 0 != 0 { k[$6 "  " $3]++ }
      END { for (i in k) printf "%8d  TNS-%s\n", k[i], i }' "$TMP" | sort -rn | head -40 | nada

    titulo "L4. IPs que probaron 5 o mas servicios distintos"
    awk -F'|' '$3 != "-" && !(($3, $5) in v) { v[$3, $5] = 1; n[$3]++ }
      END { for (i in n) if (n[i] >= 5) printf "%8d  %s\n", n[i], i }' "$TMP" | sort -rn | nada

    titulo "L5. Comandos administrativos y registro de servicios. Origen remoto es sospechoso"
    awk -F'|' '$4 ~ /^(status|version|services|stop|reload|save_config|set|log_|service_register)/ {
        k[$4 "  " $3 "  codigo=" $6]++ }
      END { for (i in k) printf "%8d  %s\n", k[i], i }' "$TMP" | sort -rn | head -40 | nada

    titulo "L6. Horas con mas conexiones"
    awk -F'|' '{ k[$1 " " $2 "h"]++ } END { for (i in k) printf "%8d  %s\n", k[i], i }' "$TMP" |
      sort -rn | head -15 | nada

    titulo "L7. Programas cliente"
    awk -F'|' '$7 != "-" { k[$7]++ } END { for (i in k) printf "%8d  %s\n", k[i], i }' "$TMP" |
      sort -rn | head -40 | nada
    rm -f "$TMP"
  done <<EOF_LOGS
$LOGS
EOF_LOGS

  # ---------------- SISTEMA OPERATIVO ----------------
  titulo "S1. CRITICO: shells, descargas o mineria ejecutados por $ORAUSER"
  echo "Una shell de un administrador es normal. Compruebe que cada una tiene dueno."
  ps -u "$ORAUSER" -o pid,ppid,lstart,args 2>/dev/null |
    grep -Ei '(^|[ /])(sh|bash|dash|nc|ncat|socat|curl|wget|python[0-9.]*|perl|xmrig|kdevtmpfsi|kinsing)( |$)|/tmp/|/dev/shm/' |
    grep -v 'grep -E' | cut -c1-300 | nada

  titulo "S2. Procesos cuyo ejecutable fue borrado del disco"
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    case "$exe" in *' (deleted)') echo "PID ${p#/proc/}  $exe" ;; esac
  done | nada

  titulo "S3. Conexiones de red establecidas por procesos Oracle"
  if tiene ss; then
    ss -tnp state established 2>/dev/null | grep -Ei "oracle|tnslsnr|ora_" | head -100 | nada
  else
    echo "ss no disponible"
  fi

  titulo "S4. Puertos en escucha"
  if tiene ss; then ss -tlnp 2>/dev/null; fi

  titulo "S5. Accesos SSH fallidos por IP"
  {
    SSHLOG=""
    if tiene journalctl; then
      SSHLOG=$(journalctl --since "${DIAS} days ago" -t sshd -t sshd-session --no-pager 2>/dev/null |
               grep -E 'Failed password|Invalid user')
    fi
    if [ -n "$SSHLOG" ]; then
      printf '%s\n' "$SSHLOG"
    else
      # Sin journal: se usa el fichero actual completo, sin filtrar por fecha
      for f in /var/log/secure /var/log/auth.log; do [ -r "$f" ] && cat "$f"; done
    fi
  } | grep -E 'Failed password|Invalid user' |
    grep -oE 'from [0-9a-fA-F.:]+' | sort | uniq -c | sort -rn | head -30 | nada

  titulo "S6. Ultimos accesos al servidor"
  last -n 50 -w -F 2>/dev/null | nada

  titulo "S7. Tareas programadas de $ORAUSER y cron modificado en la ventana"
  crontab -u "$ORAUSER" -l 2>/dev/null || crontab -l 2>/dev/null
  find /etc/cron* /var/spool/cron /etc/systemd/system -type f -mtime "-${DIAS}" -ls 2>/dev/null | nada

  titulo "S8. Claves SSH autorizadas modificadas en la ventana"
  find /root /home /u01 -maxdepth 5 -name 'authorized_keys*' -mtime "-${DIAS}" -ls 2>/dev/null | nada

  titulo "S9. Ejecutables en directorios temporales"
  find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -ls 2>/dev/null | head -50 | nada

  titulo "S10. Binarios y configuracion de red de Oracle modificados en la ventana"
  if [ -n "${ORACLE_HOME:-}" ]; then
    find "$ORACLE_HOME/bin" "$ORACLE_HOME/network/admin" "$ORACLE_HOME/dbs" \
      -type f -mtime "-${DIAS}" -ls 2>/dev/null | head -50 | nada
  else
    echo "Defina ORACLE_HOME antes de ejecutar para revisar esta seccion."
  fi

  titulo "S11. Cuentas con UID 0. Solo deberia aparecer root"
  awk -F: '$3 == 0 { print $1 }' /etc/passwd

  titulo "S12. Uso de disco. Un lleno repentino puede detener la base"
  df -hP 2>/dev/null

  printf '\nFIN\n'
}

informe > "$OUT" 2>&1
echo "Informe generado: $OUT"
