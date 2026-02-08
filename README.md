# Análisis de Logs de Seguridad - Tarea BRS07

## Descripción

Este proyecto contiene scripts en Python para analizar logs de seguridad relacionados con dos incidentes:

1. **Ataque DDoS por UDP** (Denegación de Servicio Distribuido)
2. **Ataque a aplicación web** de la compañía

## Archivos del Proyecto

### Scripts Python

- **`analizar_logs.py`**: Script principal que analiza todos los logs y genera reportes completos
- **`geolocalizacion_ips.py`**: Script auxiliar para geolocalizar IPs usando servicios externos

### Archivos de Logs

- **`vsftpd.log`**: Logs del servidor FTP (conexiones, autenticaciones, descargas)
- **`access.log`**: Logs de acceso del servidor web (Apache/Nginx)
- **`auth.log`**: Logs de autenticación del sistema (SSH, PAM)

## Requisitos

### Python
- Python 3.6 o superior
- No requiere librerías externas para el análisis básico
- Para geolocalización en tiempo real: conexión a internet

### Sistema Operativo
- Windows (PowerShell)
- Linux (Bash)
- macOS

## Instalación

No se requiere instalación de dependencias adicionales. Python 3 incluye todas las librerías necesarias.

## Uso

### 1. Análisis Completo de Logs

Ejecuta el script principal para analizar todos los logs:

```powershell
# En Windows (PowerShell)
python analizar_logs.py

# En Linux/macOS
python3 analizar_logs.py
```

Este script generará:

- **`reporte_analisis.txt`**: Reporte detallado en texto plano
- **`reporte_analisis.json`**: Reporte en formato JSON para procesamiento automático

### 2. Geolocalización de IPs

Para obtener información de geolocalización real de las IPs detectadas:

```powershell
# En Windows (PowerShell)
python geolocalizacion_ips.py

# En Linux/macOS
python3 geolocalizacion_ips.py
```

El script ofrece tres métodos de entrada:

1. **Leer desde archivo** (recomendado): Crea un archivo `ips.txt` con una IP por línea
2. **Entrada manual**: Introduce las IPs separadas por comas
3. **IPs de ejemplo**: Usa IPs predefinidas para pruebas

**Servicio por defecto**: WHOIS (sin límites de peticiones)

**Archivos generados**:
- `geolocalizacion.csv`: Tabla CSV con formato IP → País → ISP
- `geolocalizacion_resultados.json`: Datos completos en JSON
- `geolocalizacion_reporte.txt`: Reporte detallado en texto

**Formato del archivo de IPs** (`ips.txt`):
```
# Comentarios comienzan con #
8.8.8.8
1.1.1.1
84.77.114.176
# Una IP por línea
```

**Nota**: Las IPs privadas (192.168.x.x, 10.x.x.x, 172.16.x.x) no se pueden geolocalizar ya que son direcciones de red local.

## Información Extraída

El análisis proporciona la siguiente información según los requisitos de la tarea:

### 1. IPs Únicas
- Listado completo de todas las IPs detectadas en los logs
- Contador de peticiones por IP
- Identificación de IPs más activas

### 2. Geolocalización
- País, ciudad y región
- ISP (Proveedor de Servicios de Internet)
- Organización
- Coordenadas geográficas (latitud/longitud)
- Zona horaria

### 3. Herramientas Ofensivas
- Nmap Scripting Engine
- SQLMap
- Nikto
- Burp Suite
- Otras herramientas detectadas en User-Agent

### 4. Páginas Web Atacadas
- Rutas y endpoints accedidos
- Métodos HTTP utilizados (GET, POST, PUT, DELETE, PROPFIND)
- Identificación de rutas sospechosas:
  - Acceso a archivos .git
  - Intentos de directory traversal (../)
  - Búsqueda de archivos de configuración
  - Intentos de inyección SQL

### 5. Usuarios Utilizados
- **FTP**: Usuarios que intentaron autenticarse (anonymous, ftp, etc.)
- **SSH**: Usuarios objetivo de ataques de fuerza bruta (www-data, root, etc.)

### 6. Ficheros Descargados
- Archivos descargados vía FTP
- Tamaño y velocidad de transferencia
- Identificación de archivos sensibles (.bak, configuraciones, etc.)

## Estructura del Reporte

El reporte generado incluye:

1. **Listado de IPs Únicas**: Todas las IPs detectadas con estadísticas
2. **Geolocalización**: Información detallada de ubicación de cada IP
3. **Herramientas Ofensivas**: Herramientas de hacking detectadas
4. **Páginas Atacadas**: Endpoints y rutas accedidas
5. **Usuarios**: Usuarios utilizados en cada servicio
6. **Ficheros Descargados**: Archivos extraídos del servidor
7. **Resumen de Incidentes**: Análisis de los dos incidentes principales
8. **Contramedidas**: Recomendaciones de seguridad

## Ejemplos de Salida

### Consola - Análisis de Logs

```
================================================================================
ANALIZADOR DE LOGS DE SEGURIDAD - Tarea BRS07
================================================================================

[*] Analizando datos_conexiones.txt...
[*] Analizando vsftpd.log...
[*] Analizando access.log...
[*] Analizando auth.log...

================================================================================
GENERANDO REPORTES
================================================================================

[*] Generando reporte en reporte_analisis.txt...
[+] Reporte generado exitosamente: reporte_analisis.txt

[*] Generando reporte JSON en reporte_analisis.json...
[+] Reporte JSON generado exitosamente: reporte_analisis.json

================================================================================
RESUMEN DEL ANÁLISIS
================================================================================

[+] IPs únicas detectadas: 150
    - IPs en ataque UDP/DDoS: 148
    - IPs en logs web/SSH: 2

[+] Herramientas ofensivas detectadas: 1
    - Nmap Scripting Engine

[+] Páginas/rutas atacadas: 345

[+] Usuarios detectados por servicio:
    - FTP: anonymous, ftp
    - SSH: www-data

[+] Ficheros descargados: 2
    - /coupons_2013.md.bak
    - /www-data.bak

[+] Análisis de tráfico UDP (DDoS):
    - Total bytes: 15,234,567 (14.53 MB)
    - Total paquetes: 523,456
    
    Top 5 IPs por bytes:
      1. 84.77.114.176 - 2,345,678 bytes (2.24 MB)
      2. 89.106.22.3 - 1,987,654 bytes (1.90 MB)
      ...
```

### Consola - Geolocalización

```
================================================================================
GEOLOCALIZADOR DE IPS
================================================================================

[*] Leyendo IPs desde archivo: ips.txt...
[+] Se leyeron 8 IPs válidas del archivo

[*] Geolocalizando 8 IPs...
[*] Usando servicio: WHOIS

[*] Consultando WHOIS para 8.8.8.8...
[+] Archivo CSV generado exitosamente: geolocalizacion.csv

================================================================================
RESUMEN DE RESULTADOS
================================================================================

IP                   País                      ISP/Organización
--------------------------------------------------------------------------------
8.8.8.8              US                        Google LLC
1.1.1.1              AU                        Cloudflare, Inc.
84.77.114.176        DE                        Deutsche Telekom AG
...
```

### Archivo CSV Generado

```csv
IP,Pais,ISP/Organizacion
8.8.8.8,US,Google LLC
1.1.1.1,AU,Cloudflare Inc.
84.77.114.176,DE,Deutsche Telekom AG
89.106.22.3,NL,KPN B.V.
192.168.10.5,Red Local,Red Privada
```

## Contramedidas Recomendadas

### Para el Ataque DDoS (UDP)

1. **Firewall y Rate Limiting**
   - Configurar límites de tasa de paquetes UDP
   - Implementar reglas de firewall específicas

2. **Fail2Ban**
   ```bash
   sudo apt install fail2ban
   sudo systemctl enable fail2ban
   ```

3. **Contactar ISP**
   - Solicitar filtrado upstream de tráfico malicioso

4. **Servicios Anti-DDoS**
   - Cloudflare
   - AWS Shield
   - Akamai

### Para el Ataque Web

1. **Actualizar Software**
   ```bash
   sudo apt update && sudo apt upgrade
   ```

2. **Eliminar Archivos Sensibles**
   ```bash
   # Eliminar repositorios .git
   find /var/www -name ".git" -type d -exec rm -rf {} +
   
   # Eliminar archivos .bak
   find /var/www -name "*.bak" -type f -delete
   ```

3. **Configurar WAF (Web Application Firewall)**
   - ModSecurity para Apache/Nginx
   - Cloudflare WAF
   - AWS WAF

4. **Endurecer SSH**
   ```bash
   # Editar /etc/ssh/sshd_config
   PermitRootLogin no
   PasswordAuthentication no
   MaxAuthTries 3
   ```

5. **Implementar 2FA**
   ```bash
   sudo apt install libpam-google-authenticator
   ```

## Servicios de Geolocalización

El script `geolocalizacion_ips.py` soporta tres servicios:

### WHOIS (Recomendado - Por defecto)
- **Límite**: Sin límites
- **Sin registro**: Sí
- **Campos**: País, organización, red, rango IP, CIDR
- **Ventajas**: No requiere API key, información oficial de registros regionales

### ip-api.com
- **Límite**: 45 peticiones/minuto
- **Sin registro**: Sí
- **Campos**: País, ciudad, ISP, coordenadas, zona horaria

### ipinfo.io
- **Límite**: 50,000 peticiones/mes
- **Token opcional**: Para más peticiones
- **Campos**: País, ciudad, organización, hostname

## Notas Importantes

⚠️ **IPs Privadas**: Las direcciones IP privadas (192.168.x.x, 10.x.x.x, 172.16.x.x) no pueden ser geolocalizadas porque son direcciones de red local.

⚠️ **Límites de API**: Respeta los límites de las APIs de geolocalización. El script incluye delays automáticos.

⚠️ **Privacidad**: No compartas reportes con información sensible sin anonimizar las IPs.

## Formato de Logs Soportados

### vsftpd.log
```
Sun Apr 11 08:13:32 2021 [pid 6335] CONNECT: Client "::ffff:127.0.0.1"
Sun Apr 11 08:15:58 2021 [pid 6526] [ftp] OK LOGIN: Client "::ffff:127.0.0.1"
```

### access.log (Apache/Nginx)
```
::ffff:192.168.10.5 - - [11/Apr/2021:09:08:29 +0000] "GET /path HTTP/1.0" 200 1924 "-" "User-Agent"
```

### auth.log
```
Apr 11 09:38:29 thunt sshd[8162]: Failed password for www-data from 192.168.10.5 port 40066 ssh2
```

## Solución de Problemas

### Error: "No se encontró el archivo"
Asegúrate de que los archivos de logs están en el mismo directorio que el script.

### Error: "Permission denied"
En Linux/macOS, da permisos de ejecución:
```bash
chmod +x analizar_logs.py
chmod +x geolocalizacion_ips.py
```

### Error de conexión en geolocalización
Verifica tu conexión a internet y que no estés detrás de un proxy restrictivo.

## Autor

Tarea realizada para el curso de Especialización en Ciberseguridad
Módulo: Bastionado de Redes y Sistemas
Tarea: BRS07 - Análisis de Incidentes de Seguridad

## Licencia

Este código es para fines educativos únicamente.
