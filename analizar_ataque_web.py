#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
===============================================================================
ANALISIS DE LOGS DE ATAQUE WEB - Tarea BRS07
===============================================================================

Este script analiza los logs de un ataque a aplicacion web para extraer:

1. HERRAMIENTAS OFENSIVAS: Identifica herramientas de hacking utilizadas
   (Nmap, SQLMap, Nikto, Burp Suite, etc.) a partir del User-Agent

2. PAGINAS WEB ATACADAS: Lista todas las URLs y endpoints accedidos,
   identificando rutas sospechosas (.git, admin, sql injection, etc.)

3. USUARIOS UTILIZADOS: Extrae usuarios que intentaron autenticarse en:
   - FTP (vsftpd)
   - SSH (auth.log)

4. FICHEROS DESCARGADOS: Lista archivos descargados via FTP con sus
   tamanos y velocidades de transferencia

Archivos analizados:
- access.log: Logs del servidor web (Apache/Nginx)
- auth.log: Logs de autenticacion del sistema (SSH)
- vsftpd.log: Logs del servidor FTP

Compatible con Python 2.7 y Python 3.x
===============================================================================
"""

from __future__ import print_function
import re
from collections import defaultdict, Counter
from datetime import datetime
import json
import csv
import sys


class AnalizadorAtaqueWeb:
    """
    Clase principal para analizar logs de ataque web
    
    Atributos:
        ips_unicas: Conjunto de todas las IPs detectadas en los logs
        herramientas_ofensivas: Conjunto de herramientas de hacking identificadas
        paginas_atacadas: Conjunto de URLs/endpoints accedidos
        usuarios_servicios: Diccionario {servicio: set(usuarios)}
        ficheros_descargados: Lista de diccionarios con info de archivos descargados
        estadisticas_ips: Contador de peticiones por IP
    """
    
    def __init__(self):
        """
        Inicializa el analizador con estructuras de datos vacias
        """
        # Conjunto de IPs unicas detectadas en todos los logs
        self.ips_unicas = set()
        
        # Herramientas ofensivas detectadas (Nmap, SQLMap, etc.)
        self.herramientas_ofensivas = set()
        
        # URLs y endpoints atacados CON CONTADOR DE FRECUENCIA
        # Usar Counter() en lugar de set() para saber cuales son las mas atacadas
        self.paginas_atacadas = Counter()
        
        # Usuarios por servicio: {'FTP': {'anonymous', 'ftp'}, 'SSH': {'root', 'www-data'}}
        self.usuarios_servicios = defaultdict(set)
        
        # Lista de ficheros descargados con detalles
        self.ficheros_descargados = []
        
        # Contador de peticiones por IP
        self.estadisticas_ips = Counter()
    
    def analizar_vsftpd(self, archivo):
        """
        Analiza el log del servidor FTP (vsftpd.log)
        
        Extrae:
        - IPs de clientes que se conectaron
        - Usuarios que intentaron login (exitoso o fallido)
        - Ficheros descargados con tamano y velocidad
        
        Formato de linea esperado:
        Sun Apr 11 08:15:58 2021 [pid 6526] [ftp] OK LOGIN: Client "::ffff:127.0.0.1"
        Sun Apr 11 09:35:45 2021 [pid 8154] [ftp] OK DOWNLOAD: Client "::ffff:192.168.10.5", "/www-data.bak", 2602 bytes, 544.81Kbyte/sec
        
        Args:
            archivo: Ruta al archivo vsftpd.log
        """
        print("\n[*] Analizando {}...".format(archivo))
        
        try:
            with open(archivo, 'r') as f:
                for linea in f:
                    # ===== EXTRAER IP DEL CLIENTE =====
                    # Busca patron: Client "::ffff:IP"
                    match_ip = re.search(r'Client "::ffff:(\d+\.\d+\.\d+\.\d+)"', linea)
                    if match_ip:
                        ip = match_ip.group(1)
                        # Agregar a conjunto de IPs unicas
                        self.ips_unicas.add(ip)
                        # Incrementar contador de peticiones de esta IP
                        self.estadisticas_ips[ip] += 1
                    
                    # ===== EXTRAER USUARIOS FTP =====
                    # Busca lineas que contengan LOGIN (exitoso o fallido)
                    if 'LOGIN' in linea:
                        # Extrae el usuario entre corchetes: [usuario]
                        match_user = re.search(r'\[(\w+)\]', linea)
                        if match_user:
                            usuario = match_user.group(1)
                            # Agregar usuario al servicio FTP
                            self.usuarios_servicios['FTP'].add(usuario)
                    
                    # ===== EXTRAER FICHEROS DESCARGADOS =====
                    # Busca lineas que contengan DOWNLOAD
                    if 'DOWNLOAD' in linea:
                        # Extrae: IP del cliente, nombre de archivo, tamano en bytes, velocidad
                        # Formato: OK DOWNLOAD: Client "::ffff:IP", "archivo", XXXX bytes, YY.YYKbyte/sec
                        
                        # Extraer IP de esta misma linea de DOWNLOAD
                        match_ip_download = re.search(r'Client "::ffff:(\d+\.\d+\.\d+\.\d+)"', linea)
                        ip_download = match_ip_download.group(1) if match_ip_download else 'Desconocida'
                        
                        # Extraer informacion del archivo
                        # Patron: "archivo", XXXX bytes, YY.YYKbyte/sec
                        match_file = re.search(r'"([^"]+)",\s+(\d+)\s+bytes,\s+([\d.]+)(\w+)/sec', linea)
                        if match_file:
                            fichero = match_file.group(1)
                            tamano_bytes = int(match_file.group(2))
                            velocidad = match_file.group(3)
                            unidad = match_file.group(4)
                            
                            # Guardar informacion completa del fichero
                            self.ficheros_descargados.append({
                                'archivo': fichero,
                                'tamano_bytes': tamano_bytes,
                                'velocidad': velocidad + unidad + '/sec',
                                'ip': ip_download  # IP extraida de esta linea especifica
                            })
                            
        except IOError:
            print("[!] Error: No se encontro el archivo {}".format(archivo))
        except Exception as e:
            print("[!] Error al procesar {}: {}".format(archivo, e))
    
    def analizar_access_log(self, archivo):
        """
        Analiza el log del servidor web (access.log de Apache/Nginx)
        
        Extrae:
        - IPs de atacantes
        - Herramientas ofensivas (detectadas en User-Agent)
        - Paginas y endpoints atacados
        
        Formatos de linea soportados:
        - IPv6 mapeado: ::ffff:192.168.10.5 - - [11/Apr/2021:09:08:29 +0000] "GET /path HTTP/1.0" ...
        - IPv4 normal: 192.168.10.5 - - [11/Apr/2021:09:08:29 +0000] "GET /path HTTP/1.0" ...
        
        Args:
            archivo: Ruta al archivo access.log
        """
        print("[*] Analizando {}...".format(archivo))
        
        try:
            with open(archivo, 'r') as f:
                for linea in f:
                    # ===== EXTRAER IP DEL ATACANTE =====
                    # Busca IP al inicio de la linea
                    # Soporta dos formatos:
                    # - IPv6 mapeado: ::ffff:192.168.10.5
                    # - IPv4 normal: 192.168.10.5
                    # El patron (?:::ffff:)? hace el prefijo opcional
                    match_ip = re.match(r'^(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)', linea)
                    if match_ip:
                        ip = match_ip.group(1)
                        # Agregar a conjunto de IPs unicas
                        self.ips_unicas.add(ip)
                        # Incrementar contador de peticiones
                        self.estadisticas_ips[ip] += 1
                    
                    # ===== DETECTAR HERRAMIENTAS OFENSIVAS =====
                    # Busca en el User-Agent (ultima parte de la linea entre comillas)
                    # Cada herramienta tiene una firma caracteristica
                    
                    # Nmap Scripting Engine
                    if 'Nmap' in linea:
                        self.herramientas_ofensivas.add('Nmap Scripting Engine')
                    
                    # SQLMap - herramienta de inyeccion SQL
                    if 'sqlmap' in linea.lower():
                        self.herramientas_ofensivas.add('SQLMap')
                    
                    # Nikto - escaner de vulnerabilidades web
                    if 'nikto' in linea.lower():
                        self.herramientas_ofensivas.add('Nikto')
                    
                    # Burp Suite - proxy de interceptacion
                    if 'burp' in linea.lower():
                        self.herramientas_ofensivas.add('Burp Suite')
                    
                    # Metasploit Framework
                    if 'metasploit' in linea.lower() or 'msf' in linea.lower():
                        self.herramientas_ofensivas.add('Metasploit Framework')
                    
                    # Dirb/Dirbuster - fuerza bruta de directorios
                    if 'dirb' in linea.lower():
                        self.herramientas_ofensivas.add('Dirb/DirBuster')
                    
                    # Gobuster - fuerza bruta de directorios
                    if 'gobuster' in linea.lower():
                        self.herramientas_ofensivas.add('Gobuster')
                    
                    # WPScan - escaner de WordPress
                    if 'wpscan' in linea.lower():
                        self.herramientas_ofensivas.add('WPScan')
                    
                    # ===== EXTRAER PAGINAS/RUTAS ATACADAS =====
                    # Busca el metodo HTTP y la ruta entre comillas
                    # Patron: "METODO /ruta HTTP/version"
                    match_url = re.search(r'"(GET|POST|PUT|DELETE|PROPFIND|OPTIONS|HEAD|TRACE)\s+([^\s]+)\s+HTTP', linea)
                    if match_url:
                        metodo = match_url.group(1)
                        ruta = match_url.group(2)
                        # Incrementar contador para esta ruta (permite hacer TOP)
                        # Formato: "METODO /ruta"
                        self.paginas_atacadas["{} {}".format(metodo, ruta)] += 1
                        
        except IOError:
            print("[!] Error: No se encontro el archivo {}".format(archivo))
        except Exception as e:
            print("[!] Error al procesar {}: {}".format(archivo, e))
    
    def analizar_auth_log(self, archivo):
        """
        Analiza el log de autenticacion del sistema (auth.log)
        
        Extrae:
        - IPs que intentaron conectarse via SSH
        - Usuarios objetivo de ataques de fuerza bruta
        - Intentos de autenticacion exitosos y fallidos
        
        Formato de linea esperado:
        Apr 11 09:38:29 thunt sshd[8162]: Failed password for www-data from 192.168.10.5 port 40066 ssh2
        Apr 11 09:41:19 thunt sshd[8260]: Accepted password for www-data from 192.168.10.5 port 40112 ssh2
        
        Args:
            archivo: Ruta al archivo auth.log
        """
        print("[*] Analizando {}...".format(archivo))
        
        try:
            with open(archivo, 'r') as f:
                for linea in f:
                    # ===== EXTRAER IP DE INTENTOS SSH =====
                    # Busca patron: from IP port XXXX
                    match_ip = re.search(r'from (\d+\.\d+\.\d+\.\d+)', linea)
                    if match_ip:
                        ip = match_ip.group(1)
                        # Agregar a conjunto de IPs unicas
                        self.ips_unicas.add(ip)
                        # Incrementar contador de intentos de esta IP
                        self.estadisticas_ips[ip] += 1
                    
                    # ===== EXTRAER USUARIOS SSH =====
                    # Solo procesar lineas relacionadas con sshd (SSH daemon)
                    if 'sshd' in linea:
                        # Intentar extraer usuario con patron: "user USUARIO"
                        match_user = re.search(r'user (\S+)', linea)
                        
                        # Si no se encuentra, intentar patron: "for USUARIO from"
                        if not match_user:
                            match_user = re.search(r'for (\S+) from', linea)
                        
                        if match_user:
                            usuario = match_user.group(1)
                            # Agregar usuario al servicio SSH
                            # Esto incluye tanto intentos exitosos como fallidos
                            self.usuarios_servicios['SSH'].add(usuario)
                            
        except IOError:
            print("[!] Error: No se encontro el archivo {}".format(archivo))
        except Exception as e:
            print("[!] Error al procesar {}: {}".format(archivo, e))
    
    def clasificar_rutas_sospechosas(self):
        """
        Clasifica las rutas atacadas en categorias de riesgo
        
        Identifica patrones sospechosos como:
        - Acceso a archivos .git, .env, .bak
        - Intentos de directory traversal (../)
        - Inyeccion SQL (union, select, etc.)
        - Acceso a paneles de administracion
        - Busqueda de archivos de configuracion
        
        Returns:
            Diccionario con rutas clasificadas por tipo de ataque
            Cada categoria tiene tuplas (ruta, frecuencia)
        """
        clasificacion = {
            'repositorios': [],      # .git, .svn
            'backups': [],           # .bak, .old, .backup
            'admin': [],             # /admin, /wp-admin
            'sql_injection': [],     # union, select, etc.
            'directory_traversal': [],  # ../
            'config': [],            # config, .env
            'otras': []
        }
        
        # Iterar sobre las rutas con sus frecuencias
        for ruta, frecuencia in self.paginas_atacadas.items():
            ruta_lower = ruta.lower()
            
            # Repositorios de control de versiones
            if '.git' in ruta_lower or '.svn' in ruta_lower:
                clasificacion['repositorios'].append((ruta, frecuencia))
            
            # Archivos de backup
            elif '.bak' in ruta_lower or '.old' in ruta_lower or 'backup' in ruta_lower:
                clasificacion['backups'].append((ruta, frecuencia))
            
            # Paneles de administracion
            elif 'admin' in ruta_lower or 'wp-admin' in ruta_lower:
                clasificacion['admin'].append((ruta, frecuencia))
            
            # Inyeccion SQL
            elif any(x in ruta_lower for x in ['union', 'select', 'drop', 'insert', 'update', 'delete', '--', 'or 1=1']):
                clasificacion['sql_injection'].append((ruta, frecuencia))
            
            # Directory traversal
            elif '../' in ruta or '..\\' in ruta:
                clasificacion['directory_traversal'].append((ruta, frecuencia))
            
            # Archivos de configuracion
            elif any(x in ruta_lower for x in ['config', '.env', 'settings', 'database']):
                clasificacion['config'].append((ruta, frecuencia))
            
            else:
                clasificacion['otras'].append((ruta, frecuencia))
        
        # Ordenar cada categoria por frecuencia (mas atacadas primero)
        for categoria in clasificacion:
            clasificacion[categoria].sort(key=lambda x: x[1], reverse=True)
        
        return clasificacion
    
    def generar_reporte(self, archivo_salida='reporte_ataque_web.txt'):
        """
        Genera un reporte completo del analisis en formato texto
        
        El reporte incluye:
        1. Herramientas ofensivas detectadas
        2. Paginas web atacadas (clasificadas por tipo)
        3. Usuarios utilizados en cada servicio
        4. Ficheros descargados
        5. Resumen de IPs atacantes
        
        Args:
            archivo_salida: Nombre del archivo de reporte
        """
        print("\n[*] Generando reporte en {}...".format(archivo_salida))
        
        try:
            with open(archivo_salida, 'w') as f:
                f.write("="*80 + "\n")
                f.write("REPORTE DE ANALISIS DE ATAQUE WEB\n")
                f.write("Tarea BRS07 - Analisis de Incidentes de Seguridad\n")
                f.write("Fecha de analisis: {}\n".format(datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
                f.write("="*80 + "\n\n")
                
                # 1. HERRAMIENTAS OFENSIVAS
                f.write("1. HERRAMIENTAS OFENSIVAS DETECTADAS\n")
                f.write("-" * 80 + "\n")
                if self.herramientas_ofensivas:
                    f.write("Total de herramientas identificadas: {}\n\n".format(len(self.herramientas_ofensivas)))
                    for herramienta in sorted(self.herramientas_ofensivas):
                        f.write("  - {}\n".format(herramienta))
                else:
                    f.write("No se detectaron herramientas ofensivas conocidas en User-Agent\n")
                f.write("\n")
                
                # 2. PAGINAS WEB ATACADAS
                f.write("2. PAGINAS WEB Y ENDPOINTS ATACADOS\n")
                f.write("-" * 80 + "\n")
                
                # Calcular total de peticiones
                total_peticiones = sum(self.paginas_atacadas.values())
                
                f.write("Total de rutas unicas: {}\n".format(len(self.paginas_atacadas)))
                f.write("Total de peticiones: {}\n\n".format(total_peticiones))
                
                # ===== TOP 10 RUTAS MAS ATACADAS =====
                f.write("TOP 10 RUTAS MAS ATACADAS:\n")
                f.write("-" * 80 + "\n")
                for i, (ruta, frecuencia) in enumerate(self.paginas_atacadas.most_common(10), 1):
                    porcentaje = (frecuencia * 100.0) / total_peticiones
                    f.write("{}. {} - {} peticiones ({:.2f}%)\n".format(i, ruta, frecuencia, porcentaje))
                f.write("\n")
                
                # Clasificar rutas por tipo
                clasificacion = self.clasificar_rutas_sospechosas()
                
                # Mostrar rutas clasificadas con frecuencias
                if clasificacion['repositorios']:
                    f.write("Acceso a repositorios de control de versiones ({}):\n".format(len(clasificacion['repositorios'])))
                    for ruta, frecuencia in clasificacion['repositorios'][:20]:
                        f.write("  - {} ({} veces)\n".format(ruta, frecuencia))
                    if len(clasificacion['repositorios']) > 20:
                        f.write("  ... y {} rutas mas\n".format(len(clasificacion['repositorios']) - 20))
                    f.write("\n")
                
                if clasificacion['backups']:
                    f.write("Acceso a archivos de backup ({}):\n".format(len(clasificacion['backups'])))
                    for ruta, frecuencia in clasificacion['backups'][:20]:
                        f.write("  - {} ({} veces)\n".format(ruta, frecuencia))
                    if len(clasificacion['backups']) > 20:
                        f.write("  ... y {} rutas mas\n".format(len(clasificacion['backups']) - 20))
                    f.write("\n")
                
                if clasificacion['admin']:
                    f.write("Acceso a paneles de administracion ({}):\n".format(len(clasificacion['admin'])))
                    for ruta, frecuencia in clasificacion['admin'][:20]:
                        f.write("  - {} ({} veces)\n".format(ruta, frecuencia))
                    if len(clasificacion['admin']) > 20:
                        f.write("  ... y {} rutas mas\n".format(len(clasificacion['admin']) - 20))
                    f.write("\n")
                
                if clasificacion['sql_injection']:
                    f.write("Intentos de inyeccion SQL ({}):\n".format(len(clasificacion['sql_injection'])))
                    for ruta, frecuencia in clasificacion['sql_injection'][:20]:
                        f.write("  - {} ({} veces)\n".format(ruta, frecuencia))
                    if len(clasificacion['sql_injection']) > 20:
                        f.write("  ... y {} rutas mas\n".format(len(clasificacion['sql_injection']) - 20))
                    f.write("\n")
                
                if clasificacion['directory_traversal']:
                    f.write("Intentos de directory traversal ({}):\n".format(len(clasificacion['directory_traversal'])))
                    for ruta, frecuencia in clasificacion['directory_traversal'][:20]:
                        f.write("  - {} ({} veces)\n".format(ruta, frecuencia))
                    if len(clasificacion['directory_traversal']) > 20:
                        f.write("  ... y {} rutas mas\n".format(len(clasificacion['directory_traversal']) - 20))
                    f.write("\n")
                
                if clasificacion['config']:
                    f.write("Acceso a archivos de configuracion ({}):\n".format(len(clasificacion['config'])))
                    for ruta, frecuencia in clasificacion['config'][:20]:
                        f.write("  - {} ({} veces)\n".format(ruta, frecuencia))
                    if len(clasificacion['config']) > 20:
                        f.write("  ... y {} rutas mas\n".format(len(clasificacion['config']) - 20))
                    f.write("\n")
                
                # 3. USUARIOS UTILIZADOS
                f.write("3. USUARIOS UTILIZADOS EN SERVICIOS ATACADOS\n")
                f.write("-" * 80 + "\n")
                for servicio in sorted(self.usuarios_servicios.keys()):
                    usuarios = self.usuarios_servicios[servicio]
                    f.write("\nServicio: {}\n".format(servicio))
                    f.write("Usuarios detectados: {}\n".format(len(usuarios)))
                    for usuario in sorted(usuarios):
                        f.write("  - {}\n".format(usuario))
                f.write("\n")
                
                # 4. FICHEROS DESCARGADOS
                f.write("4. FICHEROS DESCARGADOS\n")
                f.write("-" * 80 + "\n")
                if self.ficheros_descargados:
                    f.write("Total de ficheros descargados: {}\n\n".format(len(self.ficheros_descargados)))
                    for info in self.ficheros_descargados:
                        f.write("Archivo: {}\n".format(info['archivo']))
                        f.write("  Tamano: {} bytes ({:.2f} KB)\n".format(
                            info['tamano_bytes'], info['tamano_bytes'] / 1024.0))
                        f.write("  Velocidad: {}\n".format(info['velocidad']))
                        f.write("  IP: {}\n\n".format(info['ip']))
                else:
                    f.write("No se detectaron descargas de ficheros\n\n")
                
                # 5. RESUMEN DE IPs
                f.write("5. RESUMEN DE IPS ATACANTES\n")
                f.write("-" * 80 + "\n")
                f.write("Total de IPs unicas: {}\n\n".format(len(self.ips_unicas)))
                for ip in sorted(self.ips_unicas):
                    f.write("  - {} ({} peticiones)\n".format(ip, self.estadisticas_ips[ip]))
                f.write("\n")
                
                f.write("="*80 + "\n")
                f.write("FIN DEL REPORTE\n")
                f.write("="*80 + "\n")
            
            print("[+] Reporte generado exitosamente: {}".format(archivo_salida))
            
        except Exception as e:
            print("[!] Error al generar reporte: {}".format(e))
    
    def generar_csv_herramientas(self, archivo='herramientas_ofensivas.csv'):
        """
        Genera un CSV con las herramientas ofensivas detectadas
        
        Formato del CSV:
        - 1 columna: Herramienta
        - Una herramienta por fila
        
        Ejemplo:
        Herramienta
        Nmap Scripting Engine
        SQLMap
        """
        print("[*] Generando CSV de herramientas ofensivas...")
        
        try:
            with open(archivo, 'w') as f:
                # Configurar writer compatible Python 2/3
                # Usar punto y coma (;) como delimitador para Excel en español
                if sys.version_info[0] >= 3:
                    writer = csv.writer(f, delimiter=';', lineterminator='\n')
                else:
                    writer = csv.writer(f, delimiter=';')
                
                # Escribir cabecera (1 columna)
                writer.writerow(['Herramienta'])
                
                # Escribir cada herramienta en una fila
                for herramienta in sorted(self.herramientas_ofensivas):
                    writer.writerow([herramienta])
            
            print("[+] CSV generado: {}".format(archivo))
        except Exception as e:
            print("[!] Error: {}".format(e))
    
    def generar_csv_paginas(self, archivo='paginas_atacadas.csv'):
        """
        Genera un CSV con las paginas atacadas y su frecuencia
        
        Formato del CSV:
        - 3 columnas: Metodo, Ruta, Frecuencia
        - Ordenado por frecuencia (mas atacadas primero)
        
        Ejemplo:
        Metodo;Ruta;Frecuencia
        GET;/.git/HEAD;150
        POST;/admin/login;89
        """
        print("[*] Generando CSV de paginas atacadas...")
        
        try:
            with open(archivo, 'w') as f:
                # Configurar writer compatible Python 2/3
                # Usar punto y coma (;) como delimitador para Excel en español
                if sys.version_info[0] >= 3:
                    writer = csv.writer(f, delimiter=';', lineterminator='\n')
                else:
                    writer = csv.writer(f, delimiter=';')
                
                # Escribir cabecera (3 columnas)
                writer.writerow(['Metodo', 'Ruta', 'Frecuencia'])
                
                # Escribir paginas ordenadas por frecuencia (mas atacadas primero)
                for pagina, frecuencia in self.paginas_atacadas.most_common():
                    # Dividir "GET /ruta" en ["GET", "/ruta"]
                    partes = pagina.split(' ', 1)
                    if len(partes) == 2:
                        writer.writerow([
                            partes[0],   # Columna 1: Metodo (GET, POST, etc.)
                            partes[1],   # Columna 2: Ruta (/admin, /.git, etc.)
                            frecuencia   # Columna 3: Numero de veces atacada
                        ])
            
            print("[+] CSV generado: {}".format(archivo))
        except Exception as e:
            print("[!] Error: {}".format(e))
    
    def generar_csv_usuarios(self, archivo='usuarios_servicios.csv'):
        """
        Genera un CSV con los usuarios por servicio
        
        Formato del CSV:
        - 2 columnas: Servicio, Usuario
        - Cada combinacion servicio-usuario en una fila
        
        Ejemplo:
        Servicio,Usuario
        FTP,anonymous
        FTP,ftp
        SSH,www-data
        SSH,root
        """
        print("[*] Generando CSV de usuarios...")
        
        try:
            with open(archivo, 'w') as f:
                # Configurar writer compatible Python 2/3
                # Usar punto y coma (;) como delimitador para Excel en español
                if sys.version_info[0] >= 3:
                    writer = csv.writer(f, delimiter=';', lineterminator='\n')
                else:
                    writer = csv.writer(f, delimiter=';')
                
                # Escribir cabecera (2 columnas)
                writer.writerow(['Servicio', 'Usuario'])
                
                # Escribir cada combinacion servicio-usuario
                for servicio in sorted(self.usuarios_servicios.keys()):
                    for usuario in sorted(self.usuarios_servicios[servicio]):
                        writer.writerow([
                            servicio,  # Columna 1: Servicio (FTP, SSH)
                            usuario    # Columna 2: Usuario (anonymous, www-data, etc.)
                        ])
            
            print("[+] CSV generado: {}".format(archivo))
        except Exception as e:
            print("[!] Error: {}".format(e))
    
    def generar_csv_ficheros(self, archivo='ficheros_descargados.csv'):
        """
        Genera un CSV con los ficheros descargados
        
        Formato del CSV:
        - 4 columnas: Archivo, Tamano (bytes), Velocidad, IP
        - Cada fichero descargado en una fila
        
        Ejemplo:
        Archivo,Tamano (bytes),Velocidad,IP
        /www-data.bak,2602,544.81Kbyte/sec,192.168.10.5
        /coupons_2013.md.bak,131,3.01Kbyte/sec,192.168.10.5
        """
        print("[*] Generando CSV de ficheros descargados...")
        
        try:
            with open(archivo, 'w') as f:
                # Configurar writer compatible Python 2/3
                # Usar punto y coma (;) como delimitador para Excel en español
                if sys.version_info[0] >= 3:
                    writer = csv.writer(f, delimiter=';', lineterminator='\n')
                else:
                    writer = csv.writer(f, delimiter=';')
                
                # Escribir cabecera (4 columnas)
                writer.writerow(['Archivo', 'Tamano (bytes)', 'Velocidad', 'IP'])
                
                # Escribir cada fichero descargado
                for info in self.ficheros_descargados:
                    writer.writerow([
                        info['archivo'],        # Columna 1: Nombre del archivo
                        info['tamano_bytes'],   # Columna 2: Tamano en bytes
                        info['velocidad'],      # Columna 3: Velocidad de descarga
                        info['ip']              # Columna 4: IP que descargo el archivo
                    ])
            
            print("[+] CSV generado: {}".format(archivo))
        except Exception as e:
            print("[!] Error: {}".format(e))


def main():
    """
    Funcion principal del analizador
    
    Proceso:
    1. Crea una instancia del analizador
    2. Analiza cada archivo de log (vsftpd, access, auth)
    3. Genera reportes en TXT y CSV
    4. Muestra resumen en consola
    """
    print("="*80)
    print("ANALIZADOR DE LOGS DE ATAQUE WEB - Tarea BRS07")
    print("="*80)
    print("\nAnalizando ataque a aplicacion web...")
    print("Extrayendo: Herramientas ofensivas, Paginas atacadas,")
    print("            Usuarios utilizados, Ficheros descargados\n")
    
    # Crear instancia del analizador
    analizador = AnalizadorAtaqueWeb()
    
    # ===== ANALIZAR CADA ARCHIVO DE LOG =====
    # Orden: FTP -> Web -> SSH
    analizador.analizar_vsftpd('vsftpd.log')      # Servidor FTP
    analizador.analizar_access_log('access.log')  # Servidor Web
    analizador.analizar_auth_log('auth.log')      # Autenticacion SSH
    
    # ===== GENERAR REPORTES =====
    print("\n" + "="*80)
    print("GENERANDO REPORTES")
    print("="*80)
    
    analizador.generar_reporte('reporte_ataque_web.txt')
    analizador.generar_csv_herramientas('herramientas_ofensivas.csv')
    analizador.generar_csv_paginas('paginas_atacadas.csv')
    analizador.generar_csv_usuarios('usuarios_servicios.csv')
    analizador.generar_csv_ficheros('ficheros_descargados.csv')
    
    # ===== MOSTRAR RESUMEN EN CONSOLA =====
    print("\n" + "="*80)
    print("RESUMEN DEL ANALISIS")
    print("="*80)
    
    # 1. Herramientas ofensivas
    print("\n[+] HERRAMIENTAS OFENSIVAS detectadas: {}".format(len(analizador.herramientas_ofensivas)))
    if analizador.herramientas_ofensivas:
        for herramienta in sorted(analizador.herramientas_ofensivas):
            print("    - {}".format(herramienta))
    else:
        print("    (No se detectaron herramientas conocidas en User-Agent)")
    
    # 2. Paginas atacadas - TOP 10
    total_peticiones_web = sum(analizador.paginas_atacadas.values())
    print("\n[+] PAGINAS/RUTAS atacadas: {} rutas unicas".format(len(analizador.paginas_atacadas)))
    print("    Total de peticiones: {}".format(total_peticiones_web))
    print("\n    TOP 10 rutas mas atacadas:")
    for i, (ruta, frecuencia) in enumerate(analizador.paginas_atacadas.most_common(10), 1):
        porcentaje = (frecuencia * 100.0) / total_peticiones_web
        print("    {}. {} - {} veces ({:.2f}%)".format(i, ruta, frecuencia, porcentaje))
    
    # 3. Usuarios por servicio
    print("\n[+] USUARIOS utilizados por servicio:")
    for servicio in sorted(analizador.usuarios_servicios.keys()):
        usuarios = analizador.usuarios_servicios[servicio]
        print("    - {}: {}".format(servicio, ', '.join(sorted(usuarios))))
    
    # 4. Ficheros descargados
    print("\n[+] FICHEROS DESCARGADOS: {}".format(len(analizador.ficheros_descargados)))
    if analizador.ficheros_descargados:
        for info in analizador.ficheros_descargados:
            print("    - {} ({} bytes, {})".format(
                info['archivo'], 
                info['tamano_bytes'],
                info['velocidad']))
    else:
        print("    (No se detectaron descargas)")
    
    # 5. IPs detectadas
    print("\n[+] IPs unicas detectadas: {}".format(len(analizador.ips_unicas)))
    for ip in sorted(analizador.ips_unicas):
        print("    - {} ({} peticiones)".format(ip, analizador.estadisticas_ips[ip]))
    
    # Mensaje final
    print("\n" + "="*80)
    print("[+] Analisis completado exitosamente")
    print("[+] Archivos generados:")
    print("    - reporte_ataque_web.txt (reporte detallado)")
    print("    - herramientas_ofensivas.csv")
    print("    - paginas_atacadas.csv")
    print("    - usuarios_servicios.csv")
    print("    - ficheros_descargados.csv")
    print("="*80 + "\n")


if __name__ == '__main__':
    main()
