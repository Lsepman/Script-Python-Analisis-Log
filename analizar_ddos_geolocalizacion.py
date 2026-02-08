#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
===============================================================================
ANALISIS DE IPS DE ATAQUE DDoS UDP CON GEOLOCALIZACION WHOIS
===============================================================================

Este script realiza UNICAMENTE dos tareas:

1. Extrae IPs UNICAS de origen del archivo datos_conexiones.txt (trafico UDP)
2. Geolocaliza cada IP usando WHOIS para obtener Pais e ISP

Genera un CSV con 3 columnas: IP | Pais | ISP

Compatible con Python 2.7 y Python 3.x
===============================================================================
"""

from __future__ import print_function
import sys
import csv
import socket
import time

# Compatibilidad Python 2/3
if sys.version_info[0] >= 3:
    from ipaddress import ip_address
else:
    def ip_address(ip_str):
        """Validacion basica de IP para Python 2.7"""
        try:
            partes = ip_str.split('.')
            if len(partes) != 4:
                raise ValueError("IP invalida")
            for parte in partes:
                num = int(parte)
                if num < 0 or num > 255:
                    raise ValueError("IP invalida")
            return ip_str
        except:
            raise ValueError("IP invalida")


class AnalizadorDDoS:
    """
    Clase para extraer IPs unicas y geolocalizarlas
    """
    
    def __init__(self):
        self.ips_unicas = set()
        self.resultados_geolocalizacion = []
    
    def es_ip_privada(self, ip):
        """
        Verifica si una IP es privada segun RFC 1918
        
        Rangos privados:
        - 10.0.0.0/8
        - 172.16.0.0/12 (172.16-31.x.x)
        - 192.168.0.0/16
        - 127.0.0.0/8 (loopback)
        """
        if ip.startswith('127.') or ip.startswith('10.') or ip.startswith('192.168.'):
            return True
        
        if ip.startswith('172.'):
            try:
                segundo_octeto = int(ip.split('.')[1])
                if 16 <= segundo_octeto <= 31:
                    return True
            except:
                pass
        
        return False
    
    def extraer_ips_unicas(self, archivo='datos_conexiones.txt'):
        """
        Extrae IPs unicas de origen del archivo de conexiones UDP
        """
        print("="*80)
        print("EXTRAYENDO IPS UNICAS DE ORIGEN (TRAFICO UDP)")
        print("="*80)
        print("\n[*] Analizando archivo: {}...".format(archivo))
        
        try:
            with open(archivo, 'r') as f:
                primera_linea = True
                
                for linea in f:
                    if primera_linea:
                        primera_linea = False
                        continue
                    
                    partes = linea.split()
                    if len(partes) < 10:
                        continue
                    
                    try:
                        if '->' not in partes:
                            continue
                        
                        indice_flecha = partes.index('->')
                        protocolo = partes[indice_flecha - 2]
                        
                        # Solo procesar UDP
                        if protocolo.upper() != 'UDP':
                            continue
                        
                        # Extraer IP origen
                        ip_puerto_origen = partes[indice_flecha - 1]
                        ip_origen = ip_puerto_origen.split(':')[0]
                        
                        # Validar y agregar
                        ip_address(ip_origen)
                        self.ips_unicas.add(ip_origen)
                        
                    except (ValueError, IndexError):
                        continue
                
                print("[+] IPs unicas UDP encontradas: {}".format(len(self.ips_unicas)))
                return self.ips_unicas
                
        except IOError:
            print("[!] Error: No se pudo abrir el archivo {}".format(archivo))
            return set()
        except Exception as e:
            print("[!] Error: {}".format(e))
            return set()
    
    def consultar_whois(self, ip, servidor='whois.iana.org', puerto=43):
        """
        Consulta WHOIS para una IP
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((servidor, puerto))
            
            consulta = ip + "\r\n"
            if sys.version_info[0] >= 3:
                sock.send(consulta.encode())
            else:
                sock.send(consulta)
            
            respuesta = b""
            while True:
                datos = sock.recv(4096)
                if not datos:
                    break
                respuesta += datos
            
            sock.close()
            
            if sys.version_info[0] >= 3:
                return respuesta.decode('utf-8', errors='ignore')
            else:
                return respuesta.decode('utf-8', errors='ignore')
                
        except:
            return None
    
    def parsear_whois(self, respuesta_whois):
        """
        Extrae Pais e ISP de la respuesta WHOIS
        """
        if not respuesta_whois:
            return {'pais': 'Desconocido', 'isp': 'Desconocido'}
        
        info = {'pais': 'Desconocido', 'isp': 'Desconocido'}
        
        for linea in respuesta_whois.split('\n'):
            linea = linea.strip()
            
            # Buscar pais
            if linea.startswith('country:') or linea.startswith('Country:'):
                info['pais'] = linea.split(':', 1)[1].strip()
            
            # Buscar ISP/Organizacion
            elif linea.startswith('org-name:') or linea.startswith('OrgName:') or linea.startswith('organization:'):
                info['isp'] = linea.split(':', 1)[1].strip()
        
        return info
    
    def geolocalizar_ips(self):
        """
        Geolocaliza todas las IPs unicas usando WHOIS
        """
        print("\n" + "="*80)
        print("GEOLOCALIZANDO IPS CON WHOIS")
        print("="*80)
        
        if not self.ips_unicas:
            print("[!] No hay IPs para geolocalizar")
            return []
        
        print("\n[*] Total de IPs a geolocalizar: {}".format(len(self.ips_unicas)))
        print("[*] Esto puede tardar varios minutos...\n")
        
        ips_ordenadas = sorted(self.ips_unicas)
        
        for i, ip in enumerate(ips_ordenadas, 1):
            print("[{}/{}] Geolocalizando IP: {}".format(i, len(ips_ordenadas), ip))
            
            # IPs privadas
            if self.es_ip_privada(ip):
                resultado = {
                    'ip': ip,
                    'pais': 'Red Local',
                    'isp': 'Red Privada'
                }
                self.resultados_geolocalizacion.append(resultado)
                continue
            
            # Consultar WHOIS
            respuesta = self.consultar_whois(ip)
            
            if respuesta:
                info_whois = self.parsear_whois(respuesta)
                
                # Buscar servidor WHOIS especifico
                servidor_especifico = None
                for linea in respuesta.split('\n'):
                    if 'refer:' in linea.lower() or 'whois:' in linea.lower():
                        partes = linea.split(':', 1)
                        if len(partes) > 1:
                            servidor_especifico = partes[1].strip()
                            break
                
                # Consulta al servidor especifico
                if servidor_especifico and servidor_especifico != 'whois.iana.org':
                    time.sleep(1)
                    respuesta2 = self.consultar_whois(ip, servidor_especifico)
                    if respuesta2:
                        info_whois.update(self.parsear_whois(respuesta2))
                
                resultado = {
                    'ip': ip,
                    'pais': info_whois.get('pais', 'Desconocido'),
                    'isp': info_whois.get('isp', 'Desconocido')
                }
            else:
                resultado = {
                    'ip': ip,
                    'pais': 'Error en consulta',
                    'isp': 'Error en consulta'
                }
            
            self.resultados_geolocalizacion.append(resultado)
            
            # Delay entre peticiones
            if i < len(ips_ordenadas):
                time.sleep(1.5)
        
        print("\n[+] Geolocalizacion completada")
        return self.resultados_geolocalizacion
    
    def generar_csv(self, archivo='ips_geolocalizacion.csv'):
        """
        Genera CSV con 3 columnas: IP, Pais, ISP
        
        Usa punto y coma (;) como delimitador para compatibilidad con Excel en español
        """
        print("\n[*] Generando archivo CSV: {}...".format(archivo))
        
        try:
            with open(archivo, 'w') as f:
                # Configurar writer con punto y coma como delimitador
                # Excel en español usa ; en lugar de ,
                if sys.version_info[0] >= 3:
                    writer = csv.writer(f, delimiter=';', lineterminator='\n')
                else:
                    writer = csv.writer(f, delimiter=';')
                
                # Cabecera: 3 columnas separadas
                writer.writerow(['IP', 'Pais', 'ISP'])
                
                # Datos: cada valor en su columna
                for resultado in self.resultados_geolocalizacion:
                    writer.writerow([
                        resultado['ip'],      # Columna A: IP
                        resultado['pais'],    # Columna B: Pais
                        resultado['isp']      # Columna C: ISP
                    ])
            
            print("[+] Archivo CSV generado: {}".format(archivo))
            print("[*] Formato: Delimitador punto y coma (;) para Excel en español")
            return True
            
        except Exception as e:
            print("[!] Error al generar CSV: {}".format(e))
            return False
    
    def mostrar_resumen(self):
        """
        Muestra resumen en consola
        """
        print("\n" + "="*80)
        print("RESUMEN DE RESULTADOS")
        print("="*80)
        
        print("\n{:<20} {:<15} {:<40}".format("IP", "Pais", "ISP"))
        print("-" * 80)
        
        for resultado in self.resultados_geolocalizacion:
            ip = resultado['ip']
            pais = resultado['pais']
            isp = resultado['isp']
            
            # Truncar si es muy largo
            if len(pais) > 14:
                pais = pais[:11] + "..."
            if len(isp) > 39:
                isp = isp[:36] + "..."
            
            print("{:<20} {:<15} {:<40}".format(ip, pais, isp))


def main():
    """
    Funcion principal
    """
    print("="*80)
    print("ANALISIS DE IPS DE ATAQUE DDoS UDP")
    print("="*80)
    print("\nEste script:")
    print("  1. Extrae IPs unicas de origen del archivo datos_conexiones.txt")
    print("  2. Geolocaliza cada IP usando WHOIS (Pais e ISP)")
    print("  3. Genera CSV con 3 columnas: IP | Pais | ISP\n")
    
    # Crear analizador
    analizador = AnalizadorDDoS()
    
    # Extraer IPs unicas
    ips = analizador.extraer_ips_unicas('datos_conexiones.txt')
    
    if not ips:
        print("\n[!] No se encontraron IPs para analizar")
        return
    
    # Geolocalizar IPs
    resultados = analizador.geolocalizar_ips()
    
    if not resultados:
        print("\n[!] No se pudieron geolocalizar las IPs")
        return
    
    # Generar CSV
    print("\n" + "="*80)
    print("GENERANDO ARCHIVO CSV")
    print("="*80)
    
    analizador.generar_csv('ips_geolocalizacion.csv')
    
    # Mostrar resumen
    analizador.mostrar_resumen()
    
    print("\n" + "="*80)
    print("[+] Proceso completado exitosamente")
    print("[+] Archivo generado: ips_geolocalizacion.csv")
    print("="*80 + "\n")


if __name__ == '__main__':
    main()
