#!/usr/bin/env python3
"""
Inventario de puertos abiertos del propio equipo (Linux).

Qué hace:
  - Lee las tablas del núcleo en /proc/net (tcp, tcp6, udp, udp6) para saber
    qué puertos están ESCUCHANDO en este equipo. No envía ningún paquete a la
    red: es como mirar la lista de puertas abiertas desde dentro de casa.
  - Dice si cada puerto está expuesto a la red (0.0.0.0 o ::) o solo es local
    (127.0.0.1 o ::1), qué servicio suele ser y, si se puede, qué programa lo abrió.
  - Guarda una «foto» (línea base) en JSON y la compara más adelante para
    avisar de puertos nuevos o cerrados: así se detectan cambios inesperados.

Qué NO hace:
  - No escanea otros equipos ni la red.
  - No cierra puertos ni cambia la configuración del sistema.

Solo usa la biblioteca estándar de Python 3.
"""

import argparse
import datetime
import ipaddress
import json
import os
import socket
import sys

# Versión del formato del archivo de línea base, por si cambia en el futuro.
VERSION_FORMATO = 1

# Estado «LISTEN» en las tablas TCP del núcleo (en hexadecimal).
TCP_ESCUCHANDO = "0A"
# Estado «CLOSE» de un socket UDP sin conectar: así se ven los UDP que esperan datos.
UDP_SIN_CONECTAR = "07"

# Archivos de /proc/net que se leen: (nombre del archivo, protocolo, versión IP).
TABLAS = [
    ("tcp", "tcp", 4),
    ("tcp6", "tcp", 6),
    ("udp", "udp", 4),
    ("udp6", "udp", 6),
]

# Servicios habituales. El riesgo es orientativo y solo importa si el puerto
# está expuesto a la red: «alto» = protocolo sin cifrar o muy atacado.
SERVICIOS = {
    20: ("ftp-datos", "alto", "FTP envía contraseñas sin cifrar; usa SFTP"),
    21: ("ftp", "alto", "FTP envía contraseñas sin cifrar; usa SFTP"),
    22: ("ssh", "medio", "Muy atacado por fuerza bruta; usa claves y desactiva la contraseña"),
    23: ("telnet", "alto", "Telnet no cifra nada; sustitúyelo por SSH"),
    25: ("smtp", "medio", "Servidor de correo; comprueba que no sea un relé abierto"),
    53: ("dns", "bajo", "Servidor DNS; si no lo necesitas en la red, limítalo a local"),
    67: ("dhcp-servidor", "bajo", "Servidor DHCP"),
    68: ("dhcp-cliente", "bajo", "Cliente DHCP, normal en portátiles"),
    80: ("http", "medio", "Web sin cifrar; usa HTTPS si hay datos sensibles"),
    110: ("pop3", "alto", "Correo sin cifrar; usa POP3S (995)"),
    111: ("rpcbind", "alto", "Expone servicios RPC; ciérralo si no usas NFS"),
    123: ("ntp", "bajo", "Hora de red"),
    137: ("netbios-ns", "alto", "Compartición antigua de Windows/Samba"),
    138: ("netbios-dgm", "alto", "Compartición antigua de Windows/Samba"),
    139: ("netbios-ssn", "alto", "Compartición antigua de Windows/Samba"),
    143: ("imap", "alto", "Correo sin cifrar; usa IMAPS (993)"),
    161: ("snmp", "alto", "SNMP v1/v2 usa contraseñas en claro («community»)"),
    323: ("chrony", "bajo", "Sincronización de hora (chronyd)"),
    443: ("https", "bajo", "Web cifrada"),
    445: ("smb", "alto", "Compartición de archivos; no debe verse desde Internet"),
    546: ("dhcpv6-cliente", "bajo", "Cliente DHCP de IPv6, normal en portátiles"),
    631: ("ipp-cups", "bajo", "Servicio de impresión"),
    993: ("imaps", "bajo", "Correo IMAP cifrado"),
    995: ("pop3s", "bajo", "Correo POP3 cifrado"),
    1433: ("mssql", "alto", "Base de datos; no debería estar expuesta"),
    1900: ("ssdp-upnp", "medio", "Descubrimiento UPnP; mejor desactivarlo si no lo usas"),
    3306: ("mysql", "alto", "Base de datos; no debería estar expuesta"),
    3389: ("rdp", "alto", "Escritorio remoto, muy atacado"),
    5353: ("mdns", "bajo", "Descubrimiento de equipos en la red local (Avahi)"),
    5432: ("postgresql", "alto", "Base de datos; no debería estar expuesta"),
    5900: ("vnc", "alto", "Escritorio remoto, a menudo con contraseña débil"),
    6379: ("redis", "alto", "Redis sin contraseña por defecto"),
    8000: ("http-desarrollo", "medio", "Servidor de pruebas; ciérralo al terminar"),
    8080: ("http-alternativo", "medio", "Web o proxy; revisa qué es"),
    41641: ("tailscale", "bajo", "VPN Tailscale; normal si la usas"),
    27017: ("mongodb", "alto", "Base de datos; no debería estar expuesta"),
}

# Orden para mostrar los riesgos de mayor a menor.
ORDEN_RIESGO = {"alto": 0, "medio": 1, "bajo": 2, "desconocido": 3, "ninguno": 4}


# ---------------------------------------------------------------------------
# 1. Convertir las direcciones hexadecimales del núcleo
# ---------------------------------------------------------------------------

def hex_a_ipv4(texto_hex):
    """Convierte '0100007F' en '127.0.0.1'.

    El núcleo guarda la IPv4 como un número de 32 bits en el orden de bytes
    del procesador (little-endian en PC), por eso los bytes salen al revés.
    """
    if len(texto_hex) != 8:
        raise ValueError(f"IPv4 en hexadecimal mal formada: {texto_hex!r}")
    datos = bytes.fromhex(texto_hex)
    return str(ipaddress.IPv4Address(datos[::-1]))


def hex_a_ipv6(texto_hex):
    """Convierte los 32 caracteres hexadecimales de /proc/net/tcp6 en una IPv6.

    Son 4 bloques de 32 bits; cada bloque está en little-endian, así que hay
    que dar la vuelta a los bytes de cada bloque por separado.
    """
    if len(texto_hex) != 32:
        raise ValueError(f"IPv6 en hexadecimal mal formada: {texto_hex!r}")
    datos = bytes.fromhex(texto_hex)
    ordenados = b"".join(datos[i:i + 4][::-1] for i in range(0, 16, 4))
    direccion = ipaddress.IPv6Address(ordenados)
    # Una IPv4 escrita como IPv6 (::ffff:1.2.3.4) se muestra como IPv4.
    if direccion.ipv4_mapped:
        return str(direccion.ipv4_mapped)
    return str(direccion)


def separar_direccion(campo, version):
    """Divide 'IPHEX:PUERTOHEX' en (ip, puerto)."""
    ip_hex, _, puerto_hex = campo.partition(":")
    if not puerto_hex:
        raise ValueError(f"Dirección sin puerto: {campo!r}")
    ip = hex_a_ipv4(ip_hex) if version == 4 else hex_a_ipv6(ip_hex)
    return ip, int(puerto_hex, 16)


# ---------------------------------------------------------------------------
# 2. Leer las tablas de /proc/net
# ---------------------------------------------------------------------------

def leer_tabla(ruta, protocolo, version):
    """Devuelve la lista de sockets que están escuchando en un archivo de /proc/net.

    Cada socket es un diccionario con protocolo, ip, puerto, uid e inodo.
    Si el archivo no existe (por ejemplo, IPv6 desactivado) devuelve [].
    """
    try:
        with open(ruta, encoding="ascii", errors="replace") as archivo:
            lineas = archivo.readlines()
    except FileNotFoundError:
        return []

    sockets = []
    for linea in lineas[1:]:  # la primera línea es la cabecera
        campos = linea.split()
        if len(campos) < 10:
            continue  # línea vacía o incompleta
        local, remota, estado = campos[1], campos[2], campos[3].upper()
        try:
            ip, puerto = separar_direccion(local, version)
            _, puerto_remoto = separar_direccion(remota, version)
            uid = int(campos[7])
            inodo = int(campos[9])
        except ValueError:
            continue  # línea rara: mejor saltarla que romper el programa

        if protocolo == "tcp" and estado != TCP_ESCUCHANDO:
            continue  # conexiones ya establecidas, no puertos abiertos
        if protocolo == "udp" and (estado != UDP_SIN_CONECTAR or puerto_remoto != 0):
            continue  # UDP «conectado» a otro equipo: es tráfico saliente

        sockets.append({
            "protocolo": protocolo,
            "version_ip": version,
            "ip": ip,
            "puerto": puerto,
            "uid": uid,
            "inodo": inodo,
        })
    return sockets


def mapa_inodos_a_procesos(dir_proc):
    """Relaciona cada inodo de socket con el programa que lo tiene abierto.

    Recorre /proc/<pid>/fd: cada descriptor que apunta a 'socket:[1234]'
    pertenece a ese proceso. Sin permisos de administrador solo se pueden
    ver los procesos del propio usuario; el resto quedan como desconocidos.
    """
    mapa = {}
    try:
        entradas = os.listdir(dir_proc)
    except OSError:
        return mapa

    for pid in entradas:
        if not pid.isdigit():
            continue
        dir_fd = os.path.join(dir_proc, pid, "fd")
        try:
            descriptores = os.listdir(dir_fd)
        except OSError:
            continue  # proceso de otro usuario o que ya ha terminado
        nombre = leer_nombre_proceso(dir_proc, pid)
        for fd in descriptores:
            try:
                destino = os.readlink(os.path.join(dir_fd, fd))
            except OSError:
                continue
            if destino.startswith("socket:[") and destino.endswith("]"):
                try:
                    inodo = int(destino[8:-1])
                except ValueError:
                    continue
                mapa.setdefault(inodo, f"{nombre} (pid {pid})")
    return mapa


def leer_nombre_proceso(dir_proc, pid):
    """Lee /proc/<pid>/comm, que guarda el nombre corto del programa."""
    try:
        with open(os.path.join(dir_proc, pid, "comm"), encoding="utf-8",
                  errors="replace") as archivo:
            return archivo.read().strip() or "?"
    except OSError:
        return "?"


# ---------------------------------------------------------------------------
# 3. Clasificar cada puerto
# ---------------------------------------------------------------------------

def tipo_exposicion(ip):
    """Dice a quién está abierto un puerto según la IP en la que escucha.

    - 'todas':  0.0.0.0 o ::, acepta conexiones por cualquier interfaz (red incluida).
    - 'local':  127.x.x.x o ::1, solo desde este mismo equipo.
    - 'interfaz': una IP concreta, solo por esa tarjeta de red.
    """
    direccion = ipaddress.ip_address(ip)
    if direccion.is_unspecified:
        return "todas"
    if direccion.is_loopback:
        return "local"
    return "interfaz"


def nombre_usuario(uid):
    """Convierte el número de usuario (uid) en su nombre, si existe."""
    try:
        import pwd  # solo existe en sistemas tipo Unix
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)


def clasificar(socket_info, procesos):
    """Añade servicio, riesgo, consejo, exposición, usuario y proceso a un socket."""
    puerto = socket_info["puerto"]
    servicio, riesgo, consejo = SERVICIOS.get(
        puerto, (nombre_servicio_sistema(puerto, socket_info["protocolo"]),
                 "desconocido", "Averigua qué programa es y si lo necesitas"))
    exposicion = tipo_exposicion(socket_info["ip"])
    if exposicion == "local":
        # Si solo se ve desde el propio equipo, el riesgo de red es mínimo.
        riesgo, consejo = "ninguno", "Solo accesible desde este equipo"

    resultado = dict(socket_info)
    resultado.update({
        "servicio": servicio,
        "riesgo": riesgo,
        "consejo": consejo,
        "exposicion": exposicion,
        "usuario": nombre_usuario(socket_info["uid"]),
        "proceso": procesos.get(socket_info["inodo"], "desconocido"),
    })
    return resultado


def nombre_servicio_sistema(puerto, protocolo):
    """Busca el nombre del servicio en /etc/services; si no está, '?'."""
    try:
        return socket.getservbyport(puerto, protocolo)
    except (OSError, OverflowError):
        return "?"


def inventario(dir_proc="/proc", con_procesos=True):
    """Devuelve la lista ordenada y sin duplicados de puertos que escuchan.

    dir_proc permite apuntar a una copia falsa de /proc en las pruebas.
    """
    dir_net = os.path.join(dir_proc, "net")
    if not os.path.isdir(dir_net):
        raise FileNotFoundError(
            f"No existe {dir_net}. Esta herramienta solo funciona en Linux.")

    procesos = mapa_inodos_a_procesos(dir_proc) if con_procesos else {}
    vistos = {}
    for archivo, protocolo, version in TABLAS:
        for info in leer_tabla(os.path.join(dir_net, archivo), protocolo, version):
            # Varios procesos pueden compartir el mismo puerto (SO_REUSEPORT):
            # se cuenta una sola vez.
            clave = (protocolo, info["ip"], info["puerto"])
            if clave not in vistos:
                vistos[clave] = clasificar(info, procesos)

    return sorted(vistos.values(),
                  key=lambda p: (p["protocolo"], p["puerto"], p["ip"]))


# ---------------------------------------------------------------------------
# 4. Línea base: guardar y comparar
# ---------------------------------------------------------------------------

def clave_puerto(puerto):
    """Lo que identifica un puerto al comparar: protocolo, IP y número.

    El pid no se usa porque cambia cada vez que se reinicia un programa.
    """
    return f'{puerto["protocolo"]} {puerto["ip"]}:{puerto["puerto"]}'


def guardar_base(puertos, ruta):
    """Guarda el inventario actual en un archivo JSON."""
    datos = {
        "version_formato": VERSION_FORMATO,
        "fecha": datetime.datetime.now().isoformat(timespec="seconds"),
        "puertos": [
            {campo: p[campo] for campo in
             ("protocolo", "ip", "puerto", "servicio", "exposicion", "proceso")}
            for p in puertos
        ],
    }
    with open(ruta, "w", encoding="utf-8") as archivo:
        json.dump(datos, archivo, ensure_ascii=False, indent=2)
    return datos


def cargar_base(ruta):
    """Lee un archivo de línea base y comprueba que tiene el formato esperado."""
    with open(ruta, encoding="utf-8") as archivo:
        datos = json.load(archivo)
    if not isinstance(datos, dict) or not isinstance(datos.get("puertos"), list):
        raise ValueError(f"{ruta} no parece una línea base de esta herramienta")
    for p in datos["puertos"]:
        if not all(campo in p for campo in ("protocolo", "ip", "puerto")):
            raise ValueError(f"{ruta} tiene un puerto sin protocolo, ip o puerto")
    return datos


def comparar(base, actuales):
    """Compara la línea base con el inventario actual.

    Devuelve (nuevos, cerrados): listas de puertos que han aparecido o
    desaparecido desde que se guardó la base.
    """
    antes = {clave_puerto(p): p for p in base["puertos"]}
    ahora = {clave_puerto(p): p for p in actuales}
    nuevos = [ahora[c] for c in sorted(ahora.keys() - antes.keys())]
    cerrados = [antes[c] for c in sorted(antes.keys() - ahora.keys())]
    return nuevos, cerrados


# ---------------------------------------------------------------------------
# 5. Mostrar resultados
# ---------------------------------------------------------------------------

def formato_direccion(ip, puerto):
    """Escribe la IPv6 entre corchetes para no confundir sus ':' con el puerto."""
    if ":" in ip:
        return f"[{ip}]:{puerto}"
    return f"{ip}:{puerto}"


def tabla_texto(puertos):
    """Construye una tabla de texto alineada."""
    cabecera = ("PROTO", "DIRECCIÓN", "EXPOSICIÓN", "SERVICIO", "RIESGO", "PROCESO")
    filas = [cabecera] + [
        (p["protocolo"], formato_direccion(p["ip"], p["puerto"]), p["exposicion"],
         p.get("servicio", "?"), p.get("riesgo", "-"), p.get("proceso", "desconocido"))
        for p in puertos
    ]
    anchos = [max(len(str(f[i])) for f in filas) for i in range(len(cabecera))]
    return "\n".join(
        "  ".join(str(valor).ljust(anchos[i]) for i, valor in enumerate(fila)).rstrip()
        for fila in filas
    )


def resumen_texto(puertos):
    """Resumen y consejos para los puertos expuestos con riesgo."""
    expuestos = [p for p in puertos if p["exposicion"] != "local"]
    lineas = [
        "",
        f"Total: {len(puertos)} puertos escuchando "
        f"({len(expuestos)} accesibles desde la red, "
        f"{len(puertos) - len(expuestos)} solo locales).",
    ]
    revisar = sorted((p for p in expuestos if p["riesgo"] in ("alto", "medio", "desconocido")),
                     key=lambda p: (ORDEN_RIESGO[p["riesgo"]], p["puerto"]))
    if revisar:
        lineas.append("\nPara revisar:")
        for p in revisar:
            lineas.append(f"  [{p['riesgo']}] {p['protocolo']} "
                          f"{formato_direccion(p['ip'], p['puerto'])} "
                          f"({p['servicio']}): {p['consejo']}")
    if any(p["proceso"] == "desconocido" for p in puertos):
        lineas.append("\nNota: «desconocido» en PROCESO significa que pertenece a otro "
                      "usuario o al sistema; sin permisos de administrador no se puede ver.")
    return "\n".join(lineas)


# ---------------------------------------------------------------------------
# 6. Programa principal
# ---------------------------------------------------------------------------

def crear_parser():
    parser = argparse.ArgumentParser(
        description="Inventario de los puertos que escuchan en ESTE equipo (Linux), "
                    "leyendo /proc/net. No envía nada a la red.",
        epilog="Ejemplos:\n"
               "  python3 inventario_puertos.py\n"
               "  python3 inventario_puertos.py --solo-red\n"
               "  python3 inventario_puertos.py --guardar base.json\n"
               "  python3 inventario_puertos.py --comparar base.json\n\n"
               "Código de salida: 0 sin cambios, 1 hay puertos nuevos al comparar, 2 error.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    accion = parser.add_mutually_exclusive_group()
    accion.add_argument("--guardar", metavar="ARCHIVO",
                        help="guarda el inventario actual como línea base (JSON)")
    accion.add_argument("--comparar", metavar="ARCHIVO",
                        help="compara con una línea base guardada antes")
    parser.add_argument("--solo-red", action="store_true",
                        help="muestra solo los puertos accesibles desde la red")
    parser.add_argument("--json", action="store_true",
                        help="salida en JSON, para otros programas")
    parser.add_argument("--sin-procesos", action="store_true",
                        help="no busca qué programa abrió cada puerto (más rápido)")
    parser.add_argument("--proc", default="/proc", metavar="CARPETA",
                        help="carpeta que hace de /proc (útil para pruebas; por defecto /proc)")
    return parser


def main(argv=None):
    args = crear_parser().parse_args(argv)

    try:
        puertos = inventario(args.proc, con_procesos=not args.sin_procesos)
    except (FileNotFoundError, PermissionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if args.solo_red:
        puertos = [p for p in puertos if p["exposicion"] != "local"]

    # --- Guardar línea base ---
    if args.guardar:
        try:
            guardar_base(puertos, args.guardar)
        except OSError as error:
            print(f"Error: no se pudo guardar {args.guardar}: {error}", file=sys.stderr)
            return 2
        print(f"Línea base guardada en {args.guardar} con {len(puertos)} puertos.")
        return 0

    # --- Comparar con línea base ---
    if args.comparar:
        try:
            base = cargar_base(args.comparar)
        except FileNotFoundError:
            print(f"Error: no existe {args.comparar}. Créalo antes con --guardar.",
                  file=sys.stderr)
            return 2
        except (OSError, ValueError) as error:  # json.JSONDecodeError es un ValueError
            print(f"Error: no se pudo leer {args.comparar}: {error}", file=sys.stderr)
            return 2
        if args.solo_red:
            base["puertos"] = [p for p in base["puertos"]
                               if p.get("exposicion", "todas") != "local"]
        nuevos, cerrados = comparar(base, puertos)
        if args.json:
            print(json.dumps({"base": args.comparar, "fecha_base": base.get("fecha"),
                              "nuevos": nuevos, "cerrados": cerrados},
                             ensure_ascii=False, indent=2))
        else:
            print(f"Comparando con {args.comparar} (guardada {base.get('fecha', '?')})")
            if not nuevos and not cerrados:
                print("Sin cambios: los mismos puertos que en la línea base.")
            if nuevos:
                print(f"\n¡{len(nuevos)} puerto(s) NUEVO(S)! Comprueba si los abriste tú:")
                print(tabla_texto(nuevos))
            if cerrados:
                print(f"\n{len(cerrados)} puerto(s) cerrado(s) desde la línea base:")
                print(tabla_texto(cerrados))
        return 1 if nuevos else 0

    # --- Listar ---
    if args.json:
        print(json.dumps(puertos, ensure_ascii=False, indent=2))
    elif not puertos:
        print("No hay puertos escuchando" + (" accesibles desde la red." if args.solo_red else "."))
    else:
        print(tabla_texto(puertos))
        print(resumen_texto(puertos))
    return 0


if __name__ == "__main__":
    sys.exit(main())
