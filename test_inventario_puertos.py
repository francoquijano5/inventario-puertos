"""
Pruebas automáticas del inventario de puertos.

No leen el /proc real: crean en una carpeta temporal un /proc FICTICIO con
tablas de ejemplo inventadas, para que el resultado sea siempre el mismo.

Ejecutar:  python3 -m unittest -v
"""

import contextlib
import io
import json
import os
import tempfile
import unittest

import inventario_puertos as ip

CABECERA = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
            "retrnsmt   uid  timeout inode\n")


def linea(n, local, remota, estado, uid, inodo):
    """Escribe una línea con el mismo formato que /proc/net/tcp."""
    return (f"   {n}: {local} {remota} {estado} 00000000:00000000 00:00000000 "
            f"00000000  {uid}        0 {inodo} 1 0000000000000000 100 0 0 10 0\n")


# Datos ficticios. Las direcciones están en hexadecimal y al revés, como en el núcleo.
TCP = [
    linea(0, "00000000:0016", "00000000:0000", "0A", 0, 111),     # 0.0.0.0:22 ssh
    linea(1, "0100007F:0277", "00000000:0000", "0A", 0, 222),     # 127.0.0.1:631
    linea(2, "00000000:0CEA", "00000000:0000", "0A", 0, 333),     # 0.0.0.0:3306 mysql
    linea(3, "0A01A8C0:C350", "01010101:01BB", "01", 1000, 444),  # conexión establecida
    linea(4, "00000000:0016", "00000000:0000", "0A", 0, 555),     # 22 repetido
    "   5: esto no es una linea valida\n",
]
TCP6 = [
    linea(0, "0" * 32 + ":0050", "0" * 32 + ":0000", "0A", 33, 666),          # [::]:80
    linea(1, "00000000000000000000000001000000:0277", "0" * 32 + ":0000",
          "0A", 0, 777),                                                      # [::1]:631
]
UDP = [
    linea(0, "00000000:14E9", "00000000:0000", "07", 100, 888),   # 0.0.0.0:5353
    linea(1, "0A01A8C0:9C40", "01010101:0035", "01", 1000, 999),  # UDP conectado (saliente)
]


def crear_proc(carpeta, tcp=TCP, tcp6=TCP6, udp=UDP, procesos=None):
    """Crea un /proc falso dentro de 'carpeta' (sin udp6, a propósito)."""
    os.makedirs(os.path.join(carpeta, "net"))
    for nombre, filas in (("tcp", tcp), ("tcp6", tcp6), ("udp", udp)):
        with open(os.path.join(carpeta, "net", nombre), "w") as f:
            f.write(CABECERA + "".join(filas))
    # Procesos ficticios: {pid: (nombre, [inodos])}
    for pid, (nombre, inodos) in (procesos or {}).items():
        os.makedirs(os.path.join(carpeta, str(pid), "fd"))
        with open(os.path.join(carpeta, str(pid), "comm"), "w") as f:
            f.write(nombre + "\n")
        for i, inodo in enumerate(inodos):
            os.symlink(f"socket:[{inodo}]", os.path.join(carpeta, str(pid), "fd", str(i + 3)))
        os.symlink("/dev/null", os.path.join(carpeta, str(pid), "fd", "0"))
    return carpeta


def ejecutar(argumentos):
    """Ejecuta main() capturando la salida. Devuelve (código, texto)."""
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(salida):
        codigo = ip.main(argumentos)
    return codigo, salida.getvalue()


class PruebasDirecciones(unittest.TestCase):
    def test_ipv4_localhost(self):
        self.assertEqual(ip.hex_a_ipv4("0100007F"), "127.0.0.1")

    def test_ipv4_red_privada(self):
        self.assertEqual(ip.hex_a_ipv4("0A01A8C0"), "192.168.1.10")

    def test_ipv4_mal_formada(self):
        with self.assertRaises(ValueError):
            ip.hex_a_ipv4("123")

    def test_ipv6_todas(self):
        self.assertEqual(ip.hex_a_ipv6("0" * 32), "::")

    def test_ipv6_localhost(self):
        self.assertEqual(ip.hex_a_ipv6("00000000000000000000000001000000"), "::1")

    def test_ipv6_documentacion(self):
        # 2001:db8::1 (rango reservado para ejemplos)
        self.assertEqual(ip.hex_a_ipv6("B80D0120000000000000000001000000"), "2001:db8::1")

    def test_ipv6_con_ipv4_dentro(self):
        self.assertEqual(ip.hex_a_ipv6("0000000000000000FFFF00000100007F"), "127.0.0.1")

    def test_separar_direccion_y_puerto(self):
        self.assertEqual(ip.separar_direccion("0100007F:0277", 4), ("127.0.0.1", 631))

    def test_direccion_sin_puerto(self):
        with self.assertRaises(ValueError):
            ip.separar_direccion("0100007F", 4)


class PruebasExposicion(unittest.TestCase):
    def test_todas(self):
        self.assertEqual(ip.tipo_exposicion("0.0.0.0"), "todas")
        self.assertEqual(ip.tipo_exposicion("::"), "todas")

    def test_local(self):
        self.assertEqual(ip.tipo_exposicion("127.0.0.53"), "local")
        self.assertEqual(ip.tipo_exposicion("::1"), "local")

    def test_interfaz(self):
        self.assertEqual(ip.tipo_exposicion("192.168.1.10"), "interfaz")


class PruebasLectura(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = crear_proc(self.tmp.name, procesos={4321: ("servidor-falso", [111, 666])})

    def tearDown(self):
        self.tmp.cleanup()

    def test_solo_tcp_escuchando(self):
        sockets = ip.leer_tabla(os.path.join(self.proc, "net", "tcp"), "tcp", 4)
        puertos = sorted(s["puerto"] for s in sockets)
        # 22 sale dos veces aquí; la conexión establecida y la línea rota no salen.
        self.assertEqual(puertos, [22, 22, 631, 3306])

    def test_udp_conectado_no_cuenta(self):
        sockets = ip.leer_tabla(os.path.join(self.proc, "net", "udp"), "udp", 4)
        self.assertEqual([s["puerto"] for s in sockets], [5353])

    def test_archivo_inexistente_da_lista_vacia(self):
        self.assertEqual(ip.leer_tabla(os.path.join(self.proc, "net", "udp6"), "udp", 6), [])

    def test_inventario_sin_duplicados(self):
        puertos = ip.inventario(self.proc)
        claves = [ip.clave_puerto(p) for p in puertos]
        self.assertEqual(len(claves), len(set(claves)))
        self.assertEqual(len(puertos), 6)  # 22, 631, 3306, [::]:80, [::1]:631, udp 5353

    def test_procesos_encontrados(self):
        puertos = {ip.clave_puerto(p): p for p in ip.inventario(self.proc)}
        self.assertEqual(puertos["tcp 0.0.0.0:22"]["proceso"], "servidor-falso (pid 4321)")
        self.assertEqual(puertos["tcp :::80"]["proceso"], "servidor-falso (pid 4321)")
        self.assertEqual(puertos["tcp 0.0.0.0:3306"]["proceso"], "desconocido")

    def test_sin_procesos(self):
        puertos = ip.inventario(self.proc, con_procesos=False)
        self.assertTrue(all(p["proceso"] == "desconocido" for p in puertos))

    def test_riesgos(self):
        puertos = {ip.clave_puerto(p): p for p in ip.inventario(self.proc)}
        self.assertEqual(puertos["tcp 0.0.0.0:3306"]["riesgo"], "alto")
        self.assertEqual(puertos["tcp 0.0.0.0:22"]["riesgo"], "medio")
        # Un puerto peligroso pero solo local no tiene riesgo de red.
        self.assertEqual(puertos["tcp 127.0.0.1:631"]["riesgo"], "ninguno")

    def test_sin_carpeta_net(self):
        with tempfile.TemporaryDirectory() as vacia:
            with self.assertRaises(FileNotFoundError):
                ip.inventario(vacia)


class PruebasComparacion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc_antes = crear_proc(os.path.join(self.tmp.name, "antes"))
        # «Después»: se cierra MySQL y aparece Telnet (23 = 0x17).
        tcp_despues = [l for l in TCP if ":0CEA" not in l]
        tcp_despues.append(linea(9, "00000000:0017", "00000000:0000", "0A", 0, 1234))
        self.proc_despues = crear_proc(os.path.join(self.tmp.name, "despues"), tcp=tcp_despues)
        self.base = os.path.join(self.tmp.name, "base.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_comparar_detecta_cambios(self):
        base = ip.guardar_base(ip.inventario(self.proc_antes), self.base)
        nuevos, cerrados = ip.comparar(base, ip.inventario(self.proc_despues))
        self.assertEqual([ip.clave_puerto(p) for p in nuevos], ["tcp 0.0.0.0:23"])
        self.assertEqual([ip.clave_puerto(p) for p in cerrados], ["tcp 0.0.0.0:3306"])

    def test_guardar_y_cargar(self):
        ip.guardar_base(ip.inventario(self.proc_antes), self.base)
        datos = ip.cargar_base(self.base)
        self.assertEqual(datos["version_formato"], ip.VERSION_FORMATO)
        self.assertEqual(len(datos["puertos"]), 6)

    def test_cargar_base_invalida(self):
        with open(self.base, "w") as f:
            json.dump({"otra": "cosa"}, f)
        with self.assertRaises(ValueError):
            ip.cargar_base(self.base)

    def test_main_guardar_y_comparar_sin_cambios(self):
        codigo, _ = ejecutar(["--proc", self.proc_antes, "--guardar", self.base])
        self.assertEqual(codigo, 0)
        codigo, texto = ejecutar(["--proc", self.proc_antes, "--comparar", self.base])
        self.assertEqual(codigo, 0)
        self.assertIn("Sin cambios", texto)

    def test_main_comparar_con_nuevo_da_codigo_1(self):
        ejecutar(["--proc", self.proc_antes, "--guardar", self.base])
        codigo, texto = ejecutar(["--proc", self.proc_despues, "--comparar", self.base])
        self.assertEqual(codigo, 1)
        self.assertIn("NUEVO", texto)
        self.assertIn("0.0.0.0:23", texto)
        self.assertIn("cerrado", texto)

    def test_main_comparar_json(self):
        ejecutar(["--proc", self.proc_antes, "--guardar", self.base])
        _, texto = ejecutar(["--proc", self.proc_despues, "--comparar", self.base, "--json"])
        datos = json.loads(texto)
        self.assertEqual(datos["nuevos"][0]["puerto"], 23)
        self.assertEqual(datos["cerrados"][0]["puerto"], 3306)

    def test_main_base_inexistente(self):
        codigo, texto = ejecutar(["--proc", self.proc_antes, "--comparar",
                                  os.path.join(self.tmp.name, "no-existe.json")])
        self.assertEqual(codigo, 2)
        self.assertIn("--guardar", texto)

    def test_main_base_corrupta(self):
        with open(self.base, "w") as f:
            f.write("{esto no es json")
        codigo, _ = ejecutar(["--proc", self.proc_antes, "--comparar", self.base])
        self.assertEqual(codigo, 2)


class PruebasSalida(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = crear_proc(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_listado_texto(self):
        codigo, texto = ejecutar(["--proc", self.proc])
        self.assertEqual(codigo, 0)
        self.assertIn("[::]:80", texto)
        self.assertIn("Total: 6 puertos", texto)
        self.assertIn("[alto] tcp 0.0.0.0:3306 (mysql)", texto)

    def test_solo_red_quita_locales(self):
        _, texto = ejecutar(["--proc", self.proc, "--solo-red", "--json"])
        datos = json.loads(texto)
        self.assertTrue(datos)
        self.assertTrue(all(p["exposicion"] != "local" for p in datos))

    def test_proc_inexistente_da_error(self):
        codigo, texto = ejecutar(["--proc", os.path.join(self.tmp.name, "nada")])
        self.assertEqual(codigo, 2)
        self.assertIn("Linux", texto)

    def test_ayuda(self):
        with self.assertRaises(SystemExit) as salida:
            ejecutar(["--help"])
        self.assertEqual(salida.exception.code, 0)

    def test_guardar_y_comparar_a_la_vez_no_se_permite(self):
        with self.assertRaises(SystemExit) as salida:
            ejecutar(["--guardar", "a.json", "--comparar", "b.json"])
        self.assertEqual(salida.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
