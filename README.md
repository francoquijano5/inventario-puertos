# Inventario de puertos

Herramienta en Python que hace una lista de los **puertos que están escuchando en tu propio equipo Linux**, te dice cuáles se pueden alcanzar desde la red y cuáles solo desde el propio equipo, y **compara con una foto anterior** para avisarte si se ha abierto un puerto nuevo.

Un puerto abierto es como una puerta de la casa: cada programa que espera conexiones (un servidor web, SSH, una base de datos...) abre una. Cuantas menos puertas abiertas hacia la calle, menos superficie de ataque.

## Qué hace
- Lee las tablas del núcleo de Linux en `/proc/net/tcp`, `tcp6`, `udp` y `udp6`. **No envía ni un paquete a la red**: mira desde dentro, no escanea.
- Para cada puerto dice:
  - **Exposición:** `todas` (escucha en `0.0.0.0` o `::`, se puede alcanzar desde la red), `local` (solo `127.0.0.1` o `::1`, solo desde el propio equipo) o `interfaz` (una dirección IP concreta, por ejemplo una VPN).
  - **Servicio** habitual de ese puerto (ssh, mysql, mdns...).
  - **Riesgo orientativo** si está expuesto (`alto`, `medio`, `bajo`, `desconocido`) con un consejo. Los puertos solo locales salen con riesgo `ninguno`.
  - **Proceso** que lo abrió, cuando se puede averiguar.
- Guarda una **línea base** (`--guardar`) en JSON y la **compara** más tarde (`--comparar`): lista los puertos nuevos y los cerrados.
- Devuelve un código de salida útil para automatizarla: `0` sin cambios, `1` hay puertos nuevos, `2` error.

## Qué NO hace
- No escanea otros equipos ni la red. Para eso existen herramientas como `nmap`, que solo deben usarse en equipos propios o con permiso.
- No cierra puertos ni toca el cortafuegos: solo informa.
- No sabe si un cortafuegos bloquea el puerto desde fuera. «Expuesto» significa que el programa acepta conexiones por la red; el cortafuegos puede estar frenándolas.
- Solo funciona en **Linux** (usa `/proc`). En Windows o macOS dará un error claro.

## Requisitos
- Linux.
- Python 3.8 o superior. No necesita instalar nada más (solo biblioteca estándar).
- **No necesita permisos de administrador.** Sin ellos ve todos los puertos, pero solo puede decir qué programa abrió los de tu propio usuario; el resto salen como `desconocido`. Con `sudo` vería todos los procesos, pero no hace falta para usarla.

## Instalación
```bash
git clone https://github.com/francoquijano5/inventario-puertos.git
cd inventario-puertos
python3 inventario_puertos.py --help
```

## Uso paso a paso

### 1. Ver los puertos abiertos ahora
```bash
python3 inventario_puertos.py
```
Salida de ejemplo (generada con un `/proc` **ficticio**, el de las pruebas, para no publicar datos de un equipo real):
```
PROTO  DIRECCIÓN      EXPOSICIÓN  SERVICIO  RIESGO   PROCESO
tcp    0.0.0.0:22     todas       ssh       medio    sshd (pid 4321)
tcp    [::]:80        todas       http      medio    desconocido
tcp    127.0.0.1:631  local       ipp-cups  ninguno  desconocido
tcp    [::1]:631      local       ipp-cups  ninguno  desconocido
tcp    0.0.0.0:3306   todas       mysql     alto     desconocido
udp    0.0.0.0:5353   todas       mdns      bajo     desconocido

Total: 6 puertos escuchando (4 accesibles desde la red, 2 solo locales).

Para revisar:
  [alto] tcp 0.0.0.0:3306 (mysql): Base de datos; no debería estar expuesta
  [medio] tcp 0.0.0.0:22 (ssh): Muy atacado por fuerza bruta; usa claves y desactiva la contraseña
  [medio] tcp [::]:80 (http): Web sin cifrar; usa HTTPS si hay datos sensibles

Nota: «desconocido» en PROCESO significa que pertenece a otro usuario o al sistema; sin permisos de administrador no se puede ver.
```

En un portátil Ubuntu normal suelen salir el DNS local (`127.0.0.53:53`), la impresión (`127.0.0.1:631`, solo local) y mDNS (`0.0.0.0:5353`).

### 2. Ver solo lo que se ve desde la red
```bash
python3 inventario_puertos.py --solo-red
```

### 3. Guardar una línea base
Hazlo cuando el equipo esté «como debe estar»:
```bash
python3 inventario_puertos.py --guardar base.json
```
```
Línea base guardada en base.json con 16 puertos.
```

### 4. Comparar más tarde
```bash
python3 inventario_puertos.py --comparar base.json
```
Ejemplo real: tras guardar la base se arrancó un servidor web de pruebas con `python3 -m http.server 8000 --bind 127.0.0.1` (el número de pid cambiará en tu equipo):
```
Comparando con base.json (guardada 2026-12-29T21:25:42)

¡1 puerto(s) NUEVO(S)! Comprueba si los abriste tú:
PROTO  DIRECCIÓN       EXPOSICIÓN  SERVICIO         RIESGO   PROCESO
tcp    127.0.0.1:8000  local       http-desarrollo  ninguno  python3 (pid 11843)
```
Código de salida: `1`. Al parar el servidor y repetir:
```
Sin cambios: los mismos puertos que en la línea base.
```
Código de salida: `0`.

### 5. Otras opciones
```bash
python3 inventario_puertos.py --json            # salida en JSON
python3 inventario_puertos.py --sin-procesos    # más rápido, sin buscar el programa
python3 inventario_puertos.py --comparar base.json --solo-red   # solo cambios hacia la red
```

### 6. Comprobarlo cada día (opcional)
Con `cron` del propio usuario (no necesita `sudo`), por ejemplo cada día a las 9:00:
```
0 9 * * * cd ~/inventario-puertos && python3 inventario_puertos.py --comparar base.json --solo-red > ultimo-informe.txt
```
Esto cambia la configuración de tu usuario: hazlo solo si quieres.

## Cómo interpretar el resultado
- **`todas` + riesgo `alto`:** bases de datos, Telnet, FTP, SMB, RDP o VNC abiertos a la red. Si no los necesitas, para el servicio o configúralo para escuchar solo en `127.0.0.1`.
- **`todas` + riesgo `medio`:** SSH o web. Pueden ser normales, pero protégelos (claves SSH, HTTPS, cortafuegos).
- **`desconocido`:** la herramienta no conoce ese puerto. Averigua qué programa es (la columna PROCESO, o `ss -ltnup` como administrador) y si lo necesitas.
- **`local` / `ninguno`:** solo accesible desde tu equipo. No es un riesgo de red.
- **Puertos nuevos al comparar:** pueden ser programas que instalaste tú... o algo que no esperabas. Un puerto nuevo que no reconoces es motivo para investigar.
- Puertos altos y variables (por ejemplo 41485 en `127.0.0.1`) suelen ser programas que abren un puerto temporal; si cambian cada vez, la comparación los mostrará como nuevos.

## Cómo funciona por dentro (resumen)
1. Cada línea de `/proc/net/tcp` tiene la dirección local en hexadecimal y con los bytes al revés: `0100007F:0277` es `127.0.0.1:631`.
2. En TCP se queda con el estado `0A` (LISTEN). En UDP, con los sockets sin conectar (estado `07` y dirección remota vacía).
3. Para saber el proceso recorre `/proc/<pid>/fd`: cada descriptor que apunta a `socket:[número]` se relaciona con el «inodo» de la tabla.
4. Al comparar, cada puerto se identifica por protocolo + IP + número (no por el pid, que cambia al reiniciar).

## Ejecutar las pruebas
```bash
python3 -m unittest -v
```
Las 33 pruebas crean un `/proc` **ficticio** en una carpeta temporal con datos inventados; no dependen de los puertos reales de tu equipo.

## Límites
- La lista de servicios y riesgos es corta y orientativa: no sustituye a revisar cada servicio.
- No tiene en cuenta el cortafuegos, ni contenedores Docker con su propio espacio de red.
- Sin administrador no muestra el proceso de los puertos de otros usuarios o del sistema.
- La línea base es un JSON sin firma: alguien con acceso a tu cuenta podría modificarla.

## Uso responsable
Esta herramienta es para revisar **tu propio equipo** con fines de aprendizaje y defensa. No envía nada a la red ni modifica el sistema. Úsala solo en equipos que sean tuyos o que tengas permiso para revisar.
