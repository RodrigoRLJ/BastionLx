# bastionlx - Paquete gui (Fase 5, bloque 5.2)

Cliente fino del CLI: no toca el nucleo; ejecuta `sudo -n -- /opt/bastionlx/bin/bastionlx-env <subcomando> ...`
con el token por stdin (`--token-stdin`). ASCII puro.

| Modulo | Tkinter | Funcion |
|---|---|---|
| `cliente.py` | no | subprocess inyectable, lista blanca, errores tipados, saneado de mensajes |
| `estado.py` | no | token y cuenta atras LOCAL (900 s / 14400 s, orientativa; manda el nucleo) |
| `controlador.py` | no | maquina de estados: resultado -> pantalla siguiente (login, restringida, principal) |
| `trabajo.py` | no | hilo unico de trabajo y cola de resultados |
| `app.py` | perezoso | comprobaciones de arranque, ventana, bucle de after() |
| `estilo.py` | no (perezoso) | paleta, contrastes, estilos ttk y `aplicar(root, ttk)` fail-safe (5.7, ver "Aspecto") |
| `vistas/` | no importan tk (reciben tk y ttk) | login, restringida, principal (barra de sesion y pestanas; Solicitudes en 5.3) |

Reglas: la cuenta atras es local y NO se llama a `sesion` periodicamente (cada comando renueva la inactividad en el
nucleo). Los bloques 5.3 a 5.6 rellenan `VistaPrincipal.pestanas[nombre]` y llaman a
`Aplicacion.ejecutar_accion(accion, al_terminar, refrescar=False)`, que ya trata SinSesion, sudo y tiempo agotado.
Ante cualquier excepcion inesperada se descarta el token y se vuelve al login con un mensaje generico.

Arranque a mano (sin instalar, desde el venv de desarrollo): `.venv/bin/python -m bastionlx.gui.app` con
`PYTHONPATH=src`; instalado: `bastionlx-gui`.

## Pestana Solicitudes (bloque 5.3)

| Modulo | Tkinter | Funcion |
|---|---|---|
| `solicitudes.py` | no | parseo y saneado de `pendientes --json` y `ver ID --json`, decision de botones, acciones, `ModeloSolicitudes` |
| `vistas/solicitudes.py` | no importa tk | tabla (Treeview), panel de detalle (Text de solo lectura), botones y dialogo de confirmacion |

- Comandos: `pendientes --json`, `ver ID --json`, `aprobar ID`, `rechazar ID [--motivo=TEXTO]`, `liberar ID`,
  `terminar ID`. La lista blanca de `cliente.py` ya los traia. Aprobar, rechazar, liberar y terminar NO tienen
  `--json`: se usa su texto (stdout con codigo 0; stderr con 7 u 8 si se intento y quedo fallida o incierta; otro
  codigo es un error que se muestra en la pestana sin cerrarla), saneado y recortado.
- `pendientes` solo lista las pendientes y no tiene opcion para incluir resueltas (`--todas` es de `logout`), asi que
  no hay casilla "Incluir resueltas". Cada `pendientes` ingiere el buzon en el nucleo (como en el CLI).
- Sin refresco periodico: cada llamada autenticada renueva la inactividad en el nucleo y la sesion no caducaria
  nunca. La lista se carga al abrir la pestana por primera vez; despues, solo con "Actualizar" o tras una accion.
- Botones: Aprobar y Rechazar para operaciones pendientes; Liberar y Terminar (solo visibles) para procesos en
  cuarentena (tipo `proceso`, estado `pendiente`). Se activan con el detalle de la fila cargado y sin llamada en
  curso. Las reglas de fondo (p. ej. aprobar una solicitud propia) las decide el nucleo.
- Toda accion pide confirmacion en un dialogo propio con ID, accion y comando o proceso tal como lo devuelve `ver`.
  Cancelar es el boton por defecto (Return y Escape cancelan). Rechazar admite un motivo de una linea (max 200).
  `aprobar` espera hasta 150 s (el nucleo ejecuta el comando hasta 120 s); si vence el plazo local, pulsa Actualizar.
- Texto no confiable: nombres, comandos, argv, cmdline y resultados se sanean (sin control ni saltos de linea) y se
  recortan; se muestran como texto plano y jamas se usan como argumento: las ordenes solo llevan el ID de la fila.

## Pestana Historico (bloque 5.4)

| Modulo | Tkinter | Funcion |
|---|---|---|
| `historico.py` | no | validacion de filtros, parseo y saneado de `auditoria --json`, interpretacion de `verificar-auditoria`, `ModeloHistorico` |
| `vistas/historico.py` | no importa tk | barra de filtros, tabla (Treeview con barras vertical y horizontal), panel de detalle de solo lectura |

- Comandos: `auditoria --json [--desde=F] [--regla=R] [--limite=N]` y `verificar-auditoria --json`. La lista blanca de
  `cliente.py` ya los traia. Los dos son de solo lectura y el nucleo no audita su uso.
- Filtros (mismas reglas que el CLI, validadas antes de enviar; un valor invalido solo da un mensaje en la linea de
  estado y no llama al nucleo): Desde = `AAAA-MM-DD` o `AAAA-MM-DDTHH:MM:SS` (UTC), vacio = sin filtro; Regla = nombre
  de evento en MAYUSCULAS, digitos, `_` y guiones, hasta 64, igualdad exacta, vacio = sin filtro; Limite = entero de 1 a
  1000 (defecto 100; vacio no vale). La tabla nunca tiene mas filas que el limite pedido. Orden: mas recientes primero.
- Columnas: Fecha (`marca`), Regla, Severidad y Detalle (recortado). El panel de detalle muestra todos los campos que
  da el nucleo (marca, regla, severidad, detalle, huella, hash, hash_previo). El JSON no trae el usuario como campo:
  va dentro del detalle.
- Verificar cadena: codigo 0 con JSON `integra: true` y `codigo_salida: 0` = INTEGRA (el nucleo no da el numero de
  entradas); codigo 5 = ROTA, con la linea y el motivo del JSON (o el texto de stderr si faltara el JSON); cualquier
  otro codigo, salida vacia, ambigua o contradictoria = ERROR del nucleo ("la cadena NO se ha podido verificar"). Nunca
  se muestra "integra" por defecto. El resultado queda en la linea de estado y en el panel (hasta elegir otra fila).
- Texto no confiable: el log puede llevar texto de terceros (comandos pedidos, nombres de usuario). Todo se sanea (sin
  control ni saltos de linea), se recorta, se muestra como texto plano y jamas se usa como argumento ni se interpreta.
- Sin refresco periodico: cada llamada autenticada renueva la inactividad en el nucleo y la sesion no caducaria nunca.
  Se consulta al abrir la pestana por primera vez (filtros por defecto) y despues solo con "Consultar".
- Mientras hay una llamada en curso ("Trabajando...") se deshabilitan Consultar y Verificar cadena.

## Pestana Sistema (bloque 5.5)

| Modulo | Tkinter | Funcion |
|---|---|---|
| `sistema.py` | no | interpretacion de codigos de salida, parseo y saneado de `scan --json` y `show --json`, texto de `init-baseline`, `resolver` y `revisar`, doble confirmacion, `ModeloSistema` |
| `vistas/sistema.py` | no importa tk | barra de botones, tabla (Treeview con barras), panel de detalle, dialogos `DialogoPalabra` y `DialogoResolver` (y `DialogoConfirmacion` de 5.3) |

- Botones: "Ejecutar scan", "Ver baseline", "Ver hallazgos" (con "Limite", 1 a 1000, 20 por defecto como `show`),
  "Inicializar baseline...", "Revisar..." y, junto al campo "ID", "Resolver...". Todos se deshabilitan mientras hay
  una llamada en curso ("Trabajando..."): una sola llamada a la vez en toda la aplicacion.
- Sin ejecucion automatica ni refresco periodico: la pestana NO ejecuta nada al abrirse y cada orden es una accion
  explicita del usuario (cada llamada autenticada renueva la inactividad en el nucleo y la sesion no caducaria nunca;
  ademas el scan es costoso).
- La linea de estado muestra siempre nivel (OK, ATENCION o ERROR), accion, codigo de salida y su significado; el panel
  de detalle empieza por lo mismo y sigue con el resumen (con una fila elegida, muestra los campos de esa fila).
- `scan --json` (timeout 600 s, el maximo del cliente; puede tardar): los codigos 0, 2, 3, 4 y 6 son RESULTADOS, no
  errores: 0 sin hallazgos sospechosos ni criticos (OK); 2 sospechosos; 3 criticos; 4 verificacion incompleta (alguna
  fuente no se pudo leer); 6 scan hecho pero sin poder escribir el log de auditoria (los cuatro, ATENCION). El 1 (p. ej.
  no hay baseline) y cualquier otro codigo son ERROR. Se contrasta el codigo con el JSON (`codigo_salida`, hallazgos,
  errores, auditado) con la prioridad del CLI; una salida vacia, no JSON o contradictoria es ERROR, nunca "todo bien".
  El scan puede, segun la configuracion, reconciliar la baseline, consumir efectos y poner procesos en cuarentena:
  como en el CLI, no pide confirmacion.
- `show baseline --json` y `show hallazgos --json --limite=N` (solo lectura, timeout 60 s). Se anaden `baseline` y
  `hallazgos` (coincidencia exacta) a la lista blanca de argumentos de `cliente.py`. Tabla: hasta 1000 filas.
- `init-baseline` (no tiene `--json`; timeout 300 s; stdout `Baseline N guardada en RUTA`; 0 guardada, 4 guardada pero
  incompleta, resto ERROR). DOBLE CONFIRMACION: un dialogo que explica que crea o reinicia la linea base de
  integridad, y un segundo en el que hay que escribir BASELINE (exacto, mayusculas, sin espacios) para habilitar
  "Ejecutar". Cancelar es el boton por defecto y Escape cancela. Sin las dos confirmaciones no se ejecuta nada, y
  cualquier fallo del flujo (palabra mal escrita, cancelacion) obliga a empezar de nuevo.
- `revisar` (sin `--json`; pide confirmacion porque cambia estado: pasa a incierta las ejecuciones colgadas y lo
  audita). Se interpreta el texto de forma defensiva (`Pasadas a incierta: N` mas la lista de inciertas o `Sin
  solicitudes inciertas.`); cualquier otra forma es ERROR. Las inciertas salen como filas; elegir una rellena el ID.
- `resolver ID --ejecutada|--no-ejecutada` (sin `--json`): solo vale sobre una solicitud en estado `incierta`. Se
  escribe el ID (o se elige una fila de `revisar`), la GUI consulta `ver ID --json` (solo lectura), comprueba que esta
  incierta y abre un dialogo con la solicitud y dos opciones (SI se ejecuto / NO se ejecuto, sin eleccion previa); sin
  elegir y confirmar no se ejecuta nada. El texto `Solicitud #N resuelta como ...` debe coincidir con lo pedido.
- Texto no confiable: rutas, nombres, usuarios, hashes, detalles y mensajes del nucleo se sanean (sin control ni saltos
  de linea), se recortan (celda 100, detalle 2000), se muestran como texto plano y jamas se usan como argumento: las
  ordenes solo llevan valores fijos, el ID validado y el limite validado (`--opcion=valor`).

## Pestana Cuenta (bloque 5.6)

| Modulo | Tkinter | Funcion |
|---|---|---|
| `cliente_totp.py` | no | `DialogoTotp`: cliente INTERACTIVO de `totp-reiniciar --token-stdin` (Popen inyectable, hilo lector, plazo total, limpieza); `Secreto`, `RespuestaTotp`, `ResultadoAborto` |
| `cuenta.py` | no | `ModeloCuenta` (estado, cambio de contrasena) y `ModeloTotp` (dialogo de dos pasos, exclusion, borrado del secreto) |
| `vistas/cuenta.py` | no importa tk | pestana, `DialogoClave` y `DialogoReinicioTotp` |

- Estado de la sesion: "Actualizar estado" llama a `sesion --json` y ajusta la cuenta atras con los plazos reales
  (`estado.actualizar_desde`). No hay llamadas periodicas ni al abrir la pestana. La cuenta atras de la barra superior es
  local y orientativa.
- Cambiar contrasena: dialogo modal con los tres campos (`show="*"`, vaciados tras cada intento) y la politica
  (12 a 128 caracteres, ASCII imprimible sin espacios, 2 mayusculas, 2 minusculas, 2 numeros y 2 especiales). Usa
  `cliente.cambiar_clave` por el mismo camino que la pantalla restringida (`Controlador.cambiar_clave`): el motivo del
  nucleo se muestra sin repetir ninguna contrasena y, si sale bien, el nucleo cierra todas las sesiones y se vuelve al
  login con "Contrasena cambiada. Entra de nuevo.".
- Cerrar sesion y cerrar todas: los mismos callbacks de la barra superior (no hay logica duplicada).

### Cliente interactivo de totp-reiniciar
El secreto nuevo sale ANTES de pedir los codigos de confirmacion, asi que no cabe en `subprocess.run`.
`ClienteNucleo.totp_reiniciar()` devuelve un `DialogoTotp` que lanza con `subprocess.Popen` (lista de argumentos, nunca
shell) la orden `[sudo, "-n", "--", envoltorio, "totp-reiniciar", "--token-stdin"]` con el mismo entorno minimo y cwd
fijo, y stdin, stdout y stderr en tuberias. La fabrica de procesos y el reloj son inyectables.
- Fases: (a) `iniciar(token, clave, codigo)` escribe tres lineas y lee UNA linea JSON con `secreto_agrupado` (formato
  estricto: 8 grupos de 4 caracteres base32; otra cosa es error y nunca se continua); (b) lo entrega al llamador dentro de
  un `Secreto` (repr y str ocultos, `borrar()`); (c) `confirmar(codigo)` escribe un codigo (hasta 3) y lee la respuesta:
  `codigo_incorrecto` con los intentos que quedan, `ok` (codigo de salida 0), `abortado` o `error`. Tras el tercer fallo se
  lee tambien el `abortado` que siempre llega. Sin secreto (fase a): el rechazo del nucleo se clasifica con los errores
  tipados de 5.2 (`SinSesion`, `CredencialesIncorrectas`, `CuentaBloqueada`, `SudoNoDisponible`, `ErrorNucleo`...).
- Plazo TOTAL de 300 s desde `iniciar()` para todo el dialogo (el nucleo cuenta los suyos desde que emite el secreto, asi
  que el de la GUI vence siempre antes o a la vez). Un hilo lector pasa stdout a una cola y la espera avanza en pasos de
  0,25 s comprobando el reloj: nunca se bloquea sin limite. Otro hilo vacia stderr (se guardan 4000 caracteres).
- Limpieza SIEMPRE (`cerrar()`, idempotente, no lanza): cierra stdin (el nucleo aborta sin cambiar nada), espera 3 s a que
  salga solo, si sigue vivo `terminate()`, espera 2 s, `kill()`, espera 2 s, une los hilos y cierra las tuberias.
  `cortar()` solo cierra stdin y es lo unico que hace el hilo de Tk (cerrar la espera de verdad va al hilo de trabajo o,
  si la ventana ya no existe, a un hilo propio acotado). `abortar()` devuelve `sin_cambios` solo si el codigo de salida es
  distinto de 0 y la ultima respuesta fue `abortado`.
- Nunca se escribe el secreto, la contrasena, el codigo ni el token en argumentos, entorno, ficheros, logs, repr ni
  excepciones (los mensajes del nucleo se depuran con `_sin_secretos`).

### Dialogo TOTP (dos pasos) y exclusion
- Paso 1: contrasena actual y codigo actual (6 digitos), boton Continuar. Paso 2: el secreto en un `ttk.Label` (texto NO
  seleccionable: ni `Entry` ni `Text`, ni boton de copiar, ni QR, ni menu contextual, nunca en el portapapeles), en grupos
  de 4 tal cual lo devuelve el nucleo, con el aviso "Se muestra una sola vez...", la cuenta atras del plazo, un campo
  Codigo y los botones Confirmar y Cancelar (Cancelar por defecto; Escape cancela). Tras un codigo erroneo el campo se
  vacia y se permite reintentar hasta 3 veces en total y dentro del plazo.
- El secreto solo existe en memoria mientras el dialogo esta abierto: al terminar, cancelar, cerrar la ventana, vencer
  el plazo, cambiar de pantalla o cerrar la aplicacion se sobrescribe (`Secreto.borrar()`), se vacia el `Label` y se
  destruye la ventana.
- Exito: el nucleo cierra todas las sesiones; el controlador (`Controlador.totp_paso`) descarta el token y vuelve al
  login con "TOTP reiniciado. Entra de nuevo con el codigo nuevo.". Un `error` posterior al guardado tambien lleva al
  login (con un aviso). Cancelar, cerrar o vencer: no cambia nada; si el codigo de salida no lo confirma se hace UNA
  llamada a `sesion` (si hay `SinSesion`, login) y se avisa; la sesion se mantiene.
- Exclusion: cada paso (iniciar, confirmar, abortar) es una llamada en el hilo de trabajo de una en una, pero entre pasos
  el hilo esta libre, asi que `Aplicacion.reservar()` marca la ventana como reservada mientras el dialogo esta abierto:
  `_lanzar` solo acepta llamadas reservadas (`totp_paso`) y rechaza las demas (de cualquier pestana); las vistas
  deshabilitan sus botones. `liberar()` al cerrar el dialogo. Al cambiar de pantalla o cerrar la ventana la reserva se
  libera tras abortar el dialogo (`VistaPrincipal.cerrar()`).

## Aspecto (bloque 5.7)

Solo presentacion: ninguna logica ni regla de seguridad cambia (confirmaciones, doble confirmacion de init-baseline,
secreto TOTP no seleccionable y sin copiar, sin refresco automatico). Todo el aspecto vive en `estilo.py`, que no
importa tkinter a nivel de modulo; `app.py` llama a `estilo.aplicar(root, ttk)` al crear la ventana.

**El estilo es opcional y fail-safe**: `aplicar()` aisla cada paso (tema, fuentes, estilos, tamano de ventana, icono) y
cualquier error se captura y se cae al aspecto por defecto, sin escribir nada en pantalla ni en logs. Un fallo de
estilo nunca impide arrancar ni oculta un mensaje (los textos son los mismos con o sin estilo). Los centrados de
dialogos y los colores de las filas tambien son a prueba de fallos.

### Paleta

El fondo sigue siendo el gris por defecto de Tk. El resto es adicion de color (azul marino como acento).

| Nombre | Valor | Uso |
|---|---|---|
| `FONDO` | `#d9d9d9` | fondo de ventanas, pestanas y formularios (el de siempre) |
| `TEXTO` | `#1a1a1a` | texto normal |
| `BLANCO` | `#ffffff` | tablas (filas pares), campos y texto de detalle; texto sobre el acento |
| `ACENTO` | `#14395b` | banda superior, pestana seleccionada, borde del boton primario, seleccion de tabla |
| `ACENTO_HOVER` | `#1f5080` | linea de acento bajo la banda |
| `ACENTO_SUAVE` | `#b9c9dc` | pestana no seleccionada y fondo del boton primario; cabecera de tabla con el raton encima |
| `ACENTO_CLARO` | `#c4d3e5` | cabecera de tabla; pestana y boton primario con el raton encima |
| `BANDA_BOTON` | `#dce6f1` | botones legibles sobre la banda |
| `SUBTITULO` | `#c9d8e8` | linea descriptiva sobre la banda |
| `PELIGRO_FONDO` / `PELIGRO_HOVER` | `#f3c9c9` / `#ebb0b0` | boton de peligro (rojo suave) |
| `PELIGRO_TEXTO` / `PELIGRO_BORDE` | `#6b1010` / `#9b2226` | texto y borde del boton de peligro |
| `NEUTRO_FONDO` / `NEUTRO_HOVER` / `NEUTRO_BORDE` | `#eeeeee` / `#e0e0e0` / `#595959` | boton neutro |
| `DESHAB_FONDO` / `DESHAB_TEXTO` | `#c6c6c6` / `#4d4d4d` | cualquier boton deshabilitado (gris liso) |
| `OK` | `#14602b` | verde oscuro |
| `ATENCION` | `#7a4a00` | ambar oscuro |
| `ERROR` | `#8b1a1a` | rojo oscuro |
| `FILA_IMPAR` | `#eef2f7` | fila alterna muy sutil de las tablas |

### Estilos

| Estilo ttk | Donde |
|---|---|
| `Primario.TButton` | mismo azul suave que las pestanas, texto oscuro y borde `ACENTO`; acciones normales: Entrar, Actualizar, Consultar, Verificar cadena, Ejecutar scan, Ver baseline, Ver hallazgos, Revisar, Resolver, Aprobar, Liberar, Confirmar, Continuar, Cambiar contrasena, Reiniciar TOTP |
| `Peligro.TButton` | destructivas o irreversibles: Rechazar, Terminar, Inicializar baseline, Ejecutar (dentro de init-baseline), Cerrar todas mis sesiones |
| `Neutro.TButton` | Cancelar y Cerrar sesion (pestana Cuenta y sesion restringida) |
| `Banda.TButton`, `Banda.TFrame`, `Banda.TLabel`, `BandaTitulo.TLabel`, `BandaSub.TLabel` | banda superior (usuario, cuenta atras, cerrar sesion) y cabecera de login y de sesion restringida |
| `Linea.TFrame` | linea de acento bajo la banda |
| `TNotebook.Tab` | seleccionada: acento y texto claro; no seleccionada: `ACENTO_SUAVE`; con `Style.map` para selected, active y disabled |
| `Treeview`, `Treeview.Heading` | filas de 26 px, cabecera `ACENTO_CLARO` en negrita, seleccion `ACENTO` con texto claro; filas alternas con las etiquetas `fila_par` y `fila_impar` |
| `Ok.TLabel`, `Atencion.TLabel`, `Error.TLabel`, `Integra.TLabel`, `Rota.TLabel` | lineas de estado: el nivel se deduce del principio del texto ya existente (OK, ATENCION, ERROR, cadena INTEGRA o ROTA) |

El color nunca es la unica senal: el texto sigue diciendo OK, ATENCION, ERROR, INTEGRA o ROTA. Un nivel desconocido
cae al estilo neutro. En login y sesion restringida un mensaje que no sea informativo (sesion cerrada, caducada,
contrasena cambiada, TOTP reiniciado) se pinta con el color de error.

Se usa el tema `clam` (respeta colores de fondo y de texto). Tipografia: familia de `TkDefaultFont` (negrita, un punto
mas para titulos de seccion y cuatro para el titulo de la banda) y `TkFixedFont` en los paneles de detalle.
Espaciado: padding 12 px (`PAD`) en pestanas, dialogos y formularios, 6 px en barras. Ventana principal de 1000x640,
centrada, con minimo 800x520 (recortado si la pantalla es menor); los dialogos modales se centran sobre la ventana
principal. Icono de ventana: un `PhotoImage` de 32x32 dibujado por codigo (escudo con candado), sin ficheros.

### Contraste

`razon_contraste(a, b)` calcula la razon WCAG. La tabla `PAREJAS` lista cada pareja texto/fondo usada con su minimo
(4.5:1 para texto normal, 3:1 para bordes y botones grandes) y los tests las comprueban todas.

### Lanzador de escritorio

`despliegue/bastionlx-gui.desktop` (Exec con la ruta absoluta de `bastionlx-gui`, `Terminal=false`) y
`despliegue/bastionlx.svg` (el mismo escudo con la paleta) los instala `02-instalar.sh`. La clase de ventana es
`Bastionlx` (`app.WM_CLASS`) y coincide con `StartupWMClass`. Como desde el menu no hay terminal, un fallo de arranque
(root, sin tkinter, sin pantalla) sale por stderr con codigo 1 y, si hay pantalla y tkinter, tambien en una ventana de
aviso (`app.mostrar_aviso`, mejor esfuerzo).
