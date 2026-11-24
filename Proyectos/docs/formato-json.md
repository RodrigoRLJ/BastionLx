# bastionlx - Formato de la salida JSON (Fase 5, bloque 5.1)

Documento de referencia para la futura GUI (cliente fino del nucleo del CLI). ASCII puro.

## Reglas comunes

- `--json` esta en: `pendientes`, `ver`, `sesion`, `show`, `verificar-auditoria`, `scan` y `auditoria`.
- Con `--json`, stdout es UN SOLO documento JSON: una linea terminada en salto de linea, serializada con
  `json.dumps(..., ensure_ascii=True)` (los saltos de linea, los caracteres de control y todo lo no ASCII salen
  escapados dentro de las cadenas, asi que el documento nunca ocupa mas de una linea). El helper unico es
  `src/bastionlx/salida.py` (`emitir_json`): conserva el orden de campos de este documento (no ordena claves) y se
  niega a emitir una clave llamada `token`, `clave`, `contrasena`, `secreto`, `codigo`, `hash_clave` o `uri`.
- Los mensajes informativos para personas (avisos, "Ingeridas: 0", "Sin desviaciones.", el resumen de cuarentena,
  "Baseline reconciliada...") NO van a stdout en modo `--json`: o son campos del documento o siguen por stderr.
- Errores: igual que sin `--json`. Mensaje a stderr, mismo codigo de salida y stdout VACIO (no se imprime JSON de
  error). Un rechazo de la puerta de sesion ("no hay sesion: haz login") es uno de esos errores.
- Los codigos de salida no cambian. `scan` y `verificar-auditoria` tienen codigos con significado y, ademas, su
  documento lleva el campo `codigo_salida`.
- Los campos de texto que vienen de terceros (nombres de usuario, argv, detalles) llevan el valor original, sin
  sanear: el cliente debe mostrarlos siempre como texto, nunca interpretarlos.
- Ningun documento lleva contrasenas, codigos TOTP, secretos TOTP, hashes de contrasena ni tokens de sesion.
  (La unica excepcion es el secreto TOTP nuevo del dialogo de `totp-reiniciar`, mas abajo.)
- Clave ausente del formato = no existe. Un dato que no aplica a un tipo se emite como `null` (o `[]` en las listas):
  las claves de cada documento son siempre las mismas.

## pendientes --json

Claves, en orden: `ingeridas` (entero), `descartadas` (entero), `motivos_descarte` (objeto motivo -> entero, ordenado
por motivo) y `pendientes` (lista de solicitudes, ver `ver`). Los avisos de la pasada siguen en stderr.

```
{"ingeridas":2,"descartadas":1,"motivos_descarte":{"duplicada":1},"pendientes":[{"id":7,"tipo":"operacion","solicitante":"juan","uid":1000,"severidad":"sospechoso","estado":"pendiente","creada":"2026-11-22T10:00:00+00:00","operacion":"cambio_grupos","objetivo":"juan","grupos":["devs"],"argv":["/usr/sbin/usermod","-aG","devs","juan"],"hash_argv":"3f2a...","proceso":null,"hash_proceso":null,"resultado":null}]}
```

## ver ID --json

Un objeto con las claves (en este orden): `id`, `tipo` (`operacion` o `proceso`), `solicitante` (nombre),
`uid` (del solicitante), `severidad`, `estado`, `creada`, `operacion`, `objetivo`, `grupos` (lista), `argv` (lista de
cadenas o `null`), `hash_argv`, `proceso`, `hash_proceso` y `resultado`.

- `tipo = operacion`: `operacion`, `objetivo`, `grupos`, `argv` y `hash_argv` con datos; `proceso` y `hash_proceso` son
  `null`.
- `tipo = proceso` (cuarentena): `proceso` es un objeto `{"pid","nombre","exe","usuario","regla","cmdline"}`,
  `hash_proceso` es el hash de la solicitud; `operacion`, `objetivo`, `argv` y `hash_argv` son `null` y `grupos` `[]`.
- `resultado` es el texto del resultado si lo hay y `null` si no. Si la solicitud no existe: error normal (stderr,
  codigo 1, stdout vacio).

```
{"id":7,"tipo":"operacion","solicitante":"juan","uid":1000,"severidad":"sospechoso","estado":"rechazada","creada":"2026-11-22T10:00:00+00:00","operacion":"cambio_grupos","objetivo":"juan","grupos":["devs"],"argv":["/usr/sbin/usermod","-aG","devs","juan"],"hash_argv":"3f2a...","proceso":null,"hash_proceso":null,"resultado":"no hace falta"}
```

## sesion --json

Claves: `usuario`, `modo` (`terminal` o `token`), `terminal` (ruta de la terminal o `null` en modo token),
`restringida` (bool), `segundos_inactividad_restantes` y `segundos_maximo_restantes` (enteros >= 0). Como todo comando
autenticado renueva la inactividad, la primera es el plazo completo salvo que el maximo absoluto llegue antes. Sin
token ni hash.

```
{"usuario":"admin1","modo":"token","terminal":null,"restringida":false,"segundos_inactividad_restantes":900,"segundos_maximo_restantes":14370}
```

## show --json

`show hallazgos --json` (por defecto): `{"que":"hallazgos","hallazgos":[...]}` con los mas recientes primero y como
mucho `--limite` (20 por defecto); cada hallazgo es `{"id","severidad","regla","detalle","huella"}`. Sin hallazgos:
lista vacia.

`show baseline --json`, claves en orden: `que` (`"baseline"`), `usuarios`, `grupos`, `reglas_sudoers`, `procesos`
(totales REALES, enteros), `permisos_shadow` (texto, `"desconocidos"` si no consta), `tope_lista` (500),
`truncado` (bool: alguna lista se ha cortado), `lista_usuarios` (`nombre`, `uid`, `gid`, `home`, `shell`),
`lista_grupos` (`nombre`, `gid`, `miembros`), `lista_reglas_sudoers` (`fichero`, `regla`, `nopasswd`, `all`) y
`lista_procesos` (`pid`, `nombre`, `usuario`, `exe`).

Tope de tamano: cada lista lleva como maximo 500 elementos (`TOPE_SHOW_JSON`) y los textos largos (la regla sudoers)
se cortan a 500 caracteres; los totales no se recortan. No se incluyen lineas de comandos de procesos ni el campo
gecos. Sin baseline: error normal (codigo 1, stdout vacio).

```
{"que":"baseline","usuarios":1,"grupos":1,"reglas_sudoers":0,"procesos":0,"permisos_shadow":"0640","tope_lista":500,"truncado":false,"lista_usuarios":[{"nombre":"root","uid":0,"gid":0,"home":"/root","shell":"/bin/bash"}],"lista_grupos":[{"nombre":"root","gid":0,"miembros":[]}],"lista_reglas_sudoers":[],"lista_procesos":[]}
```

## verificar-auditoria --json

Claves: `integra` (bool), `linea` (numero de la primera linea rota o `null`), `motivo` (texto o `null`) y
`codigo_salida` (0 si integra, 5 si esta rota). Una cadena rota es un resultado, no un error de uso: el JSON sale por
stdout con codigo 5 (y el mensaje de siempre por stderr). Si el log no existe o no se puede leer es un error normal
(codigo 1, stdout vacio).

```
{"integra":false,"linea":2,"motivo":"hash incorrecto","codigo_salida":5}
```

## scan --json

Claves: `hallazgos` (lista de `{"regla","severidad","detalle","huella","autorizado"}`; `autorizado` es el id de la
solicitud que lo autoriza o `null`), `errores` (lista de textos de las fuentes que no se pudieron leer, tambien en
stderr), `reconciliada` (`null` o `{"solicitudes":[ids],"claves":"..."}`), `cuarentena` (`null` si esta desactivada, o
`{"suspendidos","fallidos","sin_auditar","sobre_el_tope"}`), `auditado` (bool: se pudo escribir el log de auditoria) y
`codigo_salida` (el mismo codigo con el que sale el proceso: 0, 2, 3, 4 o 6). Sin baseline: error normal (codigo 1,
stdout vacio).

```
{"hallazgos":[{"regla":"USR-UID0-NUEVO","severidad":"critico","detalle":"usuario 'mallory' nuevo con UID 0","huella":"9c1d4e7a0b2f3a55","autorizado":null}],"errores":[],"reconciliada":null,"cuarentena":null,"auditado":true,"codigo_salida":3}
```

## auditoria [--desde FECHA] [--regla EVENTO] [--limite N] [--json]

Comando nuevo de administracion (exige sesion; tambien con `--token-stdin`). Lee el log de auditoria sin verificar la
cadena (para eso esta `verificar-auditoria`), en streaming y conservando solo las ultimas N coincidencias. Es de solo
lectura y su uso NO se audita (como `pendientes`, `show`, `verificar-auditoria` y `admin-estado`).

- `--desde`: fecha ISO 8601 en UTC, `AAAA-MM-DD` o `AAAA-MM-DDTHH:MM:SS`; se compara con la marca de cada entrada
  (la marca sin zona se toma como UTC).
- `--regla`: igualdad exacta con la regla de la entrada; nombre de evento en mayusculas, digitos, `_` y guiones, de
  hasta 64 caracteres.
- `--limite`: de 1 a 1000, por defecto 100. Valor fuera de rango o mal formado: error de uso, codigo 1.
- Orden: las mas recientes primero.
- Log inexistente o ilegible: "Error: no se pudo leer el log de auditoria" y codigo 1.

Salida de texto: una linea por entrada, `MARCA  REGLA  [SEVERIDAD]  DETALLE`, con todo saneado (sin saltos de linea ni
caracteres de control) y el detalle recortado a 200 caracteres. El numero de lineas ilegibles, si lo hay, va a stderr.

Salida `--json`: `entradas` (lista de `{"marca","regla","severidad","detalle","huella","hash","hash_previo"}`;
`hash` y `hash_previo` son los de la cadena y no son secretos; el detalle va completo), `devueltas` (entero, nunca mas
que `--limite`) y `lineas_ilegibles` (entero: lineas que no se pudieron interpretar; no se muestran; las lineas en
blanco no cuentan; una linea de mas de 64 KiB cuenta como ilegible).

```
{"entradas":[{"marca":"2026-11-22T10:05:00.123456+00:00","regla":"LOGIN-FALLIDO","severidad":"sospechoso","detalle":"usuario=admin1 uid=1500 credenciales incorrectas en login","huella":"LOGIN-FALLIDO:admin1:1795000000:ab12cd34","hash":"e3b0...","hash_previo":"9f86..."}],"devueltas":1,"lineas_ilegibles":0}
```

## Modo token de cambiar-clave y totp-reiniciar (dialogo para la GUI)

Ambos aceptan `--token-stdin`. Todo son lineas terminadas en salto de linea. La primera linea de stdin es el token (la
lee la puerta de sesion); el resto las lee el comando. stdout lleva SOLO lineas JSON de estado; los mensajes para
personas van a stderr. Si la puerta rechaza el token (sesion inexistente, caducada o, en `totp-reiniciar`,
restringida), stdout queda vacio y el codigo es 1, como en cualquier comando. Las lecturas de stdin comparten un
buffer: se puede escribir todo de golpe. Solo Linux/POSIX (el plazo se mide con `select`).

`cambiar-clave --token-stdin`: stdin = token, contrasena actual, nueva, repeticion de la nueva (4 lineas). Mismas reglas
que por terminal (sesion valida, tambien la restringida; politica; coincidencia; bloqueo escalonado; cierra TODAS las
sesiones; auditoria y alerta `CLAVE-CAMBIADA`). Respuesta: `{"estado":"ok"}` y codigo 0, o
`{"estado":"error","motivo":"..."}` y codigo 1, con el mismo motivo que el mensaje de stderr (nunca repite
contrasenas).

`totp-reiniciar --token-stdin`: stdin = token, contrasena actual, codigo TOTP actual. La sesion no puede ser
restringida. Se verifica con el login completo (bloqueo, anti reutilizacion). Fase 1: si falla, una linea
`{"estado":"error","motivo":"..."}` y codigo 1. Si va bien, UNA linea con el secreto nuevo, la unica salida donde
aparece (no se emite la URI):

```
{"estado":"secreto","secreto_agrupado":"JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"}
```

Fase 2: el comando espera hasta 3 lineas con codigos del secreto NUEVO dentro de un plazo TOTAL de 300 segundos para
todo el dialogo de confirmacion (se cuenta desde que sale la linea del secreto; no se reinicia con cada codigo). Por cada linea responde `{"estado":"codigo_incorrecto","intentos_restantes":N}` o, si es valida, guarda el
secreto, cierra todas las sesiones, audita y alerta `TOTP-REINICIADO` y responde `{"estado":"ok"}` (codigo 0). Tras
el tercer fallo (`intentos_restantes` = 0), si vence el plazo o si stdin se cierra sin confirmar, no se cambia nada
(ni credencial, ni estado, ni sesiones) y responde `{"estado":"abortado","motivo":"..."}` con codigo 1. Despues de un
`codigo_incorrecto` con `intentos_restantes` 0 siempre llega un `abortado`. Si algo falla despues de guardar el secreto,
la respuesta es `{"estado":"error",...}` (el secreto nuevo ya vale).

Ejemplo de un dialogo completo (`>` lo que escribe la GUI, `<` lo que responde):

```
> TOKEN
> contrasena-actual
> 123456
< {"estado":"secreto","secreto_agrupado":"JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"}
> 000000
< {"estado":"codigo_incorrecto","intentos_restantes":2}
> 654321
< {"estado":"ok"}
```
