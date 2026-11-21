# Memoria del Proyecto: Herramienta forense rutinariae y bastionado activo para sistemas linux críticos



---

## 0. Introducción

El proyecto cque voy a desarrollar será  una herramienta con interfaz gráfica propia orientada a la seguridad de sistemas Linux de importancia crítica como pueden ser servidores o equipos personales de perfiles sensibles(aunque estos últimos en casos de personal no orientado a la informática suelen ser windows). Tendrá dos funciones:

1. **Función forense/detección**: checks rutinarios y rápidos sobre cambios de contraseña, elevación de permisos, modificación de grupos de usuario, procesos con nombres anómalos o lanzados desde rutas inesperadas, entre otros indicadores de compromiso.
2. **Función de bastionado activo**: cualquier operación administrativa sensible (cambio de grupo, cambio de contraseña, creación de usuarios con `sudo`) requiere, además de los privilegios de `sudo` habituales, una segunda autorización mediante 2FA por parte de un responsable de seguridad autorizado en la propia herramienta. Si un check rutinario detecta una anomalía o se intenta una operación no autorizada, se alerta automáticamente al equipo de seguridad.



## 1. Herramientas similares y análisis comparativo

He encontrado múltiples soluciones empresariales de gama alta que realizan y exceden ampliamente con un coste y complejidad muy superiores al alcance de este proyecto. Por lo tanto el punto fuerte será o bien que las alternativas se enfocan solo en forense o bastionado, o que mi proyecto será open source

### 1.0 Herramientas de detección forense complementarias

| Herramienta | Alcance | Diferencias con la propuesta | Relación |
|---|---|---|---|
| **Lynis** | Auditoría de hardening puntual (one-shot): revisa configuración del sistema y da recomendaciones. | No es monitorización continua ni tiempo real; no bloquea ni requiere aprobación. | La usaré al instalarse y correr la herramienta por primera vez y en períodos más largos de tiempo (o tras cambios grandes) |
| **auditd + ausearch/aureport** | Auditoría del kernel Linux: registra llamadas al sistema, cambios en ficheros críticos, ejecución de binarios. | Es una fuente de datos de bajo nivel, no una herramienta de usuario final con GUI ni lógica de bastionado. | Voy a usarla como fuente de datos para los chequeos en vez de usar bash script para mirarlo parte a parte como lo había planteado inicialmente. |
| **osquery** | Expone el estado del sistema (procesos, usuarios, red, ficheros) como tablas SQL consultables. | Es un motor de introspección genérico, sin lógica de negocio de bastionado ni 2FA; requiere construir la capa de reglas encima. | Podría llegar a usarla como motor subyacente de los checks en vez de implementarlos desde cero. |

### 1.1 Alternativas de detección forense
|---|---|---|---|
| Herramienta | Alcance | Diferencias con la propuesta |
| **OSSEC** | HIDS clásico: análisis de logs, integridad de ficheros (FIM), detección de rootkits y alertas en tiempo real sobre Linux, Windows y macOS. | Es puramente detectivo; no tiene concepto de aprobación 2FA para operaciones administrativas ni bloquea acciones antes de que ocurran. 
| **Wazuh** | Interfaz web sobre OpenSearch, detección de vulnerabilidades, cumplimiento normativo, monitorización cloud, ecosistema de soporte activo. | Plataforma pesada orientada a SOC/SIEM centralizado; no ofrece bastionado con 2FA por operación ni bloqueo preventivo de `sudo`/creación de usuarios. 
| **AIDE / Tripwire** | FIM puro: genera huella (hash) de ficheros y detecta cambios respecto a una base de referencia. | Solo cubre integridad de ficheros, sin visión de procesos, usuarios/grupos ni bastionado. 

| **Falco** | IDS en tiempo real basado en eBPF, centrado en contenedores y comportamiento de syscalls. | Orientado a entornos containerizados/cloud-native, no a hosts tradicionales con foco en usuarios/grupos/sudo. 



### 1.2 Herramientas de gestión de acceso privilegiado (PAM) y aprobación de operaciones

| Herramienta | Alcance | Diferencias con la propuesta | Relación |
|---|---|---|---|
| **Teleport** | Acceso *just-in-time*: certificados efímeros en lugar de credenciales permanentes; las solicitudes de acceso se aprueban vía ChatOps (Slack, PagerDuty) o flujos automatizados según rol/dispositivo/hora. | Orientado a acceso remoto a SSH/Kubernetes/bases de datos en entornos cloud-native; no está pensado para interceptar específicamente `useradd`, `usermod` o cambios de grupo locales con 2FA ad-hoc por parte de seguridad. | Para mis casos de uso (host crítico aislado, aprobación puntual de un compañero de seguridad) es más pesada. |
| **CyberArk** | PAM empresarial: vaulting y rotación de contraseñas, flujos de aprobación multinivel configurables por recurso, grupo o nivel de riesgo. | Solución enterprise de pago, basada en bóveda centralizada; complejidad y coste de despliegue muy superiores al alcance de este proyecto. | Sustituye el módulo de bastionado, las únicas ventajas de la herramienta que voy a desarrollar sería el modulo forense y que es open source |
| **BeyondTrust EPM (Endpoint Privilege Management) para Linux** | Sustituye `sudo` por una capa de elevación de privilegios centralizada que intercepta la petición y aplica políticas (permitir/denegar según reglas, usuario, riesgo). | MSustituye el módulo de bastionado, las únicas ventajas de la herramienta que voy a desarrollar sería el modulo forense y que es open source  |
| **FreeIPA / SSSD** | Gestión centralizada de identidades, políticas y autenticación en entornos Linux. | Es la fuente de verdad de usuarios/grupos, no monitoriza anomalías ni exige 2FA por operación puntual. | podría en un alcance más profundo de lo realisticamente previsto  apoyarme en FreeIPA como backend de identidad si exambos existe en el entorno. |
| **libpam-google-authenticator / Duo Unix** | Añaden TOTP como segundo factor en el *login* al sistema. | El 2FA se aplica solo al inicio de sesión, no a operaciones administrativas puntuales realizadas ya dentro de una sesión autorizada (crear usuario, cambiar de grupo).|

### 1.3 Herramientas que cubren totalmente mi propuesta

| Herramienta | Alcance | Relación con la propuesta |
|---|---|---|
| **CrowdStrike Charlotte AI** | Suite de agentes IA para SOC: triage de alertas (con una precisión de más del 98 % en benchmarks internos frente a analistas de Falcon Complete), generación de reglas de detección, remediación asistida. | Referencia conceptual del "triage asistido por IA" que se plantea como módulo opcional; es una plataforma EDR/XDR empresarial de gran escala, no pensada para un host aislado ni de bajo coste. |
| **SentinelOne Purple AI** | Asistente IA para investigación y respuesta dentro de la plataforma SentinelOne. | Mismo patrón que los anteriores: IA de apoyo al analista dentro de un EDR/XDR comercial de gran tamaño. |
| **EDR de pago**  | Hacen todo mejor que mi propuesta| unica ventaja es que la mía es OS|


---

## 2. alcance y estructura elegidos

Voy a hacer la herramienta convencional desarrollada con apoyo de IA en todas sus fases de programación, si es poco el alcance integraré un componente de IA opcional dentro .

---

**Asistentes/agentes empleados:** Claude Code pro como agente de programación principal .

**Flujo de trabajo previsto:**

1. **Definición de tareas**: cada funcionalidad se descompone en tareas pequeñas y acotadas (por ejemplo, "check de cambios en `/etc/group`", "wrapper de validación TOTP") .
2. **Generación asistida**: el agente de IA genera una propuesta de implementación por módulo, nunca cambios masivos multi-módulo sin supervisión.
3. **Revisión humana obligatoria**: todo código generado se revisa línea a línea antes de integrarse, con especial atención a los módulos que tocan `sudoers`, PAM o el motor de 2FA, dado su carácter sensible.
4. **Control de versiones**: Git, con commits atómicos y mensajes que documentan explícitamente qué partes fueron generadas o asistidas por IA (mantendré un log con el detalle de prompts/decisiones relevantes, tal y como exige el enunciado).
5. **Validación del código generado**:
   -
   - Pruebas unitarias con `pytest` y más generales por cada módulo con `sonarqube`.
   - Pruebas de integración en una máquina virtual Linux aislada
   - Revisión de seguridad manual adicional  para cualquier código con capacidad romper el sistema o trastocarlo



---



### 4.1 Componente que utiliza IA

Módulo  opcional si la tarea es considerada muy corta.


## 5. Diagrama de flujo funcional (descripción textual)

**Flujo normal de checks forenses:**

1. **Recolección**: el agente en background (daemon systemd) recoge datos de fuentes del sistema — `auditd`/`ausearch`, `/etc/passwd`, `/etc/group`, `/etc/shadow` (solo metadatos/hash de cambio, nunca el hash de contraseña en claro fuera del sistema), `psutil` (procesos y conexiones de red), `watchdog` (integridad de ficheros críticos).
2. **Comparación con baseline**: el motor de reglas compara el estado actual contra la última baseline almacenada en la base de datos local (SQLite).
3. **Clasificación**: cada desviación se clasifica como normal, sospechosa o crítica según reglas deterministas predefinidas (p. ej. nuevo usuario con UID 0, binario ejecutado desde `/tmp` con permisos SUID, cambio en `/etc/sudoers`).
4. **(Opcional) Triage IA**: si el módulo de IA está activo, los hallazgos clasificados como sospechosos/críticos se envían (ya sanitizados) al modelo para generar un resumen en lenguaje natural y una sugerencia de prioridad.
5. **Alerta a seguridad**: los hallazgos críticos, junto con el resumen (si existe), se notifican al equipo de seguridad (email/syslog/webhook) y quedan registrados en el log de auditoría append-only de la herramienta.
6. **Visualización**: todo el histórico y los hallazgos en curso se muestran en la GUI, con filtros por severidad y estado.

**Flujo de bastionado activo (ejemplo: alta de usuario con `sudo`):**

1. Un operador de IT solicita, desde la GUI o vía script wrapper, la creación de un usuario con pertenencia a un grupo privilegiado.
2. La herramienta **intercepta la petición** (antes de tocar `sudoers`/`/etc/group`) y la deja en estado "pendiente de aprobación".
3. La herramienta genera un **token/código 2FA temporal** y notifica al responsable de seguridad autorizado.
4. El responsable de seguridad introduce el código correspondiente a su propio factor  para aprobar la operación.
5. Solo tras aprobación válida, la herramienta ejecuta el cambio real (creación de usuario, alta en grupo, etc.) con los privilegios `sudo` necesarios.
6. La operación completa (solicitud, aprobación, ejecución) queda registrada en el log de auditoría firmado.
7. Si se detecta un intento de realizar la operación **sin pasar por la herramienta** (p. ej. `usermod` directo detectado por el motor forense) o un intento de aprobación fallido/repetido, se dispara una **alerta inmediata a seguridad**.

---

## 6. Hitos y estructura final de la herramienta

### 6.1 Hitos previstos

| Fase | Contenido | Entregable |
|---|---|---|
| Fase 0 | Análisis, diseño y esta memoria | Documento de diseño |
| Fase 1 (10 días)| MVP forense de solo lectura: checks básicos (usuarios, grupos, procesos, sudoers) + baseline en SQLite | Agente CLI funcional |
| Fase 2 (7 días)| Motor de alertas (email/syslog) ante desviaciones | Notificaciones automáticas |
| Fase 3 (10 días)| Módulo de bastionado: interceptación de operaciones sensibles (wrapper/hook) | Bloqueo preventivo funcional en VM de pruebas |
| Fase 4 (15 días)| Integración 2FA para aprobación de operaciones | Flujo de aprobación completo |
| Fase 5 (15 días)| GUI completa (roles operador/seguridad, histórico auditable) | Aplicación de escritorio |
| Fase 6 (opcional si hay tiempo extra) | Módulo de triaje IA  | Resúmenes de alertas asistidos |
| Fase 7 (3 días)| Hardening de la propia herramienta, pruebas y documentación final | Entrega final |

### 6.2 Estructura de componentes

- **Agente/daemon** (Python, servicio `systemd`): ejecuta los checks periódicos.
- **Motor de reglas**: lógica determinista de clasificación de eventos y de validación de operaciones de bastionado.

- **Módulo de interceptación** (wrapper de comandos / integración con PAM vía `pam_exec`) para las operaciones que requieren bastionado.
- **Servicio 2FA** (TOTP con `pyotp`).
- **GUI** (aplicación de escritorio con roles diferenciados: operador IT y responsable de seguridad).
- **Módulo de notificaciones** 
- **Módulo IA opcional** (local por defecto, API externa opcional), aislado del resto del sistema y sin permisos de ejecución.

---

## 7. Tecnologías y lenguajes de programación

- **Lenguaje principal**: Python 3.12 
- **Recolección de datos del sistema**: `psutil` (procesos, red), `watchdog` (integridad de ficheros), integración con `auditd`/`ausearch` para eventos de kernel.
- **2FA**
- **Interceptación de operaciones privilegiadas**: wrapper de comandos administrativos y/o módulo PAM (`pam_exec` invocando un script Python) para enganchar el flujo de aprobación antes de ejecutar la operación real.

- **GUI**: Flask o PyQt6 como opciónes principales .


- **Entornos de prueba**: VirtualBox para máquinas virtuales Linux desechables con snapshots.
- **Control de versiones**: Git.






