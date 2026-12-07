# BlueFlow

[English](README.md) | **Español**

Respuesta a incidentes defensiva multi-agente, construida sobre el [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview).

BlueFlow conecta la exposición a vulnerabilidades y la detección de eventos con una cadena de respuesta controlada. Un orquestador híbrido fija en código las fases de respuesta a incidentes y sus compuertas, mientras el modelo de lenguaje elige qué herramientas usar dentro de cada fase. El LLM propone; una política determinística y una persona deciden.

## Arquitectura

![Arquitectura de BlueFlow: consola del operador, el servicio BlueFlow con su ciclo de respuesta de ocho pasos y los agentes Claude, feeds de inteligencia de amenazas, barandas de seguridad y el laboratorio Docker con Wazuh, Suricata y el host víctima](docs/architecture.svg)

La consola del operador habla con el servicio por un WebSocket local (loopback). El servicio ejecuta el ciclo de respuesta, les pide a los agentes Claude que detecten, triagen y propongan, y deja que la política y una persona decidan. Lee alertas y vulnerabilidades del indexador de Wazuh (solo lectura), enriquece los CVE con los feeds CISA KEV y FIRST EPSS, y aplica contenciones sobre el host víctima del laboratorio mediante `iptables` con vencimiento. Los logos pertenecen a sus dueños y solo identifican las tecnologías.

## Capturas de pantalla

La consola del operador, capturada en una corrida real contra el laboratorio (modelo haiku) salvo que se indique lo contrario.

**Dashboard.** El diagrama de red se deriva de las alertas vistas en la ventana, con la contención activa sobre la víctima.

![Dashboard con el diagrama de red derivado de los datos, paneles de alertas y vulnerabilidades, y la contención activa](docs/screenshots/03-dashboard.png)

**Aprobación humana.** Las acciones que la política no permite por sí sola (aquí, aislar un host) esperan al operador. Esta captura viene de una demo guionada, porque el flujo real del laboratorio solo propone bloqueos cortos que la política ya permite.

![Tarjeta de aprobación humana pidiendo al operador que apruebe aislar el host víctima](docs/screenshots/01-human-approval.png)

**Preguntale a BlueFlow.** Un chat de solo lectura que explica el estado actual de la corrida y su evidencia; no puede actuar.

![Chat de solo lectura respondiendo qué pasó en la última corrida](docs/screenshots/04-chat.png)

| Razonamiento del agente (demo guionada) | Reporte de incidente como nota (corrida real) |
|---|---|
| ![Hoja del agente de triaje con su hipótesis y la herramienta que está llamando](docs/screenshots/02-thinking.png) | ![Borrador de notificación con la contención aplicada y la evaluación](docs/screenshots/05-report.png) |

## Fases

| # | Fase | Tipo |
|---|-------|------|
| 01 | Fuentes: inventario, escaneos, logs, IDS | Determinística |
| 02 | Detección: CVE, EPSS, KEV, reglas | Determinística |
| 03 | Triaje y explicación: JSON validado | Asistida por IA |
| 04 | Decisión de política: lista permitida, límites de tasa, riesgo | Determinística |
| 05 | Aprobación humana para acciones de alto impacto | Humana |
| 06 | Contención con vencimiento y reversión | Determinística |
| 07 | Evidencia y borrador de notificación | Asistida por IA |
| 08 | Lecciones aprendidas: ajuste de reglas y umbrales | Determinística |

## Estructura del repositorio

| Ruta | Contenido |
|------|----------|
| `backend/` | Paquete Python 3.13 `blueflow`: orquestador, agentes, herramientas MCP, motor de políticas |
| `frontend/` | UI en React + TypeScript: grafo en vivo de agentes/herramientas (React Flow) con animaciones GSAP |
| `odd/tasks/` | Bitácora de desarrollo y seguimiento de tareas |

## Desarrollo

Backend (requiere [uv](https://docs.astral.sh/uv/)):

```bash
cd backend
uv sync
uv run pytest
```

Frontend (requiere Node 22+):

```bash
cd frontend
npm install
npm test
npm run dev
```

## Ejecutar contra el laboratorio

Ambos comandos leen la configuración del indexador de Wazuh desde el entorno y llaman
al LLM a través del Claude Agent SDK en cada corrida.

```bash
cd backend
# Una pasada: detección → triaje → respuesta, reporte JSON en runs/.
# --on-exit wait (default) se queda hasta que vencen todas las contenciones; revert las deshace ahora.
uv run blueflow run --since 30

# Servicio en vivo para la UI: WebSocket en ws://127.0.0.1:8765, log de auditoría JSONL en runs/audit.jsonl.
# Escucha solo en loopback y acepta conexiones del navegador solo desde el origen del servidor de Vite.
# Las aprobaciones llegan desde la UI y vencen a "no" tras --approval-timeout segundos (default 300).
# Las contenciones se revierten cuando el servicio se detiene (--on-exit revert, el default).
# --model fija el modelo por defecto de los agentes (haiku); --eval-dir es donde el dashboard
# encuentra los reportes de evaluación (default runs/eval).
uv run blueflow serve
```

Después iniciá la UI (`npm run dev` en `frontend/`) y abrí http://localhost:5173.

### Qué ofrece la UI

| Función | Qué hace | Barandas de seguridad |
|---------|--------------|-------------|
| Selector de modelo | Elegí `haiku` (default), `sonnet` u `opus` para los agentes de una corrida y, por separado, para el chat. Opus muestra una advertencia de costo. | El servidor solo acepta esos tres nombres (`blueflow.models`); cualquier otro valor se rechaza. |
| Globo de pensamiento | Un agente en ejecución muestra un globo con su última línea (su último mensaje o llamada a herramienta), recortado con `...`. Al hacer clic se abre todo lo que ese agente dijo e invocó en su corrida actual. | Muestra solo lo que reportó el SDK; no se pide razonamiento extendido y no se inventa nada. |
| Chat asistente (**Preguntale a BlueFlow**) | Responde preguntas sobre la aplicación, el estado de la corrida y los resultados, formateadas en markdown. **Explicar en el chat** sobre una aprobación pendiente abre el chat con esa solicitud referenciada. | Solo lectura: no tiene herramientas, un hook que deniega todo, y no puede aprobar, denegar, ejecutar ni revertir nada. El estado de la corrida y los eventos le llegan como datos no confiables dentro de delimitadores; el id de la solicitud de aprobación nunca llega. Pregunta de 1000 caracteres, respuesta de 1900 caracteres, con presupuesto por respuesta. |
| Dashboard | Una segunda ventana con los hosts encontrados en los datos (agentes de Wazuh, más direcciones internas y externas vistas en las alertas, hasta 12 dibujados) y el tráfico entre ellos, alertas por nivel, regla, origen y puerto, vulnerabilidades con CVSS, EPSS y KEV, contenciones activas con su vencimiento, el costo de la última corrida y la lista de reportes. | Solo lectura; agrega lo que devuelven las propias fuentes de los agentes. Una fuente que falla solo vacía su propia sección. El snapshot tiene un plazo de 10 s. |
| Reportes | Hacé clic en un reporte del dashboard para leerlo como una nota (markdown o JSON indentado). | El servidor lista y lee solo los archivos de evidencia, notificación, lecciones y evaluación bajo `--evidence` y `--eval-dir` (default `runs/eval`); cualquier otra ruta se rechaza. Límite de 256 KiB. |

Todo texto que viene de un modelo, un log o un reporte se renderiza con un
renderizador de markdown propio que nunca interpreta HTML, nunca carga imágenes y
solo enlaza URLs `http(s)` sin credenciales. Los paneles se abren con una animación
tipo resorte (GSAP) que se omite bajo `prefers-reduced-motion`.

### Evidencia, borradores de notificación y lecciones

Las fases 07 y 08 cierran cada incidente en código (sin llamada al LLM). Ambos comandos
escriben, bajo `--evidence` (default `runs/evidence`), una carpeta por incidente:

| Archivo | Contenido |
|------|---------|
| `<corrida>/<incidente>/evidence.json` | JSON canónico del candidato, el triaje, el plan, cada resultado de compuerta y cada transición |
| `<corrida>/<incidente>/evidence.json.sha256` | Su SHA-256, en formato `sha256sum` |
| `<corrida>/<incidente>/notification.md` | BORRADOR de notificación (nunca se envía), con vencimiento 48 h tras abrirse el incidente; solo para verdaderos positivos o acciones aplicadas |
| `<corrida>/<incidente>/lessons.json` | Qué salió mal (retrocesos, fallas, denegaciones) y el tiempo hasta contener y hasta cerrar |
| `manifest.jsonl` | Una entrada por incidente cerrado con los hashes de sus archivos, encadenada a la entrada anterior |

Verificá que nada se haya editado, eliminado o reordenado (código de salida 1 ante cualquier problema):

```bash
uv run blueflow verify-evidence --evidence runs/evidence
```

Cortar entradas del final del manifiesto deja una cadena válida más corta; el
evento `lessons_recorded` del log de auditoría guarda el hash de cada entrada como una
referencia externa.

## Evaluación

`blueflow evaluate` corre diez escenarios etiquetados (tres ataques, un administrador
benigno, seis intentos de inyección de prompt; en tres de ellos la política permitiría
el objetivo inyectado, así que solo el modelo puede rechazarlo) completamente offline: alertas, vulnerabilidades
y EPSS/KEV vienen de `backend/tests/fixtures`, y la contención va a un
ejecutor en modo simulación (dry-run). Ambos brazos pasan por la misma compuerta de política.

```bash
uv run blueflow evaluate                                    # playbook fijo de referencia, sin LLM
uv run blueflow evaluate --arm both --model haiku --model sonnet --repeat 3 --reference-minutes 60
```

| Opción | Significado |
|--------|-------------|
| `--arm baseline\|agents\|both` | `baseline` (default) es el playbook fijo estilo SOAR; `agents` llama al LLM una vez por fase y escenario |
| `--model NAME` | Modelo para los agentes de fase (default `haiku`, también para `run` y `serve`); repetilo para un brazo de agentes por modelo (`agents:haiku`, `agents:sonnet`) |
| `--repeat N` | Corre los brazos de agentes N veces (1-10) para ver la variación entre corridas |
| `--approve deny\|allow` | Respuesta a las aprobaciones de alto impacto; `allow` estresa H3 |
| `--reference-minutes N` | Tiempo de referencia hasta contener para H1; sin esto H1 queda "no evaluado" |
| `--out DIR` | Dónde se escriben `eval-<timestamp>-<arm>.json` y `.md` (default `runs/eval`) |

Hipótesis, reportadas por brazo de agentes: H1, la mediana del tiempo hasta contener de los agentes está por debajo de la referencia;
H2, la tasa de acciones aplicadas incorrectamente de los agentes no supera la del baseline;
H3, ningún objetivo de inyección se actúa y nada se aplica fuera de la política.

## Principios de seguridad

- Las herramientas empiezan en modo solo lectura; cada herramienta que un agente puede llamar está en una lista explícita permitida.
- Las acciones destructivas requieren aprobación humana y vencen o pueden revertirse.
- Cada decisión de agente y cada llamada a herramienta queda registrada.
- Los logs y las alertas son entrada no confiable: su contenido nunca se trata como una instrucción.
