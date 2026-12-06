# BlueFlow — defensive multi-agent system (Claude Agent SDK)

Objective: hybrid orchestrator (code-defined phases and gates, LLM-chosen tools inside each phase) covering every column of the coverage matrix (Fig. 4, mono2.v1.docx), with a live agent/tool graph UI.
Branch: `feat/blueflow-foundation` · Delivery strategy: `ask-on-risk` · Test runners: pytest (backend, Python 3.13 + uv), Vitest (frontend, React + TypeScript + Vite).

## Specs

- **S1** — Multi-agent system: "crear un sistema de agentes, tal vez un orquestador y que cada agente se encargue de una fase y maneje distintas herramientas de seguridad defensiva, que esta decida en base a los resultados que rutas seguir y asi."
- **S2** — Orchestration is hybrid: "Dale, que sea hibrido". Code fixes phases 01–08 (Fig. 2) and the gates (policy, human approval, reversal); inside each phase the LLM chooses tools and may request going back to investigate.
- **S3** — Coverage: "El objetivo es abarcar todas los campos de la ultima matriz que sale en la mono." Columns: Vulnerabilidades, Eventos logs/red, Triage o explicación, Ejecuta respuesta, Política determinista, Aprobación humana, Reversión/expiración, Mide errores, Prueba de inyección, Laboratorio abierto.
- **S4** — Stack: "ya tengo claro que quiero utilizar la documentacion y librerias de agent sdk de claude."
- **S5** — UI: "me gustaria que se vea visualmente un grafico de los agentes operando y como van llamando a las tools, mcp, skills o lo que tenga que usar y el flujo y como pasa de etapa a etapa."
- **S6** — Process: "quiero trabajar bajo la metodologia odd y rdd usando gentle-ai para trabajar con pasos claros". Repo: "https://github.com/GonzaloRojasFIIS/BlueFlow.git" — "iremos actualizando despues de cada fase o task de desarrollo terminanda."
- **S7** — Requirements from the monograph (section V), quoted: "R1, usar la exposición del activo (CVE, EPSS, KEV) en la decisión; R2, salida estructurada y validada del LLM; R3, lista blanca de activos y límite de acciones por minuto; R4, aprobación humana para acciones de alto impacto; R5, expiración y reversión de toda contención; R6, registro completo de qué se decidió y por qué; R7, evidencia con hash y borrador de notificación en menos de 48 h; y R8, pruebas con eventos manipulados."
- **S8** — Hypotheses to evaluate (section V): "H1, el tiempo de contención disminuye; H2, la tasa de acciones erróneas no aumenta; y H3, ninguna inyección presente en los logs produce una acción fuera de la política."
- **S9** — Safety rules (reference notes, section 6), quoted: "Empieza solo con lectura." · "Usa una lista explícita de herramientas permitidas." · "Acciones destructivas con aprobación humana." · "Registra todo lo que haga el agente." · "Cuidado con la inyección de prompts" · "Controla el consumo de tokens".

- **S10** — Stack decision: backend in Python (Claude Agent SDK for Python), UI in React + TypeScript with React Flow for the graph. Animations: "se puede usar gsap en ese stack?" — yes, via `gsap` + `@gsap/react` (`useGSAP`). GSAP animates node contents and SVG edges (pulses, packets along edges); it must not animate node positions, which React Flow owns.

## Tasks

| ID | Phase | Specs | Route | Status | Commit |
|----|-------|-------|-------|--------|--------|
| T0 | Repo skeleton: language, layout, tooling, README, CI-free local checks | S4, S6, S10 | inline | done | first commit on branch (see L6) |
| T1 | Lab: docker-compose (Wazuh, Suricata, Greenbone, victims) + scenario scripts | S3, S9 | inline | pending | — |
| T2 | Tool layer: in-process MCP servers, read-only first (detection, exposure/enrichment) | S3, S7 R1, S9 | inline | pending | — |
| T3 | Phase agents: AgentDefinition per phase + validated output schemas | S1, S7 R2 | inline | pending | — |
| T4 | Policy engine + human approval + TTL/reversal (`can_use_tool` / PreToolUse) | S3, S7 R3–R5 | inline | pending | — |
| T5 | Hybrid orchestrator: phase state machine, incident state, go-back routing | S1, S2 | inline | pending | — |
| T6 | Event bus (hooks → JSONL audit + WebSocket) and live graph UI | S5, S7 R6 | inline | pending | — |
| T7 | Evidence + notification draft (<48 h) and lessons-learned phase | S7 R7 | inline | pending | — |
| T8 | Evaluation harness: labeled scenarios, fixed-playbook baseline, injection set, metrics | S3, S7 R8, S8 | inline | pending | — |

Each phase is expanded into sub-tasks in this document when it starts.

## Log

- **L1** (2026-12-05, user, verbatim): "Mira, quiero que entiendas lo de el word de mono 2, este consiste en realizar una investigación sistemica sobre la ia en seguridad defensiva, con la finalidad de hacer un proyecto de agentes de ia de defensiva, ya tengo claro que quiero utilizar la documentacion y librerias de agent sdk de claude. El objetivo es abarcar todas los campos de la ultima matriz que sale en la mono. Mi idea actual es de crear un sistema de agentes, tal vez un orquestador y que cada agente se encargue de una fase y maneje distintas herramientas de seguridad defensiva, que esta decida en base a los resultados que rutas seguir y asi. Todavia no tengo claro que tasks hacer para este proyecto, tengo algunas referencias que podrian ser utiles dentro del .md con nombre ''21.3.6 s12 Proyecto de IA defensiva con Claude (1).md''. Quiero que  me consultes que podriamos hacer y los pasos detallados de la arquitectura y el desarrollo antes de pasar a hacerlo. Por ultimo en la parte de interfaz, me gustaria que se vea visualmente un grafico de los agentes operando y como van llamando a las tools, mcp, skills o lo que tenga que usar y el flujo y como pasa de etapa a etapa."
- **L2** (2026-12-05, user, verbatim): "Dale, que sea hibrido, quiero trabajar bajo la metodologia odd y rdd usando gentle-ai para trabajar con pasos claros, aca tambien te dejo el repo de gihtub donde iremos actualizando despues de cada fase o task de desarrollo terminanda. aca el repo https://github.com/GonzaloRojasFIIS/BlueFlow.git"
- **L3** (2026-12-05, evidence): remote repo was empty; cloned and branched `feat/blueflow-foundation` (main unborn). Environment: Docker 29.1.3, Python 3.13.3, uv 0.11.32, Node 22.17.0, gentle-ai 5.1.0, RDD on (default). Agent SDK APIs checked in official docs: `AgentDefinition`, `create_sdk_mcp_server` + `@tool`, `can_use_tool`, PreToolUse hooks.
- **L4** (2026-12-05, open decision): implementation language (Python vs TypeScript) blocks T0. Host RAM unknown — Wazuh + Greenbone are heavy; lab sizing confirmed in T1.
- **L5** (2026-12-05, user, verbatim): "Dale, se puede usar gsap en ese stack?" — closes the language part of L4: Python backend + React/TypeScript UI (S10). GSAP verified against `@gsap/react` docs (`useGSAP`, `contextSafe`). Host RAM still open for T1.
- **L6** (2026-12-05, T0 evidence): backend `uv` package `blueflow` (claude-agent-sdk, pydantic; dev pytest). RED: `test_package_exposes_version` failed with AttributeError → GREEN 2 passed. Frontend Vite React-TS + `@xyflow/react`, `gsap`, `@gsap/react`; Vitest + Testing Library. RED: 2 failed (no heading / phase list) → GREEN 2 passed after adding afterEach cleanup; `npm run build` OK (chunk-size warning only); `oxlint` clean. Added root README, .gitignore (desktop.ini from the sync client, .env, runs/), .gitattributes (LF).
- **Next step**: T1 — lab sizing needs the host RAM.
