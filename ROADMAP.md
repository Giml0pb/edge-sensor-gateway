# Roadmap — `edge-sensor-gateway` (v1.0)

**Objetivo:** Construir en **6 días a tiempo completo** un nodo/gateway seguro de sensores distribuidos corriendo sobre una imagen mínima propia de **Embedded Linux (ARM64 con Buildroot en QEMU)**, con **daemon C++17 minimalista**, **procesado causal en borde**, **actualizaciones firmadas con *rollback***, **verificación automatizada *System-in-the-Loop***, **SBOM/CVEs estilo CRA** y **un nodo físico real en STM32 Nucleo-G491RE**.

---

## 1. Alcance cerrado y freno anti-dispersión

### Qué demuestra `v1.0`
- **Embedded Linux real:** compilación cruzada a `aarch64`, imagen mínima con Buildroot (`br2-external`), servicio `systemd` endurecido (puntuación objetiva con `systemd-analyze security`).
- **Seguridad de dispositivos (CRA / IEC 62443-4-2):** superficie mínima, mitigaciones binarias (PIE, Full RELRO, NX, stack canary), ASan/UBSan, validación defensiva de tramas, verificación criptográfica Ed25519 con *rollback*, SBOM y triage de CVEs.
- **Sistemas e integración con señales:** ingesta multinodo distribuida, procesado **estrictamente causal** (sin mirar al futuro), tolerancia a cortes (*store-and-forward*) e inyección automatizada de fallos.
- **Puente real hacia hardware:** un nodo físico **STM32 Nucleo-G491RE** hablando el mismo protocolo binario por UART/USB junto a nodos virtuales.

### Fuera de alcance en `v1.0` (*Prohibido añadir antes de congelar*)
- Yocto / OpenEmbedded (en `v1.0` se usa Buildroot por velocidad y claridad de auditoría).
- ESP32, sensores externos en protoboard, buses I2C/SPI complejos o RTOS en la STM32.
- *Secure boot* por hardware / TPM / U-Boot verificado y particiones A/B completas (RAUC/Mender) — se documentan explícitamente en la sección de límites.
- Kernel `PREEMPT_RT`, interfaces web, dashboards, MQTT/cloud complejo o validación clínica.

---

## 2. Arquitectura y contrato técnico

```text
[STM32 Nucleo-G491RE (nodo 1, C, /dev/ttyACM0)] ──┐  Protocolo binario v1
[Nodos virtuales 2..N (Python, fallos/carga)]   ──┼─► sync + hdr + payload + CRC16
                                                  ▼
┌──────── QEMU ARM64 · Buildroot Embedded Linux (~25 MB, systemd hardened) ────────┐
│  edge-gatewayd (C++17 minimalista, sin heap en hot-loop, usuario no-root)        │
│   1. Parser defensivo: valida sync, versión, longitud, CRC16 y secuencia         │
│   2. Motor causal por nodo: calidad de señal, cortes, deriva/salto, RMS/umbral   │
│   3. Store-and-forward acotado en disco/ring-buffer ante caída del upstream      │
│   4. Gestor de config: verifica firma Ed25519 (libsodium) + self-test + rollback │
└──────────────────────────────────────────────────────────────────────────────────┘
                                                  ▼  lotes autenticados (Ed25519 / TLS)
[Colector + Suite pytest System-in-the-Loop + SBOM CycloneDX + Informe CVEs]
```

### Protocolo binario v1 (compartido por STM32, C++17 y Python)
Little-endian, tamaño fijo de **20 bytes** (simple de parsear sin asignaciones dinámicas y trivial de inspeccionar con analizador lógico):

| Offset | Campo | Tipo | Descripción |
|---:|---|---|---|
| 0 | `sync` | `uint16_t` | Constante `0xAA55` |
| 2 | `version` | `uint8_t` | `0x01` |
| 3 | `node_id` | `uint8_t` | Identificador del nodo (`1` = STM32, `2..N` = virtuales) |
| 4 | `seq` | `uint32_t` | Contador monotónico por nodo (detecta pérdidas y duplicados) |
| 8 | `ts_ms` | `uint32_t` | Timestamp local del nodo en ms (detecta *jitter* y deriva) |
| 12 | `value_milli` | `int32_t` | Muestra escalada en milésimas (evita ambigüedad de *float* en MCU) |
| 16 | `flags` | `uint16_t` | Bits de estado/fallo reportados por el nodo (p. ej. botón de fallo en STM32) |
| 18 | `crc16` | `uint16_t` | CRC-16/CCITT-FALSE sobre los bytes `[0..17]` |

### Estructura propuesta del repositorio

```text
edge-sensor-gateway/
├── ROADMAP.md
├── README.md                      # Resumen 1-2 págs + demo + límites explícitos
├── Makefile                       # test-host, build-image, verify-target, sbom
├── protocol/
│   ├── frame_v1.h                 # Definición compartida C / C++17 + CRC-16
│   └── SPEC.md                    # Contrato del protocolo y códigos de estado
├── daemon/                        # Servicio C++17 minimalista (CMake)
│   ├── CMakeLists.txt
│   ├── src/
│   └── tests/                     # Tests unitarios + causalidad + fuzzing básico
├── sim/                           # Generador multinodo + inyector de fallos + colector
├── tests/                         # Suite pytest (host y System-in-the-Loop contra QEMU)
├── br2-external/                  # Árbol externo Buildroot (sin tocar código fuente de Buildroot)
│   ├── external.desc
│   ├── external.mk
│   ├── Config.in
│   ├── configs/edge_gateway_qemu_aarch64_defconfig
│   ├── package/edge-gateway/
│   └── board/qemu-aarch64/rootfs-overlay/etc/systemd/system/edge-gateway.service
├── firmware/
│   └── stm32-g491re/              # Firmware mínimo en C (~100-150 líneas, UART + botón B1)
├── security/
│   ├── threat-model.md            # 5 amenazas STRIDE + mitigaciones + fuera de alcance
│   ├── cra-mapping.md             # Mapa breve de controles frente a CRA / IEC 62443-4-2
│   ├── sign_config.py             # Firma Ed25519 offline de bundles de configuración
│   └── check_hardening.sh         # Verificación automática PIE/RELRO/NX/canary (readelf)
├── docs/
│   └── architecture-adrs.md       # Decisiones breves (Buildroot vs Yocto, Ed25519, buffers fijos)
└── .github/workflows/ci.yml       # Build endurecido + ASan/UBSan + pytest + hardening check
```

---

## 3. Requisitos del entorno Ubuntu (instalar por fases)

Ya disponibles en el sistema: `g++`, `cmake`, `ninja`, `make`, `python3`, `pytest`, `gdb`.

- **Fase 1 (Días 1–3, desarrollo en host):**
  ```bash
  sudo apt-get update && sudo apt-get install -y libsodium-dev pkg-config python3-nacl
  ```
- **Fase 2 (Días 4–5, Embedded Linux Buildroot + QEMU ARM64):**
  ```bash
  sudo apt-get install -y qemu-system-arm qemu-system-misc \
    build-essential cpio unzip rsync bc file patch perl bzip2 ccache
  ```
  *(Descargar Buildroot LTS en un directorio hermano fuera del repo, p. ej. `~/Developer/buildroot`, y apuntarle con `BR2_EXTERNAL=$(pwd)/br2-external`).*
- **Fase 3 (Día 6, STM32 Nucleo-G491RE):**
  ```bash
  sudo apt-get install -y gcc-arm-none-eabi stlink-tools python3-serial
  ```

---

## 4. Plan cerrado de 6 días

### Día 1 — Protocolo binario y núcleo C++17 endurecido (Host)
**Tareas:**
- Inicializar repositorio Git, `protocol/frame_v1.h` (CRC-16/CCITT-FALSE, empaquetado explícito sin depender de *padding* de structs) y proyecto `CMake` en `daemon/`.
- Implementar parser defensivo por flujo de bytes (resincronización ante bytes basura, rechazo de CRC/versión inválida, límites estrictos de buffer).
- Implementar motor **estrictamente causal** por nodo (`MAX_NODES = 16`, cero `new`/`malloc` en el lazo de proceso):
  - Detección de pérdida de paquetes (`seq`), desfase/*jitter* (`ts_ms`) y *timeout* de nodo.
  - Estadística recursiva *online* (media/RMS móvil causal con ventana o decaimiento exponencial, detección de salto brusco de amplitud y saturación).
- Configurar perfil de compilación endurecida (`-Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -Wl,-z,relro,-z,now`) y perfil `Sanitizers` (`-fsanitize=address,undefined`).

**Criterio de terminado (DoD Día 1):**
- Compila limpio sin *warnings* en ambos perfiles.
- Test de **invarianza causal estricta**: modificar muestras a partir de $t = 10\text{ s}$ produce **0,000** de diferencia en todas las salidas previas.
- Test de *fuzzing* básico (tramas truncadas, invertidas, aleatorias, ráfagas) sin caídas ni avisos en ASan/UBSan.

---

### Día 2 — Simulador multinodo, *store-and-forward* e inyección de fallos
**Tareas:**
- Añadir ingesta concurrente/multiplexada por socket TCP/UDP y puerto serie (mismo parser).
- Implementar **store-and-forward acotado** (cola circular en disco/archivo con límite máximo y política explícita de descarte del más antiguo) cuando el colector upstream cae, con reenvío ordenado al reconectar.
- Construir en `sim/` el generador de 3–4 nodos distribuidos (señal periódica sintética + ruido) con inyección reproducible de:
  - Cortes de sensor (50 ms, 300 ms, 1 s).
  - Salto repentino de ganancia ×2 y saturación.
  - Deriva de *timestamp* y tramas con CRC corrupto.
  - Caída temporal del colector upstream.
- Escribir suite `pytest` en `tests/` que ejecute el daemon y emita informe JSON/Markdown con detecciones, tiempo de recuperación y latencia p50/p95/p99.

**Criterio de terminado (DoD Día 2):**
- `make test-host` corre de principio a fin en < 15 s y genera el informe reproducible de regresión y latencia.
- Los eventos generados durante una caída del colector llegan completos y sin corrupción al restablecerse.

---

### Día 3 — Seguridad de configuración, firmas Ed25519 y *rollback*
**Tareas:**
- Integrar `libsodium` en `daemon/` para verificar firmas **Ed25519** sobre bundles de configuración/umbrales (`config.json` + `config.sig`) usando clave pública en ruta de solo lectura.
- Implementar `security/sign_config.py` (generación de par de claves de prueba y firma offline).
- Implementar carga segura + *self-test* + ***rollback* automático** a `last-known-good` si:
  - la firma es inválida o falta,
  - el archivo supera tamaño máximo o viola rangos válidos, o
  - falla la comprobación de integridad interna.
- Firmar los lotes de telemetría saliente (autenticidad e integridad del envío hacia el colector).
- Escribir `security/check_hardening.sh` con `readelf` verificando PIE, Full RELRO, NX y *stack canary*.

**Criterio de terminado (DoD Día 3):**
- Tests automáticos demuestran: (1) config válida firmada se aplica, (2) 1 bit modificado en la config o firma se rechaza y el daemon mantiene la última config válida sin detenerse, (3) telemetría alterada en tránsito es detectada por el colector.
- `security/check_hardening.sh` pasa al 100 %.

---

### Día 4 — Embedded Linux real (Buildroot `br2-external` + QEMU ARM64 + `systemd`)
**Tareas:**
- Crear el árbol `br2-external/` con el paquete `edge-gateway` (CMake + dependencia `BR2_PACKAGE_LIBSODIUM`) y `edge_gateway_qemu_aarch64_defconfig` mínimo con `systemd`.
- Añadir `rootfs-overlay` con:
  - usuario de sistema sin privilegios (`edgegw`),
  - `/etc/edge-gateway/` en solo lectura (clave pública y config inicial),
  - `/var/lib/edge-gateway/` como única ruta escribible para *store-and-forward*,
  - `edge-gateway.service` endurecido (`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `MemoryMax=64M`, `Restart=on-failure`, watchdog).
- Compilar la imagen ARM64 con Buildroot y arrancar la VM en QEMU (`qemu-system-aarch64 -M virt ...`).

**Criterio de terminado (DoD Día 4):**
- La imagen ARM64 arranca limpia en QEMU sin errores críticos.
- `edge-gateway.service` está activo bajo usuario no-root y `systemd-analyze security edge-gateway.service` obtiene **< 2.0 (OK/SAFE)**.
- El rootfs no contiene compiladores ni herramientas innecesarias.

---

### Día 5 — *System-in-the-Loop* (QEMU) + SBOM / Cumplimiento estilo CRA
**Tareas:**
- Conectar la suite `tests/` contra la VM ARM64 en ejecución en QEMU (puertos reenviados / *virtio-serial*) mediante un objetivo `make verify-target`.
- Ejecutar sobre la imagen ARM64 real:
  - Ingesta multinodo + inyección de fallos físicos + corte de upstream (*store-and-forward*).
  - Intento de carga de configuración manipulada (rechazo + *rollback*).
  - Verificaciones de seguridad en runtime dentro de la VM (usuario no-root, escritura bloqueada fuera de `/var/lib/edge-gateway`, puntuación `systemd-analyze security`).
  - Medición de latencia p50/p95/p99 y consumo de RAM dentro de ARM64.
- Generar **SBOM CycloneDX** a partir de Buildroot (`make show-info` / `utils/generate-cyclonedx`) e informe de CVEs (`make pkg-stats` o `trivy`/`grype`), documentando un triage corto en `security/`.

**Criterio de terminado (DoD Día 5):**
- `make verify-target` ejecuta todo de extremo a extremo y produce el informe de verificación + SBOM + lista de CVEs.
- **Hito crítico:** al cierre del Día 5 el proyecto `v1.0` ya está 100 % completo, verificable y publicable incluso sin hardware externo.

---

### Día 6 — Nodo físico STM32 Nucleo-G491RE (4–6 h) + CI + Docs + Simulacro SIN IA
**Tareas:**
- **Hardware (bloque acotado a 4–6 h máx.):**
  - Escribir `firmware/stm32-g491re/` en C limpio (~100–150 líneas, usando `protocol/frame_v1.h`): muestreo a 50–100 Hz del ADC/temperatura interna (o señal determinista), envío de tramas de 20 bytes con CRC-16 por USART2 (`/dev/ttyACM0` a 115200 baud) y uso del **botón azul B1** para inyectar un fallo físico en vivo (saturación, pausa o CRC inválido).
  - Verificar tramas con el analizador lógico o script serial y conectar `/dev/ttyACM0` como `node_id = 1` hacia la VM QEMU ARM64 junto a 2 nodos virtuales.
  - Guardar una captura/traza limpia de 60 s demostrando la detección del fallo físico en tiempo real.
- **CI en GitHub Actions (`.github/workflows/ci.yml`):**
  - Build host endurecido + build ASan/UBSan + `make test-host` + `security/check_hardening.sh`.
- **Documentación sobria (máximo 1–2 páginas por documento):**
  - `README.md` (problema, arquitectura, cómo reproducir en 3 comandos, resultados medidos y límites).
  - `docs/architecture-adrs.md` (por qué Buildroot, por qué C++17 sin heap en *hot-loop*, por qué Ed25519, por qué protocolo de longitud fija).
  - `security/threat-model.md` (5 amenazas STRIDE y sus controles) y `security/cra-mapping.md`.
- **Simulacro obligatorio SIN IA (60–90 min):**
  - Introducir a mano un bug en el parser o estimador, encontrarlo con `gdb`/logs, añadir un test de regresión y explicar el sistema completo en voz alta en 5 minutos (español e inglés).

**Criterio de terminado (DoD Día 6):**
- Tag `v1.0.0` congelado, CI en verde y simulacro sin IA superado. **Stop duro:** no añadir nuevas funcionalidades hasta haberlo usado en candidaturas y entrevistas.

---

## 5. Checklist de defensa técnica sin IA (antes de compartir el repo)

Debes poder responder con soltura y sin asistente estas 8 preguntas:
1. ¿Por qué elegiste Buildroot y `br2-external` en lugar de Yocto o un contenedor Docker x86?
2. ¿Qué ocurre exactamente si llegan bytes corruptos o un nodo deja de transmitir durante 400 ms?
3. ¿Cómo demuestras que el procesado es estrictamente causal y no filtra información futura?
4. ¿Por qué evitaste asignaciones dinámicas en el lazo de procesado y qué te protege contra desbordamientos?
5. ¿Qué mitigaciones concretas aporta el unit file de `systemd` y qué ataques NO detiene (p. ej. compromiso del kernel o acceso físico sin *secure boot*)?
6. ¿Cómo funciona la verificación Ed25519 + *rollback* y qué pasa si se corta la corriente a mitad de una actualización?
7. ¿Qué contiene exactamente el SBOM generado y cómo gestionarías un CVE crítico en una librería del rootfs bajo CRA / IEC 62443?
8. Si en una entrevista te piden añadir un nuevo tipo de fallo en el detector o cambiar el tamaño de ventana en C++ en 15 minutos sin IA, ¿qué archivos tocas y qué test lo verifica?
