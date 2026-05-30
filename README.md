# Mail Eval v1.91

Motor de análisis forense de correo electrónico desarrollado en Python y distribuido como un **único fichero autocontenido**. Diseñado para inspeccionar mensajes en formato `.eml` y `.msg` sin dependencias de instalación complejas, con interfaz web embebida y capacidades de inteligencia de amenazas.

---

## Índice

- [Características](#características)
- [Análisis de cabeceras](#análisis-de-cabeceras)
- [Soporte de formatos](#soporte-de-formatos)
- [Reconstrucción de ruta de entrega](#reconstrucción-de-ruta-de-entrega-hops)
- [Autenticación y alineación](#autenticación-y-alineación-dmarc)
- [Análisis del cuerpo](#análisis-del-cuerpo-del-mensaje)
- [OCR en emails de imagen](#reconocimiento-óptico-de-caracteres-ocr)
- [Detección de phishing](#detección-avanzada-de-phishing)
- [Análisis de adjuntos](#análisis-de-adjuntos)
- [Extracción de IOCs](#extracción-de-iocs)
- [Detección de QR codes](#detección-de-qr-codes)
- [Seguimiento de redirecciones](#seguimiento-de-redirecciones-url)
- [Análisis de macros Office](#análisis-de-macros-office)
- [Geolocalización de hops](#geolocalización-de-hops)
- [Análisis por lotes](#análisis-por-lotes)
- [Scoring de riesgo](#scoring-de-riesgo-dinámico)
- [Threat Intelligence](#threat-intelligence-opcional)
- [Verificación DNS en vivo](#verificación-dns-en-vivo)
- [Servidor web embebido](#servidor-web-embebido)
- [Exportación de informes](#exportación-de-informes)
- [Dependencias](#dependencias)
- [Instalación y uso](#instalación-y-uso)

---

## Características

| Módulo | Estado |
|--------|--------|
| Análisis de cabeceras y metadatos | ✅ |
| Reconstrucción de hops SMTP | ✅ |
| Autenticación SPF / DKIM / DMARC / ARC | ✅ |
| Análisis de cuerpo e intención | ✅ |
| OCR en emails de solo imagen | ✅ |
| Detección avanzada de phishing (10 módulos) | ✅ |
| Extracción de IOCs estructurada | ✅ |
| Detección de QR codes en imágenes | ✅ |
| Seguimiento de redirecciones URL | ✅ |
| Análisis de macros Office (oletools, opcional) | ✅ |
| Geolocalización de hops SMTP | ✅ |
| Análisis por lotes (hasta 50 emails) | ✅ |
| Scoring dinámico 0–100 (5 niveles) | ✅ |
| Inteligencia externa: VT / AbuseIPDB / IPInfo | ✅ |
| Verificación DNS en vivo | ✅ |
| Exportación de informes HTML | ✅ |

---

## Análisis de cabeceras

Extrae y analiza todos los metadatos críticos del mensaje:

- Remitente (`From`, `Return-Path`, `Reply-To`)
- Destinatarios (`To`, `Cc`, `Bcc`)
- Asunto y `Message-ID`
- Codificaciones de transferencia y charset
- Agentes de correo (`X-Mailer`, `User-Agent`)
- Cabeceras de autenticación (`Authentication-Results`, `DKIM-Signature`, `Received-SPF`)
- Detección de `Reply-To hijacking`: dominio de respuesta diferente al `From`
- Análisis de `Return-Path`: discrepancias con el dominio remitente

---

## Soporte de formatos

Procesa archivos `.eml` estándar y archivos corporativos de Outlook `.msg` mediante `extract-msg`.

Detecta cuando un `.msg` carece de cabeceras de transporte por haber sido redactado localmente sin pasar por servidores de correo.

---

## Reconstrucción de ruta de entrega (hops)

Reconstruye la cronología completa de saltos a través de las cabeceras `Received`:

- Mide retrasos en segundos entre servidores
- Detecta discrepancias entre el nombre declarado en `HELO/EHLO` y la resolución inversa `PTR` real (rDNS mismatch)
- Identifica el uso de cifrado TLS y su versión (`TLSv1.2`, `TLSv1.3`)
- Detecta geo-IP hopping: saltos entre países geográficamente improbables en poco tiempo
- **Geolocalización automática** de cada IP pública: país, ciudad, ISP, ASN y coordenadas (vía ip-api.com, sin clave requerida)
- Visualización de la ruta geográfica completa del email en la interfaz

---

## Autenticación y alineación DMARC

Extrae y evalúa todos los mecanismos de autenticación de correo:

- **SPF**: resultado del sobre y alineación con el dominio `From` en modo estricto y relajado
- **DKIM**: validación de firma y alineación del dominio `d=` con el `From`
- **DMARC**: política aplicada (`none`, `quarantine`, `reject`) y resultado de alineación
- **ARC**: verificación de cadena de autenticación para mensajes reenviados
- Detecta situaciones donde SPF pasa pero el dominio del sobre no se alinea con el `From`, técnica habitual para eludir filtros

---

## Análisis del cuerpo del mensaje

### Detección de enlaces fraudulentos
- Detecta `mismatched links`: texto visible diferente al dominio real del `href`
- Identifica URLs con doble codificación hexadecimal
- Detecta truco de credenciales en URL: `user@domain`
- Extrae acortadores de URL y dominios externos
- Localiza píxeles de seguimiento (tracking pixels) y formularios embebidos

### Motor de intención por keywords
Analiza el contenido textual y clasifica la intención del mensaje en cinco categorías con pesos contextuales:

| Categoría | Peso | Ejemplos detectados |
|-----------|------|---------------------|
| `urgencia` | ×1 | "actúa ahora", "expira en 24h", "tiempo limitado" |
| `miedo` | ×2 | "cuenta suspendida", "acceso no autorizado", "brecha detectada" |
| `recompensa` | ×1 | "has ganado", "tarjeta regalo", "retorno garantizado" |
| `impersonacion` | ×1 | Nombres de bancos, organismos públicos, Big Tech |
| `credenciales` | ×3 | "introduce tu contraseña", "número de tarjeta", "IBAN" |

El nivel de riesgo escala a **crítico** cuando se combinan categorías de alto peso (p.ej. `credenciales` + `miedo`).

Cobertura bilingüe: español e inglés.

---

## Reconocimiento óptico de caracteres (OCR)

Integrado con Tesseract OCR para procesar correos compuestos exclusivamente por imágenes:

- Imágenes embebidas en base64
- Adjuntas como partes MIME (referencias `cid:`)
- Referenciadas mediante URL externa

El texto extraído se somete al motor de análisis de intención y scoring completo.

---

## Detección avanzada de phishing

### Suplantación de identidad

- **Display-name spoofing**: nombre visible simula una marca conocida con dominio no relacionado
- **Typosquatting**: omisión de letras, duplicación, sustitución visual (`paypa1.com`), marca con sufijo engañoso (`paypal-secure.com`). Lista de más de 80 marcas cubriendo banca española, Big Tech, eCommerce, organismos públicos, redes sociales, cripto y streaming
- **Subdomain abuse**: marca conocida usada como subdominio (`paypal.com.attacker.com`) o dominio base con subdominio aleatorio
- **Homoglyphs y Punycode**: caracteres Unicode que imitan letras latinas y dominios `xn--`
- **BEC detection**: nombre visible con cargo ejecutivo (CEO, CFO, Director) desde cuenta de correo gratuita
- **Reply-To hijacking**: dominio de respuesta diferente al remitente

### Lookalike de marca en asunto
Detecta si el asunto menciona una marca conocida (`PayPal`, `Santander`, `AEAT`…) que no corresponde al dominio remitente. Penalización de -18 a -25 puntos.

### Consistencia idioma / TLD
Detecta inconsistencias entre el idioma del email y el TLD del dominio remitente. Un email en español desde `.ru`, `.tk`, `.xyz` o `.top` activa hallazgo de riesgo alto. TLD sospechoso sin mismatch de idioma activa riesgo medio.

TLDs monitorizados: `.ru`, `.cn`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.pw`, `.top`, `.xyz`, `.click`, `.download`, `.stream`, `.loan`, `.win`, `.bid`, `.men`, `.work`, `.party`, `.date`, `.faith`, `.review`, `.trade`, `.webcam`.

### Formularios con campos sensibles
Analiza formularios HTML buscando campos que soliciten directamente:

- Contraseñas y PINs
- Números de tarjeta, CVV/CVC, fecha de vencimiento
- IBAN, SWIFT/BIC, número de cuenta
- NSS / número de seguridad social
- Datos de identidad

Penalización de -35 puntos. Nivel crítico.

### Estimación de antigüedad de dominio
Estima la fecha de creación del dominio remitente mediante el serial del registro DNS SOA (sin APIs externas). Dominios con menos de 30 días de antigüedad activan hallazgo de riesgo alto con penalización de -20 puntos.

---

## Extracción de IOCs

Extrae indicadores de compromiso (IOCs) del cuerpo y cabeceras del email de forma estructurada:

- **IPs públicas**: filtradas de rangos privados y loopback
- **Dominios**: excluye el dominio remitente y subdominios legítimos
- **Hashes**: MD5 (32 hex), SHA-1 (40 hex), SHA-256 (64 hex)
- **CVEs**: formato `CVE-YYYY-NNNNN`

Los IOCs se presentan en la interfaz de forma estructurada y se incluyen en el informe exportado.

---

## Detección de QR codes

Detecta y decodifica QR codes embebidos en imágenes del email:

- Imágenes base64 en el HTML del cuerpo
- Partes MIME de tipo imagen
- Adjuntos de imagen

Los datos extraídos del QR se analizan como URLs y se incorporan al scoring. Los QR codes en emails son una técnica habitual para evadir filtros de URL. Activa hallazgo de riesgo alto con penalización de -20 puntos.

### Compatibilidad de librerías QR

| Librería | Sistema | Notas |
|----------|---------|-------|
| `pyzbar` | Linux / macOS | Requiere `libzbar` nativa |
| `zxing-cpp` | **Windows** | Wheel puro, sin DLLs externas |
| `opencv` | Cualquier | Fallback adicional |

Si ninguna está disponible, la función se desactiva silenciosamente sin afectar al resto del análisis.

---

## Seguimiento de redirecciones URL

Sigue la cadena completa de redirecciones HTTP (301/302/307/308) de URLs sospechosas hasta el destino final, sin ejecutar JavaScript:

- Detecta cambio de dominio en la cadena
- Registra todos los saltos intermedios
- Se activa automáticamente en URLs de acortadores y dominios de TLD sospechoso
- Límite configurable de saltos (por defecto 8)

---

## Análisis de macros Office

Analiza adjuntos Office en busca de macros VBA/XLM mediante `oletools`:

Formatos soportados: `.docm`, `.xlsm`, `.pptm`, `.dotm`, `.xltm`, `.ppam`, `.xlam`, `.doc`, `.xls`, `.ppt`

Para cada adjunto con macros detectadas extrae:
- Código fuente de las macros (preview)
- Keywords sospechosas clasificadas por tipo (`AutoExec`, `Suspicious`, `IOC`)
- IOCs extraídos del código macro

> **Nota**: `oletools` es una dependencia **opcional** que no se instala automáticamente. Windows Defender puede marcarlo como sospechoso por su naturaleza (es una herramienta de análisis de malware). Si no está disponible, el módulo se desactiva silenciosamente.
>
> Instalación manual: `pip install oletools`

---

## Geolocalización de hops

Geolocaliza automáticamente cada IP pública de la ruta SMTP mediante ip-api.com (gratuito, sin API key requerida):

- País y código de país
- Ciudad
- ISP y organización (ASN)
- Coordenadas geográficas (latitud / longitud)

Los datos de geolocalización se incorporan a la vista de routing y al informe exportado.

---

## Análisis por lotes

Procesa hasta **50 emails simultáneamente** mediante el endpoint `POST /api/batch` con multipart:

Por cada email del lote devuelve:

- Score de riesgo y nivel
- Remitente y dominio
- Asunto
- Resultados SPF / DKIM / DMARC
- Número de hallazgos y hallazgo más grave

El resultado se devuelve ordenado de mayor a menor riesgo, con estadísticas agregadas: score medio, score mínimo y distribución por nivel de riesgo.

---

## Análisis de adjuntos

- Clasificación por extensión: peligrosos (`.exe`, `.scr`, `.vbs`), sospechosos (`.zip`, `.pdf`, `.docm`)
- Detección de doble extensión: `factura.pdf.exe`
- Cálculo de hash MD5 y SHA-256
- Consulta opcional de hashes contra VirusTotal

---

## Scoring de riesgo dinámico

Puntuación global de 0 a 100 con cinco niveles:

| Nivel | Rango | Color |
|-------|-------|-------|
| Seguro | 85–100 | 🟢 Verde |
| Bajo | 65–84 | 🔵 Azul |
| Medio | 45–64 | 🟡 Ámbar |
| Alto | 25–44 | 🟠 Naranja |
| Crítico | 0–24 | 🔴 Rojo |

El score se recalcula automáticamente al completar el enriquecimiento con inteligencia externa, incorporando reputación de IPs y análisis de URLs.

---

## Threat Intelligence (opcional)

Integración con APIs externas configurables desde la propia interfaz:

| API | Uso | Clave requerida |
|-----|-----|-----------------|
| VirusTotal | URLs, IPs y hashes de adjuntos | Sí |
| AbuseIPDB | Reputación de IPs de la ruta | Sí |
| IPInfo | Geolocalización y ASN | No |
| WHOIS/RDAP | Antigüedad del dominio remitente | No |

Las claves se almacenan cifradas localmente mediante `cryptography`.

---

## Verificación DNS en vivo

Consulta en tiempo real los registros del dominio remitente y compara con lo declarado en las cabeceras:

- Registros SPF (`TXT`)
- Política DMARC (`_dmarc.dominio`)
- Registros MX
- SOA serial para estimación de antigüedad de dominio

---

## Servidor web embebido

Incluye un microservidor HTTP propio que expone la interfaz gráfica y la API REST. No requiere nginx, Apache ni ningún servidor externo.

### Endpoints API

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| `POST` | `/api/analyze` | Analiza un email (`.eml` o `.msg`) |
| `POST` | `/api/enrich` | Enriquece con inteligencia externa |
| `POST` | `/api/batch` | Analiza un lote de hasta 50 emails |
| `POST` | `/api/report` | Genera informe HTML exportable |
| `GET` | `/api/health` | Estado del servidor |
| `GET` | `/api/config` | Configuración actual |

---

## Exportación de informes

Genera informes HTML autocontenidos con todo el análisis: hallazgos, score, autenticación, routing, IOCs y adjuntos. Listos para adjuntar a tickets de incidente.

---

## Dependencias

El script gestiona automáticamente la instalación de las dependencias principales al arrancar:

| Librería | Uso | Auto-instalada |
|----------|-----|:--------------:|
| `extract-msg` | Parseo de ficheros Outlook `.msg` | ✅ |
| `dnspython` | Consultas DNS en vivo | ✅ |
| `cryptography` | Cifrado de API keys | ✅ |
| `pytesseract` | OCR (requiere Tesseract instalado) | ✅ |
| `Pillow` | Procesado de imágenes | ✅ |
| `requests` | Llamadas a APIs externas | ✅ |
| `pyzbar` / `zxing-cpp` | Decodificación de QR codes | ✅ |
| `oletools` | Análisis de macros Office | ❌ (opcional) |

### OCR — instalación del motor Tesseract

El aplicativo funciona sin OCR, pero para analizar emails compuestos exclusivamente por imágenes es necesario instalar Tesseract y el idioma español:

**Windows**
```
winget install UB-Mannheim.TesseractOCR
```
Durante la instalación, seleccionar "Spanish" en idiomas adicionales.

**Linux**
```
sudo apt install tesseract-ocr tesseract-ocr-spa
```

**macOS**
```
brew install tesseract tesseract-lang
```

**Librerías Python para OCR**
```
pip install pytesseract Pillow
```

### oletools — análisis de macros (opcional)

```
pip install oletools
```

> Windows Defender puede marcar `oletools` como sospechoso. Si ocurre, añade una exclusión en Defender para el directorio de site-packages o instálalo en un entorno aislado.

---

## Instalación y uso

Al estar distribuido como un único fichero, no requiere proceso de instalación.

```bash
git clone https://github.com/gen973/maileval.git
cd maileval
python maileval_1_91.py
```

Abre el navegador en:

```
http://localhost:7531
```

### Cambiar el puerto

```bash
python maileval_1_91.py 8080
```

---

## Changelog

### v1.91
- Módulo de extracción de IOCs estructurada (IPs, dominios, hashes, CVEs)
- Detección de QR codes en imágenes con soporte multi-librería (pyzbar / zxing-cpp / opencv)
- Seguimiento de redirecciones URL hasta destino final
- Análisis de macros Office con oletools (opcional, no auto-instalado)
- Geolocalización de hops SMTP vía ip-api.com
- Análisis por lotes (endpoint `/api/batch`, hasta 50 emails)
- Lookalike de marca en asunto del email
- Consistencia idioma / TLD del dominio remitente
- Detección de formularios con campos sensibles (contraseñas, CVV, IBAN)
- Estimación de antigüedad de dominio vía serial DNS SOA
- Nueva categoría de intención `credenciales` con peso ×3 en scoring
- Ampliación de diccionarios de keywords a más de 200 términos en ES/EN
- Lista de marcas para typosquatting ampliada a más de 80 entradas
- Scoring contextual combinado: `credenciales` + `miedo` → nivel crítico
- Logo con fondo transparente integrado en la interfaz
- Fondo de interfaz actualizado a `#0c2340`
- Eliminadas capas de textura superpuestas (body::before, grid-bg)

### v1.9
- Motor de análisis inicial
- Soporte `.eml` y `.msg`
- Autenticación SPF / DKIM / DMARC / ARC
- Reconstrucción de hops y detección rDNS mismatch
- Typosquatting, homoglifos, display-name spoofing, BEC
- Análisis de cuerpo con motor de intención
- OCR con Tesseract
- Adjuntos con hash y VirusTotal
- Inteligencia externa: VirusTotal, AbuseIPDB, IPInfo, WHOIS
- Exportación de informe HTML
- Servidor web embebido

---

## Licencia

Proyecto personal de código abierto. Consulta el fichero `LICENSE` para más detalles.
