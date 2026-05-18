# Mail Eval

Mail Eval es un motor de análisis forense de correo electrónico desarrollado en Python y distribuido como un único fichero autocontenido, diseñado para inspeccionar mensajes en formato `.eml` y `.msg` sin dependencias de instalación complejas.

## Características principales

### Análisis de cabeceras

Extrae metadatos críticos:

- remitente
- destinatarios (`To`, `Cc`, `Bcc`)
- asunto
- `Message-ID`
- codificaciones
- agentes de correo (`X-Mailer` / `User-Agent`)

### Soporte de formatos

Procesa archivos `.eml` estándar y archivos corporativos de Outlook `.msg` (mediante `extract-msg`).

Detecta cuando un `.msg` carece de cabeceras de transporte por haber sido redactado localmente sin pasar por servidores de correo.

### Reconstrucción de ruta de entrega (hops)

- Reconstruye la cronología completa de saltos a través de las cabeceras `Received`
- Mide retrasos en segundos entre servidores
- Detecta discrepancias entre el nombre declarado en `HELO/EHLO` y la resolución inversa PTR real (*rDNS mismatch*)
- Identifica el uso de cifrado TLS y su versión (`TLSv1.2`, `TLSv1.3`)
- Detecta *geo-IP hopping*: saltos entre países geográficamente improbables en poco tiempo

### Autenticación y alineación DMARC

- Extrae y evalúa resultados de SPF, DKIM, DMARC y ARC
- Verifica la alineación de dominio SPF y DKIM en modalidad estricta (*strict*) o relajada (*relaxed*)
- Detecta situaciones en las que SPF pasa pero el dominio del sobre no se alinea con el `From`, una técnica habitual para eludir filtros

### Análisis del cuerpo del mensaje

- Detecta enlaces fraudulentos donde el texto visible difiere del dominio de destino real (*mismatched links*)
- Identifica URLs con doble codificación hexadecimal o truco de credenciales (`user@domain`)
- Extrae acortadores de URL y dominios externos
- Localiza píxeles de seguimiento (*tracking pixels*) y formularios embebidos
- Clasifica el contenido según intención detectada: urgencia, miedo, recompensa e impersonación de entidad

### Reconocimiento óptico de caracteres (OCR)

Integrado con Tesseract OCR para procesar correos compuestos exclusivamente por imágenes (*image-only emails*).

Extrae el texto de:

- imágenes embebidas en base64
- adjuntas como partes MIME (referencias `cid:`)
- referenciadas mediante URL externa

y lo somete al motor de análisis de intención y scoring.

### Detección avanzada de suplantación

- **Display-name spoofing:** nombre visible simula una marca conocida con dominio no relacionado
- **Typosquatting:** detección de omisión de letras, duplicación, sustitución visual (`paypa1.com`) y marca con sufijo engañoso (`paypal-secure.com`)
- **Subdomain abuse:** marca conocida usada como subdominio (`paypal.com.attacker.com`) o como dominio base con subdominio generado aleatoriamente (`x8f3k.outlook.com`)
- **Homoglyphs y punycode:** caracteres unicode que imitan letras latinas y dominios `xn--`
- **BEC detection:** nombre visible con cargo ejecutivo (`CEO`, `CFO`, `Director`) desde cuenta de correo gratuita

### Análisis de adjuntos

- Clasificación por extensión:
  - peligrosos (`.exe`, `.scr`, `.vbs`)
  - sospechosos (`.zip`, `.pdf`, `.docm`)
- Detección de doble extensión: `factura.pdf.exe`
- Cálculo de hash MD5 y SHA256
- Consulta opcional de hashes contra VirusTotal

### Scoring de riesgo dinámico

Puntuación global de 0 a 100 con cinco niveles:

- Seguro
- Bajo
- Medio
- Alto
- Crítico

El score se recalcula automáticamente al completar el enriquecimiento con inteligencia externa, incorporando reputación de IPs y análisis de URLs.

### Threat Intelligence (opcional)

Integración con APIs externas configurables desde la propia interfaz:

- **VirusTotal** — URLs, IPs y hashes de adjuntos
- **AbuseIPDB** — reputación de IPs de la ruta
- **IPInfo** — geolocalización y ASN (sin clave requerida)
- **WHOIS/RDAP** — antigüedad del dominio remitente (dominios recientes penalizan el score)

### Verificación DNS en vivo

Consulta en tiempo real los registros SPF y DMARC del dominio remitente, compara el resultado con lo declarado en las cabeceras del email, y muestra los registros MX.

### Servidor web embebido

Incluye un microservidor HTTP propio que expone la interfaz gráfica y la API REST.

No requiere:

- nginx
- Apache
- ningún servidor externo

### Exportación de informes

Genera informes HTML autocontenidos con todo el análisis, listos para adjuntar a tickets de incidente.

---

# Dependencias

El script gestiona automáticamente la instalación de las dependencias principales al arrancar:

| Librería | Uso |
|---|---|
| `extract-msg` | Parseo de ficheros Outlook `.msg` |
| `dnspython` | Consultas DNS en vivo (SPF, DMARC, MX) |
| `cryptography` | Cifrado de la configuración (API keys) |

## OCR (opcional)

El aplicativo funciona sin estas dependencias, pero son necesarias para el reconocimiento de texto en imágenes.

### 1. Librerías Python

```bash
pip install pytesseract Pillow
```

### 2. Motor Tesseract

#### Windows

```bash
winget install UB-Mannheim.TesseractOCR
```

Durante la instalación, seleccionar `"Spanish"` en idiomas adicionales.

#### Linux

```bash
sudo apt install tesseract-ocr tesseract-ocr-spa
```

#### macOS

```bash
brew install tesseract tesseract-lang
```

---

# Instalación y uso

Al estar distribuido como un único fichero, no requiere proceso de instalación.

```bash
git clone https://github.com/gen973/maileval.git
cd maileval
python maileval.py
```

Abre el navegador en:

```text
http://localhost:7531
```
