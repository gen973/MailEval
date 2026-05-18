**Mail Eval** es un motor todo-en-uno desarrollado en Python y empaquetado en un único fichero, diseñado para el análisis forense de e-mails en lso formatos `.eml` y `.msg`.

**Características Principales**

	- **Análisis de Cabeceras Completo**: Extrae metadatos críticos como remitente, destinatarios (`To`, `Cc`, `Bcc`), asunto, ID de mensaje, codificaciones y agentes de correo (`X-Mailer` / `User-Agent`).

	- **Soporte Nativo de Formatos**: Procesa archivos `.eml` estándar y archivos corporativos de Outlook `.msg` (este último mediante `extract-msg`). Detecta si un archivo `.msg` carece de cabeceras de transporte por haber sido redactado localmente.

	- **Rutas de Enrutamiento Forense (Hops/Saltos)**: 	

		- Reconstruye la cronología completa de saltos del correo electrónico a través de las cabeceras `Received`.

		- Mide retrasos en segundos entre servidores.

		- Extrae nombres declarados en comandos `HELO/EHLO` frente a resoluciones inversas (PTR) reales para identificar técnicas de **rDNS Mismatch**.

		- Identifica el uso de cifrado TLS y sus versiones (`TLSv1.2`, `TLSv1.3`).

	- **Validación de Autenticación y Alineación DMARC**:

		- Extrae resultados de validación para protocolos **SPF, DKIM, DMARC y ARC**.

		- Comprueba la **alineación SPF y DKIM** en modalidades estricta (*strict*) o relajada (*relaxed*) de cara al cumplimiento DMARC.

	- **Análisis Forense del Cuerpo del Mensaje**:

		- Identifica enlaces fraudulentos o desalineados (**Mismatched Links**) donde el texto visible difiere del dominio destino real.

		- Detecta técnicas de ofuscación en URLs (Doble codificación Hex, trucos de credenciales `user@domain`).

		- Extrae e identifica acortadores de URL y dominios de destino externos.

		- Localiza píxeles de seguimiento (*tracking pixels*) y formularios embebidos.

	- **Reconocimiento OC)**: Integrado con Tesseract OCR para procesar correos compuestos exclusivamente por imágenes (*Image-only emails*), extrayendo texto oculto en adjuntos o imágenes en base64 para someterlos al motor de análisis de intención.

	- **Evaluación de Riesgo Dinámica (Scoring)**:

		- Clasifica las extensiones de archivos adjuntos en categorías peligrosas (`.exe`, `.scr`, `.vbs`, etc.) o sospechosas (`.zip`, `.pdf`, `.docm`).

		- Analiza intenciones a través de palabras clave y otorga una puntuación de riesgo global de 0 a 100 categorizada desde *Seguro* hasta *Crítico*.

	- **Servidor API Web Embebido**: Incluye su propio microservidor HTTP para que puedas consumirlo de forma local o integrarlo en arquitecturas de microservicios con facilidad.

*Tecnologías y Dependencias*

El script automatiza y gestiona la instalación autónoma de dependencias si faltan en el sistema operativo host. Las principales librerías que utiliza son:

	- `extract-msg` (Para el parseo de ficheros de Outlook `.msg`)

	- `dnspython` (Para la realización de consultas DNS vivas sobre registros SPF/DMARC/MX)

	- `cryptography` (Para análisis de firmas)

Opcionalmente, para que la funcionalidad OCR esté operativa, se requiere llevar a cabo las siguientes instalaciones que no se realizan de manera desatendida:

	- Instalar la siguiente librería Python: pip install pytesseract Pillow

	- Instalar ell motor Tesseract OCR (el ejecutable que hace el trabajo real):

		Windows: winget install UB-Mannheim.TesseractOCR — o descargarlo desde github.com/UB-Mannheim/tesseract/wiki
	
		Linux: sudo apt install tesseract-ocr tesseract-ocr-spa

		macOS: brew install tesseract

El aplicativo funciona sin instalar lo descrito previamente, pero es requerido para el reconocimiento de caracteres.

**Instalación y Uso**

Al estar compilado en un **único archivo independiente**, ponerlo en marcha es sumamente sencillo.

	1. Clonar el repositorio: git clone https://github.com/gen973/maileval.git

	2. cd maileval
	
	3. Ejecutar el archivo .py.

Al tratarse de una aplicación web, navega a http://localhost:7531 para acceder.
	

