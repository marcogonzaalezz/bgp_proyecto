# Robustez adversaria de detectores ML de secuestros BGP — Ingesta de datos

Proyecto de seguridad BGP: estudiar la **robustez adversaria de detectores de
secuestros BGP (BGP hijacks) basados en machine learning**. Es decir, si un
atacante que conoce cómo funciona un detector puede modificar sutilmente un
anuncio malicioso para evadirlo.

Este repositorio contiene la **primera fase** de ese trabajo: ingesta de
datos BGP reales y extracción de las features que usan los detectores de la
literatura, volcadas a un CSV listo para entrenar/evaluar modelos en fases
posteriores. El detector de ML y los ataques adversarios se construirán
después, sobre esta base de datos.

## Fuente de datos

Se usan archivos **MRT** (RFC 6396) del proyecto **RIPE RIS**
(https://data.ris.ripe.net), el mismo dataset que consume la herramienta
canónica de investigación `pybgpstream`. Aquí se descargan y parsean
directamente con la librería Python pura [`mrtparse`](https://github.com/t2mune/mrtparse),
lo que evita compilar la librería C `libbgpstream` (problemática fuera de
Linux) sin perder nada de realismo: son exactamente los mismos datos binarios.

Por defecto se descarga un tramo de **5 minutos de mensajes UPDATE** del
colector `rrc00` (Ámsterdam, colector multihop clásico de la literatura), que
contiene decenas de miles de anuncios BGP reales.

## Estructura

```
bgp_proyecto/
├── README.md
├── requirements.txt
├── .gitignore
├── src/
│   ├── ingest.py                    # descarga un tramo MRT de RIPE RIS a data/raw/
│   └── extract_features.py          # parsea el MRT y genera el CSV de features
└── data/
    ├── raw/                         # archivos MRT descargados (.gz; no versionados, se regeneran con ingest.py)
    └── processed/
        ├── sample_features.csv      # muestra de 1000 filas, versionada como evidencia de resultado
        └── features_*.csv           # CSV completo generado localmente (no versionado)
```

## Instalación

Requiere Python 3.10+ en Windows, Linux o macOS.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1        # en Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

```powershell
# 1. Descargar un tramo de 5 minutos (por defecto: rrc00, ayer 12:00 UTC)
python src/ingest.py

# Opcional: elegir colector, fecha y hora (UTC, múltiplo de 5 minutos)
python src/ingest.py --collector rrc00 --date 2026-07-05 --time 12:00

# 2. Extraer features al CSV (usa el .gz más reciente de data/raw)
python src/extract_features.py
```

El resultado queda en `data/processed/features_<archivo>.csv`. Este archivo
completo **no se versiona** (puede tener cientos de miles de filas y es
totalmente reproducible con los dos comandos de arriba). Para que se pueda
inspeccionar el resultado sin ejecutar nada, el repositorio incluye
`data/processed/sample_features.csv`: las primeras 1000 filas de un CSV
generado sobre un tramo real de `rrc00` (5 de julio de 2026, 12:00 UTC),
con las mismas columnas y el mismo formato que el CSV completo.

## Features extraídas

Una fila por **prefijo anunciado** (los withdrawals se ignoran en esta
versión porque no llevan AS-path). Features elegidas por ser las señales
básicas de los detectores de secuestros de la literatura (conflictos de
origen tipo ARTEMIS, detectores ML sobre atributos de anuncio):

| Columna | Descripción |
|---|---|
| `timestamp` | Época Unix del mensaje BGP |
| `peer_as`, `peer_ip` | Peer del colector que reportó el anuncio |
| `prefix`, `prefix_len` | Prefijo anunciado y longitud de máscara. Los secuestros sub-prefix usan máscaras más largas que la ruta legítima |
| `origin_as` | AS de origen (último del AS-path) |
| `as_path` | AS-path completo (AS_SETs entre `{}`) |
| `as_path_len` | Longitud BGP del path (cada AS_SET cuenta 1) |
| `as_path_unique_len` | Número de ASes distintos en el path |
| `has_prepending` | Hay ASes repetidos (path prepending) |
| `has_as_set` | El path contiene un AS_SET (agregación) |
| `num_origins_for_prefix` | Origin-AS distintos vistos para ese prefijo **dentro del tramo** |
| `is_moas` | Conflicto MOAS: más de un origen para el mismo prefijo. Indicador clásico de posible secuestro de origen |

**Limitación conocida (deliberada en esta PoC):** el MOAS se calcula con los
orígenes vistos dentro del propio tramo de 5 minutos, no contra una tabla de
rutas (RIB) previa. Un MOAS aquí significa "orígenes en conflicto durante la
ventana", que incluye tanto anycast/multihoming legítimo como posibles
secuestros. En la siguiente fase se puede construir la línea base con un
snapshot RIB (`bview`) del mismo colector.

## Verificación rápida

Sin instalar nada: abrir `data/processed/sample_features.csv` y comprobar
que las columnas descritas arriba contienen valores reales (AS-paths,
prefijos, banderas MOAS), no datos sintéticos.

Ejecutando el pipeline: tras `python src/ingest.py` y
`python src/extract_features.py`, la consola informa del número de mensajes
MRT leídos, anuncios extraídos, prefijos distintos y anuncios en conflicto
MOAS; esas cifras deben ser coherentes con las del CSV generado.

## Roadmap

1. ✅ Ingesta MRT + extracción de features a CSV (este repo)
2. ⬜ Línea base de orígenes con snapshot RIB + etiquetado
3. ⬜ Detector ML de referencia (baseline)
4. ⬜ Evaluación de robustez adversaria del detector
