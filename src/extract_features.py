"""Extrae features de deteccion de secuestros BGP desde un archivo MRT.

Lee un archivo de updates BGP (formato MRT, RFC 6396) descargado con
src/ingest.py, y genera un CSV con una fila por prefijo anunciado, con las
features basicas que usan los detectores de secuestros de la literatura:

  - prefix / prefix_len   : el prefijo anunciado y su longitud de mascara.
                            Los secuestros suelen usar prefijos mas
                            especificos (mascaras mas largas) que la ruta
                            legitima para ganar la seleccion de ruta.
  - origin_as             : el AS que origina el anuncio (ultimo del AS-path).
  - as_path / as_path_len : el camino de ASes y su longitud BGP estandar.
                            Caminos anomalamente cortos o largos son senal
                            tipica en los detectores basados en ML.
  - as_path_unique_len    : numero de ASes distintos (detecta prepending).
  - has_prepending        : True si algun AS aparece repetido en el path.
  - has_as_set            : True si el path contiene un AS_SET (agregacion).
  - num_origins_for_prefix: cuantos origin-AS distintos anuncian este mismo
                            prefijo dentro del tramo analizado.
  - is_moas               : True si num_origins_for_prefix > 1. Un conflicto
                            MOAS (Multiple Origin AS) es el indicador clasico
                            de posible secuestro de origen.

Solo se procesan anuncios (NLRI de mensajes UPDATE, IPv4 e IPv6); las
retiradas (withdrawals) no llevan AS-path y se ignoran en esta version.

Uso:
    python src/extract_features.py                  # usa el .gz mas reciente de data/raw
    python src/extract_features.py --input data/raw/rrc00.updates.20260705.1200.gz
"""

import argparse
import csv
import sys
from pathlib import Path

from mrtparse import Reader

RAW_DIR = Path(__file__).resolve().parent.parent / "data" / "raw"
OUT_DIR = Path(__file__).resolve().parent.parent / "data" / "processed"

CSV_COLUMNS = [
    "timestamp", "peer_as", "peer_ip",
    "prefix", "prefix_len", "origin_as",
    "as_path", "as_path_len", "as_path_unique_len",
    "has_prepending", "has_as_set",
    "num_origins_for_prefix", "is_moas",
]


def first(d: dict):
    """mrtparse codifica los enums como {codigo: nombre}; devuelve el nombre."""
    return next(iter(d.values()))


def parse_as_path(attr_value: list):
    """Aplana los segmentos del atributo AS_PATH.

    Devuelve (path_str, path_len, unique_len, has_as_set, origin_as) o None
    si el path esta vacio. La longitud sigue la semantica BGP: cada AS de un
    AS_SEQUENCE cuenta 1 y cada AS_SET completo cuenta 1.
    """
    parts, all_ases, path_len = [], [], 0
    has_as_set = False
    origin_as = None

    for segment in attr_value:
        seg_type = first(segment["type"])
        ases = segment["value"]
        if seg_type == "AS_SET":
            has_as_set = True
            path_len += 1
            parts.append("{" + ",".join(ases) + "}")
            origin_as = "{" + ",".join(sorted(ases)) + "}"
        else:  # AS_SEQUENCE (o variantes de confederacion, muy raras)
            path_len += len(ases)
            parts.append(" ".join(ases))
            if ases:
                origin_as = ases[-1]
        all_ases.extend(ases)

    if not all_ases:
        return None
    return (
        " ".join(parts),
        path_len,
        len(set(all_ases)),
        has_as_set,
        origin_as,
    )


def extract_announcements(mrt_file: Path):
    """Itera el archivo MRT y produce un dict por prefijo anunciado."""
    n_entries = 0
    for entry in Reader(str(mrt_file)):
        n_entries += 1
        data = entry.data

        if first(data["type"]) not in ("BGP4MP", "BGP4MP_ET"):
            continue
        if "MESSAGE" not in first(data["subtype"]):
            continue

        bgp = data.get("bgp_message", {})
        if not bgp or first(bgp.get("type", {0: ""})) != "UPDATE":
            continue

        as_path_info = None
        nlri = list(bgp.get("nlri", []))

        for attr in bgp.get("path_attributes", []):
            attr_type = first(attr["type"])
            if attr_type == "AS_PATH" and attr["value"]:
                as_path_info = parse_as_path(attr["value"])
            elif attr_type == "MP_REACH_NLRI":
                # Los anuncios IPv6 viajan en este atributo, no en el campo NLRI
                nlri.extend(attr["value"].get("nlri", []))

        if as_path_info is None or not nlri:
            continue

        path_str, path_len, unique_len, has_as_set, origin_as = as_path_info
        timestamp = next(iter(data["timestamp"].keys()))

        for route in nlri:
            yield {
                "timestamp": timestamp,
                "peer_as": data.get("peer_as", ""),
                "peer_ip": data.get("peer_ip", ""),
                "prefix": route["prefix"],
                "prefix_len": route["length"],
                "origin_as": origin_as,
                "as_path": path_str,
                "as_path_len": path_len,
                "as_path_unique_len": unique_len,
                "has_prepending": path_len > unique_len,
                "has_as_set": has_as_set,
            }
    print(f"Registros MRT leidos: {n_entries:,}")


def find_default_input() -> Path | None:
    candidates = sorted(RAW_DIR.glob("*.gz"), key=lambda p: p.stat().st_mtime)
    return candidates[-1] if candidates else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=None,
                        help="Archivo MRT .gz de entrada (por defecto: el mas reciente de data/raw)")
    parser.add_argument("--output", type=Path, default=None,
                        help="CSV de salida (por defecto: data/processed/features_<entrada>.csv)")
    args = parser.parse_args()

    mrt_file = args.input or find_default_input()
    if mrt_file is None or not mrt_file.exists():
        print("ERROR: no hay archivos .gz en data/raw. Ejecuta antes: python src/ingest.py")
        return 1

    out_file = args.output or OUT_DIR / f"features_{mrt_file.stem.replace('.gz', '')}.csv"

    print(f"Procesando {mrt_file} ...")
    rows = list(extract_announcements(mrt_file))
    if not rows:
        print("ERROR: no se extrajo ningun anuncio del archivo.")
        return 1

    # Segunda pasada: features MOAS con los origenes vistos en todo el tramo
    origins_by_prefix: dict[str, set] = {}
    for row in rows:
        key = f"{row['prefix']}/{row['prefix_len']}"
        origins_by_prefix.setdefault(key, set()).add(row["origin_as"])

    for row in rows:
        key = f"{row['prefix']}/{row['prefix_len']}"
        n_origins = len(origins_by_prefix[key])
        row["num_origins_for_prefix"] = n_origins
        row["is_moas"] = n_origins > 1

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    n_moas = sum(1 for r in rows if r["is_moas"])
    print(f"Anuncios extraidos:     {len(rows):,}")
    print(f"Prefijos distintos:     {len(origins_by_prefix):,}")
    print(f"Anuncios en MOAS:       {n_moas:,}")
    print(f"CSV generado:           {out_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
