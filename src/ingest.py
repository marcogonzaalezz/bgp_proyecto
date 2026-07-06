"""Descarga un tramo corto de datos BGP reales desde RIPE RIS.

RIPE RIS (Routing Information Service) publica los mensajes BGP que sus
colectores reciben de cientos de routers reales, en archivos binarios de
formato MRT (RFC 6396), troceados en intervalos de 5 minutos:

    https://data.ris.ripe.net/<colector>/<YYYY.MM>/updates.<YYYYMMDD>.<HHMM>.gz

Este script construye esa URL, descarga el archivo y lo guarda en data/raw/.
Por defecto usa el colector rrc00 (Amsterdam, el colector multihop clasico
de la literatura) y las 12:00 UTC del dia de ayer, para garantizar que el
archivo ya este publicado.

Uso:
    python src/ingest.py
    python src/ingest.py --collector rrc00 --date 2026-07-05 --time 12:00
"""

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

BASE_URL = "https://data.ris.ripe.net"
RAW_DIR = Path(__file__).resolve().parent.parent / "data" / "raw"


def build_url(collector: str, dt: datetime) -> str:
    return (
        f"{BASE_URL}/{collector}/{dt:%Y.%m}/updates.{dt:%Y%m%d}.{dt:%H%M}.gz"
    )


def parse_args() -> argparse.Namespace:
    yesterday_noon = (
        datetime.now(timezone.utc) - timedelta(days=1)
    ).replace(hour=12, minute=0, second=0, microsecond=0)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", default="rrc00",
                        help="Colector de RIPE RIS (por defecto: rrc00)")
    parser.add_argument("--date", default=yesterday_noon.strftime("%Y-%m-%d"),
                        help="Fecha UTC del tramo, formato YYYY-MM-DD")
    parser.add_argument("--time", default=yesterday_noon.strftime("%H:%M"),
                        help="Hora UTC del tramo (multiplo de 5 min), formato HH:MM")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    dt = datetime.strptime(f"{args.date} {args.time}", "%Y-%m-%d %H:%M")
    if dt.minute % 5 != 0:
        print(f"ERROR: la hora debe ser multiplo de 5 minutos, recibido {args.time}")
        return 1

    url = build_url(args.collector, dt)
    dest = RAW_DIR / f"{args.collector}.updates.{dt:%Y%m%d}.{dt:%H%M}.gz"

    if dest.exists():
        print(f"Ya existe {dest} ({dest.stat().st_size:,} bytes), no se vuelve a descargar.")
        return 0

    print(f"Descargando {url} ...")
    resp = requests.get(url, timeout=120)
    if resp.status_code != 200:
        print(f"ERROR: HTTP {resp.status_code} al descargar {url}")
        print("Comprueba que la fecha/hora existen para ese colector "
              "(los tramos se publican con unos minutos de retraso).")
        return 1

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(resp.content)
    print(f"Guardado en {dest} ({dest.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
