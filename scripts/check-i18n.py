#!/usr/bin/env python3
"""Controlla i cataloghi delle traduzioni: stesse chiavi e stessi segnaposto dell'italiano.

Uso: python3 scripts/check-i18n.py   (esce con codice 1 se qualcosa non va)
"""
import json
import pathlib
import re
import sys

DIR = pathlib.Path(__file__).resolve().parent.parent / "crates" / "latens-node" / "i18n"
PLACEHOLDER = re.compile(r"\{\d+\}")


def main() -> int:
    ref = json.loads((DIR / "it.json").read_text(encoding="utf-8"))
    errors = []
    for path in sorted(DIR.glob("*.json")):
        try:
            cat = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            errors.append(f"{path.name}: JSON non valido: {e}")
            continue
        for k in sorted(set(ref) - set(cat)):
            errors.append(f"{path.name}: manca la chiave {k}")
        for k in sorted(set(cat) - set(ref)):
            errors.append(f"{path.name}: chiave in più {k}")
        for k in sorted(set(ref) & set(cat)):
            if not isinstance(cat[k], str):
                errors.append(f"{path.name}: {k} non è un testo")
            elif sorted(PLACEHOLDER.findall(cat[k])) != sorted(PLACEHOLDER.findall(ref[k])):
                errors.append(f"{path.name}: {k} ha segnaposto diversi dall'italiano")
    for e in errors:
        print(e)
    print(f"{len(list(DIR.glob('*.json')))} lingue, {len(ref)} chiavi, {len(errors)} errori")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
