#!/usr/bin/env python3
"""Regenerates docs/images from the real interface with invented data (no node involved).

Keep the numbers close to what the real network looks like, so that nobody is misled.

Needs: pip install playwright, and Chrome or Chromium. Usage: python3 scripts/screenshots.py
"""

import hashlib
import json
import os
import shutil
from playwright.sync_api import sync_playwright

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NODE = os.path.join(ROOT, "crates/latens-node")
OUT = os.path.join(ROOT, "docs/images")
HTML = open(f"{NODE}/src/web/index.html", encoding="utf-8").read()
EN = json.load(open(f"{NODE}/i18n/en.json", encoding="utf-8"))
VERSION = next(l.split('"')[1] for l in open(f"{NODE}/Cargo.toml") if l.startswith("version"))
NOW = 1_800_000_000
MB = 1 << 20


def h(s, n=0):
    return hashlib.sha256(f"sample {n} {s}".encode()).hexdigest()


def hit(name, size, sources, confidence, kind="file"):
    return {"hash": h(name), "name": name, "size": size, "sources": sources, "confidence": confidence,
            "kind": kind, "sha256": h(name, 1) if kind == "file" else None, "verdict": "ok", "marks": []}


HITS = [
    hit("example-linux-24.2-desktop-amd64.iso", 3120 * MB, 3, 100),
    hit("example-linux-24.2-netinst-amd64.iso", 664 * MB, 2, 100),
    hit("example-linux-24.2-raspberry-pi-arm64.img.xz", 1180 * MB, 2, 100),
    hit("example-linux documentation and wallpapers", 412 * MB, 1, 100, "cartella"),
]


def dl(name, size, state, done=0.0, sources=0, rate=0, kind="file"):
    total = max(1, size // (4 * MB))
    got = int(size * done)
    return {"hash": h(name), "name": name, "kind": kind, "state": state, "names": [], "error": None,
            "path": f"C:\\Users\\you\\Downloads\\Latens\\{name}" if state == "completato" else None,
            "pieces_total": total, "pieces_done": int(total * done), "bytes": got, "bytes_total": size,
            "rate_bps": rate, "eta_secs": (size - got) // rate if rate else None, "sources": sources,
            "reported": False, "retry_in": 0}


DOWNLOADS = [
    dl("example-linux-24.2-desktop-amd64.iso", 3120 * MB, "scarica", 0.62, 2, int(2.8 * MB)),
    dl("open-weather-observations-1990-2020.parquet", 1740 * MB, "scarica", 0.18, 1, int(1.4 * MB)),
    dl("field-recordings-dawn-chorus", 540 * MB, "completato", 1, kind="cartella"),
]
STATUS = {
    "version": VERSION, "network_ready": True, "network": "ready (Latens private network)", "warnings": [],
    "now": NOW, "pseudonym": h("pseudonym")[:12],
    "reach": {"status": "verde", "summary": EN["cli.upnp.porta_aperta_automaticamente_sul_router"].format(41873),
              "local_ipv4": "192.168.1.20", "external_ipv4": "203.0.113.7", "upnp_mapped": True, "ipv6": None},
    "relay": {"note": EN["cli.app.relay_announced_unlimited"], "url": "http://203.0.113.7:41873"},
    "relays_known": 5, "relays_directory": 5, "relays_waiting": 0, "relays_skipped": 0,
    "reputation": [3, 0, 0], "veilid_port": 28114, "tokens": [40, 30], "uploads": [1, 4, 0, 0],
    "shares": 12, "announced": 13, "downloads_active": 2,
    "veilid_traffic": {"bps_down": 58_000, "bps_up": 41_000, "peers": 6, "network_size": 7,
                       "total_down": 1_900_000_000, "total_up": 1_350_000_000, "seconds": 43_200},
    "catalog": {"version": VERSION, "update": None, "foreign_heads": 0, "low_disk": False, "catalog_cap": 0,
                "catalog_bytes": 0, "live_publishers": 5, "available_releases": 38,
                "available_bytes": 61_000_000_000, "head_published": NOW - 1500, "last_sync": NOW - 240,
                "heads_seen": 5, "releases": 44, "publishers": 7},
}
API = {
    "/status": STATUS, "/downloads": DOWNLOADS, "/shares": [], "/folders": [], "/private": [], "/shared-folders": [],
    "/review": {"names": [], "packs": [], "max_bytes": 160}, "/search": {"hits": HITS, "hidden": 0},
    "/pick": {"available": True}, "/session": None,
    "/i18n": {"lang": "en", "chosen": None, "languages": [["en", "English"]],
              "strings": {k: v for k, v in EN.items() if k.startswith("gui.")}},
}


def serve(route):
    path = route.request.url.split("latens.test", 1)[1].split("?")[0]
    if path == "/":
        route.fulfill(content_type="text/html; charset=utf-8", body=HTML)
    elif path.startswith("/api") and path[4:] in API:
        route.fulfill(content_type="application/json", body=json.dumps(API[path[4:]]))
    else:
        route.fulfill(status=404, body="")


def main():
    os.makedirs(OUT, exist_ok=True)
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=chrome, args=["--no-sandbox"])
        for scheme in ("light", "dark"):
            page = b.new_page(viewport={"width": 1100, "height": 400}, color_scheme=scheme, device_scale_factor=1.5)
            page.on("pageerror", lambda e: print("ERROR", e))
            page.route("**/*", serve)
            page.goto("http://latens.test/#t=sample")
            page.wait_for_selector("#downloads tr .bar", state="attached")
            page.fill("#q", "example linux")
            page.click("#search-go")
            page.wait_for_selector("#results tbody tr button")
            page.evaluate("for (const b of document.querySelectorAll('#results button')) { b.disabled = false; b.textContent = STR['gui.code.button'] }")
            for tab, name in (("cerca", "search"), ("download", "downloads"), ("stato", "status")):
                page.click(f"nav [data-tab={tab}]")
                page.mouse.move(0, 0)
                page.evaluate("document.activeElement.blur()")
                page.screenshot(path=f"{OUT}/{name}-{scheme}.png", full_page=True)
        b.close()


main()
