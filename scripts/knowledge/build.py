#!/usr/bin/env python3
"""Build the embedded knowledge pack from the official sources.

The output is committed so the agent binary does not need network access at
runtime. Re-run this script to refresh the pack; it records the source URL,
license, retrieval date and source digest in knowledge/data/sources.json.

Usage:
    python3 scripts/knowledge/build.py
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sys
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "knowledge" / "data"
LICENSES = ROOT / "knowledge" / "licenses"

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ATTACK_LICENSE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt"
WSTG_URL = "https://raw.githubusercontent.com/OWASP/wstg/master/checklists/checklist.json"
WSTG_LICENSE_URL = "https://raw.githubusercontent.com/OWASP/wstg/master/LICENSE"
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv"
CWE_TERMS_URL = "https://cwe.mitre.org/about/termsofuse.html"
ATLAS_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-navigator-data/main/dist/stix-atlas.json"
ATLAS_LICENSE_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-navigator-data/main/LICENSE"
MOBILE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"
MOBILE_LICENSE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt"
ICS_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"
ICS_LICENSE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt"
OWASP_LLM_URL = "https://raw.githubusercontent.com/AttackForge/TestSuites/main/OWASP/Top%2010/OWASP-LLM-Applications-Top-10-2025.json"
OWASP_LLM_LICENSE_URL = "https://creativecommons.org/licenses/by-sa/4.0/"
CAPEC_URL = "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
CAPEC_LICENSE_URL = "https://capec.mitre.org/data/about.html"

MAX_ATTACK_DESCRIPTION = 400
MAX_WSTG_DESCRIPTION = 400
MAX_CWE_DESCRIPTION = 300
MAX_ATLAS_DESCRIPTION = 400

CWE_TERMS_TEXT = """CWE™ is free to use by any organization or individual for any research,
development, and/or commercial purposes, per these CWE Terms of Use.
Accordingly, The MITRE Corporation hereby grants you a non-exclusive,
royalty-free license to use CWE for research, development, and commercial
purposes. Any copy you make for such purposes is authorized on the condition
that you reproduce MITRE's copyright designation and this license in any such
copy. CWE is a trademark of The MITRE Corporation.

Copyright © 2006-2026, The MITRE Corporation.

Full terms: https://cwe.mitre.org/about/termsofuse.html
"""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "artex-knowledge-build/1"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def clip(text: str, limit: int) -> tuple[str, bool]:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text, False
    return text[: limit - 1].rstrip() + "…", True


def attack_entries(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue
        description, truncated = clip(obj.get("description", ""), MAX_ATTACK_DESCRIPTION)
        tactics = sorted(
            {
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
            }
        )
        out.append(
            {
                "id": ref["external_id"],
                "name": obj.get("name", ""),
                "category": tactics,
                "description": description,
                "truncated": truncated,
                "url": ref.get("url") or f"https://attack.mitre.org/techniques/{ref['external_id'].replace('.', '/')}/",
            }
        )
    return sorted(out, key=lambda e: e["id"])


def wstg_entries(raw: bytes) -> list[dict]:
    checklist = json.loads(raw)
    out: list[dict] = []
    for category, body in checklist.get("categories", {}).items():
        for test in body.get("tests", []):
            description, truncated = clip(" ".join(test.get("objectives", [])), MAX_WSTG_DESCRIPTION)
            out.append(
                {
                    "id": test.get("id", ""),
                    "name": test.get("name", ""),
                    "category": [category],
                    "description": description,
                    "truncated": truncated,
                    "url": test.get("reference", ""),
                }
            )
    return sorted(out, key=lambda e: e["id"])


def cwe_entries(raw_zip: bytes) -> list[dict]:
    out: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
        if not name:
            raise SystemExit("CWE archive has no CSV")
        text = io.TextIOWrapper(zf.open(name), encoding="utf-8", errors="replace", newline="")
        for row in csv.DictReader(text):
            cid = (row.get("CWE-ID") or "").strip()
            if not cid.isdigit():
                continue
            description, truncated = clip(row.get("Description", ""), MAX_CWE_DESCRIPTION)
            out.append(
                {
                    "id": f"CWE-{cid}",
                    "name": (row.get("Name") or "").strip(),
                    "category": [(row.get("Weakness Abstraction") or "").strip()],
                    "status": (row.get("Status") or "").strip(),
                    "description": description,
                    "truncated": truncated,
                    "url": f"https://cwe.mitre.org/data/definitions/{cid}.html",
                }
            )
    return sorted(out, key=lambda e: int(e["id"].split("-", 1)[1]))


def atlas_entries(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-atlas"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue
        description, truncated = clip(obj.get("description", ""), MAX_ATLAS_DESCRIPTION)
        tactics = sorted(
            {
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-atlas" and p.get("phase_name")
            }
        )
        out.append(
            {
                "id": ref["external_id"],
                "name": obj.get("name", ""),
                "category": tactics,
                "description": description,
                "truncated": truncated,
                "url": ref.get("url") or f"https://atlas.mitre.org/techniques/{ref['external_id']}",
            }
        )
    return sorted(out, key=lambda e: e["id"])


def mobile_entries(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue
        description, truncated = clip(obj.get("description", ""), MAX_ATTACK_DESCRIPTION)
        tactics = sorted(
            {
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
            }
        )
        out.append(
            {
                "id": ref["external_id"],
                "name": obj.get("name", ""),
                "category": tactics,
                "description": description,
                "truncated": truncated,
                "url": ref.get("url") or f"https://attack.mitre.org/techniques/{ref['external_id']}/",
            }
        )
    return sorted(out, key=lambda e: e["id"])


def ics_entries(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue
        description, truncated = clip(obj.get("description", ""), MAX_ATTACK_DESCRIPTION)
        tactics = sorted(
            {
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
            }
        )
        out.append(
            {
                "id": ref["external_id"],
                "name": obj.get("name", ""),
                "category": tactics,
                "description": description,
                "truncated": truncated,
                "url": ref.get("url") or f"https://attack.mitre.org/techniques/{ref['external_id']}/",
            }
        )
    return sorted(out, key=lambda e: e["id"])


def owasp_llm_entries(raw: bytes) -> list[dict]:
    data = json.loads(raw)
    out: list[dict] = []
    for i, item in enumerate(data, 1):
        tag = item.get("tags", [""])[0]
        m = re.match(r"(LLM\d+):2025\s*-\s*(.+)", tag)
        if m:
            eid, name = m.group(1), m.group(2)
        else:
            eid, name = f"LLM{i:02d}", item.get("testcase", "")
        desc = re.sub(r"<[^>]+>", "", item.get("details", ""))
        desc = " ".join(desc.split())[:400]
        truncated = len(item.get("details", "")) > 400
        out.append(
            {
                "id": eid,
                "name": name,
                "category": ["llm-risk"],
                "description": desc,
                "truncated": truncated,
                "url": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
            }
        )
    return out


def capec_entries(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "capec"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue
        description, truncated = clip(obj.get("description", ""), MAX_ATTACK_DESCRIPTION)
        out.append(
            {
                "id": ref["external_id"],
                "name": obj.get("name", ""),
                "category": ["attack-pattern"],
                "description": description,
                "truncated": truncated,
                "url": f"https://capec.mitre.org/data/definitions/{ref['external_id'].split('-', 1)[1]}.html",
            }
        )
    return sorted(out, key=lambda e: int(e["id"].split("-", 1)[1]))


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    retrieved = date.today().isoformat()

    attack_raw = fetch(ATTACK_URL)
    wstg_raw = fetch(WSTG_URL)
    cwe_raw = fetch(CWE_URL)
    atlas_raw = fetch(ATLAS_URL)
    mobile_raw = fetch(MOBILE_URL)
    ics_raw = fetch(ICS_URL)
    owasp_llm_raw = fetch(OWASP_LLM_URL)
    capec_raw = fetch(CAPEC_URL)

    attack = attack_entries(attack_raw)
    wstg = wstg_entries(wstg_raw)
    cwe = cwe_entries(cwe_raw)
    atlas = atlas_entries(atlas_raw)
    mobile = mobile_entries(mobile_raw)
    ics = ics_entries(ics_raw)
    owasp_llm = owasp_llm_entries(owasp_llm_raw)
    capec = capec_entries(capec_raw)
    if not attack or not wstg or not cwe or not atlas or not mobile or not ics or not owasp_llm or not capec:
        raise SystemExit("one of the sources produced no entries")

    packs = [
        (
            "attack",
            "MITRE ATT&CK Enterprise",
            "MITRE ATT&CK Terms of Use",
            ATTACK_URL,
            ATTACK_LICENSE_URL,
            digest(attack_raw),
            attack,
        ),
        (
            "wstg",
            "OWASP Web Security Testing Guide",
            "CC-BY-SA-4.0",
            WSTG_URL,
            WSTG_LICENSE_URL,
            digest(wstg_raw),
            wstg,
        ),
        (
            "cwe",
            "MITRE Common Weakness Enumeration",
            "MITRE CWE Terms of Use",
            CWE_URL,
            CWE_TERMS_URL,
            digest(cwe_raw),
            cwe,
        ),
        (
            "atlas",
            "MITRE ATLAS (AI Systems)",
            "MITRE ATLAS Terms of Use",
            ATLAS_URL,
            ATLAS_LICENSE_URL,
            digest(atlas_raw),
            atlas,
        ),
        (
            "mobile",
            "MITRE ATT&CK for Mobile",
            "MITRE ATT&CK Terms of Use",
            MOBILE_URL,
            MOBILE_LICENSE_URL,
            digest(mobile_raw),
            mobile,
        ),
        (
            "ics",
            "MITRE ATT&CK for ICS",
            "MITRE ATT&CK Terms of Use",
            ICS_URL,
            ICS_LICENSE_URL,
            digest(ics_raw),
            ics,
        ),
        (
            "owasp-llm",
            "OWASP Top 10 for LLM Applications 2025",
            "CC-BY-SA-4.0",
            OWASP_LLM_URL,
            OWASP_LLM_LICENSE_URL,
            digest(owasp_llm_raw),
            owasp_llm,
        ),
        (
            "capec",
            "MITRE CAPEC (Common Attack Pattern Enumeration and Classification)",
            "CAPEC Terms of Use",
            CAPEC_URL,
            CAPEC_LICENSE_URL,
            digest(capec_raw),
            capec,
        ),
    ]

    manifest = {"generated_at": retrieved, "sources": []}
    for source, title, license_name, url, license_url, sha256, entries in packs:
        write_json(
            DATA / f"{source}.json",
            {
                "source": source,
                "title": title,
                "license": license_name,
                "license_url": license_url,
                "source_url": url,
                "retrieved_at": retrieved,
                "sha256": sha256,
                "entries": entries,
            },
        )
        manifest["sources"].append(
            {
                "source": source,
                "title": title,
                "license": license_name,
                "license_url": license_url,
                "source_url": url,
                "retrieved_at": retrieved,
                "sha256": sha256,
                "entries": len(entries),
                "data_file": f"data/{source}.json",
            }
        )

    write_json(DATA / "sources.json", manifest)

    LICENSES.mkdir(parents=True, exist_ok=True)
    (LICENSES / "ATTACK-LICENSE.txt").write_bytes(fetch(ATTACK_LICENSE_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "WSTG-LICENSE.txt").write_bytes(fetch(WSTG_LICENSE_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "CWE-TERMS.html").write_bytes(fetch(CWE_TERMS_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "CWE-TERMS.txt").write_text(CWE_TERMS_TEXT, encoding="utf-8", newline="\n")
    (LICENSES / "CWE-TERMS.url").write_text(CWE_TERMS_URL + "\n", encoding="utf-8", newline="\n")
    (LICENSES / "ATLAS-LICENSE.txt").write_bytes(fetch(ATLAS_LICENSE_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "MOBILE-LICENSE.txt").write_bytes(fetch(MOBILE_LICENSE_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "ICS-LICENSE.txt").write_bytes(fetch(ICS_LICENSE_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "OWASP-LLM-LICENSE.txt").write_bytes(fetch(OWASP_LLM_LICENSE_URL).replace(b"\r\n", b"\n"))
    (LICENSES / "CAPEC-LICENSE.txt").write_text(CAPEC_LICENSE_URL + "\n", encoding="utf-8", newline="\n")

    print(f"attack: {len(attack)} entries")
    print(f"wstg:   {len(wstg)} entries")
    print(f"cwe:    {len(cwe)} entries")
    print(f"atlas:  {len(atlas)} entries")
    print(f"mobile: {len(mobile)} entries")
    print(f"ics:    {len(ics)} entries")
    print(f"owasp-llm: {len(owasp_llm)} entries")
    print(f"capec:  {len(capec)} entries")
    print(f"wrote {DATA} and {LICENSES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
