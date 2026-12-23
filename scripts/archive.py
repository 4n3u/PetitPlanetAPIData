from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
import time
import urllib.parse
import urllib.request

try:
    from compression import zstd  # Python 3.14+
except ImportError as exc:
    raise SystemExit(
        "This script requires Python 3.14+ (stdlib compression.zstd)."
    ) from exc

USER_AGENT = "PetitPlanetAPIData/1.1"
DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "targets.json"
ASSET_TYPE_DIRECTORY = 64


def log(msg: str) -> None:
    print(msg, flush=True)


def md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def http_get_bytes(url: str, timeout: float = 30.0, retries: int = 4) -> bytes:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(attempt * 2)
    raise RuntimeError(f"GET failed ({url}): {last_err}") from last_err


def http_get_json(url: str, timeout: float = 30.0) -> dict:
    return json.loads(http_get_bytes(url, timeout=timeout).decode("utf-8"))


def write_bytes_if_changed(path: Path, data: bytes) -> bool:
    if path.is_file() and path.read_bytes().replace(b"\r\n", b"\n") == data.replace(b"\r\n", b"\n"):
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return True


def write_json_if_changed(path: Path, obj: object) -> bool:
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return write_bytes_if_changed(path, text.encode("utf-8"))


def require_retcode_zero(payload: dict, label: str) -> None:
    retcode = payload.get("retcode")
    if retcode != 0:
        raise RuntimeError(f"{label} returned retcode={retcode!r}, message={payload.get('message')!r}")


# --- Minimal protobuf wire decoder ---

def _read_varint(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("Malformed protobuf varint")
    raise ValueError("Truncated protobuf varint")


def iter_proto_fields(buf: bytes | memoryview):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val, b""
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            end = pos + length
            yield field_num, wire_type, 0, buf[pos:end]
            pos = end
        elif wire_type == 1:
            pos += 8
        elif wire_type == 5:
            pos += 4
        else:
            raise ValueError(f"Unsupported wire type {wire_type} at {pos}")


def decode_region_list(wire: bytes) -> dict:
    regions: list[dict] = []
    custom_config: str = ""
    for fn, wt, _, data in iter_proto_fields(wire):
        if fn == 2 and wt == 2:
            entry: dict[str, str] = {}
            for rf, rw, _, rd in iter_proto_fields(data):
                text = bytes(rd).decode("utf-8", errors="replace")
                if rf == 1 and rw == 2:
                    entry["name"] = text
                elif rf == 2 and rw == 2:
                    entry["title"] = text
                elif rf == 3 and rw == 2:
                    entry["type"] = text
                elif rf == 4 and rw == 2:
                    entry["dispatch_url"] = text
            regions.append(entry)
        elif fn == 4 and wt == 2:
            custom_config = bytes(data).decode("utf-8", errors="replace")
    parsed_cfg: object = custom_config
    if custom_config:
        try:
            parsed_cfg = json.loads(custom_config)
        except json.JSONDecodeError:
            pass
    return {"regions": regions, "custom_config": parsed_cfg}


def decode_cur_region(wire: bytes) -> dict:
    """Decode QueryCurrRegionHttpRsp, stripping volatile per-request blobs (7, 37, 38)."""
    out: dict = {"retcode": 0, "msg": ""}
    region: dict = {}
    for fn, wt, vi, data in iter_proto_fields(wire):
        if fn == 1 and wt == 0:
            out["retcode"] = vi
        elif fn == 2 and wt == 2:
            out["msg"] = bytes(data).decode("utf-8", errors="replace")
        elif fn == 3 and wt == 2:
            res_info: dict = {}
            data_info: dict = {}
            for rf, rw, rv, rd in iter_proto_fields(data):
                if rf in (7, 37, 38):
                    continue
                if rf == 2 and rw == 0:
                    region["gateserver_port"] = rv
                elif rf == 8 and rw == 2:
                    region["resource_url"] = bytes(rd).decode("utf-8", errors="replace")
                elif rf == 9 and rw == 2:
                    region["data_url"] = bytes(rd).decode("utf-8", errors="replace")
                elif rf == 10 and rw == 2:
                    region["feedback_url"] = bytes(rd).decode("utf-8", errors="replace")
                elif rf == 22 and rw == 2:
                    for sf, sw, sv, sd in iter_proto_fields(rd):
                        if sf == 1 and sw == 0:
                            res_info["version"] = sv
                        elif sf == 3 and sw == 2:
                            res_info["md5"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 6 and sw == 2:
                            res_info["branch"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 8 and sw == 2:
                            res_info["suffix"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 9 and sw == 0:
                            res_info["size"] = sv
                elif rf == 32 and rw == 2:
                    region["cdkey_url"] = bytes(rd).decode("utf-8", errors="replace")
                elif rf == 33 and rw == 2:
                    region["privacy_policy_url"] = bytes(rd).decode("utf-8", errors="replace")
                elif rf == 36 and rw == 2:
                    for sf, sw, sv, sd in iter_proto_fields(rd):
                        if sf == 1 and sw == 0:
                            data_info["version"] = sv
                        elif sf == 2 and sw == 2:
                            data_info["suffix"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 3 and sw == 2:
                            data_info["branch"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 4 and sw == 0:
                            data_info["silence_version"] = sv
                        elif sf == 5 and sw == 2:
                            data_info["silence_suffix"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 6 and sw == 2:
                            data_info["md5"] = bytes(sd).decode("utf-8", errors="replace")
                        elif sf == 7 and sw == 0:
                            data_info["size"] = sv
                elif rf == 39 and rw == 2:
                    region["client_secret_key"] = bytes(rd).decode("utf-8", errors="replace")
                elif rf == 41 and rw == 2:
                    raw_str = bytes(rd).decode("utf-8", errors="replace")
                    try:
                        region["client_config"] = json.loads(raw_str)
                    except json.JSONDecodeError:
                        region["client_config"] = raw_str
            if res_info:
                region["res_version_config"] = res_info
            if data_info:
                region["data_version_config"] = data_info
            out["region_info"] = region
    return out


# --- Sophon helpers ---

@dataclass
class SophonChunk:
    name: str = ""
    md5: str = ""
    offset: int = 0
    size: int = 0
    size_decompressed: int = 0


@dataclass
class SophonAsset:
    name: str = ""
    asset_type: int = 0
    size: int = 0
    md5: str = ""
    chunks: list[SophonChunk] = field(default_factory=list)


def parse_sophon_manifest(raw_proto: bytes) -> list[SophonAsset]:
    assets: list[SophonAsset] = []
    mv = memoryview(raw_proto)
    for fnum, wtype, _, data in iter_proto_fields(mv):
        if fnum != 1 or wtype != 2:
            continue
        asset = SophonAsset()
        for af, aw, av, ad in iter_proto_fields(data):
            if af == 1 and aw == 2:
                asset.name = bytes(ad).decode("utf-8")
            elif af == 2 and aw == 2:
                ch = SophonChunk()
                for cf, cw, cv, cd in iter_proto_fields(ad):
                    if cf == 1 and cw == 2:
                        ch.name = bytes(cd).decode("utf-8")
                    elif cf == 2 and cw == 2:
                        ch.md5 = bytes(cd).decode("utf-8")
                    elif cf == 3 and cw == 0:
                        ch.offset = cv
                    elif cf == 4 and cw == 0:
                        ch.size = cv
                    elif cf == 5 and cw == 0:
                        ch.size_decompressed = cv
                asset.chunks.append(ch)
            elif af == 3 and aw == 0:
                asset.asset_type = av
            elif af == 4 and aw == 0:
                asset.size = av
            elif af == 5 and aw == 2:
                asset.md5 = bytes(ad).decode("utf-8")
        assets.append(asset)
    return assets


def fetch_sophon_manifest(manifest_entry: dict) -> list[SophonAsset]:
    m_prefix = manifest_entry["manifest_download"]["url_prefix"].rstrip("/")
    m_suffix = manifest_entry["manifest_download"].get("url_suffix", "")
    m_url = f"{m_prefix}/{manifest_entry['manifest']['id']}"
    if m_suffix:
        m_url += f"?{m_suffix}"
    return parse_sophon_manifest(zstd.decompress(http_get_bytes(m_url, timeout=60.0)))


def fetch_sophon_file_bytes(asset: SophonAsset, chunk_prefix: str, chunk_suffix: str) -> bytes:
    buf = bytearray(max(0, asset.size))
    for ch in sorted(asset.chunks, key=lambda c: c.offset):
        url = f"{chunk_prefix}/{ch.name}"
        if chunk_suffix:
            url += f"?{chunk_suffix}"
        comp = http_get_bytes(url, timeout=60.0, retries=3)
        raw = zstd.decompress(comp)
        if ch.size_decompressed > 0 and len(raw) != ch.size_decompressed:
            raise IOError(f"chunk size mismatch: {ch.name}")
        if ch.md5 and md5_bytes(raw).lower() != ch.md5.lower():
            raise IOError(f"chunk MD5 mismatch: {ch.name}")
        end = ch.offset + len(raw)
        if end > len(buf):
            buf.extend(b"\x00" * (end - len(buf)))
        buf[ch.offset:end] = raw
    data = bytes(buf[:asset.size]) if asset.size > 0 else bytes(buf)
    if asset.md5 and md5_bytes(data).lower() != asset.md5.lower():
        raise IOError(f"assembled file MD5 mismatch: {asset.name}")
    return data


def extract_client_meta(
    raw: bytes,
    version_prefix: str,
    biz_prefix: str,
    anchors: list[str],
) -> dict[str, str]:
    ver_pat = re.escape(version_prefix).encode("ascii") + rb"\d+\.\d+\.\d+"
    ver_m = re.search(ver_pat, raw)
    version = ver_m.group(0).decode("ascii") if ver_m else ""

    biz_pat = re.escape(biz_prefix).encode("ascii") + rb"\x00+[^\x00]*?hyg\x00+....(\d{6,9})"
    bm = re.search(biz_pat, raw, re.DOTALL)
    if not bm:
        bm = re.search(rb"\bhyg\x00+.{0,16}?(\d{6,9})\x00", raw, re.DOTALL)
    build_num = bm.group(1).decode("ascii") if bm else ""

    seed = ""
    for anchor_str in anchors:
        anchor = raw.find(anchor_str.encode("ascii"))
        if anchor == -1:
            continue
        tail = raw[anchor:anchor + 256]
        for m in re.finditer(rb"([0-9a-f]{16})", tail):
            pos = anchor + m.start()
            if pos >= 4 and struct.unpack_from("<I", raw, pos - 4)[0] == 16:
                seed = m.group(1).decode("ascii")
                break
        if seed:
            break

    return {
        "client_version": version,
        "build_num": build_num,
        "dispatch_seed": seed,
    }


def fetch_build_json(cfg: dict, branch_meta: dict, branch_name: str) -> dict:
    params = {
        "branch": branch_name,
        "package_id": branch_meta["package_id"],
        "password": branch_meta["password"],
        "plat_app": cfg["plat_app"],
    }
    if branch_name == "main":
        params["tag"] = branch_meta["tag"]
    data = http_get_json(f"{cfg['sophon_build_api']}?{urllib.parse.urlencode(params)}")
    require_retcode_zero(data, f"getBuild({branch_name})")
    return data


def normalize_manifest_files(assets: list[SophonAsset]) -> list[dict]:
    files = [
        {
            "name": a.name.replace("\\", "/"),
            "size": a.size,
            "md5": a.md5.lower(),
        }
        for a in assets
        if a.asset_type != ASSET_TYPE_DIRECTORY and a.name
    ]
    files.sort(key=lambda item: item["name"])
    return files


def build_asset_url(root: str, kind: str, branch: str, version: int, suffix: str, tail: str, filename: str) -> str:
    output = f"output_{version}_{suffix}" if suffix else f"output_{version}"
    return f"{root.rstrip('/')}/{kind}/{branch}/{output}/{tail}/{filename}"


def archive_cdn_file(url: str, dest: Path) -> tuple[bool, dict | None]:
    raw = http_get_bytes(url, timeout=30.0)
    text = raw.decode("utf-8")
    if dest.name.endswith("_versions.json"):
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines or not lines[0].startswith("FilePath,md5,FileSize"):
            raise RuntimeError(f"Unexpected CSV header from {url}: {lines[0] if lines else '<empty>'!r}")
        normalized = "\n".join([lines[0], *sorted(lines[1:])]) + "\n"
        return write_bytes_if_changed(dest, normalized.encode("utf-8")), None
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise RuntimeError(f"Expected JSON object from {url}")
    return write_json_if_changed(dest, obj), obj


def archive_region(region: str, cfg: dict, output_dir: Path, state: dict) -> tuple[dict, list[str]]:
    changes = 0
    notes: list[str] = []
    region_state = state.setdefault(region, {})

    # 1. Launcher: getGameBranches
    branches_url = f"{cfg['branches_api']}?{urllib.parse.urlencode({'launcher_id': cfg['launcher_id'], 'game_ids[]': cfg['game_id']})}"
    branches_json = http_get_json(branches_url)
    require_retcode_zero(branches_json, f"{region}:getGameBranches")
    game_branches = (branches_json.get("data") or {}).get("game_branches") or []
    if not game_branches:
        raise RuntimeError(f"{region}:getGameBranches returned empty game_branches")

    launcher_dir = output_dir / "launcher" / region
    game_branch = game_branches[0]
    main_meta = game_branch.get("main") or {}
    pre_meta = game_branch.get("pre_download")
    if write_json_if_changed(launcher_dir / "getGameBranches.json", branches_json):
        changes += 1
        notes.append(f"branches({main_meta.get('tag')})")
        log(f"[{region}] updated getGameBranches.json")

    # 2. Launcher: getBuild (main & optional pre_download)
    main_build: dict | None = None
    if main_meta:
        main_build = fetch_build_json(cfg, main_meta, "main")
        if write_json_if_changed(launcher_dir / "getBuild_main.json", main_build):
            changes += 1
            notes.append(f"build {main_meta.get('tag')}")
            log(f"[{region}] updated getBuild_main.json (tag={main_meta.get('tag')})")

    if pre_meta:
        pre_build = fetch_build_json(cfg, pre_meta, "predownload")
        if write_json_if_changed(launcher_dir / "getBuild_predownload.json", pre_build):
            changes += 1
            notes.append(f"predownload {pre_meta.get('tag')}")
            log(f"[{region}] updated getBuild_predownload.json (tag={pre_meta.get('tag')})")

    # 3. Sophon manifests (file list snapshot) + client_meta extraction (cached by manifest/package id)
    client_meta = dict(region_state.get("client_meta") or {})
    manifest_cache: dict[str, str] = region_state.setdefault("manifest_ids", {})
    pkg_id = str(main_meta.get("package_id") or "")
    tag = str(main_meta.get("tag") or "")
    needs_meta = (
        not client_meta.get("client_version")
        or not client_meta.get("dispatch_seed")
        or client_meta.get("package_id") != pkg_id
        or client_meta.get("tag") != tag
    )

    if main_build:
        manifests = (main_build.get("data") or {}).get("manifests") or []
        manifest_dir = launcher_dir / "sophon_manifests"
        for m in manifests:
            field_name = str(m.get("matching_field") or m.get("category_id") or "")
            manifest_id = str((m.get("manifest") or {}).get("id") or "")
            if not field_name or not manifest_id:
                continue
            out_path = manifest_dir / f"{field_name}.json"
            need_fetch = (
                manifest_cache.get(field_name) != manifest_id
                or not out_path.is_file()
                or (field_name == "game" and needs_meta)
            )
            if not need_fetch:
                continue

            log(f"[{region}] fetching Sophon manifest '{field_name}' (id={manifest_id})...")
            assets = fetch_sophon_manifest(m)
            norm_files = normalize_manifest_files(assets)
            payload = {
                "category_id": str(m.get("category_id") or ""),
                "matching_field": field_name,
                "tag": tag,
                "package_id": pkg_id,
                "manifest_id": manifest_id,
                "file_count": len(norm_files),
                "total_size": sum(f["size"] for f in norm_files),
                "files": norm_files,
            }
            if write_json_if_changed(out_path, payload):
                changes += 1
                if field_name == "game":
                    notes.append(f"sophon:{tag}({len(norm_files)})")
                log(f"[{region}] updated sophon_manifests/{field_name}.json ({len(norm_files)} files)")
            manifest_cache[field_name] = manifest_id

            if field_name == "game" and needs_meta:
                sa0 = next(
                    (a for a in assets if a.name.replace("\\", "/").endswith("PetitPlanet_Data/sharedassets0.assets")),
                    None,
                )
                if sa0 is None:
                    raise RuntimeError(f"{region}: sharedassets0.assets not found in Sophon manifest")
                c_prefix = m["chunk_download"]["url_prefix"].rstrip("/")
                c_suffix = m["chunk_download"].get("url_suffix", "")
                raw_sa0 = fetch_sophon_file_bytes(sa0, c_prefix, c_suffix)
                extracted = extract_client_meta(
                    raw_sa0,
                    cfg["version_prefix"],
                    cfg["biz_prefix"],
                    cfg["dispatch_anchors"],
                )
                if not extracted["client_version"] or not extracted["dispatch_seed"]:
                    raise RuntimeError(f"{region}: failed to extract client_version/dispatch_seed from sharedassets0.assets")
                client_meta = {**extracted, "package_id": pkg_id, "tag": tag}
                region_state["client_meta"] = client_meta

    if client_meta and write_json_if_changed(launcher_dir / "client_meta.json", client_meta):
        changes += 1
        notes.append(f"client {client_meta.get('client_version')} #{client_meta.get('build_num')}")
        log(f"[{region}] updated client_meta.json ({client_meta.get('client_version')} #{client_meta.get('build_num')})")

    # 4. Dispatch: query_region_list
    dispatch_dir = output_dir / "dispatch" / region
    rlist_params = urllib.parse.urlencode({
        "version": client_meta.get("client_version", ""),
        "lang": "1",
        "platform": "3",
        "binary": "1",
        "time": "1",
        "channel_id": "1",
        "sub_channel_id": "1",
    })
    rlist_b64 = http_get_bytes(f"{cfg['region_list_url']}?{rlist_params}").decode("utf-8").strip()
    rlist_decoded = decode_region_list(base64.b64decode(rlist_b64))
    if not rlist_decoded["regions"]:
        raise RuntimeError(f"{region}: query_region_list returned empty regions")
    if write_bytes_if_changed(dispatch_dir / "query_region_list.b64", (rlist_b64 + "\n").encode("utf-8")):
        changes += 1
    if write_json_if_changed(dispatch_dir / "query_region_list.json", rlist_decoded):
        changes += 1
        notes.append("region_list")
        log(f"[{region}] updated query_region_list.json")

    dispatch_url = cfg["default_dispatch_url"]
    preferred = next(
        (r["dispatch_url"] for r in rlist_decoded["regions"] if "asia" in r.get("name", "") or "cn" in r.get("name", "")),
        rlist_decoded["regions"][0].get("dispatch_url", ""),
    )
    if preferred:
        dispatch_url = preferred

    # 5. Dispatch: query_cur_region per target (PC/Android/iOS)
    cur_dir = dispatch_dir / "query_cur_region"
    primary_region_info: dict = {}
    dispatch_summary: dict[str, dict] = {}
    for target in cfg["dispatch_targets"]:
        if target["source"] == "sophon":
            ver = client_meta.get("client_version", "")
            seed = client_meta.get("dispatch_seed", "")
            bnum = client_meta.get("build_num", "")
        else:
            ver = target["version"]
            seed = target["dispatch_seed"]
            bnum = target.get("build_num", "")
        if not ver or not seed:
            log(f"[{region}:{target['name']}] skipped (missing version or dispatch_seed)")
            continue
        params = urllib.parse.urlencode({
            "version": ver,
            "channel_id": "1",
            "sub_channel_id": "0",
            "platform": str(target["platform_id"]),
            "lang": "10",
            "dispatchSeed": seed,
        })
        try:
            raw_b64 = http_get_bytes(f"{dispatch_url}?{params}").decode("utf-8").strip()
            decoded = decode_cur_region(base64.b64decode(raw_b64))
            if decoded.get("retcode") != 0 or not decoded.get("region_info"):
                raise RuntimeError(f"retcode={decoded.get('retcode')}")
        except Exception as exc:
            if target["source"] == "static":
                log(f"[{region}:{target['name']}] WARN: static dispatch target failed ({exc}), keeping previous snapshot")
                continue
            raise RuntimeError(f"{region}:{target['name']} query_cur_region failed: {exc}") from exc
        decoded["request"] = {
            "version": ver,
            "platform": target["platform_id"],
            "platform_dir": target["platform_dir"],
            "build_num": bnum,
        }
        if write_json_if_changed(cur_dir / f"{target['name']}.json", decoded):
            changes += 1
            notes.append(f"dispatch:{target['name']}")
            log(f"[{region}:{target['name']}] updated query_cur_region/{target['name']}.json")

        rinfo = decoded["region_info"]
        if target["name"] == "pc":
            primary_region_info = rinfo
        res_cfg = rinfo.get("res_version_config") or {}
        data_cfg = rinfo.get("data_version_config") or {}
        dispatch_summary[target["name"]] = {
            "client_version": ver,
            "build_num": bnum,
            "res": f"{res_cfg.get('branch', '')}_{res_cfg.get('version', 0)}_{res_cfg.get('suffix', '')}",
            "res_md5": res_cfg.get("md5", ""),
            "data": f"{data_cfg.get('branch', '')}_{data_cfg.get('version', 0)}_{data_cfg.get('suffix', '')}",
            "data_md5": data_cfg.get("md5", ""),
            "silence": f"{data_cfg.get('branch', '')}_{data_cfg.get('silence_version', 0)}_{data_cfg.get('silence_suffix', '')}",
        }

    # 6. Revisions & version manifests (single canonical pretty-printed JSON per endpoint)
    rev_summary: dict = {"res": {}, "data": {}, "silence_data": {}}
    if primary_region_info:
        res_root = primary_region_info.get("resource_url", "")
        data_root = primary_region_info.get("data_url", "")
        res_cfg = primary_region_info.get("res_version_config") or {}
        data_cfg = primary_region_info.get("data_version_config") or {}
        rev_dir = output_dir / "revisions" / region

        if data_root and data_cfg.get("version"):
            for fname in ("data_revision.json", "data_versions.json"):
                url = build_asset_url(
                    data_root, "design_data",
                    data_cfg["branch"], data_cfg["version"], data_cfg.get("suffix", ""),
                    "client/General", fname,
                )
                ch, obj = archive_cdn_file(url, rev_dir / "data" / "General" / fname)
                if ch:
                    changes += 1
                    if fname == "data_revision.json" and obj:
                        notes.append(f"data {obj.get('revision')}")
                    log(f"[{region}] updated data/General/{fname}")
                if fname == "data_revision.json" and obj:
                    rev_summary["data"] = {
                        "revision": obj.get("revision"),
                        "branch": obj.get("branch"),
                        "suffix": data_cfg.get("suffix", ""),
                        "version_file_md5": obj.get("version_file_md5"),
                        "version_file_size": obj.get("version_file_size"),
                    }

        res_noted = False
        sil_noted = False
        for plat_dir in cfg["cdn_platforms"]:
            if res_root and res_cfg.get("version"):
                for fname in ("res_revision.json", "res_versions.json", "res_package_catalog.json"):
                    url = build_asset_url(
                        res_root, "game_res",
                        res_cfg["branch"], res_cfg["version"], res_cfg.get("suffix", ""),
                        f"client/{plat_dir}", fname,
                    )
                    ch, obj = archive_cdn_file(url, rev_dir / "res" / plat_dir / fname)
                    if ch:
                        changes += 1
                        if fname == "res_revision.json" and obj and not res_noted:
                            notes.append(f"res {obj.get('revision')}")
                            res_noted = True
                        log(f"[{region}] updated res/{plat_dir}/{fname}")
                    if fname == "res_revision.json" and obj:
                        rev_summary["res"][plat_dir] = {
                            "revision": obj.get("revision"),
                            "branch": obj.get("branch"),
                            "suffix": res_cfg.get("suffix", ""),
                            "version_file_md5": obj.get("version_file_md5"),
                            "version_file_size": obj.get("version_file_size"),
                            "catalog_file_md5": obj.get("catalog_file_md5"),
                            "catalog_file_size": obj.get("catalog_file_size"),
                        }

            if data_root and data_cfg.get("silence_version"):
                for fname in ("silence_data_revision.json", "silence_data_versions.json"):
                    url = build_asset_url(
                        data_root, "design_data",
                        data_cfg["branch"], data_cfg["silence_version"], data_cfg.get("silence_suffix", ""),
                        f"client_silence/{plat_dir}", fname,
                    )
                    ch, obj = archive_cdn_file(url, rev_dir / "silence_data" / plat_dir / fname)
                    if ch:
                        changes += 1
                        if fname == "silence_data_revision.json" and obj and not sil_noted:
                            notes.append(f"silence {obj.get('revision')}")
                            sil_noted = True
                        log(f"[{region}] updated silence_data/{plat_dir}/{fname}")
                    if fname == "silence_data_revision.json" and obj:
                        rev_summary["silence_data"][plat_dir] = {
                            "revision": obj.get("revision"),
                            "branch": obj.get("branch"),
                            "suffix": data_cfg.get("silence_suffix", ""),
                            "version_file_md5": obj.get("version_file_md5"),
                            "version_file_size": obj.get("version_file_size"),
                        }

    log(f"[{region}] done (changes={changes})")
    summary_entry = {
        "label": cfg["label"],
        "launcher": {
            "main_tag": main_meta.get("tag"),
            "main_package_id": main_meta.get("package_id"),
            "pre_download_tag": pre_meta.get("tag") if pre_meta else None,
        },
        "client_meta": client_meta,
        "dispatch": dispatch_summary,
        "revisions": rev_summary,
    }
    return summary_entry, notes


STATUS_START = "<!-- STATUS:START -->"
STATUS_END = "<!-- STATUS:END -->"
REGION_ORDER = ("os", "cn")


def render_status_table(summary: dict[str, dict]) -> str:
    def fmt_rev(entry: dict | None) -> str:
        if not entry or not entry.get("revision"):
            return "-"
        rev = entry["revision"]
        suffix = entry.get("suffix") or ""
        return f"`{rev}_{suffix}`" if suffix else f"`{rev}`"

    lines = [
        "| Region | Client | Build | Branch | Res | Data | Silence |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    ordered_keys = [k for k in REGION_ORDER if k in summary] + [
        k for k in sorted(summary) if k not in REGION_ORDER
    ]
    for region in ordered_keys:
        info = summary[region]
        cm = info.get("client_meta") or {}
        revs = info.get("revisions") or {}
        res_win = (revs.get("res") or {}).get("StandaloneWindows64") or {}
        data_rev = revs.get("data") or {}
        sil_win = (revs.get("silence_data") or {}).get("StandaloneWindows64") or {}
        branch = res_win.get("branch") or data_rev.get("branch") or "-"
        label = f"**{info.get('label', region.upper())}**"
        lines.append(
            f"| {label} "
            f"| `{cm.get('client_version', '-')}` "
            f"| `{cm.get('build_num', '-')}` "
            f"| `{branch}` "
            f"| {fmt_rev(res_win)} "
            f"| {fmt_rev(data_rev)} "
            f"| {fmt_rev(sil_win)} |"
        )

    return "\n".join(lines)


def update_readme_status(readme_path: Path, summary: dict[str, dict]) -> bool:
    if not readme_path.is_file():
        return False
    content = readme_path.read_text(encoding="utf-8")
    start_idx = content.find(STATUS_START)
    end_idx = content.find(STATUS_END)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        return False
    replacement = f"{STATUS_START}\n{render_status_table(summary)}\n{STATUS_END}"
    new_content = content[:start_idx] + replacement + content[end_idx + len(STATUS_END):]
    return write_bytes_if_changed(readme_path, new_content.encode("utf-8"))


def _compact_region_notes(notes: list[str]) -> tuple[str, ...]:
    has_version_change = any(
        n.startswith(("data ", "res ", "silence ", "build ", "predownload ", "client "))
        for n in notes
    )
    has_build = any(n.startswith(("build ", "predownload ")) for n in notes)
    has_dispatch = any(n.startswith("dispatch:") for n in notes)

    compact: list[str] = []
    for n in notes:
        if n.startswith("dispatch:"):
            continue
        if has_build and n.startswith("branches("):
            continue
        if has_version_change and n.startswith("sophon:"):
            continue
        if n not in compact:
            compact.append(n)

    if has_dispatch and not has_version_change and "dispatch" not in compact:
        compact.append("dispatch")
    return tuple(compact)


def format_commit_message(region_notes: dict[str, list[str]]) -> str:
    grouped: dict[tuple[str, ...], list[str]] = {}
    for region, notes in region_notes.items():
        if not notes:
            continue
        compact = _compact_region_notes(notes)
        if not compact:
            continue
        grouped.setdefault(compact, []).append(region)

    if not grouped:
        return "API update"
    return " | ".join(f"{'/'.join(regions)}: {', '.join(items)}" for items, regions in grouped.items())


def main() -> int:
    parser = argparse.ArgumentParser(description="Archive Petit Planet API responses.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Path to targets.json")
    parser.add_argument("--output-dir", type=Path, default=Path("data"), help="Archive data directory")
    parser.add_argument("--regions", default="", help="Comma-separated region keys (default: all)")
    parser.add_argument("--commit-msg-file", type=Path, default=None, help="Write generated commit message here")
    parser.add_argument("--update-readme", type=Path, default=None, help="Update STATUS markers in README.md")
    args = parser.parse_args()

    config = json.loads(args.config.read_text(encoding="utf-8"))
    launcher_cfgs: dict[str, dict] = config["launcher"]
    selected = (
        [r.strip() for r in args.regions.split(",") if r.strip()]
        if args.regions
        else list(launcher_cfgs.keys())
    )

    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    state_path = output_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}

    summary: dict[str, dict] = {}
    region_notes: dict[str, list[str]] = {}
    errors: list[str] = []
    for region in selected:
        if region not in launcher_cfgs:
            errors.append(f"Unknown region: {region}")
            continue
        try:
            entry, notes = archive_region(region, launcher_cfgs[region], output_dir, state)
            summary[region] = entry
            region_notes[region] = notes
        except Exception as exc:
            msg = f"[{region}] ERROR: {exc}"
            log(msg)
            errors.append(msg)

    if write_json_if_changed(state_path, state):
        log("[state] updated state.json")
    if summary and write_json_if_changed(output_dir / "summary.json", summary):
        log("[summary] updated summary.json")
    if summary and args.update_readme and update_readme_status(args.update_readme, summary):
        log(f"[readme] updated {args.update_readme}")

    commit_msg = format_commit_message(region_notes)
    if args.commit_msg_file:
        args.commit_msg_file.parent.mkdir(parents=True, exist_ok=True)
        args.commit_msg_file.write_text(commit_msg + "\n", encoding="utf-8")

    if errors:
        log(f"Completed with {len(errors)} error(s).")
        return 1
    log("Completed cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
