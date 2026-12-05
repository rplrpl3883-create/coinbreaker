"""COINBREAKER — OpenAPI recon: parse an uploaded OpenAPI/Swagger JSON or YAML
document into discovered endpoints (method, path, parameters)."""
import json

import yaml


def parse_openapi(content: bytes):
    """Return (endpoints, info) or raise ValueError on bad input."""
    try:
        doc = json.loads(content.decode("utf-8"))
    except Exception:
        try:
            doc = yaml.safe_load(content.decode("utf-8"))
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"not valid OpenAPI JSON or YAML: {e}")
    if not isinstance(doc, dict) or "paths" not in doc:
        raise ValueError("document has no 'paths' — not an OpenAPI document")
    endpoints = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete",
                                      "head", "options"):
                continue
            params = []
            for p in (op or {}).get("parameters", []) or []:
                if isinstance(p, dict):
                    params.append({"name": p.get("name"), "in": p.get("in"),
                                   "required": bool(p.get("required"))})
            endpoints.append({"method": method.upper(), "path": path,
                              "parameters": params,
                              "summary": (op or {}).get("summary", "")})
    info = {"title": (doc.get("info") or {}).get("title", ""),
            "version": str((doc.get("info") or {}).get("version", "")),
            "openapi": doc.get("openapi") or doc.get("swagger", "")}
    return endpoints, info
