"""Procedurally build web/public/models/sphinx.glb (low-poly sphinx, flat shaded).

Why it exists: the site's CSP forbids blob: images, so the model is generated
as a texture-free binary glTF (positions + normals, colour via material
factors) and committed, rather than downloaded from a third party.
Run: .venv/bin/python scripts/build_sphinx_glb.py
Model faces +Z, Y-up, centred in X/Z, sitting on y=0, ~2 units long.
"""

import json
import struct
from pathlib import Path

import numpy as np

OUT = Path(__file__).resolve().parent.parent / "web/public/models/sphinx.glb"


def rect(cx, cz, hx, hz, y):
    """Four corners (counter-clockwise from above) of a rectangle at height y."""
    return [
        (cx - hx, y, cz - hz),
        (cx + hx, y, cz - hz),
        (cx + hx, y, cz + hz),
        (cx - hx, y, cz + hz),
    ]


def prism(bottom, top):
    """Closed hexahedron from two 4-corner rings; works for boxes, tapers, trapezoids.
    Returns list of triangles (3x3 arrays) wound outward."""
    v = np.array(bottom + top, float)
    c = v.mean(axis=0)
    quads = [(0, 3, 2, 1), (4, 5, 6, 7), (0, 1, 5, 4), (1, 2, 6, 5), (2, 3, 7, 6), (3, 0, 4, 7)]
    tris = []
    for q in quads:
        for a, b, d in ((q[0], q[1], q[2]), (q[0], q[2], q[3])):
            t = v[[a, b, d]]
            n = np.cross(t[1] - t[0], t[2] - t[0])
            if np.dot(n, t.mean(axis=0) - c) < 0:  # flip inward-facing triangles
                t = t[[0, 2, 1]]
            tris.append(t)
    return tris


def box(x0, x1, y0, y1, z0, z1):
    cx, cz, hx, hz = (x0 + x1) / 2, (z0 + z1) / 2, (x1 - x0) / 2, (z1 - z0) / 2
    return prism(rect(cx, cz, hx, hz, y0), rect(cx, cz, hx, hz, y1))


def taper(y0, y1, b, t):
    """b, t = (cx, cz, hx, hz) of bottom/top rectangle."""
    return prism(rect(*b, y0), rect(*t, y1))


def flap(side, y0, y1, z0, z1):
    """Nemes lappet: slab on one side of the head, wider at the bottom (shoulder)."""
    s = side
    bot = [(s * 0.14, y0, z0), (s * 0.30, y0, z0), (s * 0.30, y0, z1), (s * 0.14, y0, z1)]
    top = [
        (s * 0.14, y1, z0 + 0.02),
        (s * 0.20, y1, z0 + 0.02),
        (s * 0.20, y1, z1 - 0.02),
        (s * 0.14, y1, z1 - 0.02),
    ]
    return prism(bot, top)


def build():
    plinth, body = [], []
    plinth += box(-0.5, 0.5, 0.0, 0.12, -1.0, 1.0)
    # torso, haunches, raised chest
    body += box(-0.24, 0.24, 0.12, 0.52, -0.72, 0.30)
    body += taper(0.12, 0.60, (0, -0.52, 0.30, 0.22), (0, -0.52, 0.25, 0.20))  # haunch mound
    body += taper(0.12, 0.72, (0, 0.20, 0.24, 0.14), (0, 0.30, 0.20, 0.12))  # chest rising to neck
    # forelegs + paws
    for s in (-1, 1):
        body += box(s * 0.17 - 0.07, s * 0.17 + 0.07, 0.12, 0.26, 0.20, 0.82)
        body += taper(0.12, 0.20, (s * 0.17, 0.80, 0.09, 0.15), (s * 0.17, 0.82, 0.08, 0.12))
    # hind legs folded against flanks
    for s in (-1, 1):
        body += box(
            s * 0.26 - 0.03 if s < 0 else 0.23,
            s * 0.26 + 0.03 if s < 0 else 0.29,
            0.12,
            0.40,
            -0.70,
            -0.30,
        )
    # tail curled along the right flank
    body += box(0.29, 0.34, 0.12, 0.18, -0.78, -0.10)
    body += box(0.29, 0.34, 0.12, 0.18, -0.78, -0.72)
    # head: face block, nemes crown (flat top), lappets, beard
    body += box(-0.14, 0.14, 0.72, 1.00, 0.24, 0.50)
    body += taper(0.94, 1.08, (0, 0.34, 0.20, 0.22), (0, 0.34, 0.18, 0.20))
    body += flap(-1, 0.66, 0.98, 0.16, 0.46)
    body += flap(1, 0.66, 0.98, 0.16, 0.46)
    body += box(-0.04, 0.04, 0.62, 0.78, 0.46, 0.52)
    return {"plinth": plinth, "body": body}


def write_glb(groups, path):
    prims, blob, views, accs = [], b"", [], []
    mats = [
        {
            "name": "plinth",
            "pbrMetallicRoughness": {
                "baseColorFactor": [0.55, 0.5, 0.42, 1],
                "metallicFactor": 0,
                "roughnessFactor": 0.9,
            },
        },
        {
            "name": "body",
            "pbrMetallicRoughness": {
                "baseColorFactor": [0.8, 0.68, 0.45, 1],
                "metallicFactor": 0,
                "roughnessFactor": 0.85,
            },
        },
    ]

    def add(data, target, acc):
        nonlocal blob
        views.append(
            {"buffer": 0, "byteOffset": len(blob), "byteLength": len(data), "target": target}
        )
        blob += data  # all chunks are multiples of 4 bytes already
        accs.append({"bufferView": len(views) - 1, "byteOffset": 0, **acc})
        return len(accs) - 1

    for mi, name in enumerate(("plinth", "body")):
        t = np.array(groups[name], np.float32)  # (T,3,3)
        pos = t.reshape(-1, 3)
        n = np.cross(t[:, 1] - t[:, 0], t[:, 2] - t[:, 0])
        n = (n / np.linalg.norm(n, axis=1, keepdims=True)).astype(np.float32)
        nrm = np.repeat(n, 3, axis=0)
        idx = np.arange(len(pos), dtype=np.uint16)
        p = add(
            pos.tobytes(),
            34962,
            {
                "componentType": 5126,
                "count": len(pos),
                "type": "VEC3",
                "min": pos.min(0).tolist(),
                "max": pos.max(0).tolist(),
            },
        )
        q = add(nrm.tobytes(), 34962, {"componentType": 5126, "count": len(nrm), "type": "VEC3"})
        i = add(idx.tobytes(), 34963, {"componentType": 5123, "count": len(idx), "type": "SCALAR"})
        prims.append(
            {"attributes": {"POSITION": p, "NORMAL": q}, "indices": i, "material": mi, "mode": 4}
        )
        # (uint16 idx of 3*T entries: T*3 < 65536 asserted in self-check)

    # centre in X/Z, sit on y=0 by shifting the node instead of the data
    allp = np.concatenate([np.array(g, np.float32).reshape(-1, 3) for g in groups.values()])
    lo, hi = allp.min(0), allp.max(0)
    shift = [float(-(lo[0] + hi[0]) / 2), float(-lo[1]), float(-(lo[2] + hi[2]) / 2)]
    gltf = {
        "asset": {"version": "2.0", "generator": "scripts/build_sphinx_glb.py"},
        "scene": 0,
        "scenes": [{"nodes": [0]}],
        "nodes": [{"name": "Sphinx", "mesh": 0, "translation": shift}],
        "meshes": [{"name": "Sphinx", "primitives": prims}],
        "materials": mats,
        "accessors": accs,
        "bufferViews": views,
        "buffers": [{"byteLength": len(blob)}],
    }
    js = json.dumps(gltf, separators=(",", ":")).encode()
    js += b" " * (-len(js) % 4)
    blob += b"\0" * (-len(blob) % 4)
    gltf_total = 12 + 8 + len(js) + 8 + len(blob)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        struct.pack("<III", 0x46546C67, 2, gltf_total)
        + struct.pack("<II", len(js), 0x4E4F534A)
        + js
        + struct.pack("<II", len(blob), 0x004E4942)
        + blob
    )


def check(path):
    d = path.read_bytes()
    magic, ver, length = struct.unpack_from("<III", d, 0)
    assert magic == 0x46546C67 and ver == 2 and length == len(d), "bad header"
    jl, jt = struct.unpack_from("<II", d, 12)
    assert jt == 0x4E4F534A and jl % 4 == 0
    g = json.loads(d[20 : 20 + jl])
    bo = 20 + jl
    bl, bt = struct.unpack_from("<II", d, bo)
    assert bt == 0x004E4942 and bl % 4 == 0 and bo + 8 + bl == len(d)
    bin_ = d[bo + 8 :]
    assert g["buffers"][0]["byteLength"] <= bl
    sizes = {5126: 4, 5123: 2, 5125: 4}
    comps = {"VEC3": 3, "SCALAR": 1}
    tris = 0
    for prim in g["meshes"][0]["primitives"]:
        nv = g["accessors"][prim["attributes"]["POSITION"]]["count"]
        data = {}
        for k, ai in (
            ("POSITION", prim["attributes"]["POSITION"]),
            ("NORMAL", prim["attributes"]["NORMAL"]),
            ("idx", prim["indices"]),
        ):
            a = g["accessors"][ai]
            bv = g["bufferViews"][a["bufferView"]]
            nbytes = a["count"] * sizes[a["componentType"]] * comps[a["type"]]
            assert (
                nbytes <= bv["byteLength"]
                and bv["byteOffset"] % 4 == 0
                and bv["byteOffset"] + bv["byteLength"] <= bl
            )
            dt = {5126: "<f4", 5123: "<u2", 5125: "<u4"}[a["componentType"]]
            data[k] = np.frombuffer(
                bin_, dt, a["count"] * comps[a["type"]], bv["byteOffset"] + a["byteOffset"]
            )
        assert data["idx"].max() < nv and len(data["idx"]) % 3 == 0
        pos, nrm = data["POSITION"].reshape(-1, 3), data["NORMAL"].reshape(-1, 3)
        assert np.allclose(np.linalg.norm(nrm, axis=1), 1, atol=1e-5)
        a = g["accessors"][prim["attributes"]["POSITION"]]
        assert (
            np.isfinite(pos).all()
            and np.allclose(pos.min(0), a["min"])
            and np.allclose(pos.max(0), a["max"])
        )
        tris += len(data["idx"]) // 3
    assert tris < 2000
    print(f"{tris} triangles, {len(d)} bytes -> {path}")


if __name__ == "__main__":
    write_glb(build(), OUT)
    check(OUT)
