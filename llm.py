# ida_export_for_llm_full.py
# IDA 7.x ~ 9.x compatible export for LLM/MCP ingestion
# Usage: File -> Script file... (run inside IDA)
import json
import os
import time
import traceback

# IDA imports (try best-effort imports for different IDA versions)
import idaapi
import idautils
import idc

# newer modules
try:
    import ida_bytes
except Exception:
    ida_bytes = None
try:
    import ida_name
except Exception:
    ida_name = None
try:
    import ida_nalt
except Exception:
    ida_nalt = None
try:
    import ida_hexrays
except Exception:
    ida_hexrays = None

# Config
OUT_DIR = None  # will be set using idaapi.get_user_idadir() fallback
MAX_STRING_LEN = 256
IMPORTS_LIMIT = 500

def ensure_dir(p):
    if not os.path.exists(p):
        os.makedirs(p, exist_ok=True)

# ---- compatibility utilities ----
def user_idadir():
    global OUT_DIR
    if OUT_DIR:
        return OUT_DIR
    try:
        path = idaapi.get_user_idadir()
        if path:
            OUT_DIR = os.path.join(path, "llm_export")
            return OUT_DIR
    except Exception:
        pass
    # fallback to home dir
    homedir = os.path.expanduser("~")
    OUT_DIR = os.path.join(homedir, "ida_llm_export")
    return OUT_DIR

def inf_obj():
    # return an inf-like object across versions
    try:
        if hasattr(idaapi, "cvar") and hasattr(idaapi.cvar, "inf"):
            return idaapi.cvar.inf
    except Exception:
        pass
    if hasattr(idaapi, "get_inf_structure"):
        try:
            return idaapi.get_inf_structure()
        except Exception:
            pass
    # fallback None
    return None

def is_64bit():
    info = inf_obj()
    if info is not None:
        if hasattr(info, "is_64bit"):
            try:
                return info.is_64bit()
            except Exception:
                pass
        for attr in ("is_64bit",):
            if hasattr(info, attr):
                try:
                    return bool(getattr(info, attr))
                except Exception:
                    pass
    # fallback using get_imagebase wordsize if available
    try:
        # idaapi.get_inf_wordsize may exist
        if hasattr(idaapi, "get_inf_wordsize"):
            return idaapi.get_inf_wordsize() >= 8
    except Exception:
        pass
    return False

def get_processor():
    try:
        if hasattr(idaapi, "get_processor_name"):
            return idaapi.get_processor_name()
    except Exception:
        pass
    info = inf_obj()
    if info:
        for attr in ("procName", "procname", "proc_name"):
            if hasattr(info, attr):
                try:
                    return getattr(info, attr)
                except Exception:
                    pass
    return "unknown"

def get_entry_ea():
    try:
        e = idc.get_entrypoint()
        if e is not None:
            return int(e)
    except Exception:
        pass
    try:
        if hasattr(idaapi, "get_entrypoint"):
            return int(idaapi.get_entrypoint())
    except Exception:
        pass
    return None

def get_imagebase():
    try:
        if ida_nalt and hasattr(ida_nalt, "get_imagebase"):
            return int(ida_nalt.get_imagebase())
    except Exception:
        pass
    try:
        if hasattr(idaapi, "get_imagebase"):
            return int(idaapi.get_imagebase())
    except Exception:
        pass
    return None

def get_input_md5():
    try:
        if ida_nalt and hasattr(ida_nalt, "retrieve_input_file_md5"):
            v = ida_nalt.retrieve_input_file_md5()
            return v.hex() if hasattr(v, "hex") else None
    except Exception:
        pass
    try:
        if hasattr(idc, "retrieve_input_file_md5"):
            v = idc.retrieve_input_file_md5()
            return v.hex() if hasattr(v, "hex") else None
    except Exception:
        pass
    return None

# ---- hexrays helpers ----
_hexrays_inited = None
def init_hexrays():
    global _hexrays_inited
    if _hexrays_inited is not None:
        return _hexrays_inited
    _hexrays_inited = False
    try:
        if ida_hexrays and hasattr(ida_hexrays, "init_hexrays_plugin"):
            _hexrays_inited = ida_hexrays.init_hexrays_plugin()
            return _hexrays_inited
        # older: idaapi.init_hexrays_plugin()
        if hasattr(idaapi, "init_hexrays_plugin"):
            _hexrays_inited = idaapi.init_hexrays_plugin()
            return _hexrays_inited
    except Exception:
        _hexrays_inited = False
    return _hexrays_inited

def decompile_func(ea):
    if not init_hexrays():
        return None
    try:
        # try ida_hexrays.decompile(ea) first
        if ida_hexrays and hasattr(ida_hexrays, "decompile"):
            cfunc = ida_hexrays.decompile(ea)
            return str(cfunc) if cfunc else None
        # fallback to idaapi.decompile if available
        if hasattr(idaapi, "decompile"):
            # some versions accept timeout, some not; call simply
            cfunc = idaapi.decompile(ea)
            return str(cfunc) if cfunc else None
    except Exception:
        # ignore decompile errors (common on some functions)
        return None
    return None

# ---- core extractors ----
def get_binary_overview():
    try:
        return {
            "input_file": idaapi.get_input_file_path() if hasattr(idaapi, "get_input_file_path") else None,
            "arch": get_processor(),
            "is_64bit": is_64bit(),
            "entry_ea": get_entry_ea(),
            "base": get_imagebase(),
            "md5": get_input_md5(),
            "timestamp": int(time.time()),
        }
    except Exception:
        return {}

def list_imports(limit=IMPORTS_LIMIT):
    res = []
    try:
        nimps = 0
        if hasattr(idaapi, "get_import_module_qty"):
            nimps = idaapi.get_import_module_qty()
        for i in range(nimps):
            try:
                modname = idaapi.get_import_module_name(i) or f"imp_{i}"
            except Exception:
                modname = f"imp_{i}"
            def cb(ea, name, ord):
                try:
                    if name:
                        res.append({"ea": int(ea), "name": name, "module": modname})
                except Exception:
                    pass
                return True
            try:
                idaapi.enum_import_names(i, cb)
            except Exception:
                # fallback: try idautils.ImportEntries? (rare)
                pass
            if len(res) >= limit:
                break
    except Exception:
        pass
    return res[:limit]

def list_strings(limit_each=MAX_STRING_LEN):
    out = []
    try:
        for s in idautils.Strings():
            try:
                val = str(s)
                out.append({"ea": int(s.ea), "len": min(len(val), limit_each), "s": val[:limit_each], "type": getattr(s, "type", None)})
            except Exception:
                continue
    except Exception:
        pass
    return out

def get_prototype(ea):
    try:
        t = idc.get_type(ea)
        if t:
            return t
    except Exception:
        pass
    try:
        name = idc.get_func_name(ea) or ("sub_%x" % ea)
    except Exception:
        name = "sub_%x" % ea
    return "int %s(/* unknown */)" % name

def func_graph_stats(ea):
    try:
        f = idaapi.get_func(ea)
        if not f:
            return None
        fc = idaapi.FlowChart(f)
        nodes = sum(1 for _ in fc)
        edges = 0
        for b in fc:
            # succs() might be an iterator
            try:
                edges += sum(1 for _ in b.succs())
            except Exception:
                # older API alternate: b.succs()
                try:
                    edges += len(list(b.succs()))
                except Exception:
                    pass
        return {"basic_blocks": nodes, "edges": edges}
    except Exception:
        return None

def func_xrefs(ea):
    callers = []
    callees = set()
    try:
        for x in idautils.XrefsTo(ea):
            try:
                frm = getattr(x, "frm", None) or getattr(x, "from", None)
                if frm is not None:
                    callers.append(int(frm))
            except Exception:
                pass
        for x in idautils.XrefsFrom(ea):
            try:
                to = getattr(x, "to", None)
                if to is not None:
                    # ensure code xref
                    if getattr(x, "iscode", True):
                        callees.add(int(to))
            except Exception:
                pass
    except Exception:
        pass
    return callers, sorted(callees)

def _get_name(ea):
    try:
        if ida_name and hasattr(ida_name, "get_name"):
            return ida_name.get_name(ea, ida_name.GN_VISIBLE)
    except Exception:
        pass
    try:
        return idc.get_name(ea)
    except Exception:
        return None

def _get_str_content(ea):
    # try ida_bytes.get_strlit_contents; fallback to idc.get_strlit_contents
    try:
        if ida_bytes and hasattr(ida_bytes, "get_strlit_contents"):
            # third arg: type; prefer ida_nalt.STRTYPE_C if available
            stype = None
            if ida_nalt and hasattr(ida_nalt, "STRTYPE_C"):
                stype = ida_nalt.STRTYPE_C
            # if stype None, pass -1 or omit; many versions accept (ea, -1, stype)
            if stype is not None:
                res = ida_bytes.get_strlit_contents(ea, -1, stype)
            else:
                # some versions accept only (ea, -1)
                try:
                    res = ida_bytes.get_strlit_contents(ea, -1, 0)
                except TypeError:
                    res = ida_bytes.get_strlit_contents(ea, -1)
            return res
    except Exception:
        pass
    try:
        if hasattr(idc, "get_strlit_contents"):
            # signature: (ea, size, type)
            t = idc.STRTYPE_C if hasattr(idc, "STRTYPE_C") else 0
            return idc.get_strlit_contents(ea, -1, t)
    except Exception:
        pass
    return None

def func_strings(ea):
    used = []
    try:
        f = idaapi.get_func(ea)
        if not f:
            return used
        # iterate heads; use idautils.Heads
        for head in idautils.Heads(f.start_ea, f.end_ea):
            try:
                # get flags
                flags = None
                if ida_bytes and hasattr(ida_bytes, "get_full_flags"):
                    flags = ida_bytes.get_full_flags(head)
                    if ida_bytes and hasattr(ida_bytes, "is_data") and flags is not None:
                        if ida_bytes.is_data(flags):
                            # this head is data, skip
                            continue
                else:
                    # fallback: try idc.get_full_flags and idc.isCode/isData not reliable cross-version
                    try:
                        ff = idc.get_full_flags(head)
                        # attempt to test CODE or DATA bits by checking hasRef? coarse
                        # skip only when we are confident it's data: E.g., name starts with 'a' or so — but to be conservative, don't skip
                        pass
                    except Exception:
                        pass

                # xrefs from head
                for x in idautils.XrefsFrom(head):
                    toea = getattr(x, "to", None)
                    if toea is None:
                        continue
                    name = _get_name(toea) or ""
                    # heuristic: name or segment suggests string/rodata
                    if name and (".rodata" in name.lower() or "str" in name.lower() or "a_" in name.lower()):
                        s = _get_str_content(toea)
                        if s:
                            try:
                                if isinstance(s, bytes):
                                    s = s.decode("utf-8", "ignore")
                                else:
                                    s = str(s)
                            except Exception:
                                s = str(s)
                            used.append({"ea": int(toea), "s": s[:MAX_STRING_LEN]})
                    else:
                        # also try to grab direct string at 'toea' if it's a strlit
                        s = _get_str_content(toea)
                        if s:
                            try:
                                if isinstance(s, bytes):
                                    s = s.decode("utf-8", "ignore")
                                else:
                                    s = str(s)
                            except Exception:
                                s = str(s)
                            used.append({"ea": int(toea), "s": s[:MAX_STRING_LEN]})
            except Exception:
                # per-head errors shouldn't stop whole function
                continue
    except Exception:
        pass
    # dedupe
    seen = set()
    out = []
    for it in used:
        k = (it.get("ea"), it.get("s"))
        if k not in seen:
            out.append(it); seen.add(k)
    return out

# ---- exporter ----
def export_all():
    base_out = user_idadir()
    ensure_dir(base_out)
    func_dir = os.path.join(base_out, "functions")
    pc_dir = os.path.join(base_out, "pseudocode")
    ensure_dir(func_dir)
    ensure_dir(pc_dir)

    overview = get_binary_overview()
    overview["imports_top"] = list_imports(limit=200)
    overview["strings_sample"] = list_strings(limit_each=MAX_STRING_LEN)[:200]
    ov_path = os.path.join(base_out, "overview.json")
    try:
        with open(ov_path, "w", encoding="utf-8") as f:
            json.dump(overview, f, ensure_ascii=False, indent=2)
    except Exception:
        print("[!] failed to write overview.json:", traceback.format_exc())

    jsonl_path = os.path.join(base_out, "functions.jsonl")
    try:
        with open(jsonl_path, "w", encoding="utf-8") as jf:
            for ea in idautils.Functions():
                try:
                    ea = int(ea)
                    name = idc.get_func_name(ea) or ("sub_%08x" % ea)
                    proto = get_prototype(ea)
                    callers, callees = func_xrefs(ea)
                    gstats = func_graph_stats(ea)
                    used_strs = func_strings(ea)

                    item = {
                        "addr": ea,
                        "name": name,
                        "prototype": proto,
                        "graph": gstats,
                        "callers": callers[:200],
                        "callees": callees[:200],
                        "used_strings": used_strs[:50],
                    }

                    # attempt decompile (may be None)
                    pc = decompile_func(ea)
                    if pc:
                        safe_fname = "%08x_%s.c" % (ea, name.replace("/", "_").replace("\\", "_"))
                        item["pseudocode_path"] = "pseudocode/" + safe_fname
                        try:
                            with open(os.path.join(pc_dir, safe_fname), "w", encoding="utf-8") as cf:
                                cf.write(pc)
                        except Exception:
                            pass

                    # per-function text summary
                    try:
                        txt_fname = "%08x_%s.txt" % (ea, name.replace("/", "_").replace("\\", "_"))
                        with open(os.path.join(func_dir, txt_fname), "w", encoding="utf-8") as tf:
                            tf.write("%s\n\n" % proto)
                            tf.write("[ADDR] 0x%08x\n" % ea)
                            if gstats:
                                tf.write("[CFG] BB=%s EDGES=%s\n" % (gstats.get("basic_blocks"), gstats.get("edges")))
                            if callees:
                                tf.write("[CALLEES] %s\n" % ", ".join(hex(x) for x in callees[:50]))
                            if callers:
                                tf.write("[CALLERS] %s\n" % ", ".join(hex(x) for x in callers[:50]))
                            if used_strs:
                                tf.write("[STRINGS]\n")
                                for s in used_strs[:20]:
                                    try:
                                        tf.write("  %s: %s\n" % (hex(s["ea"]), s["s"]))
                                    except Exception:
                                        pass
                    except Exception:
                        pass

                    # write JSONL line
                    try:
                        jf.write(json.dumps(item, ensure_ascii=False) + "\n")
                    except Exception:
                        pass

                except Exception:
                    # don't break whole export on one bad function
                    continue
    except Exception:
        print("[!] failed to write functions.jsonl:", traceback.format_exc())

    print("[+] Export complete -> %s" % base_out)
    print("  overview:", ov_path)
    print("  functions jsonl:", jsonl_path)
    print("  per-function text:", func_dir)
    print("  pseudocode (if any):", pc_dir)

if __name__ == "__main__":
    try:
        export_all()
    except Exception:
        print("[!] export_all raised exception:")
        traceback.print_exc()

