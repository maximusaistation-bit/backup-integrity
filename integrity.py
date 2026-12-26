"""Private, dependency-free prototype for comparing backup files to a SHA-256 manifest.
Use only on a trusted, quiescent directory. It does not authenticate manifests.
"""
import argparse, hashlib, json, os, re, stat, sys
from pathlib import Path, PurePosixPath
MAX_MANIFEST = 32 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
def validate_name(n):
    if not isinstance(n,str) or not n or len(n)>4096 or "\\" in n or ":" in n or "\x00" in n:
        raise ValueError("invalid or non-portable path")
    bits=n.split("/")
    if any(x in ("",".","..") or x.endswith((" ",".")) for x in bits) or PurePosixPath(n).is_absolute():
        raise ValueError("invalid path component")
    reserved={"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}
    if any(x.split(".")[0].upper() in reserved or any(c in x for c in '<>"|?*') or any(ord(c)<32 for c in x) for x in bits):
        raise ValueError("non-portable Windows path component")
    return n
def is_link(p):
    s=p.lstat()
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))
def root_path(root):
    p=Path(root).absolute()
    if ".." in p.parts:raise ValueError("parent traversal in root or output path")
    if is_link(p) or not p.is_dir():raise ValueError("root must be a regular directory")
    # Refuse link/reparse ancestors rather than following them.
    for a in p.parents:
        if is_link(a):raise ValueError("linked root ancestor")
    return p
def comparable(s, windows=None):
    """Only fields with consistent semantics across pathname/handle stat."""
    if windows is None:windows=os.name=="nt"
    common=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,stat.S_IFMT(s.st_mode))
    if windows:
        # Windows Python 3.12+: birthtime is canonical; ctime is deprecated
        # and observed to differ between fstat and lstat for unchanged files.
        return common+(getattr(s,"st_birthtime_ns",None),)
    return common+(s.st_ctime_ns,)
def source_identity(s):
    # Within each observation method retain the metadata-change check.
    return comparable(s)+(s.st_ctime_ns,)
def file_digest(p):
    s=p.lstat()
    if is_link(p) or not stat.S_ISREG(s.st_mode):raise ValueError("not a regular file")
    h=hashlib.sha256()
    with p.open("rb") as f:
        opened=os.fstat(f.fileno())
        if comparable(opened)!=comparable(s):raise ValueError("file changed before open")
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
        end=os.fstat(f.fileno())
    after=p.lstat()
    if is_link(p) or source_identity(opened)!=source_identity(end) or source_identity(s)!=source_identity(after) or comparable(end)!=comparable(after):
        raise ValueError("file changed during hashing")
    return {"size":end.st_size,"sha256":h.hexdigest()}
def scan(root):
    root=root_path(root); out={};fold=set()
    def walk(d):
        for p in sorted(d.iterdir(),key=lambda x:x.name):
            n=validate_name(p.relative_to(root).as_posix()); cf=n.casefold()
            if cf in fold:raise ValueError("case-insensitive collision")
            fold.add(cf)
            if is_link(p):raise ValueError("link or reparse point: "+n)
            if p.is_dir():walk(p)
            else:out[n]=file_digest(p)
    walk(root);return out
def manifest(root):
    return {"schema":1,"algorithm":"sha256","files":scan(root)}
def strict_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate JSON key")
        out[k]=v
    return out
def read_manifest(p):
    with Path(p).open("rb") as f:b=f.read(MAX_MANIFEST+1)
    if len(b)>MAX_MANIFEST:raise ValueError("manifest too large")
    obj=json.loads(b.decode("utf-8"),object_pairs_hook=strict_pairs)
    if not isinstance(obj,dict) or set(obj)!={"schema","algorithm","files"} or type(obj["schema"]) is not int or obj["schema"]!=1 or obj["algorithm"]!="sha256" or not isinstance(obj["files"],dict):raise ValueError("manifest schema")
    seen=set()
    for n,r in obj["files"].items():
        validate_name(n)
        if n.casefold() in seen:raise ValueError("case-insensitive collision")
        seen.add(n.casefold())
        if not isinstance(r,dict) or set(r)!={"size","sha256"} or type(r["size"]) is not int or r["size"]<0 or not isinstance(r["sha256"],str) or not HEX.fullmatch(r["sha256"]):raise ValueError("invalid record")
    return obj
def create(root, dest):
    root=root_path(root); dest=Path(dest).absolute()
    if dest.exists() or dest.is_symlink():raise FileExistsError("manifest exists")
    parent=root_path(dest.parent); dest=parent/dest.name
    if dest==root or root in dest.parents:raise ValueError("manifest must be outside scanned tree")
    data=json.dumps(manifest(root),ensure_ascii=False,sort_keys=True,indent=2).encode("utf-8")+b"\n"
    if len(data)>MAX_MANIFEST:raise ValueError("manifest too large")
    # Exclusive create, never overwrite. Interrupted output is rejected by verify.
    with dest.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    return len(json.loads(data)["files"])
def verify(root, path):
    expected=read_manifest(path)["files"]; actual=scan(root)
    a,b=set(expected),set(actual)
    return {"missing":sorted(a-b),"unexpected":sorted(b-a),"changed":sorted(k for k in a&b if expected[k]!=actual[k]),"matched":sum(expected[k]==actual[k] for k in a&b)}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("command",choices=["create","verify"]);p.add_argument("root");p.add_argument("manifest")
    a=p.parse_args(argv)
    try:
        if a.command=="create":print(json.dumps({"created":create(a.root,a.manifest)}));return 0
        r=verify(a.root,a.manifest);print(json.dumps(r,ensure_ascii=False));return 1 if any(r[k] for k in ("missing","unexpected","changed")) else 0
    except (OSError,ValueError,TypeError,UnicodeError) as e:
        print("ERROR: "+str(e),file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
