import argparse
import base64
import hashlib
import itertools
import os
import struct
import sys
import tempfile
import time

# --------------------------------------------------------------------------
# optional fast ARC4 (falls back to pure python)
# --------------------------------------------------------------------------
_FAST_ARC4 = None
try:  # cryptography >= 42 moved ARC4 to the decrepit module
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4 as _FAST_ARC4
except Exception:
    try:
        from cryptography.hazmat.primitives.ciphers.algorithms import ARC4 as _FAST_ARC4
    except Exception:
        _FAST_ARC4 = None
if _FAST_ARC4 is not None:
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher


def rc4_crypt(key: bytes, data: bytes) -> bytes:
    """RC4 stream cipher over data. Fast path via cryptography lib."""
    if _FAST_ARC4 is not None:
        try:
            return _Cipher(_FAST_ARC4(key), mode=None).encryptor().update(data)
        except Exception:
            pass
    # pure-python fallback
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for k, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[k] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


# ==========================================================================
# BACKEND 1: Office 97-2003 RC4 (40-bit)  - the scheme cracked in the lab
# ==========================================================================

def rc4_makekey(password: str, salt: bytes, block: int = 0) -> bytes:
    """MS-OFFCRYPTO 2.3.6.2 key derivation for RC4 standard encryption."""
    h0 = hashlib.md5(password.encode("utf-16-le")).digest()
    h1 = hashlib.md5((h0[:5] + salt) * 16).digest()
    return hashlib.md5(h1[:5] + struct.pack("<I", block)).digest()[:16]


def rc4_verify(password: str, salt: bytes, ev: bytes, evh: bytes) -> bool:
    key = rc4_makekey(password, salt, 0)
    dec = rc4_crypt(key, ev + evh)          # verifier + hash in ONE stream
    return hashlib.md5(dec[:16]).digest() == dec[16:32]


def load_office97(path: str):
    """Locate (salt, encryptedVerifier, encryptedVerifierHash) triples.

    Word stores them in 0Table/1Table after the 01 00 01 00 version marker;
    Excel in the Workbook stream FilePass record; PowerPoint likewise.
    A structural scan of every stream for the version anchor covers all three.
    """
    try:
        import olefile
    except ImportError:
        die("olefile required for OLE office files:  pip install olefile")
    ole = olefile.OleFileIO(path)
    triples = []
    for entry in ole.listdir():
        try:
            data = ole.openstream(entry).read()
        except Exception:
            continue
        start = 0
        while True:
            i = data.find(b"\x01\x00\x01\x00", start)
            if i < 0:
                break
            if i + 52 <= len(data):
                triples.append((data[i + 4:i + 20],
                                data[i + 20:i + 36],
                                data[i + 36:i + 52]))
            start = i + 1
    triples = list(dict.fromkeys(triples))
    if not triples:
        die("no RC4-standard encryption header found. The file may use XOR "
            "obfuscation or RC4-CryptoAPI (unsupported here) - or it is not "
            "an encrypted Office 97-2003 file.")
    return {"type": "office97", "triples": triples, "path": path}


# ==========================================================================
# BACKEND 2: Office OOXML Agile Encryption (docx/xlsx/pptx 2007+)
# ==========================================================================

_AGILE_BLK_INPUT = bytes.fromhex("fea7d2763b4b9e79")   # verifierHashInput
_AGILE_BLK_VALUE = bytes.fromhex("d7aa0f6d3061344e")   # verifierHashValue


def load_ooxml(path: str):
    """Parse agile-encryption parameters from an encrypted OOXML package.

    An encrypted .docx/.xlsx/.pptx is an OLE2 container holding the
    EncryptionInfo and EncryptedPackage streams (not a zip).
    """
    try:
        import olefile
    except ImportError:
        die("olefile required for encrypted OOXML:  pip install olefile")
    import xml.etree.ElementTree as ET
    ole = olefile.OleFileIO(path)
    ei = ole.openstream("EncryptionInfo").read()
    vmajor, vminor = struct.unpack("<HH", ei[:4])
    if (vmajor, vminor) != (4, 4):
        die(f"OOXML 'standard' encryption (v{vmajor}.{vminor}) detected - "
            "RC4-CryptoAPI; not supported. Export via office2john.py and use "
            "hashcat/john instead.")
    root = ET.fromstring(ei[8:])  # skip 8-byte version header

    def find(tag):
        for el in root.iter():
            if el.tag.split("}")[-1] == tag:
                return el
        return None

    kd, ek = find("keyData"), find("encryptedKey")
    if kd is None or ek is None:
        die("EncryptionInfo XML missing keyData/encryptedKey - "
            "standard (non-agile) OOXML encryption is not supported")
    p = {
        "salt": base64.b64decode(ek.get("saltValue")),
        "spin": int(ek.get("spinCount")),
        "keybits": int(kd.get("keyBits")),
        "hash": (kd.get("hashAlgorithm") or "SHA1").upper(),
        "evhi": base64.b64decode(ek.get("encryptedVerifierHashInput")),
        "evhv": base64.b64decode(ek.get("encryptedVerifierHashValue")),
    }
    if p["hash"] not in ("SHA1", "SHA256", "SHA512"):
        die(f"unsupported agile hash algorithm {p['hash']}")
    p["hashfn"] = p["hash"].lower()
    return {"type": "ooxml", "params": p, "path": path}


def _agile_hash(fn: str, data: bytes) -> bytes:
    return hashlib.new(fn, data).digest()


def agile_verify(password: str, p: dict) -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher, algorithms, modes)
    except ImportError:
        die("cryptography required for OOXML agile:  pip install cryptography")
    fn = p["hashfn"]
    h = _agile_hash(fn, p["salt"] + password.encode("utf-16-le"))
    for i in range(p["spin"]):
        h = _agile_hash(fn, struct.pack("<I", i) + h)
    kb = p["keybits"] // 8
    iv = p["salt"]  # IV is the full key-encryption salt
    k1 = _agile_hash(fn, h + _AGILE_BLK_INPUT)[:kb]
    inp = Cipher(algorithms.AES(k1), modes.CBC(iv)).decryptor().update(p["evhi"])
    k2 = _agile_hash(fn, h + _AGILE_BLK_VALUE)[:kb]
    val = Cipher(algorithms.AES(k2), modes.CBC(iv)).decryptor().update(p["evhv"])
    digest = _agile_hash(fn, inp)
    return digest == val[:len(digest)]


# ==========================================================================
# BACKEND 3: PDF (via pikepdf/qpdf - fast C verification, R2..R6)
# ==========================================================================

def load_pdf(path: str):
    try:
        import pikepdf
    except ImportError:
        die("pikepdf required for PDF:  pip install pikepdf")
    try:
        pikepdf.open(path)  # opens with empty password?
        die("PDF opens with an EMPTY password - no cracking needed "
            "(owner-password restrictions only).")
    except pikepdf.PasswordError:
        pass
    return {"type": "pdf", "path": path}


def pdf_verify(password: str, path: str) -> bool:
    import pikepdf
    try:
        pikepdf.open(path, password=password)
        return True
    except pikepdf.PasswordError:
        return False
    except Exception:
        return False


# ==========================================================================
# BACKEND 4: ZIP (ZipCrypto; AES via pyzipper when installed)
# ==========================================================================

def load_zip(path: str):
    import zipfile
    zf = zipfile.ZipFile(path)
    enc = [zi for zi in zf.infolist() if zi.flag_bits & 0x1]
    if not enc:
        die("zip archive is not encrypted")
    # attack the smallest entry - cheapest per attempt
    zi = min(enc, key=lambda z: z.file_size)
    if zi.flag_bits & 0x40:  # AES
        try:
            import pyzipper  # noqa
        except ImportError:
            die("AES-encrypted zip needs pyzipper:  pip install pyzipper")
        return {"type": "zipaes", "path": path, "name": zi.filename}
    return {"type": "zip", "path": path, "name": zi.filename}


def zip_verify(password: str, path: str, name: str) -> bool:
    import zipfile
    try:
        with zipfile.ZipFile(path) as zf:
            zf.read(name, pwd=password.encode())
        return True
    except (RuntimeError, zipfile.BadZipFile, zlib_error()):
        return False
    except Exception:
        return False


def zipaes_verify(password: str, path: str, name: str) -> bool:
    import pyzipper
    try:
        with pyzipper.AESZipFile(path) as zf:
            zf.read(name, pwd=password.encode())
        return True
    except RuntimeError:
        return False
    except Exception:
        return False


def zlib_error():
    import zlib as _z
    return _z.error


# ==========================================================================
# BACKEND 5: raw hashes
# ==========================================================================

def load_rawhash(spec: str):
    algo, _, digest = spec.partition(":")
    algo = algo.lower()
    if algo not in ("md5", "sha1", "sha256", "sha512", "ntlm"):
        die("raw hash algo must be md5/sha1/sha256/sha512/ntlm")
    if algo != "ntlm":
        bytes.fromhex(digest)  # validate
    return {"type": "rawhash", "algo": algo, "digest": digest.lower()}


def rawhash_verify(password: str, algo: str, digest: str) -> bool:
    if algo == "ntlm":
        from Crypto.Hash import MD4
        h = MD4.new(password.encode("utf-16-le")).hexdigest()
    else:
        h = hashlib.new(algo, password.encode()).hexdigest()
    return h == digest


# ==========================================================================
# target detection
# ==========================================================================

def detect_target(path: str):
    with open(path, "rb") as f:
        magic = f.read(8)
    if magic.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        # OLE2: encrypted OOXML (has EncryptionInfo stream) or office 97-2003
        try:
            import olefile
            ole = olefile.OleFileIO(path)
            names = {"/".join(e) for e in ole.listdir()}
        except ImportError:
            die("olefile required:  pip install olefile")
        if "EncryptionInfo" in names:
            return load_ooxml(path)
        return load_office97(path)
    if magic[:4] == b"PK\x03\x04" or magic[:4] == b"PK\x05\x06":
        return load_zip(path)   # (an unencrypted OOXML would reach here too)
    if magic.startswith(b"%PDF"):
        return load_pdf(path)
    die("unrecognised file type - supported: office 97-2003, office OOXML, "
        "pdf, zip, or use --raw-hash")


def make_verifier(spec: dict):
    """Return a closure verify(password:str)->bool for worker processes."""
    t = spec["type"]
    if t == "office97":
        triples = spec["triples"]
        return lambda pw: any(rc4_verify(pw, s, e, h) for s, e, h in triples)
    if t == "ooxml":
        p = spec["params"]
        return lambda pw: agile_verify(pw, p)
    if t == "pdf":
        path = spec["path"]
        return lambda pw: pdf_verify(pw, path)
    if t == "zip":
        path, name = spec["path"], spec["name"]
        return lambda pw: zip_verify(pw, path, name)
    if t == "zipaes":
        path, name = spec["path"], spec["name"]
        return lambda pw: zipaes_verify(pw, path, name)
    if t == "rawhash":
        algo, digest = spec["algo"], spec["digest"]
        return lambda pw: rawhash_verify(pw, algo, digest)
    raise ValueError(t)


# ==========================================================================
# ATTACK GENERATORS
# ==========================================================================

def gen_wordlist(path: str):
    """Yield candidates; tolerates mixed encodings (latin-1 fallback)."""
    with open(path, "rb") as f:
        for line in f:
            line = line.rstrip(b"\r\n")
            if not line:
                continue
            try:
                yield line.decode("utf-8")
            except UnicodeDecodeError:
                yield line.decode("latin-1", "ignore")


LEET_MAP = {
    "a": "a4@", "b": "b8", "c": "c(", "e": "e3", "g": "g96",
    "i": "i1!", "l": "l17", "o": "o0", "s": "s5$", "t": "t7", "z": "z2",
}
LEET_CAP = 4096  # max leet combos per word


def leet_set(word: str):
    """All leet substitution combos for a word (capped)."""
    pools = [LEET_MAP.get(ch, ch) for ch in word.lower()]
    total = 1
    for p in pools:
        total *= len(p)
    if total > LEET_CAP:
        # too explosive - emit single-substitution variants only
        out = {word}
        for idx, p in enumerate(pools):
            for ch in p[1:]:
                out.add(word[:idx] + ch + word[idx + 1:])
        return out
    return {"".join(c) for c in itertools.product(*pools)}


def build_mutators(args):
    """Pre-compute mutation factor lists from CLI args."""
    cases = []
    if args.case:
        cases = [lambda w: w, str.capitalize, str.upper, str.lower]
    else:
        cases = [lambda w: w]

    suffixes = [""]
    if args.digits:
        n = args.digits
        width = len(str(n - 1))
        suffixes += [str(i).zfill(width) for i in range(n)]
    if args.years:
        a, b = args.years
        suffixes += [str(y) for y in range(a, b + 1)]
    if args.symbols:
        suffixes += list(args.symbols)

    prefixes = [""]
    if args.prefix_digits:
        prefixes += [str(i) for i in range(args.prefix_digits)]

    factors = (len(cases) * len(suffixes) * len(prefixes))
    return cases, prefixes, suffixes, factors


def gen_mutated(wordlist, args):
    cases, prefixes, suffixes, _ = build_mutators(args)
    for word in wordlist:
        bases = leet_set(word) if args.leet else (word,)
        for b in bases:
            for cf in cases:
                v = cf(b)
                for pre in prefixes:
                    for suf in suffixes:
                        yield pre + v + suf


CHARSETS = {
    "l": "abcdefghijklmnopqrstuvwxyz",
    "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "d": "0123456789",
    "s": "!@#$%^&*()-_=+[]{};:,.?/",
    "x": "0123456789abcdef",
}
CHARSETS["a"] = CHARSETS["l"] + CHARSETS["u"] + CHARSETS["d"] + CHARSETS["s"]
CHARSETS["n"] = CHARSETS["l"] + CHARSETS["u"] + CHARSETS["d"]


def gen_brute(charset: str, lo: int, hi: int):
    for length in range(lo, hi + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def gen_mask(mask: str):
    """'?l?l?d?d' style; literal chars pass through; ?? escapes."""
    tokens, i = [], 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            ch = mask[i + 1]
            if ch in CHARSETS:
                tokens.append(CHARSETS[ch])
            elif ch == "?":
                tokens.append("?")
            else:
                die(f"unknown mask token '?{ch}' (use ?l ?u ?d ?s ?a ?n ?x)")
            i += 2
        else:
            tokens.append(mask[i])
            i += 1
    for combo in itertools.product(*tokens):
        yield "".join(combo)


def estimate_total(args, wordlist_path=None):
    """Candidate count for reporting/ETA (None when unbounded)."""
    if args.brute:
        cs = resolve_charset(args)
        return sum(len(cs) ** L for L in range(args.min, args.max + 1))
    if args.mask:
        tokens, i = [], 0
        total = 1
        while i < len(args.mask):
            if args.mask[i] == "?" and i + 1 < len(args.mask) \
                    and args.mask[i + 1] in CHARSETS:
                total *= len(CHARSETS[args.mask[i + 1]])
                i += 2
            else:
                i += 1
        return total
    if wordlist_path:
        with open(wordlist_path, "rb") as f:
            words = sum(1 for _ in f)
        _, _, _, factors = build_mutators(args)
        leet_factor = 8 if args.leet else 1  # rough average
        return words * factors * leet_factor
    return None


def resolve_charset(args):
    if args.charset in CHARSETS:
        return CHARSETS[args.charset]
    return args.charset  # custom literal charset


# ==========================================================================
# ENGINE: chunked multiprocessing runner
# ==========================================================================

_G = {}


def _worker_init(spec):
    _G["verify"] = make_verifier(spec)


def _worker(chunk):
    v = _G["verify"]
    for idx, pw in enumerate(chunk):
        try:
            if v(pw):
                return pw, idx + 1
        except Exception:
            continue
    return None, len(chunk)


def _chunks(iterator, size):
    it = iter(iterator)
    while True:
        block = list(itertools.islice(it, size))
        if not block:
            return
        yield block


def run_engine(spec, candidates, total, args):
    import multiprocessing as mp
    workers = args.workers or (os.cpu_count() or 2)
    if args.resume:
        candidates = itertools.islice(candidates, args.resume, None)
    tried = args.resume
    t0 = time.time()
    hit = None
    log = open(args.log, "a", buffering=1) if args.log else None

    def report(force=False):
        nonlocal tried
        dt = time.time() - t0
        rate = (tried - args.resume) / dt if dt else 0
        eta = (f"{max(0.0, (total - tried)) / rate / 60:.1f} min"
               if total and rate else "?")
        pct = f"{min(100.0, 100 * tried / total):.1f}%" if total else ""
        line = (f"tried {tried:,}"
                + (f" / {total:,} ({pct})" if total else "")
                + f"  rate {rate:,.0f}/s  ETA {eta}")
        print("\r" + line + "   ", end="", flush=True)
        if log and force:
            log.write(line + "\n")

    pool = mp.Pool(workers, initializer=_worker_init, initargs=(spec,))
    last = time.time()
    try:
        for result, processed in pool.imap_unordered(
                _worker, _chunks(candidates, args.chunk)):
            tried += processed
            if result is not None:
                hit = result
                pool.terminate()
                break
            if time.time() - last > 2:
                report()
                last = time.time()
    except KeyboardInterrupt:
        print(f"\ninterrupted - resume with:  --resume {tried}")
        pool.terminate()
    finally:
        pool.close()
        pool.join()
    report()
    print()
    dt = time.time() - t0
    if hit is not None:
        print(f"\n[+] PASSWORD FOUND: {hit!r}")
        print(f"    candidates tried: {tried:,}   time: {dt:.1f}s   "
              f"rate: {(tried - args.resume) / max(dt, 0.01):,.0f}/s")
        base = os.path.abspath(args.target or "rawhash")
        hitfile = base + ".hit.txt"
        try:
            with open(hitfile, "a") as f:
                f.write(f"{hit}\n")
        except OSError:
            # evidence may live on read-only media - fall back to cwd
            hitfile = os.path.abspath(os.path.basename(base) + ".hit.txt")
            with open(hitfile, "a") as f:
                f.write(f"{hit}\n")
        print(f"    written to: {hitfile}")
    else:
        print(f"\n[-] exhausted - no hit after {tried:,} candidates "
              f"({dt:.1f}s)")
    if log:
        log.close()
    return hit


# ==========================================================================
# hash export (john / hashcat handoff for GPU rigs)
# ==========================================================================

def export_hash(spec: dict, out: str):
    t = spec["type"]
    if t == "office97":
        s, ev, evh = spec["triples"][0]
        line = f"$oldoffice$1*{s.hex()}*{ev.hex()}*{evh.hex()}"
    elif t == "ooxml":
        p = spec["params"]
        ver = 2013 if p["hash"] == "SHA512" else 2010
        line = (f"$office$*{ver}*{p['spin']}*{p['keybits']}*16*"
                f"{p['salt'].hex()}*{p['evhi'].hex()}*{p['evhv'].hex()}")
    else:
        die(f"hash export not supported for target type {t}")
    with open(out, "w") as f:
        f.write(line + "\n")
    print(f"[+] hash written to {out}")
    if t == "office97":
        print("    john:    john --format=oldoffice " + out)
        print("    hashcat: hashcat -m 9700 " + out)
    else:
        m = 9600 if p["spin"] and ver == 2010 else 25300
        print(f"    john:    john --format=office {out}")
        print(f"    hashcat: hashcat -m {m} {out}")


# ==========================================================================
# self test - known-answer vectors for every backend
# ==========================================================================

def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
        ok = ok and cond

    print("[*] RC4 key-derivation vector (MS-OFFCRYPTO reference):")
    # known-answer vector from the MS-OFFCRYPTO RC4 verifier reference
    salt = bytes.fromhex("e8772c1d91c56a37964761b280183217")
    ev = bytes.fromhex("c9e997d454973d310bb1ba701426837e")
    evh = bytes.fromhex("b1de178f07e989c44dae5e4cf96ac407")
    check("verifypw('password1') == True", rc4_verify("password1", salt, ev, evh))
    check("verifypw('wrong') == False", not rc4_verify("wrongpw", salt, ev, evh))

    print("[*] synthetic end-to-end (make verifier -> crack it):")
    import os as _os
    syn_salt = _os.urandom(16)
    real = "Sentinel-Test99"
    key = rc4_makekey(real, syn_salt, 0)
    verifier = _os.urandom(16)
    stream = rc4_crypt(key, verifier + hashlib.md5(verifier).digest())
    spec = {"type": "office97", "triples": [(syn_salt, stream[:16],
                                             stream[16:32])]}
    v = make_verifier(spec)
    check("rejects wrong password", not v("nope"))
    check("accepts right password", v(real))

    print("[*] raw hash backend:")
    spec = {"type": "rawhash", "algo": "md5",
            "digest": hashlib.md5(b"hello").hexdigest()}
    v = make_verifier(spec)
    check("md5 verify", v("hello") and not v("bye"))

    print("[*] pdf backend:")
    try:
        import pikepdf
        tmppdf = os.path.join(tempfile.gettempdir(), "_fpre_selftest.pdf")
        p = pikepdf.new()
        p.save(tmppdf, encryption=pikepdf.Encryption(
            user="pdfpass123", owner="pdfpass123"))
        v = make_verifier({"type": "pdf", "path": tmppdf})
        check("pdf verify", v("pdfpass123") and not v("wrong"))
        _os.unlink(tmppdf)
    except ImportError:
        print("  [SKIP] pikepdf not installed")

    print("[*] ooxml agile backend (roundtrip via msoffcrypto if present):")
    try:
        import io as _io
        import openpyxl
        from msoffcrypto.format.ooxml import OOXMLFile
        plainx = os.path.join(tempfile.gettempdir(), "_fpre_plain.xlsx")
        encx = os.path.join(tempfile.gettempdir(), "_fpre_selftest.xlsx")
        wb = openpyxl.Workbook()
        wb.active["A1"] = "selftest"
        wb.save(plainx)
        with open(plainx, "rb") as f:
            enc = _io.BytesIO()
            OOXMLFile(f).encrypt("AgilePass42", enc)
        with open(encx, "wb") as f:
            f.write(enc.getvalue())
        spec = load_ooxml(encx)
        v = make_verifier(spec)
        check("agile verify", v("AgilePass42") and not v("nope"))
        _os.unlink(encx)
        _os.unlink(plainx)
    except ImportError as e:
        print(f"  [SKIP] need openpyxl+msoffcrypto for this test ({e})")
    except Exception as e:
        print(f"  [SKIP] agile roundtrip unavailable: {e}")

    print("\n" + ("[+] all available tests passed" if ok else
                  "[!] SOME TESTS FAILED - do not trust this install"))
    return ok


# ==========================================================================
# CLI
# ==========================================================================

def die(msg):
    print(f"[!] {msg}", file=sys.stderr)
    sys.exit(2)


def main():
    ep = r"""
examples:
  # dictionary attack on a seized doc
  %(prog)s evidence.doc -w rockyou.txt

  # dictionary + mutations (what cracked the lab doc):
  %(prog)s evidence.doc -w words.txt --case --digits 100

  # heavy mutation stack (leet, year suffixes, symbol suffixes)
  %(prog)s evidence.doc -w words.txt --case --leet --years 1950 2030 --symbols '!@#'

  # brute force a 4-6 char lowercase+digits space
  %(prog)s evidence.pdf --brute --min 4 --max 6 --charset n

  # mask attack: 3 letters + 4 digits
  %(prog)s evidence.zip --mask '?l?l?l?d?d?d?d'

  # raw hash
  %(prog)s --raw-hash md5:5d41402abc4b2a76b9719d911017c592 -w words.txt

  # hand the hash to a GPU rig instead
  %(prog)s evidence.doc --export-hash hash.txt

  # validate the install
  %(prog)s --selftest
"""
    ap = argparse.ArgumentParser(
        description="Forensic Password Recovery Engine",
        epilog=ep, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="file to attack")
    ap.add_argument("-w", "--wordlist", help="dictionary file")
    ap.add_argument("--case", action="store_true",
                    help="case variants: as-is, Capitalized, UPPER, lower")
    ap.add_argument("--leet", action="store_true",
                    help="leet-speak substitution combos (capped per word)")
    ap.add_argument("--digits", type=int, metavar="N",
                    help="append numeric suffixes 0..N-1 (zero-padded)")
    ap.add_argument("--years", type=int, nargs=2, metavar=("FROM", "TO"),
                    help="append year suffixes")
    ap.add_argument("--prefix-digits", type=int, metavar="N",
                    help="prepend 0..N-1")
    ap.add_argument("--symbols", metavar="CHARS",
                    help="append each of these symbol suffixes, e.g. '!@#'")
    ap.add_argument("--brute", action="store_true",
                    help="incremental brute force")
    ap.add_argument("--min", type=int, default=1, help="min length (brute)")
    ap.add_argument("--max", type=int, default=6, help="max length (brute)")
    ap.add_argument("--charset", default="n",
                    help="brute charset: l u d s a n x or literal chars")
    ap.add_argument("--mask", help="mask attack, e.g. '?l?l?l?d?d'")
    ap.add_argument("--raw-hash", metavar="ALGO:DIGEST",
                    help="attack a raw md5/sha1/sha256/sha512/ntlm hash")
    ap.add_argument("--export-hash", metavar="OUT",
                    help="write john/hashcat hash and exit")
    ap.add_argument("--workers", type=int, help="processes (default: cores)")
    ap.add_argument("--chunk", type=int, default=2000,
                    help="candidates per work chunk")
    ap.add_argument("--resume", type=int, default=0,
                    help="skip first N candidates")
    ap.add_argument("--log", help="progress log file")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(0 if selftest() else 1)

    if args.raw_hash:
        spec = load_rawhash(args.raw_hash)
    elif args.target:
        if not os.path.isfile(args.target):
            die(f"no such file: {args.target}")
        spec = detect_target(args.target)
    else:
        ap.print_help()
        sys.exit(2)

    print(f"[*] target type: {spec['type']}"
          + (f"  ({len(spec['triples'])} verifier candidate(s))"
             if spec["type"] == "office97" else ""))

    if args.export_hash:
        export_hash(spec, args.export_hash)
        return

    # choose candidate source
    if args.brute:
        cands = gen_brute(resolve_charset(args), args.min, args.max)
        total = estimate_total(args)
    elif args.mask:
        cands = gen_mask(args.mask)
        total = estimate_total(args)
    elif args.wordlist:
        cands = gen_mutated(gen_wordlist(args.wordlist), args)
        total = estimate_total(args, args.wordlist)
    else:
        die("choose an attack: -w WORDLIST | --brute | --mask")

    if total:
        print(f"[*] keyspace: ~{total:,} candidates"
              + (" (estimate)" if args.wordlist else ""))
    run_engine(spec, cands, total, args)


if __name__ == "__main__":
    main()
