#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
KRPC Browser Recovery & Safe Laptop Cleanup Suite (Windows 10/11)
100% stdlib Python + native Windows bcrypt.dll (ZERO pip dependencies, ZERO network).

Safety guarantees:
- NEVER modifies HKLM:\SYSTEM\CurrentControlSet\Control\Power or NGC/PIN/ProfileList.
- NEVER calls powercfg /restoredefaultschemes (preserves OEM ASUS/Lenovo/Acer plans).
- NEVER changes Windows password while testing guesses (all DPAPI tests are 100% OFFLINE).
- NEVER deletes any personal user file, browser profile, or sshadmin user documents.
"""
import base64
import csv
import ctypes
import getpass
import glob
import hashlib
import hmac
import html
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import time
import uuid

# =============================================================================
# 1. PURE-PYTHON MD4 (RFC 1320) — needed for Windows NTLM DPAPI prekey
#    (OpenSSL 3 / Python 3.12+ disables hashlib.new('md4') by default!)
# =============================================================================
def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def md4(data: bytes) -> bytes:
    msg = bytearray(data)
    orig_len_bits = (8 * len(msg)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        X = struct.unpack_from("<16I", msg, off)
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        for k, s in ((0,3),(1,7),(2,11),(3,19),(4,3),(5,7),(6,11),(7,19),
                     (8,3),(9,7),(10,11),(11,19),(12,3),(13,7),(14,11),(15,19)):
            f = (b & c) | ((~b & 0xFFFFFFFF) & d)
            a = _rotl32((a + f + X[k]) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        # Round 2
        for k, s in ((0,3),(4,5),(8,9),(12,13),(1,3),(5,5),(9,9),(13,13),
                     (2,3),(6,5),(10,9),(14,13),(3,3),(7,5),(11,9),(15,13)):
            g = (b & c) | (b & d) | (c & d)
            a = _rotl32((a + g + X[k] + 0x5A827999) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        # Round 3
        for k, s in ((0,3),(8,9),(4,11),(12,15),(2,3),(10,9),(6,11),(14,15),
                     (1,3),(9,9),(5,11),(13,15),(3,3),(11,9),(7,11),(15,15)):
            h = b ^ c ^ d
            a = _rotl32((a + h + X[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


# =============================================================================
# 2. NATIVE WINDOWS CNG (bcrypt.dll) CRYPTO WRAPPERS — ZERO PIP DEPENDENCIES
#    Supports AES-256-CBC, 3DES-CBC, and AES-256-GCM (Chrome/Edge v10/v11)
# =============================================================================
_bcrypt = ctypes.WinDLL("bcrypt.dll")

class _BCRYPT_AUTH_INFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_ulong),
        ("dwInfoVersion", ctypes.c_ulong),
        ("pbNonce", ctypes.c_void_p),
        ("cbNonce", ctypes.c_ulong),
        ("pbAuthData", ctypes.c_void_p),
        ("cbAuthData", ctypes.c_ulong),
        ("pbTag", ctypes.c_void_p),
        ("cbTag", ctypes.c_ulong),
        ("pbMacContext", ctypes.c_void_p),
        ("cbMacContext", ctypes.c_ulong),
        ("cbAAD", ctypes.c_ulong),
        ("cbData", ctypes.c_ulonglong),
        ("dwFlags", ctypes.c_ulong),
    ]

def _bcrypt_sym_decrypt(alg_name: str, mode_name: str, key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    try:
        st = _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), alg_name, None, 0)
        if st != 0:
            raise OSError(f"BCryptOpenAlgorithmProvider({alg_name}) failed: 0x{st & 0xFFFFFFFF:08x}")
        mode_b = (mode_name + "\x00").encode("utf-16le")
        st = _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode_b, len(mode_b), 0)
        if st != 0:
            raise OSError(f"BCryptSetProperty({mode_name}) failed: 0x{st & 0xFFFFFFFF:08x}")
        st = _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key, len(key), 0)
        if st != 0:
            raise OSError(f"BCryptGenerateSymmetricKey failed: 0x{st & 0xFFFFFFFF:08x}")
        iv_buf = ctypes.create_string_buffer(iv, len(iv))
        out_buf = ctypes.create_string_buffer(len(ciphertext) + 32)
        cb_res = ctypes.c_ulong(0)
        st = _bcrypt.BCryptDecrypt(
            h_key, ciphertext, len(ciphertext), None,
            iv_buf, len(iv), out_buf, len(out_buf), ctypes.byref(cb_res), 0
        )
        if st != 0:
            raise OSError(f"BCryptDecrypt({alg_name}) failed: 0x{st & 0xFFFFFFFF:08x}")
        return out_buf.raw[:cb_res.value]
    finally:
        if h_key.value:
            _bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value:
            _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)

def aes_cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    return _bcrypt_sym_decrypt("AES", "ChainingModeCBC", key, iv, ct)

def tdes_cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    return _bcrypt_sym_decrypt("3DES", "ChainingModeCBC", key, iv, ct)

def aes_gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    try:
        st = _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0)
        if st != 0:
            raise OSError(f"BCryptOpenAlgorithmProvider(AES) failed: 0x{st & 0xFFFFFFFF:08x}")
        mode_b = ("ChainingModeGCM\x00").encode("utf-16le")
        st = _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode_b, len(mode_b), 0)
        if st != 0:
            raise OSError(f"BCryptSetProperty(GCM) failed: 0x{st & 0xFFFFFFFF:08x}")
        st = _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key, len(key), 0)
        if st != 0:
            raise OSError(f"BCryptGenerateSymmetricKey(GCM) failed: 0x{st & 0xFFFFFFFF:08x}")

        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        tag_buf = ctypes.create_string_buffer(tag, len(tag))
        aad_buf = ctypes.create_string_buffer(aad, len(aad)) if aad else None

        info = _BCRYPT_AUTH_INFO()
        info.cbSize = ctypes.sizeof(_BCRYPT_AUTH_INFO)
        info.dwInfoVersion = 1
        info.pbNonce = ctypes.addressof(nonce_buf)
        info.cbNonce = len(nonce)
        info.pbTag = ctypes.addressof(tag_buf)
        info.cbTag = len(tag)
        if aad_buf is not None:
            info.pbAuthData = ctypes.addressof(aad_buf)
            info.cbAuthData = len(aad)

        out_buf = ctypes.create_string_buffer(max(1, len(ct)))
        cb_res = ctypes.c_ulong(0)
        st = _bcrypt.BCryptDecrypt(
            h_key, ct, len(ct), ctypes.byref(info),
            None, 0, out_buf, len(out_buf), ctypes.byref(cb_res), 0
        )
        if st != 0:
            raise ValueError(f"AES-GCM auth/decrypt failed: 0x{st & 0xFFFFFFFF:08x}")
        return out_buf.raw[:cb_res.value]
    finally:
        if h_key.value:
            _bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value:
            _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)

def aes_cbc_encrypt(key: bytes, iv: bytes, pt: bytes) -> bytes:
    """Used strictly by built-in self-tests."""
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    try:
        assert _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) == 0
        mode_b = ("ChainingModeCBC\x00").encode("utf-16le")
        assert _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode_b, len(mode_b), 0) == 0
        assert _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key, len(key), 0) == 0
        iv_buf = ctypes.create_string_buffer(iv, len(iv))
        out_buf = ctypes.create_string_buffer(len(pt) + 32)
        cb_res = ctypes.c_ulong(0)
        assert _bcrypt.BCryptEncrypt(h_key, pt, len(pt), None, iv_buf, len(iv), out_buf, len(out_buf), ctypes.byref(cb_res), 0) == 0
        return out_buf.raw[:cb_res.value]
    finally:
        if h_key.value: _bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value: _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)

def aes_gcm_encrypt(key: bytes, nonce: bytes, pt: bytes):
    """Used strictly by built-in self-tests."""
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    try:
        assert _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) == 0
        mode_b = ("ChainingModeGCM\x00").encode("utf-16le")
        assert _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode_b, len(mode_b), 0) == 0
        assert _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key, len(key), 0) == 0
        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        tag_buf = ctypes.create_string_buffer(16)
        info = _BCRYPT_AUTH_INFO()
        info.cbSize = ctypes.sizeof(_BCRYPT_AUTH_INFO)
        info.dwInfoVersion = 1
        info.pbNonce = ctypes.addressof(nonce_buf)
        info.cbNonce = len(nonce)
        info.pbTag = ctypes.addressof(tag_buf)
        info.cbTag = 16
        out_buf = ctypes.create_string_buffer(max(1, len(pt)))
        cb_res = ctypes.c_ulong(0)
        assert _bcrypt.BCryptEncrypt(h_key, pt, len(pt), ctypes.byref(info), None, 0, out_buf, len(out_buf), ctypes.byref(cb_res), 0) == 0
        return out_buf.raw[:cb_res.value], tag_buf.raw
    finally:
        if h_key.value: _bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value: _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


# =============================================================================
# 3. WINDOWS DPAPI MASTERKEY + BLOB OFFLINE VERIFIER & DECRYPTOR
# =============================================================================
CALG_SHA1    = 0x8004
CALG_SHA_512 = 0x800E
CALG_3DES    = 0x6603
CALG_AES_256 = 0x6610

def derive_dpapi_prekeys(password: str, sid: str):
    """Return all 4 Windows 10/11 DPAPI prekey derivations (SHA1, NTLM, Win10-1607+, MSA)."""
    pw16 = password.encode("utf-16le")
    sid16 = (sid + "\x00").encode("utf-16le")

    sha1_pw = hashlib.sha1(pw16).digest()
    ntlm_pw = md4(pw16)
    sha256_pw = hashlib.sha256(pw16).digest()

    out = []
    # 1. Classic Local Account (SHA1)
    out.append(("local_sha1", hmac.new(sha1_pw, sid16, hashlib.sha1).digest()))
    # 2. Classic NTLM (MD4)
    out.append(("local_ntlm", hmac.new(ntlm_pw, sid16, hashlib.sha1).digest()))
    # 3. Windows 10 1607+ / Windows 11 Modern DPAPI (MD4 -> PBKDF2-SHA256 x10000 -> x1 -> HMAC-SHA1)
    s1 = hashlib.pbkdf2_hmac("sha256", ntlm_pw, sid16, 10000, dklen=32)
    s2 = hashlib.pbkdf2_hmac("sha256", s1, sid16, 1, dklen=16)
    out.append(("win10_1607_ntlm", hmac.new(s2, sid16, hashlib.sha1).digest()))
    # 4. Windows 10/11 MSA / SHA256 variant
    m1 = hashlib.pbkdf2_hmac("sha256", sha256_pw, sid16, 10000, dklen=32)
    m2 = hashlib.pbkdf2_hmac("sha256", m1, sid16, 1, dklen=16)
    out.append(("win10_msa_sha256", hmac.new(m2, sid16, hashlib.sha1).digest()))
    # 5. Direct SHA1(pw16) raw (some legacy contexts)
    out.append(("raw_sha1", sha1_pw))
    return out

def parse_masterkey_file(raw: bytes):
    """Parse Windows DPAPI MasterKeyFile header & MasterKey block."""
    if len(raw) < 160:
        return None
    ver = struct.unpack_from("<I", raw, 0)[0]
    guid_str = raw[12:84].decode("utf-16le", errors="ignore").rstrip("\x00")
    unk3, policy, mk_len, bk_len, ch_len, dk_len = struct.unpack_from("<IIQQQQ", raw, 88)
    off = 128
    if off + mk_len > len(raw) or mk_len < 48:
        # Fallback header offset 124 (some older builds)
        unk3, policy, mk_len, bk_len, ch_len, dk_len = struct.unpack_from("<IIQQQQ", raw, 84)
        off = 124
        if off + mk_len > len(raw) or mk_len < 48:
            return None
    mk_ver, salt, rounds, hash_alg, enc_alg = struct.unpack_from("<I16sIII", raw, off)
    ct = raw[off + 32 : off + mk_len]
    return {
        "ver": ver, "guid": guid_str.lower(), "policy": policy,
        "mk_ver": mk_ver, "salt": salt, "rounds": rounds,
        "hash_alg": hash_alg, "enc_alg": enc_alg, "ct": ct,
    }

def try_decrypt_masterkey(mk_info: dict, prekey: bytes):
    """Attempt to decrypt a single MasterKey block; returns 64-byte master_key if HMAC verifies, else None."""
    h_alg = mk_info["hash_alg"]
    e_alg = mk_info["enc_alg"]
    salt = mk_info["salt"]
    rounds = mk_info["rounds"]
    ct = mk_info["ct"]
    if rounds < 1 or rounds > 5_000_000 or not ct:
        return None

    if h_alg == CALG_SHA_512 and e_alg == CALG_AES_256:
        if len(ct) % 16 != 0 or len(ct) < 144:
            return None
        derived = hashlib.pbkdf2_hmac("sha512", prekey, salt, rounds, dklen=48)
        pt = aes_cbc_decrypt(derived[:32], derived[32:48], ct)
        hmac_salt = pt[0:16]
        expected_hmac = pt[16:80]
        master_key = pt[80:144]
        hkey = hmac.new(prekey, hmac_salt, hashlib.sha512).digest()
        calc = hmac.new(hkey, master_key, hashlib.sha512).digest()
        if hmac.compare_digest(calc, expected_hmac):
            return master_key
        return None

    if h_alg == CALG_SHA1 and e_alg == CALG_3DES:
        if len(ct) % 8 != 0 or len(ct) < 100:
            return None
        derived = hashlib.pbkdf2_hmac("sha1", prekey, salt, rounds, dklen=32)
        pt = tdes_cbc_decrypt(derived[:24], derived[24:32], ct)
        hmac_salt = pt[0:16]
        expected_hmac = pt[16:36]
        master_key = pt[36:100]
        hkey = hmac.new(prekey, hmac_salt, hashlib.sha1).digest()
        calc = hmac.new(hkey, master_key, hashlib.sha1).digest()
        if hmac.compare_digest(calc, expected_hmac):
            return master_key
        return None

    return None

def parse_dpapi_blob(blob: bytes):
    """Parse a Windows DPAPI CryptProtectData blob (after stripping 'DPAPI' prefix)."""
    off = 0
    ver = struct.unpack_from("<I", blob, off)[0]; off += 4
    provider_guid = uuid.UUID(bytes_le=blob[off:off+16]); off += 16
    mk_ver = struct.unpack_from("<I", blob, off)[0]; off += 4
    mk_guid = str(uuid.UUID(bytes_le=blob[off:off+16])).lower(); off += 16
    flags = struct.unpack_from("<I", blob, off)[0]; off += 4
    desc_len = struct.unpack_from("<I", blob, off)[0]; off += 4
    desc = blob[off:off+desc_len]; off += desc_len
    crypt_alg, crypt_len = struct.unpack_from("<II", blob, off); off += 8
    salt_len = struct.unpack_from("<I", blob, off)[0]; off += 4
    salt = blob[off:off+salt_len]; off += salt_len
    hmac_key_len = struct.unpack_from("<I", blob, off)[0]; off += 4
    hmac_key = blob[off:off+hmac_key_len]; off += hmac_key_len
    hash_alg, hash_len = struct.unpack_from("<II", blob, off); off += 8
    hmac2_len = struct.unpack_from("<I", blob, off)[0]; off += 4
    hmac2 = blob[off:off+hmac2_len]; off += hmac2_len
    data_len = struct.unpack_from("<I", blob, off)[0]; off += 4
    data = blob[off:off+data_len]; off += data_len
    sign_len = struct.unpack_from("<I", blob, off)[0]; off += 4
    sign = blob[off:off+sign_len]; off += sign_len
    return {
        "ver": ver, "mk_guid": mk_guid, "flags": flags, "desc": desc,
        "crypt_alg": crypt_alg, "crypt_len": crypt_len, "salt": salt,
        "hash_alg": hash_alg, "hash_len": hash_len, "data": data, "sign": sign,
    }

def _crypt_derive_key_sha1(hval: bytes, key_len: int) -> bytes:
    """Windows CryptDeriveKey expansion when hash length < symmetric key length."""
    if len(hval) >= key_len:
        return hval[:key_len]
    b1 = bytes(x ^ 0x36 for x in hval) + b"\x36" * (64 - len(hval))
    b2 = bytes(x ^ 0x5C for x in hval) + b"\x5C" * (64 - len(hval))
    return (hashlib.sha1(b1).digest() + hashlib.sha1(b2).digest())[:key_len]

def decrypt_dpapi_blob(blob: bytes, masterkeys_by_guid: dict):
    """Decrypt a DPAPI blob given {guid_lower: 64_byte_masterkey}."""
    b = parse_dpapi_blob(blob)
    mk = masterkeys_by_guid.get(b["mk_guid"])
    if mk is None:
        return None, f"MasterKey GUID {b['mk_guid']} belum terdekripsi"
    mk_sha1 = hashlib.sha1(mk).digest()
    hname = "sha512" if b["hash_alg"] == CALG_SHA_512 else "sha1"
    hmod = hashlib.sha512 if hname == "sha512" else hashlib.sha1
    sess = hmac.new(mk_sha1, b["salt"], hmod).digest()

    if b["crypt_alg"] == CALG_AES_256:
        key = sess[:32] if len(sess) >= 32 else _crypt_derive_key_sha1(sess, 32)
        pt = aes_cbc_decrypt(key, b"\x00" * 16, b["data"])
    elif b["crypt_alg"] == CALG_3DES:
        key = sess[:24] if len(sess) >= 24 else _crypt_derive_key_sha1(sess, 24)
        pt = tdes_cbc_decrypt(key, b"\x00" * 8, b["data"])
    else:
        return None, f"Unsupported blob crypt_alg 0x{b['crypt_alg']:x}"

    # Remove PKCS#7 padding
    if pt:
        pad = pt[-1]
        bs = 16 if b["crypt_alg"] == CALG_AES_256 else 8
        if 1 <= pad <= bs and all(x == pad for x in pt[-pad:]):
            pt = pt[:-pad]
    return pt, "OK"

def decrypt_chromium_login_data(local_state_path: str, login_db_paths: list, masterkeys_by_guid: dict):
    """Decrypt Chromium Login Data rows using recovered DPAPI MasterKeys. Returns (rows, status_msg)."""
    if not os.path.exists(local_state_path):
        return [], "Local State tidak ditemukan"
    try:
        with open(local_state_path, "r", encoding="utf-8", errors="ignore") as f:
            ls = json.load(f)
        ek_b64 = (ls.get("os_crypt") or {}).get("encrypted_key")
        if not ek_b64:
            return [], "os_crypt.encrypted_key tidak ada di Local State"
        ek_raw = base64.b64decode(ek_b64)
        if not ek_raw.startswith(b"DPAPI"):
            return [], "Format encrypted_key bukan DPAPI"
        aes_key, st = decrypt_dpapi_blob(ek_raw[5:], masterkeys_by_guid)
        if aes_key is None or len(aes_key) != 32:
            return [], f"Dekripsi Local State gagal: {st}"
    except Exception as e:
        return [], f"Error parse Local State: {e}"

    recovered = []
    failed_rows = 0
    v20_rows = 0
    for dbp in login_db_paths:
        if not os.path.exists(dbp) or os.path.getsize(dbp) == 0:
            continue
        try:
            con = sqlite3.connect(dbp)
            rows = con.execute("SELECT origin_url, username_value, password_value FROM logins").fetchall()
            con.close()
        except Exception:
            continue
        for url, user, pw_blob in rows:
            if not pw_blob:
                continue
            if isinstance(pw_blob, str):
                pw_blob = pw_blob.encode("latin1")
            plain = None
            if pw_blob[:3] == b"v20":
                v20_rows += 1
                continue
            elif pw_blob[:3] in (b"v10", b"v11") and len(pw_blob) > 31:
                nonce = pw_blob[3:15]
                ct = pw_blob[15:-16]
                tag = pw_blob[-16:]
                try:
                    plain = aes_gcm_decrypt(aes_key, nonce, ct, tag).decode("utf-8", errors="replace")
                except Exception:
                    failed_rows += 1
            elif len(pw_blob) > 32:
                # Legacy direct DPAPI blob
                pt, _ = decrypt_dpapi_blob(pw_blob, masterkeys_by_guid)
                if pt is not None:
                    plain = pt.decode("utf-8", errors="replace")
                else:
                    failed_rows += 1
            if plain is not None:
                recovered.append((url or "", user or "", plain))
    extras = []
    if v20_rows:
        extras.append(f"{v20_rows} baris format v20 App-Bound — butuh opsi restore password Windows + login ulang")
    if failed_rows:
        extras.append(f"{failed_rows} baris pakai key berbeda / korup")
    msg = f"Berhasil dekripsi {len(recovered)} password" + (f" ({'; '.join(extras)})" if extras else "")
    return recovered, msg


# =============================================================================
# 4. SYSTEM HELPERS, BACKUP, VSS SHADOW COPY & BROWSER EXTRACTOR
# =============================================================================
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def get_user_info():
    user = os.environ.get("USERNAME", "")
    uprof = os.environ.get("USERPROFILE", "")
    # If launched via elevated admin from another account, pick the primary local user with DPAPI Protect
    if user.lower() in ("administrator", "sshadmin"):
        skip = {"public", "default", "default user", "all users", "administrator", "sshadmin", "defaultuser0"}
        if os.path.isdir(r"C:\Users"):
            for cand in sorted(os.listdir(r"C:\Users")):
                if cand.lower() in skip:
                    continue
                cp = os.path.join(r"C:\Users", cand)
                if os.path.isdir(os.path.join(cp, "AppData", "Roaming", "Microsoft", "Protect")):
                    user = cand
                    uprof = cp
                    break
    sid = ""
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", f"(Get-LocalUser -Name '{user}' -ErrorAction SilentlyContinue).SID.Value"],
            text=True, stderr=subprocess.DEVNULL, timeout=15
        ).strip()
        if out.startswith("S-1-5-"):
            sid = out
    except Exception:
        pass
    if not sid:
        prot = os.path.join(uprof, "AppData", "Roaming", "Microsoft", "Protect")
        if os.path.isdir(prot):
            sids = [d for d in os.listdir(prot) if d.startswith("S-1-5-21-")]
            if sids:
                sid = sids[0]
    return user, uprof, sid

def browser_map(uprof: str):
    loc = os.path.join(uprof, "AppData", "Local")
    roam = os.path.join(uprof, "AppData", "Roaming")
    return [
        ("Chrome",     os.path.join(loc,  "Google", "Chrome", "User Data")),
        ("ChromeBeta", os.path.join(loc,  "Google", "Chrome Beta", "User Data")),
        ("Edge",       os.path.join(loc,  "Microsoft", "Edge", "User Data")),
        ("Brave",      os.path.join(loc,  "BraveSoftware", "Brave-Browser", "User Data")),
        ("Opera",      os.path.join(roam, "Opera Software", "Opera Stable")),
        ("OperaGX",    os.path.join(roam, "Opera Software", "Opera GX Stable")),
        ("Vivaldi",    os.path.join(loc,  "Vivaldi", "User Data")),
        ("Arc",        os.path.join(loc,  "Packages", "TheBrowserCompany.Arc_ttt1ap7aakyb4", "LocalCache", "Local", "Arc", "User Data")),
        ("Comet",      os.path.join(loc,  "Perplexity", "Comet", "User Data")),
        ("Firefox",    os.path.join(roam, "Mozilla", "Firefox", "Profiles")),
        ("Zen",        os.path.join(roam, "zen", "Profiles")),
    ]

def list_vss_shadows():
    if not is_admin():
        return []
    try:
        out = subprocess.check_output(["vssadmin", "list", "shadows"], text=True, stderr=subprocess.STDOUT, timeout=20)
        vols = re.findall(r"Shadow Copy Volume:\s*(\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+)", out, re.I)
        dates = re.findall(r"creation time:\s*(.+)", out, re.I)
        return [(vols[i], dates[i].strip() if i < len(dates) else "?") for i in range(len(vols))]
    except Exception:
        return []

def safe_copy_file(src, dst):
    try:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
        return True
    except Exception:
        # Locked SQLite/browser file fallback: read-share copy in Python
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
                shutil.copyfileobj(fsrc, fdst, 1024 * 1024)
            return True
        except Exception:
            return False

def copy_browser_tree(uprof: str, bak_root: str, tag_prefix: str = ""):
    copied_browsers = []
    for bname, bpath in browser_map(uprof):
        if not os.path.isdir(bpath):
            continue
        dst_b = os.path.join(bak_root, f"{tag_prefix}{bname}")
        os.makedirs(dst_b, exist_ok=True)
        copied_browsers.append(f"{tag_prefix}{bname}")
        ls = os.path.join(bpath, "Local State")
        if os.path.isfile(ls):
            safe_copy_file(ls, os.path.join(dst_b, "Local State"))
        # Profiles
        pdirs = []
        for entry in sorted(os.listdir(bpath)):
            ep = os.path.join(bpath, entry)
            if os.path.isdir(ep) and re.match(r"^(Default|Profile \d+|.*\.default.*|.*\.release.*)$", entry):
                pdirs.append((entry, ep))
        if not pdirs:
            pdirs = [("Root", bpath)]
        for pname, ppath in pdirs:
            dst_p = os.path.join(dst_b, pname)
            os.makedirs(dst_p, exist_ok=True)
            for fn in ("Bookmarks","Bookmarks.bak","History","Login Data","Login Data For Account",
                       "Web Data","Preferences","Secure Preferences","places.sqlite","logins.json",
                       "key4.db","sessionstore.jsonlz4","Current Session","Current Tabs","Last Session","Last Tabs"):
                fp = os.path.join(ppath, fn)
                if os.path.isfile(fp):
                    safe_copy_file(fp, os.path.join(dst_p, fn))
            for sub in ("Sessions","Network","sessionstore-backups"):
                sp = os.path.join(ppath, sub)
                if os.path.isdir(sp):
                    for fn in os.listdir(sp):
                        fp = os.path.join(sp, fn)
                        if os.path.isfile(fp) and os.path.getsize(fp) < 80 * 1024 * 1024:
                            safe_copy_file(fp, os.path.join(dst_p, sub, fn))
    return copied_browsers

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,400}")

def extract_urls_from_snss(path: str):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except Exception:
        return []
    seen, urls = set(), []
    for m in URL_RE.finditer(raw):
        u = m.group(0).decode("ascii", errors="ignore").rstrip(".,);'\"<>")
        if u not in seen and not u.startswith(("http://www.w3.org", "https://schemas.", "http://schemas.")):
            seen.add(u)
            urls.append(u)
    return urls

def walk_bookmarks(node, out):
    if isinstance(node, dict):
        if node.get("type") == "url" and node.get("url"):
            out.append((node.get("name", ""), node["url"]))
        for v in node.values():
            if isinstance(v, (dict, list)):
                walk_bookmarks(v, out)
    elif isinstance(node, list):
        for x in node:
            walk_bookmarks(x, out)

def _inspect_sqlite_readonly(path: str, query: str):
    """Copy locked SQLite briefly into temp-safe read to avoid locking browser."""
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return []
    import tempfile
    tmp = os.path.join(tempfile.gettempdir(), f"_krpc_ro_{os.getpid()}_{abs(hash(path))}.db")
    try:
        if not safe_copy_file(path, tmp):
            return []
        con = sqlite3.connect(tmp)
        try:
            return con.execute(query).fetchall()
        finally:
            con.close()
    except Exception:
        return []
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass


def run_preflight_diagnostic(user: str, uprof: str, sid: str, quiet: bool = False):
    """100% read-only upfront diagnostic: explains root cause + exact found/missing status with zero false hope."""
    diag = {
        "masterkeys": [],
        "vss_shadows": [],
        "browsers": [],
        "krpc_found": [],
        "sync_emails": [],
        "firefox_found": [],
        "running_browsers": [],
        "html_block": "",
    }

    # 1. Check DPAPI MasterKeys live (read-only)
    prot_root = os.path.join(uprof, "AppData", "Roaming", "Microsoft", "Protect")
    mk_by_guid = {}
    if os.path.isdir(prot_root):
        sdir = os.path.join(prot_root, sid) if sid and os.path.isdir(os.path.join(prot_root, sid)) else ""
        if not sdir:
            for e in os.listdir(prot_root):
                if e.startswith("S-1-5-21-"):
                    sdir = os.path.join(prot_root, e)
                    break
        if sdir and os.path.isdir(sdir):
            for fn in sorted(os.listdir(sdir)):
                if re.match(r"^[0-9a-f-]{36}$", fn, re.I):
                    fp = os.path.join(sdir, fn)
                    try:
                        mt = os.path.getmtime(fp)
                        item = {"guid": fn.lower(), "mtime_ts": mt, "mtime": time.strftime("%Y-%m-%d %H:%M", time.localtime(mt))}
                        diag["masterkeys"].append(item)
                        mk_by_guid[fn.lower()] = item
                    except Exception:
                        pass
    diag["masterkeys"].sort(key=lambda x: x["mtime_ts"])
    newest_mk_guid = diag["masterkeys"][-1]["guid"] if len(diag["masterkeys"]) >= 2 else None

    # 2. Check VSS Shadow Copies (read-only)
    diag["vss_shadows"] = list_vss_shadows()

    # 3. Check running browsers
    try:
        tl = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], text=True, stderr=subprocess.DEVNULL, timeout=10).lower()
        for exe in ("chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe", "firefox.exe"):
            if f'"{exe}"' in tl:
                diag["running_browsers"].append(exe)
    except Exception:
        pass

    # 4. Inspect each installed browser (read-only)
    for bname, bpath in browser_map(uprof):
        if not os.path.isdir(bpath):
            continue
        binfo = {
            "name": bname, "local_state_mk": None, "local_state_status": "N/A",
            "has_appb": False, "history_cnt": 0, "bookmarks_cnt": 0,
            "session_files": 0, "session_urls": 0,
            "login_total": 0, "login_v10": 0, "login_v20": 0,
            "sync_emails": [], "is_firefox": bname in ("Firefox", "Zen"),
            "firefox_intact": False,
        }
        ls_p = os.path.join(bpath, "Local State")
        if os.path.isfile(ls_p):
            try:
                with open(ls_p, "r", encoding="utf-8", errors="ignore") as f:
                    ls = json.load(f)
                oc = ls.get("os_crypt") or {}
                binfo["has_appb"] = bool(oc.get("app_bound_encrypted_key"))
                ek = oc.get("encrypted_key")
                if ek:
                    raw = base64.b64decode(ek)
                    if raw.startswith(b"DPAPI"):
                        b = parse_dpapi_blob(raw[5:])
                        g = b["mk_guid"]
                        binfo["local_state_mk"] = g
                        mk_meta = mk_by_guid.get(g)
                        if mk_meta:
                            age_days = (time.time() - mk_meta["mtime_ts"]) / 86400.0
                            if newest_mk_guid and g == newest_mk_guid and len(diag["masterkeys"]) >= 2 and age_days <= 10.0:
                                binfo["local_state_status"] = f"KEY BARU ({mk_meta['mtime']}, {age_days:.1f} hari lalu) — kemungkinan sudah ditimpa setelah reset (cek VSS/Sync!)"
                            else:
                                binfo["local_state_status"] = f"KEY UTUH ({mk_meta['mtime']}) — cocok jika password Windows lama sesuai kunci tgl ini"
                        else:
                            binfo["local_state_status"] = f"MasterKey {g[:8]}.. tidak ada di folder Protect aktif (cek VSS/Sync)"
            except Exception:
                binfo["local_state_status"] = "Local State gagal dibaca"

        pdirs = []
        for entry in sorted(os.listdir(bpath)):
            ep = os.path.join(bpath, entry)
            if os.path.isdir(ep) and re.match(r"^(Default|Profile \d+|.*\.default.*|.*\.release.*)$", entry):
                pdirs.append(ep)
        if not pdirs:
            pdirs = [bpath]

        for pp in pdirs:
            if os.path.isfile(os.path.join(pp, "logins.json")) and os.path.isfile(os.path.join(pp, "key4.db")):
                binfo["firefox_intact"] = True
                diag["firefox_found"].append(bname)
            hr = _inspect_sqlite_readonly(os.path.join(pp, "History"), "SELECT COUNT(*) FROM urls")
            if hr:
                binfo["history_cnt"] += int(hr[0][0] or 0)
            for bfn in ("Bookmarks", "Bookmarks.bak"):
                bp = os.path.join(pp, bfn)
                if os.path.isfile(bp):
                    try:
                        with open(bp, "r", encoding="utf-8", errors="ignore") as f:
                            bj = json.load(f)
                        tmp_bm = []
                        walk_bookmarks(bj.get("roots", bj), tmp_bm)
                        if tmp_bm:
                            binfo["bookmarks_cnt"] += len(tmp_bm)
                            break
                    except Exception:
                        pass
            sfiles = sorted(glob.glob(os.path.join(pp, "Sessions", "*"))) + [
                os.path.join(pp, f) for f in ("Current Tabs", "Last Tabs", "Current Session", "Last Session")
            ]
            for sf in sfiles:
                if os.path.isfile(sf) and os.path.getsize(sf) > 0:
                    us = extract_urls_from_snss(sf)
                    if us:
                        binfo["session_files"] += 1
                        binfo["session_urls"] += len(us)
            for lfn in ("Login Data", "Login Data For Account"):
                lrows = _inspect_sqlite_readonly(os.path.join(pp, lfn), "SELECT password_value FROM logins WHERE origin_url != ''")
                for (pb,) in lrows:
                    binfo["login_total"] += 1
                    if isinstance(pb, str):
                        pb = pb.encode("latin1")
                    if pb and pb[:3] in (b"v10", b"v11"):
                        binfo["login_v10"] += 1
                    elif pb and pb[:3] == b"v20":
                        binfo["login_v20"] += 1
            pref = os.path.join(pp, "Preferences")
            if os.path.isfile(pref):
                try:
                    with open(pref, "r", encoding="utf-8", errors="ignore") as f:
                        pj = json.load(f)
                    for a in (pj.get("account_info") or []):
                        em = a.get("email") or a.get("full_name")
                        if em and em not in binfo["sync_emails"]:
                            binfo["sync_emails"].append(em)
                            if (bname, em) not in diag["sync_emails"]:
                                diag["sync_emails"].append((bname, em))
                except Exception:
                    pass
        diag["browsers"].append(binfo)

    # 5. Check KRPC leftovers (read-only)
    try:
        ps_chk = r"""
$res = @()
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match '^(KiboDashAgent|KiboKeepAwake|KiboGpuLoop|KRPC_.*Unleash|KiboFleetSync)$' } | ForEach-Object {
    $res += "Task: $($_.TaskName)"
}
$act = (powercfg /getactivescheme 2>$null)
if ($act -match 'Ultimate|High performance') { $res += "PowerPlan: $act" }
if (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name 'TdrDelay' -ErrorAction SilentlyContinue) { $res += 'Reg: TdrDelay custom aktif' }
if (Get-Service cloudflared -ErrorAction SilentlyContinue) { $res += 'Service: cloudflared terpasang' }
$wdirs = @('C:\krpc_worker') + (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'krpc_worker' })
foreach ($d in $wdirs) { if (Test-Path $d) { $res += "Folder: $d" } }
$res -join "`n"
"""
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps_chk], text=True, stderr=subprocess.DEVNULL, timeout=15).strip()
        if out:
            diag["krpc_found"] = [x.strip() for x in out.splitlines() if x.strip()]
    except Exception:
        pass

    # Build HTML diagnostic block for BUKA_HASIL_RECOVERY.html
    b_rows_html = []
    for b in diag["browsers"]:
        if b["is_firefox"]:
            pw_st = "UTUH (Firefox tidak kena DPAPI Windows)" if b["firefox_intact"] else "Tidak ada logins.json"
        else:
            pw_st = f"{b['login_total']} akun (v10/11={b['login_v10']}, v20={b['login_v20']}) | {b['local_state_status']}"
        b_rows_html.append(
            f"<tr><td><b>{html.escape(b['name'])}</b></td>"
            f"<td>{b['history_cnt']} URL</td>"
            f"<td>{b['bookmarks_cnt']}</td>"
            f"<td>{b['session_urls']} URL ({b['session_files']} file)</td>"
            f"<td>{html.escape(pw_st)}</td>"
            f"<td>{html.escape(', '.join(b['sync_emails']) or '-')}</td></tr>"
        )
    vss_txt = f"ADA {len(diag['vss_shadows'])} snapshot ({', '.join(c for _, c in diag['vss_shadows'][-2:])})" if diag["vss_shadows"] else "TIDAK ADA"
    diag["html_block"] = f"""<div class="card">
<h2>Diagnostik Awal &amp; Penjelasan Jujur</h2>
<p><b>Kenapa ini bisa terjadi:</b> Reset paksa password lokal Windows lewat admin (<code>net user</code>) memutus kunci enkripsi lokal <b>Windows DPAPI</b> (<code>AppData\\Roaming\\Microsoft\\Protect</code>). Browser Chromium (Chrome/Edge/Brave/Opera) jadi tidak bisa membuka kunci lokal (<code>Local State</code>), sehingga sesi login (cookies) dan password lokal terlihat seperti "kereset" — padahal file History, Bookmarks, Tab, dan daftar situs aslinya <b>tidak terhapus</b>.</p>
<ul>
  <li><b>DPAPI MasterKey ditemukan:</b> {len(diag['masterkeys'])} file ({', '.join(m['mtime'] for m in diag['masterkeys']) or 'tidak ada'})</li>
  <li><b>Windows Shadow Copy (Restore Point):</b> {html.escape(vss_txt)}</li>
  <li><b>Yang PASTI diselamatkan (tanpa password lama):</b> History, Bookmarks, URL Tab yang masih tersisa, daftar situs+username, file di <code>sshadmin</code>, dan pembersihan penyebab lemot/panas.</li>
  <li><b>Yang BISA dipulihkan JIKA password Windows lama cocok:</b> Saved Passwords format <code>v10/v11</code> diekspor ke CSV siap import; + peluang hidupkan lagi DPAPI Windows untuk Cookies/<code>v20</code>.</li>
  <li><b>Yang TIDAK BISA didekripsi lokal jika password lama benar-benar lupa:</b> Isi password lokal Chromium &amp; Cookies/auto-login (terkunci AES-256 + PBKDF2-SHA512; solusinya login ulang akun Cloud Sync Google/Microsoft yang terdeteksi di bawah).</li>
</ul>
<table style="width:100%;border-collapse:collapse;font-size:13px">
<tr style="background:#21262d;text-align:left"><th>Browser</th><th>History</th><th>Bookmarks</th><th>Tab (Sessions)</th><th>Status Password / DPAPI</th><th>Cloud Sync</th></tr>
{"".join(b_rows_html) or '<tr><td colspan="6">Tidak ada browser terdeteksi</td></tr>'}
</table></div>"""

    if not quiet:
        print("\n=====================================================================")
        print("  CEK AWAL & PENJELASAN JUJUR (READ-ONLY — BELUM MENGUBAH APAPUN)")
        print("=====================================================================")
        print("[KENAPA INI BISA TERJADI]")
        print("  Reset paksa password Windows lewat admin (net user) memutus kunci")
        print("  enkripsi lokal Windows DPAPI (AppData\\Roaming\\Microsoft\\Protect).")
        print("  Browser jadi tidak bisa membuka Local State (password lokal & cookies")
        print("  kelihatan 'kereset'), PADAHAL file History/Bookmark/daftar situs UTUH.")
        print("\n[HASIL CEK LAPTOP KAMU SEKARANG]")
        if diag["running_browsers"]:
            print(f"  [!] BROWSER MASIH TERBUKA: {', '.join(diag['running_browsers'])}")
            print("      -> Tutup dulu semua browser sebelum lanjut biar backup/recovery maksimal!")
        if diag["masterkeys"]:
            print(f"  - DPAPI MasterKey : ADA {len(diag['masterkeys'])} file:")
            for m in diag["masterkeys"]:
                print(f"      * {m['guid']} (tgl: {m['mtime']})")
        else:
            print("  - DPAPI MasterKey : TIDAK DITEMUKAN di profil ini.")
        if diag["vss_shadows"]:
            print(f"  - Shadow Copy VSS : ADA {len(diag['vss_shadows'])} snapshot Windows (peluang bagus tarik data pra-reset!):")
            for _, ctime in diag["vss_shadows"][-2:]:
                print(f"      * Snapshot tgl: {ctime}")
        else:
            print("  - Shadow Copy VSS : TIDAK ADA (andalkan profil aktif & Cloud Sync).")
        print(f"  - Bekas KRPC      : {len(diag['krpc_found'])} item terdeteksi" + (f" ({'; '.join(diag['krpc_found'][:4])})" if diag["krpc_found"] else " (sudah bersih)"))
        print("\n[STATUS TIAP BROWSER DI LAPTOP INI]")
        if not diag["browsers"]:
            print("  (Tidak ditemukan profil browser di akun ini.)")
        for b in diag["browsers"]:
            print(f"  * {b['name']}:")
            print(f"      History    : {'ADA ' + str(b['history_cnt']) + ' URL (PASTI bisa diselamatkan)' if b['history_cnt'] else 'KOSONG / tidak ditemukan'}")
            print(f"      Bookmarks  : {'ADA ' + str(b['bookmarks_cnt']) + ' item (PASTI bisa diselamatkan)' if b['bookmarks_cnt'] else 'KOSONG / tidak ditemukan'}")
            print(f"      Tab Lama   : {'ADA ' + str(b['session_urls']) + ' URL di ' + str(b['session_files']) + ' file Sessions' if b['session_urls'] else 'TIDAK ADA di Sessions (sudah ketimpa / cek History & VSS)'}")
            if b["is_firefox"]:
                print(f"      Passwords  : {'UTUH 100% (Firefox tidak terpengaruh DPAPI Windows!)' if b['firefox_intact'] else 'Tidak ada logins.json'}")
            else:
                print(f"      Saved Login: {b['login_total']} situs+username (v10/v11={b['login_v10']}, v20 App-Bound={b['login_v20']})")
                print(f"      Kunci DPAPI: {b['local_state_status']}")
            if b["sync_emails"]:
                print(f"      Cloud Sync : {', '.join(b['sync_emails'])} (bisa tarik balik data cloud saat login ulang!)")
        print("\n[EKSPEKTASI JUJUR — TANPA HARAPAN PALSU]")
        print("  1. PASTI BISA KEMBALI (tanpa perlu password lama):")
        print("     -> History, Bookmarks, URL Tab yg masih ada di Sessions/VSS, daftar situs+username,")
        print("        file di C:\\Users\\sshadmin, dan perbaikan laptop lemot/panas.")
        print("  2. BISA KEMBALI JIKA PASSWORD WINDOWS LAMA COCOK (sebelum password di-reset):")
        print("     -> Password format v10/v11: langsung diekspor offline ke CSV siap import.")
        print("     -> Password & Cookies format v20 App-Bound (standar Chrome/Edge 2025/2026):")
        print("        tidak bisa diekspor offline, TAPI bisa dibuka NATIVE oleh browser setelah")
        print("        memilih opsi 'Kembalikan password Windows' di Menu [2] (+ restore Shadow Copy")
        print("        jika ada) lalu Sign Out -> Login 1x via Password (bukan PIN).")
        print("  3. TIDAK BISA DIDEKRIPSI LOKAL JIKA PASSWORD WINDOWS LAMA BENAR-BENAR LUPA:")
        print("     -> Isi password lokal Chromium & Cookies/sesi auto-login terkunci AES-256 DPAPI.")
        print("        Tidak ada tool di dunia yg bisa buka tanpa password lama. Jalurnya:")
        print("        coba tebak aman di Menu [2], atau login ulang Cloud Sync Google/Microsoft.")
        print("=====================================================================")
    return diag


def run_step1_backup_and_extract(user: str, uprof: str, sid: str, dry_run: bool = False, diag: dict = None):
    ts = time.strftime("%Y%m%d_%H%M%S")
    bak_root = os.path.join(os.environ.get("TEMP", r"C:\Temp") if dry_run else r"C:\\", f"BrowserRecoveryBackup_{user}_{ts}")
    out_desk = os.path.join(bak_root, "DESKTOP_PREVIEW") if dry_run else os.path.join(uprof, "Desktop", f"RECOVERY_BROWSER_{user.upper()}")
    os.makedirs(bak_root, exist_ok=True)
    os.makedirs(out_desk, exist_ok=True)

    print(f"\n[1] Mem-backup DPAPI Master Keys & profil browser -> {bak_root}")
    dp_src = os.path.join(uprof, "AppData", "Roaming", "Microsoft", "Protect")
    dp_dst = os.path.join(bak_root, "DPAPI_Protect")
    mk_count = 0
    if os.path.isdir(dp_src):
        for root, _, files in os.walk(dp_src):
            rel = os.path.relpath(root, dp_src)
            for fn in files:
                src_f = os.path.join(root, fn)
                dst_f = os.path.join(dp_dst, rel, fn)
                if safe_copy_file(src_f, dst_f) and re.match(r"^[0-9a-f-]{36}$", fn, re.I):
                    mk_count += 1
    print(f"    -> DPAPI Master Keys tersalin: {mk_count} file")

    browsers_found = copy_browser_tree(uprof, bak_root, "")
    print(f"    -> Browser tersalin: {', '.join(browsers_found) if browsers_found else '(tidak ditemukan)'}")

    # Check VSS Shadow Copies (read-only mount!) — recovers pre-reset files if Restore Point exists
    vss_list = [] if dry_run else list_vss_shadows()
    if vss_list:
        print(f"    -> DITEMUKAN {len(vss_list)} Volume Shadow Copy! Menyalin snapshot pra-reset (read-only)...")
        rel_user = os.path.relpath(uprof, "C:\\")
        for idx, (vol, ctime) in enumerate(vss_list[-2:], 1):
            link = r"C:\_krpc_vss_ro"
            try:
                if os.path.exists(link):
                    subprocess.run(["cmd", "/c", "rmdir", link], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.check_call(["cmd", "/c", "mklink", "/d", link, vol + "\\"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                vss_uprof = os.path.join(link, rel_user)
                if os.path.isdir(vss_uprof):
                    v_found = copy_browser_tree(vss_uprof, bak_root, f"SHADOW{idx}_")
                    vss_dp = os.path.join(vss_uprof, "AppData", "Roaming", "Microsoft", "Protect")
                    vss_mk = 0
                    if os.path.isdir(vss_dp):
                        for vr, _, vfs in os.walk(vss_dp):
                            vrel = os.path.relpath(vr, vss_dp)
                            for vfn in vfs:
                                if safe_copy_file(os.path.join(vr, vfn), os.path.join(bak_root, f"DPAPI_Protect_SHADOW{idx}", vrel, vfn)):
                                    if re.match(r"^[0-9a-f-]{36}$", vfn, re.I):
                                        vss_mk += 1
                    print(f"       Shadow #{idx} ({ctime}): tersalin {', '.join(v_found)} (+{vss_mk} MasterKey)")
            except Exception as e:
                print(f"       Shadow #{idx} skip: {e}")
            finally:
                subprocess.run(["cmd", "/c", "rmdir", link], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Check sshadmin files (never delete!)
    if not dry_run and os.path.isdir(r"C:\Users\sshadmin"):
        for sub in ("Desktop", "Documents", "Downloads"):
            sp = os.path.join(r"C:\Users\sshadmin", sub)
            if os.path.isdir(sp):
                items = [x for x in os.listdir(sp) if x.lower() != "desktop.ini"]
                if items:
                    dst_s = os.path.join(out_desk, f"FILE_DARI_SSHADMIN_{sub}")
                    os.makedirs(dst_s, exist_ok=True)
                    for it in items:
                        sf, df = os.path.join(sp, it), os.path.join(dst_s, it)
                        try:
                            if os.path.isdir(sf): shutil.copytree(sf, df, dirs_exist_ok=True)
                            else: safe_copy_file(sf, df)
                        except Exception:
                            pass
                    print(f"    -> File dari C:\\Users\\sshadmin\\{sub} ({len(items)} item) disalin aman ke Desktop.")

    # Parse Tabs (SNSS), Bookmarks, History, Sync Emails, Plaintext Site+Username list, Firefox
    print(f"[2] Mengekstrak Tab lama, Bookmarks, History, Sync Email & daftar situs -> {out_desk}")
    summary = []
    sync_emails_all = set()
    firefox_found = []
    sections_html = []

    for bname in sorted(os.listdir(bak_root)):
        bdir = os.path.join(bak_root, bname)
        if not os.path.isdir(bdir) or bname.startswith("DPAPI_Protect") or bname == "DESKTOP_PREVIEW":
            continue
        for prof in sorted(os.listdir(bdir)):
            pdir = os.path.join(bdir, prof)
            if not os.path.isdir(pdir):
                continue
            lbl = f"{bname} / {prof}"
            sec = [f'<div class="card"><h2>{html.escape(lbl)}</h2>']

            # Sync emails from Preferences
            pref_p = os.path.join(pdir, "Preferences")
            if os.path.isfile(pref_p):
                try:
                    with open(pref_p, "r", encoding="utf-8", errors="ignore") as f:
                        pj = json.load(f)
                    ems = [a.get("email") or a.get("full_name") for a in (pj.get("account_info") or []) if a.get("email") or a.get("full_name")]
                    for e in ems: sync_emails_all.add((bname, e))
                    if ems:
                        sec.append(f'<p class="badge">Akun Cloud Sync terdeteksi: <b>{html.escape(", ".join(ems))}</b> (Login ulang akun ini untuk tarik password &amp; bookmark dari cloud)</p>')
                        summary.append(f"[{lbl}] SyncEmails={ems}")
                except Exception:
                    pass

            # Firefox check (not DPAPI-encrypted!)
            if os.path.isfile(os.path.join(pdir, "logins.json")) and os.path.isfile(os.path.join(pdir, "key4.db")):
                firefox_found.append(lbl)
                sec.append('<p class="badge">Firefox/Zen terdeteksi: logins.json &amp; key4.db UTUH (tidak terpengaruh reset password Windows DPAPI!)</p>')

            # SNSS Session Tabs
            tab_blocks = []
            sfiles = sorted(glob.glob(os.path.join(pdir, "Sessions", "*"))) + [
                os.path.join(pdir, f) for f in ("Current Tabs","Last Tabs","Current Session","Last Session")
            ]
            for sf in sfiles:
                if os.path.isfile(sf):
                    us = extract_urls_from_snss(sf)
                    if us:
                        tab_blocks.append((os.path.basename(sf), os.path.getsize(sf), us))
            if tab_blocks:
                tot = sum(len(x[2]) for x in tab_blocks)
                summary.append(f"[{lbl}] Session/Tab URLs={tot} ({len(tab_blocks)} file)")
                sec.append(f"<h3>Tab Lama Terekstrak ({tot} URL)</h3>")
                for fn, sz, us in tab_blocks:
                    all_u_txt = "\n".join(us[:400])
                    sec.append(f'<details open><summary><b>{html.escape(fn)}</b> ({sz:,} B — {len(us)} URL)</summary>')
                    sec.append(f'<button onclick="copyBlock(this)">Copy Semua URL</button><textarea style="display:none">{html.escape(all_u_txt)}</textarea><ul>')
                    for u in us[:400]:
                        sec.append(f'<li><a href="{html.escape(u)}" target="_blank">{html.escape(u)}</a></li>')
                    sec.append("</ul></details>")

            # Bookmarks
            bms = []
            for bfn in ("Bookmarks", "Bookmarks.bak"):
                bp = os.path.join(pdir, bfn)
                if os.path.isfile(bp):
                    try:
                        with open(bp, "r", encoding="utf-8", errors="ignore") as f:
                            bj = json.load(f)
                        walk_bookmarks(bj.get("roots", bj), bms)
                        if bms: break
                    except Exception:
                        pass
            if bms:
                summary.append(f"[{lbl}] Bookmarks={len(bms)}")
                sec.append(f"<details><summary><b>Bookmarks ({len(bms)})</b></summary><ul>")
                for nm, u in bms[:800]:
                    sec.append(f'<li><a href="{html.escape(u)}" target="_blank">{html.escape(nm or u)}</a></li>')
                sec.append("</ul></details>")

            # History SQLite (500 most recent — NOT DPAPI-encrypted!)
            hp = os.path.join(pdir, "History")
            if os.path.isfile(hp) and os.path.getsize(hp) > 0:
                try:
                    con = sqlite3.connect(hp)
                    rows = con.execute("SELECT url, title, datetime(last_visit_time/1000000-11644473600,'unixepoch','localtime') FROM urls ORDER BY last_visit_time DESC LIMIT 500").fetchall()
                    con.close()
                    summary.append(f"[{lbl}] History={len(rows)} URL")
                    sec.append(f"<details open><summary><b>History 500 Terakhir (Utuh)</b></summary><ul>")
                    for u, t, dt in rows:
                        sec.append(f'<li><span class="dt">{html.escape(str(dt))}</span> <a href="{html.escape(u)}" target="_blank">{html.escape(t or u)}</a></li>')
                    sec.append("</ul></details>")
                except Exception:
                    pass

            # Saved Logins sites & usernames (plaintext!)
            for lfn in ("Login Data", "Login Data For Account"):
                lp = os.path.join(pdir, lfn)
                if os.path.isfile(lp) and os.path.getsize(lp) > 0:
                    try:
                        con = sqlite3.connect(lp)
                        rows = con.execute("SELECT origin_url, username_value FROM logins WHERE origin_url != '' ORDER BY date_last_used DESC LIMIT 400").fetchall()
                        con.close()
                        summary.append(f"[{lbl}] {lfn}={len(rows)} situs+username")
                        if rows:
                            sec.append(f"<details><summary><b>Daftar Situs &amp; Username di {html.escape(lfn)} ({len(rows)} akun)</b></summary><ul>")
                            for u, un in rows:
                                sec.append(f"<li><b>{html.escape(u)}</b> &mdash; username: <code>{html.escape(un)}</code></li>")
                            sec.append("</ul></details>")
                    except Exception:
                        pass

            sec.append("</div>")
            sections_html.append("\n".join(sec))

    html_doc = f"""<!doctype html><html><head><meta charset="utf-8">
<title>Browser Recovery — {html.escape(user)}</title>
<style>
body{{font-family:Segoe UI,sans-serif;max-width:1120px;margin:20px auto;padding:0 16px;background:#0f1117;color:#e6edf3}}
h1{{color:#58a6ff}} .card{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 18px;margin:14px 0}}
a{{color:#79c0ff;word-break:break-all}} .dt{{color:#8b949e;font-size:12px;margin-right:8px}}
.badge{{background:#1f3a5f;padding:8px 12px;border-radius:6px;border-left:4px solid #58a6ff}}
input#q{{width:100%;padding:10px;font-size:15px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#fff;margin:10px 0}}
button{{background:#238636;color:#fff;border:0;padding:5px 10px;border-radius:6px;cursor:pointer;margin:6px 0}}
details{{margin:8px 0;padding:6px 10px;background:#0d1117;border-radius:6px}}
</style></head><body>
<h1>Hasil Recovery Browser — {html.escape(user)}</h1>
<p>Backup mentah tersimpan aman di: <code>{html.escape(bak_root)}</code></p>
{(diag or {}).get("html_block", "")}
<input id="q" placeholder="Cari URL / judul tab / nama situs..." oninput="filterLinks(this.value)">
{"".join(sections_html) or "<p>Tidak ada profil browser ditemukan.</p>"}
<script>
function copyBlock(btn){{var ta=btn.nextElementSibling;navigator.clipboard.writeText(ta.value);btn.textContent='Copied!';setTimeout(()=>btn.textContent='Copy Semua URL',1500);}}
function filterLinks(q){{q=q.toLowerCase();document.querySelectorAll('li').forEach(li=>{{li.style.display=li.textContent.toLowerCase().includes(q)?'':'none';}});}}
</script></body></html>"""

    out_html = os.path.join(out_desk, "BUKA_HASIL_RECOVERY.html")
    with open(out_html, "w", encoding="utf-8") as f:
        f.write(html_doc)
    with open(os.path.join(out_desk, "RECOVERY_SUMMARY.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(summary))

    print("\n--- RINGKASAN EKSTRAKSI ---")
    for s in summary[:30]:
        print("  ", s)
    if len(summary) > 30:
        print(f"   ... (+{len(summary)-30} baris lagi di RECOVERY_SUMMARY.txt)")
    print(f"  => FILE HASIL SIAP BUKA: {out_html}")
    return {
        "bak_root": bak_root, "out_desk": out_desk, "out_html": out_html,
        "sync_emails": sorted(sync_emails_all), "firefox_found": firefox_found, "mk_count": mk_count
    }


def load_masterkeys_from_backup(bak_root: str, sid: str):
    """Load all MasterKey files under bak_root/DPAPI_Protect* (current + VSS shadows, deduped by GUID)."""
    mks = []
    seen_guid = set()
    target_sid = sid
    dp_dirs = [os.path.join(bak_root, d) for d in sorted(os.listdir(bak_root)) if d.startswith("DPAPI_Protect") and os.path.isdir(os.path.join(bak_root, d))] if os.path.isdir(bak_root) else []
    for dp_dir in dp_dirs:
        if not target_sid:
            for entry in os.listdir(dp_dir):
                if entry.startswith("S-1-5-21-"):
                    target_sid = entry
                    break
        sdir = os.path.join(dp_dir, target_sid) if target_sid and os.path.isdir(os.path.join(dp_dir, target_sid)) else dp_dir
        if not os.path.isdir(sdir):
            continue
        src_tag = "aktif" if os.path.basename(dp_dir) == "DPAPI_Protect" else os.path.basename(dp_dir).replace("DPAPI_Protect_", "")
        for fn in sorted(os.listdir(sdir)):
            if not re.match(r"^[0-9a-f-]{36}$", fn, re.I):
                continue
            fp = os.path.join(sdir, fn)
            with open(fp, "rb") as f:
                raw = f.read()
            info = parse_masterkey_file(raw)
            if info and info["guid"] not in seen_guid:
                seen_guid.add(info["guid"])
                info["filename"] = fn
                info["source"] = src_tag
                info["mtime"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(fp)))
                mks.append(info)
    return mks, target_sid


def _expand_password_candidates(raw_input: str):
    """Expand a user guess (or comma-separated list) into safe case/trim variations."""
    cands = []
    parts = [p for p in raw_input.split(",")] if ("," in raw_input and len(raw_input.split(",")) > 1) else [raw_input]
    for p in parts:
        for c in (p, p.strip(), p.lower(), p.upper(), p.capitalize()):
            if c and c not in cands:
                cands.append(c)
    return cands


def _build_pattern_candidates():
    """Interactive helper for someone who half-remembers parts of their old password (100% offline)."""
    print("\n  --- MODE BANTU INGAT (KOMBINASI KATA + ANGKA/SIMBOL, 100% OFFLINE) ---")
    bases = [x.strip() for x in input("  Masukkan kata dasar yg mungkin dipakai (pisah koma, misal: nama,panggilan,kota): ").split(",") if x.strip()]
    if not bases:
        return []
    suffixes = [x.strip() for x in input("  Masukkan angka/akhiran yg mungkin dipakai (pisah koma, Enter = coba umum 123/2023/2024/2025/01/!): ").split(",") if x.strip()]
    if not suffixes:
        suffixes = ["", "1", "12", "123", "1234", "01", "2020", "2021", "2022", "2023", "2024", "2025", "!", "@", "123!", "#"]
    else:
        suffixes = [""] + suffixes
    cands = []
    for b in bases[:10]:
        bvars = list(dict.fromkeys([b, b.lower(), b.capitalize(), b.upper()]))
        for bv in bvars:
            for sf in suffixes[:25]:
                for combo in (bv + sf, sf + bv):
                    if combo and combo not in cands:
                        cands.append(combo)
    print(f"  -> Menguji {len(cands)} kombinasi secara offline (0 sentuh Windows)...")
    return cands


def ask_yes_no(prompt: str, default_yes: bool = False) -> bool:
    """Bulletproof y/n prompt that rejects typos instead of accidentally picking the wrong action."""
    hint = "[Y/n, Enter=YA]" if default_yes else "[y/N, Enter=TIDAK]"
    while True:
        ans = input(f"{prompt} {hint}: ").strip().lower()
        if not ans:
            return default_yes
        if ans in ("y", "ya", "yes"):
            return True
        if ans in ("n", "no", "tidak", "tdk"):
            return False
        print("  -> Input tidak dikenali. Ketik 'y' (Ya), 'n' (Tidak), atau tekan Enter untuk pilihan default.")


def ask_choice(prompt: str, valid: tuple, default: str = "") -> str:
    """Bulletproof menu choice prompt that re-asks cleanly on typo."""
    while True:
        ans = input(prompt).strip().lower()
        if not ans and default:
            return default
        if ans in valid:
            return ans
        print(f"  -> Pilihan tidak valid. Ketik salah satu dari: {', '.join(valid)}" + (f" (atau tekan Enter = {default})" if default else ""))


def list_running_browsers():
    try:
        tl = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], text=True, stderr=subprocess.DEVNULL, timeout=10).lower()
        return [e for e in ("chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe", "firefox.exe") if f'"{e}"' in tl]
    except Exception:
        return []


def ensure_browsers_closed_guided():
    """Guide user to close running browsers cleanly before backup/recovery so files are not locked."""
    while True:
        running = list_running_browsers()
        if not running:
            return True
        print(f"\n[!] PERHATIAN — Browser masih terbuka: {', '.join(running)}")
        print("    Supaya backup Tab/History/Password tidak terkunci atau ketimpa:")
        print("    - Tutup semua jendela browser di atas secara manual, lalu tekan ENTER untuk cek ulang;")
        print("    - ATAU ketik 'tutup' supaya script menutup browser dengan rapi;")
        print("    - ATAU ketik 'lanjut' untuk tetap jalan meski browser terbuka (kurang disarankan).")
        act = input("    Pilihan [Enter=cek ulang / tutup / lanjut]: ").strip().lower()
        if act == "lanjut":
            return False
        if act == "tutup":
            for exe in running:
                subprocess.run(["taskkill", "/IM", exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(2.0)
            still = list_running_browsers()
            if still:
                print(f"    -> Masih ada proses background ({', '.join(still)}). Menutup paksa sisa proses...")
                for exe in still:
                    subprocess.run(["taskkill", "/F", "/IM", exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1.5)


def _offer_safe_vss_profile_restore(bak_root: str, uprof: str) -> bool:
    """Opt-in [y/N] restore of pre-reset Shadow Copy browser files ONLY when browsers are closed."""
    shadow_dirs = sorted(d for d in os.listdir(bak_root) if d.startswith("SHADOW") and os.path.isdir(os.path.join(bak_root, d)))
    if not shadow_dirs:
        return False
    print("\n--- OPSIONAL LANJUTAN: PULIHKAN FILE PROFIL PRA-RESET DARI SHADOW COPY ---")
    print(f"Ditemukan snapshot Windows pra-reset: {', '.join(shadow_dirs)}")
    print("Penjelasan pilihan:")
    print("  - Pilih 'y' (DISARANKAN jika browser aktif tadi kelihatan kosong/kereset):")
    print("      Mengembalikan file Local State, Login Data, Sessions (Tab), & Cookies dari")
    print("      snapshot SEBELUM reset ke profil browser (profil saat ini tetap aman di backup).")
    print("  - Pilih 'n' (Enter):")
    print("      Biarkan file browser saat ini apa adanya, tidak ada yang ditimpa.")
    if not ask_yes_no("Restore file profil pra-reset dari Shadow Copy terbaru?", default_yes=False):
        return False
    if not ensure_browsers_closed_guided() and list_running_browsers():
        print("  [BATAL] Browser masih berjalan — restore Shadow Copy dibatalkan demi keamanan profil.")
        return False
    bmap = dict(browser_map(uprof))
    latest_shadow = {}
    for sd in shadow_dirs:
        m = re.match(r"^(SHADOW\d+)_(.+)$", sd)
        if m and m.group(2) in bmap:
            latest_shadow[m.group(2)] = os.path.join(bak_root, sd)
    restored = 0
    for bname, sroot in latest_shadow.items():
        dst_root = bmap[bname]
        if not os.path.isdir(dst_root):
            continue
        if os.path.isfile(os.path.join(sroot, "Local State")):
            if safe_copy_file(os.path.join(sroot, "Local State"), os.path.join(dst_root, "Local State")):
                restored += 1
        for prof in os.listdir(sroot):
            sp = os.path.join(sroot, prof)
            dp = os.path.join(dst_root, prof) if prof != "Root" else dst_root
            if not os.path.isdir(sp) or not os.path.isdir(dp):
                continue
            for fn in ("Bookmarks", "History", "Login Data", "Login Data For Account"):
                if os.path.isfile(os.path.join(sp, fn)):
                    if safe_copy_file(os.path.join(sp, fn), os.path.join(dp, fn)):
                        restored += 1
            for sub in ("Sessions", "Network"):
                ssp = os.path.join(sp, sub)
                if os.path.isdir(ssp):
                    for fn in os.listdir(ssp):
                        if safe_copy_file(os.path.join(ssp, fn), os.path.join(dp, sub, fn)):
                            restored += 1
        print(f"  [RESTORED] {bname} <- {os.path.basename(sroot)}")
    print(f"  [OK] Total {restored} file pra-reset disalin. JANGAN buka browser dulu sebelum Sign Out & Login via Password!")
    return restored > 0


def run_step2_offline_dpapi_recovery(bak_root: str, out_desk: str, user: str, sid: str, uprof: str = "", mode_hint: str = ""):
    res = {"matched": False, "csv_count": 0, "v20_seen": False, "win_pw_restored": False, "vss_restored": False}
    mks, sid_used = load_masterkeys_from_backup(bak_root, sid)
    if not mks:
        print("\n[!] Tidak ditemukan file DPAPI Master Key di backup. Pastikan Step 1 sudah dijalankan.")
        return res

    print("\n=====================================================================")
    print("  MODE TES PASSWORD LAMA 100% OFFLINE & AMAN (0 PERUBAHAN KE WINDOWS)")
    print("=====================================================================")
    print(f"User SID     : {sid_used}")
    print(f"Master Keys  : {len(mks)} kunci ditemukan:")
    for m in mks:
        print(f"  - {m['guid']} (tgl: {m['mtime']}, sumber: {m.get('source','aktif')}, rounds={m['rounds']})")
    print("\nPanduan Singkat:")
    print("  - Masukkan PASSWORD akun Windows lama (BUKAN PIN 4-6 angka Windows Hello!),")
    print("    atau password akun Microsoft jika dulu login pakai akun Microsoft.")
    print("  - Tes ini 100% OFFLINE: TIDAK mengubah login Windows & TIDAK bisa bikin lockout.")
    if mode_hint == "guess":
        print("  - Bebas coba sebanyak mungkin! Bisa ketik beberapa tebakan dipisah koma (misal: pass1,pass2)")
        print("    atau ketik 'pola' untuk mencoba kombinasi kata dasar + angka/simbol otomatis.")
    else:
        print("  - Bisa ketik 1 password, beberapa dipisah koma, atau ketik 'pola' jika ragu variasi.")
    print("  - Tekan Enter kosong atau ketik 'selesai' kapan saja untuk lanjut ke langkah berikutnya.\n")

    show_pw = ask_yes_no("Tampilkan tulisan password saat mengetik biar tidak typo? (disarankan YA)", default_yes=True)
    unlocked = {}
    matched_passwords = {}

    while True:
        prompt = "Ketik password lama (atau 'pola' / Enter kosong=lanjut): "
        pw = input(prompt) if show_pw else getpass.getpass(prompt)
        if not pw or pw.strip().lower() == "selesai":
            break
        t0 = time.time()
        cands = _build_pattern_candidates() if pw.strip().lower() == "pola" else _expand_password_candidates(pw)
        if not cands:
            continue
        newly = 0
        for cand_pw in cands:
            prekeys = derive_dpapi_prekeys(cand_pw, sid_used)
            for m in mks:
                if m["guid"] in unlocked:
                    continue
                for vname, pk in prekeys:
                    mk_bytes = try_decrypt_masterkey(m, pk)
                    if mk_bytes is not None:
                        unlocked[m["guid"]] = mk_bytes
                        matched_passwords[m["guid"]] = (cand_pw, vname, m["mtime"])
                        newly += 1
                        note = "" if cand_pw == pw else " (cocok via variasi/pola!)"
                        print(f"  [COCOK 100%!!] MasterKey {m['guid']} (tgl {m['mtime']}) TERBUKA via {vname}{note} ({time.time()-t0:.2f}s)!")
                        break
            if len(unlocked) == len(mks):
                break
        if newly == 0:
            print(f"  [Belum cocok] {len(cands)} variasi diuji dalam {time.time()-t0:.2f}s — tidak ada yang cocok. Coba password lama lain, ketik 'pola', atau Enter kosong untuk lanjut.")
        elif len(unlocked) == len(mks):
            print("  SEMUA MasterKey sudah terbuka!")
            break
        else:
            if not ask_yes_no("1 MasterKey sudah cocok! Mau coba cari password untuk MasterKey lainnya juga? (biasanya TIDAK perlu)", default_yes=False):
                break

    if not unlocked:
        print("\n[JUJUR] Belum ada password yang cocok dengan MasterKey DPAPI.")
        print("  -> Isi password lokal Chromium & Cookies TIDAK bisa didekripsi tanpa password lama.")
        print("  -> Backup mentah tetap aman di:", bak_root)
        print("  -> Kapan pun teringat password lama, buka lagi JALANKAN_RECOVERY.bat. Sekarang lanjut ke panduan Cloud Sync & HTML.")
        return res

    res["matched"] = True
    # Decrypt Login Data across ALL backed-up browsers (current + Shadow Copies!)
    print(f"\n[DEKRIPSI] Membuka semua Saved Passwords browser pakai {len(unlocked)} MasterKey terverifikasi...")
    total_csv_pw = 0
    v20_seen = False
    for bname in sorted(os.listdir(bak_root)):
        bdir = os.path.join(bak_root, bname)
        if not os.path.isdir(bdir) or bname.startswith("DPAPI_Protect") or bname == "DESKTOP_PREVIEW":
            continue
        ls_path = os.path.join(bdir, "Local State")
        if not os.path.isfile(ls_path):
            continue
        db_paths = []
        for prof in sorted(os.listdir(bdir)):
            pdir = os.path.join(bdir, prof)
            if not os.path.isdir(pdir):
                continue
            for lfn in ("Login Data", "Login Data For Account"):
                lp = os.path.join(pdir, lfn)
                if os.path.isfile(lp):
                    db_paths.append(lp)
        if not db_paths:
            continue
        rows, msg = decrypt_chromium_login_data(ls_path, db_paths, unlocked)
        if "v20 App-Bound" in msg:
            v20_seen = True
        print(f"  [{bname}] {msg}")
        if rows:
            csv_path = os.path.join(out_desk, f"RECOVERED_PASSWORDS_{bname}.csv")
            with open(csv_path, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["name", "url", "username", "password", "note"])
                for u, un, p in rows:
                    host = re.sub(r"^https?://", "", u).split("/")[0]
                    w.writerow([host, u, un, p, f"Recovered {bname}"])
            total_csv_pw += len(rows)
            print(f"    -> DISIMPAN SIAP IMPORT CHROME/EDGE: {csv_path}")

    res["csv_count"] = total_csv_pw
    res["v20_seen"] = v20_seen

    print(f"\nTOTAL SAVED PASSWORDS (v10/v11) DIEKSPOR KE CSV: {total_csv_pw}")
    if total_csv_pw > 0:
        print("Cara import ke Chrome/Edge/Brave: Settings -> Google Password Manager -> Settings -> Import passwords -> pilih file CSV di Desktop!")
    if v20_seen or total_csv_pw == 0:
        print("\nCATATAN PENTING (CHROME/EDGE 2025/2026 FORMAT v20 APP-BOUND):")
        print("  Chrome/Edge terbaru mengenkripsi password & cookies pakai format v20 (Elevation Service).")
        print("  KARENA PASSWORD LAMA KAMU SUDAH TERBUKTI 100% COCOK DENGAN MASTERKEY DPAPI:")
        print("  -> Pilih 'y' di opsi 'Kembalikan password Windows' di bawah ini (+ restore Shadow Copy")
        print("     jika ditawarkan), lalu Sign Out -> Login 1x pakai 'Sign-in options -> Password'!")
        print("  -> Begitu login pakai password lama, Windows DPAPI hidup lagi dan Chrome/Edge bisa")
        print("     membuka v20 Passwords & Cookies secara native!")

    # Optional: offer to restore Windows local password to the VERIFIED matching password!
    if is_admin() and matched_passwords:
        sorted_mp = sorted(matched_passwords.values(), key=lambda x: x[2])
        oldest_pw = sorted_mp[0][0]
        print("\n--- LANGKAH PENTING: PULIHKAN LOGIN WINDOWS KE PASSWORD TERVERIFIKASI INI ---")
        print("Penjelasan pilihan:")
        print(f"  - Pilih 'y' (SANGAT DISARANKAN): Mengembalikan password login Windows akun '{user}'")
        print("      ke password lama yang BARU SAJA TERBUKTI 100% COCOK -> lalu setelah Sign Out")
        print("      dan Login 1x pakai Password (bukan PIN), Windows DPAPI asli (Cookies & v20)")
        print("      bisa hidup lagi secara native.")
        print("  - Pilih 'n' (Enter): Password login Windows tidak diubah (hanya pakai hasil CSV/HTML).")
        if ask_yes_no(f"Kembalikan password Windows akun '{user}' ke password lama yang baru cocok?", default_yes=False):
            r = subprocess.run(["net", "user", user, oldest_pw], capture_output=True, text=True)
            if r.returncode == 0:
                res["win_pw_restored"] = True
                print(f"  [OK] Password akun '{user}' BERHASIL dikembalikan ke password lama!")
            else:
                print(f"  [WARN] net user gagal (rc={r.returncode}): {r.stderr or r.stdout}")
        if uprof:
            res["vss_restored"] = _offer_safe_vss_profile_restore(bak_root, uprof)
    return res


def run_step3_cloud_sync_guide(info: dict):
    print("\n=====================================================================")
    print("  SOLUSI RECOVERY TANPA PASSWORD WINDOWS LAMA (CLOUD SYNC & FIREFOX)")
    print("=====================================================================")
    print("1. BUKA TAB & HISTORY LAMA YANG SUDAH DIEKSTRAK:")
    print(f"   Buka file: {info.get('out_html', 'Desktop\\RECOVERY_BROWSER_*\\BUKA_HASIL_RECOVERY.html')}")
    print("   Di dalamnya sudah ada Tab lama (Sessions), Bookmarks, History 500 terakhir,")
    print("   dan daftar SEMUA situs + username yang dulu tersimpan.")
    print("\n2. LOGIN ULANG CLOUD SYNC (PALING AMPUH UNTUK PASSWORD & BOOKMARK):")
    if info.get("sync_emails"):
        print("   Akun Sync yang terdeteksi di profil browser laptop ini:")
        for b, em in info["sync_emails"]:
            print(f"     - [{b}] {em}")
    else:
        print("   (Tidak ada email Sync tersimpan di Preferences, coba login Gmail/Microsoft utama.)")
    print("   -> Buka Chrome -> klik ikon Profil kanan atas -> Turn on Sync pakai Gmail di atas.")
    print("   -> Cek juga langsung di web: https://passwords.google.com (Chrome) atau")
    print("      edge://wallet/passwords (Edge setelah login akun Microsoft).")
    if info.get("firefox_found"):
        print(f"\n3. FIREFOX / ZEN TERDETEKSI ({', '.join(info['firefox_found'])}):")
        print("   Password Firefox TIDAK pakai Windows DPAPI -> 100% masih utuh di Firefox!")
    print(f"\n4. BACKUP MENTAH AMAN DI: {info.get('bak_root')}")
    print("   Jangan hapus folder ini dulu. Kalau suatu saat ingat password Windows lamanya,")
    print("   tinggal buka lagi tool ini -> pilih Menu [2] -> semua password lokal langsung kebuka.")


def run_step4_safe_krpc_cleanup(user: str, uprof: str, auto_remove_tunnel: bool = False):
    print("\n=====================================================================")
    print("  CLEANUP TOTAL BEKAS KRPC (AMAN — 0 SENTUH CONTROL\\POWER / OEM PLAN)")
    print("=====================================================================")
    if not is_admin():
        print("  [!] Butuh Administrator untuk hapus Scheduled Task / Power Plan / Service.")
        print("      Jalankan ulang JALANKAN_RECOVERY.bat (klik Yes di prompt UAC Admin).")
        return

    ps_cleanup = r"""
$ErrorActionPreference = 'SilentlyContinue'
# 1. Stop ONLY KRPC python/worker processes (never touch user apps or browsers)
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe' OR Name='cmd.exe'" | ForEach-Object {
    $cl = $_.CommandLine
    if ($cl -and ($cl -match 'krpc_worker|node_agent\.py|_gpu_100|_keepawake|keep_awake\.py|gpu_loop\.bat|krpc_cuda_opt|tools\\sil\\sil\.py|[a-z]+_w1\d')) {
        Write-Host "  [KILL] PID=$($_.ProcessId) $($cl.Substring(0,[math]::Min(95,$cl.Length)))"
        Stop-Process -Id $_.ProcessId -Force
    }
}

# 2. Remove ONLY KRPC Scheduled Tasks
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match '^(KiboDashAgent|KiboKeepAwake|KiboGpuLoop|KRPC_.*Unleash|KiboFleetSync)$' } | ForEach-Object {
    $tn = $_.TaskName
    Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
    schtasks /Delete /TN $tn /F 2>$null | Out-Null
    Write-Host "  [TASK REMOVED] $tn"
}

# 3. Restore Balanced Power Plan SAFELY (NEVER call /restoredefaultschemes so OEM Armoury Crate / Vantage stay intact!)
$bal = '381b4222-f694-41f0-9685-ff5bb260df2e'
powercfg /setactive $bal 2>$null | Out-Null
# Reset ONLY the exact power values our script touched on Balanced
powercfg /change standby-timeout-ac 15 2>$null | Out-Null
powercfg /change standby-timeout-dc 5 2>$null | Out-Null
powercfg /change monitor-timeout-ac 10 2>$null | Out-Null
powercfg /change monitor-timeout-dc 5 2>$null | Out-Null
powercfg /change disk-timeout-ac 20 2>$null | Out-Null
powercfg /setacvalueindex $bal SUB_PROCESSOR PROCTHROTTLEMIN 5 2>$null | Out-Null
powercfg /setacvalueindex $bal SUB_PROCESSOR PROCTHROTTLEMAX 100 2>$null | Out-Null
powercfg /setacvalueindex $bal SUB_BUTTONS LIDACTION 1 2>$null | Out-Null
powercfg /setdcvalueindex $bal SUB_BUTTONS LIDACTION 1 2>$null | Out-Null
powercfg /setacvalueindex $bal SUB_PCIEXPRESS ASPM 2 2>$null | Out-Null
powercfg /setacvalueindex $bal 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 1 2>$null | Out-Null
powercfg /setactive $bal 2>$null | Out-Null
powercfg /hibernate on 2>$null | Out-Null
Write-Host ("  [POWER] Active: " + (powercfg /getactivescheme))

# 4. Remove ONLY custom GraphicsDrivers TDR & Explorer/WU policies (NEVER touch Control\Power!)
Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name 'TdrDelay' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name 'TdrDdiDelay' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' -Name 'ShowSleepOption' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' -Name 'ShowHibernateOption' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoRebootWithLoggedOnUsers' -ErrorAction SilentlyContinue
Write-Host "  [REG] Custom TdrDelay & Explorer/WU policies cleaned (Control\Power untouched)."

# 5. Restore default Windows lockout threshold (10)
net accounts /lockoutthreshold:10 | Out-Null
Write-Host "  [SEC] Lockout threshold restored to 10."

# 6. Clean KRPC worker & temp folders (NEVER touch browser/user files!)
$wdirs = @('C:\krpc_worker') + (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'krpc_worker' })
foreach ($d in $wdirs) {
    if (Test-Path $d) {
        Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  [DIR REMOVED] $d"
    }
}
Get-ChildItem "$env:LOCALAPPDATA\Temp" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^([a-z]+_web_v\d+|pw1[56]_|p375_|bweb_|_ablate_)' } |
    ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; Write-Host "  [TEMP CLEANED] $($_.Name)" }

$gpu = nvidia-smi --query-gpu=name,utilization.gpu,temperature.gpu,power.draw --format=csv,noheader 2>$null
if ($gpu) { Write-Host "  [GPU NOW] $gpu" }
"""
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cleanup], text=True)

    print("\n--- OPSI BERSIHKAN AKSES REMOTE ---")
    print("  - cloudflared = service tunnel jarak jauh yang sebelumnya dipakai KRPC.")
    rem_cf = auto_remove_tunnel or ask_yes_no("Hapus service Cloudflare Tunnel (cloudflared)? (DISARANKAN YA)", default_yes=True)
    if rem_cf:
        ps_cf = r"""
$ErrorActionPreference = 'SilentlyContinue'
Stop-Service cloudflared -Force
Get-Process cloudflared | Stop-Process -Force
foreach ($e in @('C:\cloudflared\cloudflared.exe','C:\ProgramData\cloudflared\cloudflared.exe')) { if (Test-Path $e) { & $e service uninstall 2>$null | Out-Null } }
sc.exe delete cloudflared 2>$null | Out-Null
Remove-Item 'C:\cloudflared','C:\Windows\System32\config\systemprofile\.cloudflared' -Recurse -Force
Write-Host "  [OK] cloudflared tunnel dihapus bersih."
"""
        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cf], text=True)

    print("  - sshd (OpenSSH Server) = fitur SSH masuk ke laptop ini.")
    rem_ssh = ask_yes_no("Matikan juga OpenSSH Server (sshd) agar tidak bisa di-SSH lagi? (YA jika tidak dipakai lagi)", default_yes=False)
    if rem_ssh:
        subprocess.run(["powershell", "-NoProfile", "-Command", "Stop-Service sshd -Force -ErrorAction SilentlyContinue; Set-Service sshd -StartupType Disabled -ErrorAction SilentlyContinue; Write-Host '  [OK] sshd dimatikan.'"], text=True)

    print("\n[SELESAI] Cleanup KRPC beres!")


# =============================================================================
# 5. BUILT-IN SELF-TEST (CRYPTO + SYNTHETIC DPAPI + CHROME v10 + REAL READ-ONLY)
# =============================================================================
def run_self_test():
    print("=== SELF-TEST 1: PURE-PYTHON MD4 (RFC 1320 + NTLM) ===")
    assert md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert md4("123456".encode("utf-16le")).hex() == "32ed87bdb5fdc5e9cba88547376818d4"
    print("  PASS: MD4 & NTLM hashes match RFC 1320!")

    print("=== SELF-TEST 2: WINDOWS BCRYPT.DLL AES-256-CBC & AES-256-GCM ===")
    k32 = os.urandom(32)
    iv16 = os.urandom(16)
    pt32 = b"KRPC_DPAPI_RECOVERY_TEST_PAYLOAD"
    assert aes_cbc_decrypt(k32, iv16, aes_cbc_encrypt(k32, iv16, pt32)) == pt32
    nonce12 = os.urandom(12)
    ct_g, tag_g = aes_gcm_encrypt(k32, nonce12, b"SuperSecretPassword!2026")
    assert aes_gcm_decrypt(k32, nonce12, ct_g, tag_g) == b"SuperSecretPassword!2026"
    print("  PASS: Native Windows BCrypt AES-256-CBC & AES-256-GCM verified!")

    print("=== SELF-TEST 3: FULL SYNTHETIC WINDOWS 11 DPAPI MASTERKEY + BLOB + CHROME LOGIN DATA ===")
    test_sid = "S-1-5-21-123456789-222222222-333333333-1001"
    test_pw = "ExampleOldPassword#2025"
    test_guid = str(uuid.uuid4())
    raw_mk = os.urandom(64)
    # Build synthetic MasterKeyFile for ALL 3 key variants (local_sha1, win10_1607_ntlm, win10_msa_sha256)
    prekeys = dict(derive_dpapi_prekeys(test_pw, test_sid))
    for variant in ("local_sha1", "win10_1607_ntlm", "win10_msa_sha256"):
        pk = prekeys[variant]
        mk_salt = os.urandom(16)
        rounds = 8000
        derived = hashlib.pbkdf2_hmac("sha512", pk, mk_salt, rounds, dklen=48)
        hmac_salt = os.urandom(16)
        hkey = hmac.new(pk, hmac_salt, hashlib.sha512).digest()
        mk_hmac = hmac.new(hkey, raw_mk, hashlib.sha512).digest()
        inner = hmac_salt + mk_hmac + raw_mk
        assert len(inner) == 144
        enc_mk = aes_cbc_encrypt(derived[:32], derived[32:48], inner)
        mk_block = struct.pack("<I16sIII", 2, mk_salt, rounds, CALG_SHA_512, CALG_AES_256) + enc_mk
        guid_u16 = test_guid.encode("utf-16le").ljust(72, b"\x00")
        hdr = struct.pack("<III", 2, 0, 0) + guid_u16 + b"\x00" * 4 + struct.pack("<IIQQQQ", 0, 5, len(mk_block), 0, 0, 0) + b"\x00" * 0
        # Pad header to exact offset 128
        hdr = struct.pack("<III", 2, 0, 0) + guid_u16 + b"\x00" * 4 + struct.pack("<IIQQQQ", 0, 5, len(mk_block), 0, 0, 0)
        assert len(hdr) == 128
        parsed = parse_masterkey_file(hdr + mk_block)
        assert parsed is not None
        # Wrong password must FAIL
        for _, bad_pk in derive_dpapi_prekeys("WrongPassword123", test_sid):
            assert try_decrypt_masterkey(parsed, bad_pk) is None
        # Right password must RECOVER exact raw_mk
        got = None
        for _, good_pk in derive_dpapi_prekeys(test_pw, test_sid):
            got = try_decrypt_masterkey(parsed, good_pk)
            if got is not None:
                break
        assert got == raw_mk, f"Failed variant {variant}"
    print("  PASS: All Windows 10/11 DPAPI MasterKey variants (SHA1, 1607+ NTLM PBKDF2, MSA SHA256) verified!")

    # Now wrap a real 32-byte Chrome AES-GCM key inside a real DPAPI Blob + SQLite Login Data
    chrome_aes_key = os.urandom(32)
    blob_salt = os.urandom(16)
    sess = hmac.new(hashlib.sha1(raw_mk).digest(), blob_salt, hashlib.sha512).digest()
    pad_len = 16 - (len(chrome_aes_key) % 16)
    enc_blob_data = aes_cbc_encrypt(sess[:32], b"\x00" * 16, chrome_aes_key + bytes([pad_len]) * pad_len)
    blob = (
        struct.pack("<I", 1)
        + uuid.uuid4().bytes_le
        + struct.pack("<I", 1)
        + uuid.UUID(test_guid).bytes_le
        + struct.pack("<II", 0, 0)  # flags, desc_len=0
        + struct.pack("<II", CALG_AES_256, 256)
        + struct.pack("<I", len(blob_salt)) + blob_salt
        + struct.pack("<I", 0)  # hmac_key_len
        + struct.pack("<II", CALG_SHA_512, 512)
        + struct.pack("<I", 0)  # hmac2_len
        + struct.pack("<I", len(enc_blob_data)) + enc_blob_data
        + struct.pack("<I", 0)  # sign_len
    )
    import tempfile
    td = tempfile.mkdtemp(prefix="krpc_selftest_")
    try:
        ls_p = os.path.join(td, "Local State")
        with open(ls_p, "w", encoding="utf-8") as f:
            f.write(json.dumps({"os_crypt": {"encrypted_key": base64.b64encode(b"DPAPI" + blob).decode()}}))
        db_p = os.path.join(td, "Login Data")
        con = sqlite3.connect(db_p)
        con.execute("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, date_last_used INTEGER)")
        n12 = os.urandom(12)
        ct1, tag1 = aes_gcm_encrypt(chrome_aes_key, n12, b"Example_Secret_999!")
        con.execute("INSERT INTO logins VALUES (?, ?, ?, ?)", ("https://portal.example.edu/", "student@example.edu", b"v10" + n12 + ct1 + tag1, 1))
        con.commit(); con.close()

        rec, msg = decrypt_chromium_login_data(ls_p, [db_p], {test_guid.lower(): raw_mk})
        assert len(rec) == 1 and rec[0] == ("https://portal.example.edu/", "student@example.edu", "Example_Secret_999!"), f"Mismatch: {rec} / {msg}"
        print(f"  PASS: End-to-end DPAPI Blob -> Chrome v10 Login Data decryption verified ({msg})!")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print("=== SELF-TEST 4: REAL WINDOWS 11 READ-ONLY DIAGNOSTIC & DRY-RUN ON THIS MACHINE ===")
    u, up, s = get_user_info()
    diag = run_preflight_diagnostic(u, up, s, quiet=True)
    assert len(diag["masterkeys"]) > 0 and "Diagnostik Awal" in diag["html_block"]
    res = run_step1_backup_and_extract(u, up, s, dry_run=True, diag=diag)
    mks, sid_u = load_masterkeys_from_backup(res["bak_root"], s)
    assert len(mks) > 0, "Expected at least 1 real Windows 11 MasterKey parsed!"
    assert os.path.isfile(res["out_html"]) and os.path.getsize(res["out_html"]) > 1000
    shutil.rmtree(res["bak_root"], ignore_errors=True)
    print(f"  PASS: Real Windows 11 preflight diagnostic ({len(diag['browsers'])} browsers) + dry-run parsed {len(mks)} MasterKeys + HTML cleanly!")
    print("\nALL 4 SELF-TESTS PASSED 100%!")


def run_guided_wizard(user: str, uprof: str, sid: str, diag: dict):
    """Full step-by-step guided wizard (Langkah 1/5 -> 5/5) designed so user cannot misclick."""
    print("\n=====================================================================")
    print("  PANDUAN LENGKAP OTOMATIS (5 LANGKAH — ANTI SALAH PILIH)")
    print("=====================================================================")

    # Guardrail: close browsers cleanly BEFORE backup/restore
    ensure_browsers_closed_guided()

    # LANGKAH 1/5
    print("\n>>> LANGKAH 1/5: BACKUP AMAN & EKSTRAK TAB / BOOKMARKS / HISTORY / DAFTAR AKUN")
    input("Tekan ENTER untuk memulai Backup & Ekstrak (100% aman, hanya menyalin data)...")
    info = run_step1_backup_and_extract(user, uprof, sid, diag=diag)

    # LANGKAH 2/5
    print("\n>>> LANGKAH 2/5: BERSIHKAN SEMUA BEKAS KRPC (PERBAIKI LAPTOP LEMOT/PANAS)")
    input("Tekan ENTER untuk membersihkan task/script KRPC & kembalikan Balanced Power Plan...")
    run_step4_safe_krpc_cleanup(user, uprof)

    # LANGKAH 3/5
    print("\n>>> LANGKAH 3/5: PULIHKAN PASSWORD BROWSER (PILIH KONDISI KAMU)")
    print("  [1] SAYA MASIH INGAT password Windows lama (sebelum password di-reset)")
    print("      -> Langsung verifikasi offline & buka password browser / pulihkan DPAPI")
    print("  [2] SAYA LUPA password Windows lama, TAPI MAU COBA TEBAK / PAKAI MODE 'POLA'")
    print("      -> 100% offline & aman, tidak ubah Windows & tidak bisa bikin kekunci")
    print("  [3] SAYA BENAR-BENAR LUPA -> langsung lewati ke panduan Cloud Sync & file HTML")
    pw_mode = ask_choice("\nPilih kondisi kamu [1 / 2 / 3]: ", ("1", "2", "3"))

    step2_res = {"matched": False, "csv_count": 0, "v20_seen": False, "win_pw_restored": False, "vss_restored": False}
    if pw_mode == "1":
        step2_res = run_step2_offline_dpapi_recovery(info["bak_root"], info["out_desk"], user, sid, uprof=uprof, mode_hint="remember")
    elif pw_mode == "2":
        step2_res = run_step2_offline_dpapi_recovery(info["bak_root"], info["out_desk"], user, sid, uprof=uprof, mode_hint="guess")
    else:
        print("  -> Dilewati. Tenang, backup mentah tetap aman bila suatu saat teringat password lama.")

    # LANGKAH 4/5
    print("\n>>> LANGKAH 4/5: RINGKASAN CLOUD SYNC, FIREFOX & LOKASI BACKUP")
    run_step3_cloud_sync_guide(info)

    # LANGKAH 5/5 — Personalized Final Checklist (DO NOT open Chrome prematurely if Sign Out needed!)
    print("\n=====================================================================")
    print("  LANGKAH 5/5: CHECKLIST TERAKHIR (IKUTI URUTAN INI DENGAN TEPAT!)")
    print("=====================================================================")
    if step2_res["win_pw_restored"]:
        print("  [PENTING — JANGAN SALAH URUTAN!]")
        print("  1. JANGAN buka Chrome/Edge/Brave dulu sekarang!")
        print("  2. Restart atau Sign Out Windows SEKARANG.")
        print("  3. Di layar login Windows, klik 'Sign-in options' -> ikon kunci (Password),")
        print("     lalu login 1x pakai PASSWORD LAMA yang tadi cocok (JANGAN pakai PIN dulu!).")
        print("  4. Setelah masuk Desktop, baru buka Chrome/Edge -> cek saved passwords & sesi login.")
        print(f"  5. Semua hasil HTML & CSV tersimpan di Desktop: {info['out_desk']}")
        print(f"     Backup mentah tersimpan aman di: {info['bak_root']}")
        try:
            subprocess.Popen(["explorer.exe", info["out_desk"]])
        except Exception:
            pass
    else:
        print(f"  1. File hasil recovery dibuka otomatis: {info['out_html']}")
        print("     Di dalamnya ada Tab lama, Bookmarks, 500 History, daftar situs+username, & email Sync.")
        if step2_res["csv_count"] > 0:
            print(f"  2. Ada {step2_res['csv_count']} password diekspor ke file CSV di: {info['out_desk']}")
            print("     Import di Chrome/Edge: Settings -> Password Manager -> Settings -> Import passwords.")
        else:
            print("  2. Login ulang akun Cloud Sync Google/Microsoft yang tertera di halaman HTML")
            print("     untuk menarik balik password & bookmark yang tersinkron di cloud.")
        print("  3. Restart laptop 1x agar setting Power Plan & GPU TDR kembali normal sepenuhnya.")
        print(f"  4. JANGAN hapus folder backup ini dulu: {info['bak_root']}")
        print("     (Kalau suatu saat ingat password Windows lama, jalankan lagi JALANKAN_RECOVERY.bat!)")
        try:
            os.startfile(info["out_html"])
        except Exception:
            pass
    print("=====================================================================")
    return info


def run_manual_menu(user: str, uprof: str, sid: str, diag: dict, last_info):
    while True:
        print("\n--- MENU MANUAL (LANJUTAN) ---")
        print("  [1] BACKUP AMAN + EKSTRAK TAB LAMA, BOOKMARK, HISTORY & DAFTAR AKUN")
        print("  [2] COBA INGAT / TES PASSWORD WINDOWS LAMA (100% OFFLINE -> DEKRIPSI CSV / RESTORE)")
        print("  [3] PANDUAN RECOVERY TANPA PASSWORD LAMA (Cloud Sync Google/Microsoft & Firefox)")
        print("  [4] CLEANUP TOTAL BEKAS KRPC (Hentikan GPU/Task, balikin Balanced Power Plan)")
        print("  [5] JALANKAN PANDUAN LENGKAP OTOMATIS (5 LANGKAH)")
        print("  [0] KELUAR")
        ch = ask_choice("\nPilih angka [1-5 / 0]: ", ("0", "1", "2", "3", "4", "5"))

        if ch == "1":
            ensure_browsers_closed_guided()
            last_info = run_step1_backup_and_extract(user, uprof, sid, diag=diag)
            if ask_yes_no("Buka halaman hasil BUKA_HASIL_RECOVERY.html sekarang?", default_yes=True):
                try:
                    os.startfile(last_info["out_html"])
                except Exception:
                    pass
        elif ch == "2":
            if not last_info:
                print("  Menjalankan Backup [1] otomatis terlebih dahulu agar data aman...")
                ensure_browsers_closed_guided()
                last_info = run_step1_backup_and_extract(user, uprof, sid, diag=diag)
            run_step2_offline_dpapi_recovery(last_info["bak_root"], last_info["out_desk"], user, sid, uprof=uprof)
        elif ch == "3":
            if not last_info:
                last_info = run_step1_backup_and_extract(user, uprof, sid, diag=diag)
            run_step3_cloud_sync_guide(last_info)
        elif ch == "4":
            run_step4_safe_krpc_cleanup(user, uprof)
        elif ch == "5":
            last_info = run_guided_wizard(user, uprof, sid, diag)
        elif ch == "0":
            break


def main():
    if "--self-test" in sys.argv:
        run_self_test()
        return

    user, uprof, sid = get_user_info()
    print("=====================================================================")
    print("   BROWSER RECOVERY & SAFE KRPC CLEANUP TOOL (Windows 10/11)")
    print("=====================================================================")
    print(f"  Komputer   : {os.environ.get('COMPUTERNAME', '?')}")
    print(f"  Akun Target: {user} ({uprof})")
    print(f"  User SID   : {sid or '(akan dicari saat backup)'}")
    print(f"  Admin Mode : {'YA (OK)' if is_admin() else 'TIDAK (Menu 1-3 tetap jalan; Cleanup butuh Admin)'}")
    print("=====================================================================")

    diag = run_preflight_diagnostic(user, uprof, sid, quiet=False)

    last_info = None
    prev_baks = sorted(glob.glob(rf"C:\BrowserRecoveryBackup_{user}_*"))
    if prev_baks:
        last_info = {
            "bak_root": prev_baks[-1],
            "out_desk": os.path.join(uprof, "Desktop", f"RECOVERY_BROWSER_{user.upper()}"),
            "out_html": os.path.join(uprof, "Desktop", f"RECOVERY_BROWSER_{user.upper()}", "BUKA_HASIL_RECOVERY.html"),
            "sync_emails": diag.get("sync_emails", []), "firefox_found": diag.get("firefox_found", []),
        }
        print(f"  [INFO] Backup sebelumnya ditemukan: {prev_baks[-1]}")

    print("\n=====================================================================")
    print("  PILIH CARA JALAN:")
    print("  [ENTER] / [1] -> JALANKAN PANDUAN LENGKAP OTOMATIS (5 LANGKAH — DISARANKAN,")
    print("                   tinggal ikuti petunjuk langkah demi langkah, anti salah pilih!)")
    print("  [2]           -> Mode Manual (pilih menu satu per satu)")
    print("  [0]           -> Keluar")
    print("=====================================================================")
    mode = ask_choice("Pilih [Enter=Panduan Lengkap / 1 / 2 / 0]: ", ("1", "2", "0"), default="1")
    if mode == "1":
        last_info = run_guided_wizard(user, uprof, sid, diag)
        if ask_yes_no("\nMau masuk ke Mode Manual untuk coba lagi/cek menu lain?", default_yes=False):
            run_manual_menu(user, uprof, sid, diag, last_info)
    elif mode == "2":
        run_manual_menu(user, uprof, sid, diag, last_info)

if __name__ == "__main__":
    main()
