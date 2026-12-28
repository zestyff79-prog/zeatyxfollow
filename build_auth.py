
import struct

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad
    def aes_enc(data, key, iv):
        return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, 16))
except ImportError:
    from cryptography.hazmat.primitives import padding as _pd
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def aes_enc(data, key, iv):
        p = _pd.PKCS7(128).padder()
        c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return c.update(p.update(data) + p.finalize()) + c.finalize()

AES_KEY = b"Yg&tc%DEuh6%Zc^8"      # old static key - replace with the session key if you have one
AES_IV  = b"6oyZDr22E3ychjM%"

REGION_BYTE = {"BD": 0x19, "IND": 0x14}

ONLINE_OPCODE = 0x8f
CHAT_OPCODE   = 0x8b

AUTH_AUTO_SECOND = True    # True: ONLINE's extra 4-byte field is sent as kts + 1 (as captured)


def build_chat_auth(uid, region, kts, jwt, key=AES_KEY, iv=AES_IV):
    """CHAT server auth: opcode(0x8b) region uid(8) kts(4) len(4) enc_jwt"""
    enc = aes_enc(jwt.encode(), key, iv)
    return (bytes([CHAT_OPCODE, REGION_BYTE.get(region.upper(), 0x15)])
            + int(uid).to_bytes(8, "big")
            + int(kts).to_bytes(4, "big")
            + struct.pack(">I", len(enc))
            + enc)


def build_online_auth(uid, region, kts, jwt, key=AES_KEY, iv=AES_IV, second_field=None):
    """ONLINE server auth: opcode(0x8f) region uid(8) kts(4) 00000000(4) second_field(4) len(4) enc_jwt
    second_field defaults to kts+1 (AUTH_AUTO_SECOND) - override it if the server rejects the auth."""
    if second_field is None:
        second_field = (int(kts) + 1) if AUTH_AUTO_SECOND else int(kts)
    enc = aes_enc(jwt.encode(), key, iv)
    return (bytes([ONLINE_OPCODE, REGION_BYTE.get(region.upper(), 0x15)])
            + int(uid).to_bytes(8, "big")
            + int(kts).to_bytes(4, "big")
            + b"\x00\x00\x00\x00"
            + int(second_field).to_bytes(4, "big")
            + struct.pack(">I", len(enc))
            + enc)


def build_auth_packet(server, uid, region, kts, jwt, key=AES_KEY, iv=AES_IV, second_field=None):
    """server = 'online' or 'chat'"""
    s = server.lower()
    if s == "online":
        return build_online_auth(uid, region, kts, jwt, key, iv, second_field)
    if s == "chat":
        return build_chat_auth(uid, region, kts, jwt, key, iv)
    raise ValueError("server must be 'online' or 'chat'")


if __name__ == "__main__":
    # reproduces the exact captured headers (uid/region/kts from the pcap); the encrypted JWT itself
    # will differ unless you pass the same key/iv/jwt - these asserts only check the header layout.
    UID, REGION, KTS = 19446326551, "BD", 0x6B229A6A
    chat = build_chat_auth(UID, REGION, KTS, "x")
    online = build_online_auth(UID, REGION, KTS, "x")
    assert chat[:18].hex() == "8b1900000004871765176b229a6a00000010"[:36]  # header up to len (len differs: short test jwt)
    assert online[:26].hex() == "8f1900000004871765176b229a6a000000006b229a6b00000010"[:52]
    assert chat[18:] == online[26:]   # same encrypted body for the same jwt/key/iv
    print("header layout OK")
    print("chat  :", chat.hex())
    print("online:", online.hex())
