try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
    _BLOCK = AES.block_size

    def aes_encrypt(plain):
        return AES.new(Zesty, AES.MODE_CBC, Yadav).encrypt(pad(plain, _BLOCK))

    def aes_decrypt(ct):
        return unpad(AES.new(Zesty, AES.MODE_CBC, Yadav).decrypt(ct), _BLOCK)
except ImportError:
    # pycryptodome not installed - fall back to the `cryptography` package (same AES-128-CBC/PKCS7
    # result either way). Only the two functions at the bottom of this file differ; everything else
    # in this module is untouched.
    from cryptography.hazmat.primitives import padding as _pad
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    _BLOCK = 16

    def aes_encrypt(plain):
        p = _pad.PKCS7(128).padder()
        c = Cipher(algorithms.AES(Zesty), modes.CBC(Yadav)).encryptor()
        return c.update(p.update(plain) + p.finalize()) + c.finalize()

    def aes_decrypt(ct):
        c = Cipher(algorithms.AES(Zesty), modes.CBC(Yadav)).decryptor()
        pt = c.update(ct) + c.finalize()
        u = _pad.PKCS7(128).unpadder()
        return u.update(pt) + u.finalize()

Zesty = b'4>!?DMF*4U+:T$.4'
Yadav = b'tru1*eN!tIC.b}j~'


def write_varint(value):
    out = []
    while value > 127:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def write_varint_field(field_num, value):
    return write_varint((field_num << 3) | 0) + write_varint(value)


def write_string_field(field_num, value):
    b = value.encode("utf-8")
    return write_varint((field_num << 3) | 2) + write_varint(len(b)) + b


def write_bytes_field(field_num, value):
    return write_varint((field_num << 3) | 2) + write_varint(len(value)) + value


def assemble_proto(fields):
    data = bytearray()
    for k, v in fields.items():
        if isinstance(v, bool):
            data.extend(write_varint_field(k, 1 if v else 0))
        elif isinstance(v, int):
            data.extend(write_varint_field(k, v))
        elif isinstance(v, str):
            data.extend(write_string_field(k, v))
        elif isinstance(v, bytes):
            data.extend(write_bytes_field(k, v))
    return bytes(data)


def read_varint(data, offset):
    result, shift = 0, 0
    while True:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, offset


def parse_proto(data):
    result, offset = {}, 0
    while offset < len(data):
        try:
            tag, offset = read_varint(data, offset)
        except Exception:
            break
        field_num, wire_type = tag >> 3, tag & 7
        try:
            if wire_type == 0:
                result[field_num], offset = read_varint(data, offset)
            elif wire_type == 2:
                length, offset = read_varint(data, offset)
                val = data[offset:offset + length]
                offset += length
                try:
                    result[field_num] = val.decode("utf-8")
                except Exception:
                    result[field_num] = val.hex()
            else:
                break
        except Exception:
            break
    return result
