import time
from proto_util import assemble_proto, aes_encrypt, parse_proto

CLIENT_VERSION = "1.135.8"
RELEASE_VERSION = "OB56"
MAJOR_LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
PROTOBUF_OFFSET = 64

FIELD_94 = (
    "KqsHT9UfYYBSAWsllyRUwbQCmtQ74muxm3hl6mGO0LpC16HyQzGQ58rTdxlZWbwwsZ2m2WbGtfBkZ8nZ2miYrcgiNg8="
)

# 680-byte field 108 blob (major login variant)
FIELD_108_HEX = (
    "474752450101010074020000977470a41598f6b8db2da7ede44e9abfef533e3e721b97c36469cc502eace59b8da5421"
    "c18bd25d49341e931d9ecac5949635019553beb4a266a2334ec8c17401fa65d8d3da1517a6511888772824d98de405e26"
    "f67354239158c8d3145c072e89da912f97a28e2c228b26345898f1d664fcf20cc96feea435ba13198b78547937a8b18e5a"
    "4b9f2addad7cd485d44c4f3736b79951d083fb95d86ffb2ff7cacc40850eaab25bf186de161f90d2e2e4d249bd4dc1e4f8"
    "f98d1e4ee45502569e02ddd799a9a14202f264adbda45349892fea3975b026565130ca9c05e437cd6641896854e85afd2d"
    "a07ef5a1b12769a7f94948a1ff0b86bd50d5e8dbe6267ceaa2e73dd5792415abb27a67de40b8bfc6b219fce131720a4687"
    "2af863de81abebd89435abf6b13b57c7b1e13bf8a6b0b74836b47cc3782ea30ebc861e6b342e0db97ea5421acb4ab7391c"
    "2b570a9637770ec454bc57b15dca589ccf555802df66b911c5d2d75c268f468199452e3e2257a967644a692d16b825e7ba"
    "3380ca76849375f0ad61f13bd7638ddbde752b3f871c29c30cd5e6cbc205a44622b9f9b3a09d6f96f23b54519f824fbc02"
    "f72757e2c011131953f059ae6222f0fbf1bf7fac76941f5f98050f52d7055afa7ebb82cc724374292aeb0ca38e66620fa0"
    "212e897a7ee8e85ce2d1ab7f5474ed1fe7731da099f57841ba6aafe9fab3e475d5a1dce2a170f360c72332d9803ccb5bd7"
    "85938e21d9f44f32ae841e2e1c66d6ebad316830e25bbe2503dc4284a5882e622bbf184079982548c1012ee8e4493d0e5b"
    "15831f45c2d470c1638c8b8f01933094cf52c009ee211f87b05b881a54d06a334e383dae5c8ee4e5df83cb80d3e1b62052"
    "36e37b259791a49bb4f8740178e5ae588b4f119f511b183941fe472157906c4b2e909e2e1273c95d2b0af1e4f6"
)

# 37-byte field 102 blob
FIELD_102_HEX = (
    "47514414595a0b004d57584109501209176f580208070424541652304d575558446c0f5364"
)

FIELD_108 = bytes.fromhex(FIELD_108_HEX)
FIELD_102 = bytes.fromhex(FIELD_102_HEX)


def build_major_login_payload(access_token, open_id, region="IND", platform=4):
    return {
        3: time.strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire",
        5: 1,
        7: CLIENT_VERSION,
        8: "Android OS 9 / API-28 (TP1A.220624.014/S908EXXS2BWA2)",
        9: "Handheld",
        10: "AT&T",
        11: "WIFI",
        12: 1280,
        13: 720,
        14: "240",
        15: "ARMv7 VFPv3 NEON | 2000 | 2",
        16: 2998,
        17: "Adreno (TM) 540",
        18: "OpenGL ES 3.2 (4.5.0 NVIDIA 560.94)",
        19: "Google|9c7529a4-76ef-4907-ac95-daf1f6f5a5b0",
        20: "103.145.210.142",
        21: "en",
        22: open_id,
        23: str(platform),
        24: "Handheld",
        25: "samsung SM-S908E",
        26: region.upper(),
        29: access_token,
        30: 1,
        41: "AT&T",
        42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 128886,
        61: 113610,
        62: 7998,
        63: 5785,
        64: 120180,
        65: 128886,
        66: 120180,
        67: 128886,
        # field 70 removed (not present in this capture)
        73: 1,
        74: "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
        76: 1,
        77: (
            "2005116b63d621a3d42d55a46afff998"
            "|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk"
        ),
        78: 3,
        79: 2,
        81: "64",
        83: "2019121489",
        85: 3,
        86: "OpenGLES2",
        87: 4095,
        88: 4,
        92: 13949,
        93: "android",
        94: FIELD_94.encode("utf-8"),
        95: 61111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1,
        98: 1,
        99: "4",
        100: "4",
        102: FIELD_102,
        104: 51673,
        105: 1,
        106: (
            "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/"
            "|https://core-bs.ggpolarbear.com/live/ABHotUpdates/"
            "|e5ea19d4def411e51c9cf6d13cfbda5c"
        ),
        107: "1.1fc70e642585fce3",
        108: FIELD_108,
    }


def build_major_login_body(access_token, open_id, region="IND", platform=4):
    return aes_encrypt(
        assemble_proto(
            build_major_login_payload(access_token, open_id, region, platform)
        )
    )


def build_major_login_headers(encrypted, release_version=RELEASE_VERSION):
    return {
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": release_version,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Content-Length": str(len(encrypted)),
    }


def send_major_login(
    session, access_token, open_id, region="IND", platform=4, release_version=RELEASE_VERSION
):
    encrypted = build_major_login_body(access_token, open_id, region, platform)
    headers = build_major_login_headers(encrypted, release_version)
    resp = session.post(MAJOR_LOGIN_URL, data=encrypted, headers=headers, timeout=30, verify=False)
    if resp.status_code != 200:
        raise Exception(f"MajorLogin HTTP {resp.status_code}: {resp.text[:200]}")
    if len(resp.content) <= PROTOBUF_OFFSET:
        raise Exception(f"MajorLogin response too short: {resp.content.hex()}")
    return parse_proto(resp.content[PROTOBUF_OFFSET:])