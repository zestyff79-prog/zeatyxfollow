import time
from datetime import datetime
from proto_util import assemble_proto, aes_encrypt, parse_proto

CLIENT_VERSION = "1.135.8"
RELEASE_VERSION = "OB56"
REGION_DEFAULT = "SG"
GETLOGIN_HOST_IND = "clientbp.ppmainecoonghj.com"
GETLOGIN_HOST_OTHER = "clientbp.ppmainecoonghj.com"

FIELD_94 = (
    "KqsHT9UfYYBSAWsllyRUwbQCmtQ74muxm3hl6mGO0LpC16HyQzGQ58rTdxlZWbwwsZ2m2WbGtfBkZ8nZ2miYrcgiNg8="
)

# Full 680-byte field 108 (1360 hex chars)
FIELD_108_HEX = (
    "4747524501010100740200003ec9e93e3737a80ad4f5efcb0477fe43e4eaac5d688fe48e13393de1631e39fd8892a016"
    "b508e6796ecaabff9f4152b59a0bc8b58c54038d0e0afad88af9e81efd4befa33a7f0e34b5a152a0c010f05d3501d6"
    "bf187fb06039a484fffb74bdc7045d313a4a35dbe6f2b111f2dc54573638d5f227cf5364cbbe6c8e1b140dc8df8d4564"
    "81b9dad0a17b3f0e1c5a88c67fe015afb66e7640ee13d94660b439b4c943a1b6258f4566f721139f2e9a098af483913d"
    "db9c06381553d19ac9db3501fda5c7f9974e2184a32ec89f1f459017ac239e81dbd9fde0d4bacdec1f3b4435c4e79535"
    "1efde3f4530863b8a0c287d8b960fd2ad727b80fee409aa65dab4ffd107c070ef9a59e93eaa7c46f8ba723879a8ff2eb"
    "b0809b017aade2ecfd8dda92ff57fc2b347f03251b411de012f69477033ab3e5d4b041a2451f52c86d9e697519f92809"
    "6fc83298a427d98fc70cdea4095c8864b6991bcc5c7600689589fa86b88e822fc4f91cb24ffc9a92ba3a0d08bfd284cc"
    "d6f45c9318e23191e4572e95257169ef75e22afa5539e4c6680f5c1aaf253cbc1af3250250a7103aa8f26d17318dd94e"
    "ab5deadfe79008b8349d10e17882c88304dd210d681f5e42d749eac2b6027af37f849ba3531e803757123c33b992ca4a"
    "b1c53fab4067f461fd295c1995433501a3162ceb8e410ce19659918191d68a8ebbeaf2f7c77d8114dabb183bf566c665"
    "c6467bf6556f391449aa54b0f2e35af770ecbbd2a40ddb60ed96f66b32d0edd6973cc89608a4bb2c348f1966c0a9ec51"
    "3b3cffa467d920b163c3fa3575edf8919653930373390c98b9024aeb5a5cf745f7476a5bbb71cb29741bb66df12f980c"
    "0e902056669fd7ff4c2f482f351fecb41b8bd651ed966ae6a43a16272173ae9f9ce6d636189e5e8301734cfd18236947a"
    "8683576f6b53e518a"
)

FIELD_102_HEX = (
    "47514414595a0b004d57584109501209176f580208070424541652304d575558446c0f5364"
)

FIELD_90_HEX = "4368c4816e64707572"

FIELD_108 = bytes.fromhex(FIELD_108_HEX)
FIELD_102 = bytes.fromhex(FIELD_102_HEX)
FIELD_90 = bytes.fromhex(FIELD_90_HEX)


def build_getlogindata_payload(token, open_id, region=REGION_DEFAULT, platform=4):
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
        29: token,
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
        73: 1,
        74: "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
        76: 1,
        77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk",
        78: 3,
        79: 2,
        81: "64",
        83: "2019121489",
        85: 3,
        86: "OpenGLES2",
        87: 4095,
        88: 4,
        90: FIELD_90,
        91: "E",
        92: 13949,
        93: "android",
        94: FIELD_94.encode("utf-8"),
        95: 61111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1,
        98: 1,
        99: "0",
        100: str(platform),
        102: FIELD_102,
        103: 1,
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


def build_getlogindata_body(token, open_id, region=REGION_DEFAULT, platform=4):
    return aes_encrypt(
        assemble_proto(
            build_getlogindata_payload(token, open_id, region, platform)
        )
    )


def build_getlogindata_headers(
    encrypted, token, region=REGION_DEFAULT, release_version=RELEASE_VERSION
):
    host = GETLOGIN_HOST_IND if region.upper() == "IND" else GETLOGIN_HOST_OTHER
    return {
        "Host": host,
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {token}",
        "X-GA": "v1 1",
        "ReleaseVersion": release_version,
        "Content-Type": "application/octet-stream",
        "X-Unity-Version": "2022.3.47f1",
    }


def send_getlogindata(
    session,
    token,
    open_id,
    region=REGION_DEFAULT,
    platform=4,
    release_version=RELEASE_VERSION,
):
    encrypted = build_getlogindata_body(token, open_id, region, platform)
    headers = build_getlogindata_headers(
        encrypted, token, region, release_version
    )
    host = GETLOGIN_HOST_IND if region.upper() == "IND" else GETLOGIN_HOST_OTHER
    url = f"https://{host}/GetLoginData"
    resp = session.post(
        url, headers=headers, data=encrypted, verify=False, timeout=30
    )
    return resp.status_code, resp.content


def parse_getlogindata_response(content):
    p = parse_proto(content)
    name = p.get(4, "") or ""
    return {
        "account_uid": p.get(1, 0),
        "region": p.get(3, ""),
        "account_name": name,
        "nickname": name,
        "online_ip_port": p.get(14, ""),
        "clan_id": p.get(20, 0),
        "account_ip_port": p.get(32, ""),
    }