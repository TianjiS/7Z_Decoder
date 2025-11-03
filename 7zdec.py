import sys
import getopt
import struct
import lzma
import bz2
import hashlib
from enum import Enum
# pip install pycryptodome
from Crypto.Cipher import AES
# pip install pyppmd
import pyppmd
# pip install pendulum
import pendulum

MAGIC = b"7z\xbc\xaf\x27\x1c"

SHL = 32

NODE_IDS = {
    0x00: "kEnd",

    0x01: "kHeader",

    0x02: "kArchiveProperties",

    0x03: "kAdditionalStreamsInfo",
    0x04: "kMainStreamsInfo",
    0x05: "kFilesInfo",

    0x06: "kPackInfo",
    0x07: "kUnpackInfo",
    0x08: "kSubStreamsInfo",

    0x09: "kSize",
    0x0A: "kCRC",

    0x0B: "kFolder",

    0x0C: "kCodersUnpackSize",
    0x0D: "kNumUnpackStream",

    0x0E: "kEmptyStream",
    0x0F: "kEmptyFile",
    0x10: "kAnti",

    0x11: "kName",
    0x12: "kCTime",
    0x13: "kATime",
    0x14: "kMTime",
    0x15: "kWinAttributes",
    0x16: "kComment (NOT DEFINED)",

    0x17: "kEncodedHeader",
    0x18: "kStartPos (v0.4)",
    0x19: "kDummy (v0.4)"
}

CODER_IDS = {
    b'\x00': "Copy",

    b'\x03': "Delta",
    b'\x04': "BCJ (x86)",
    b'\x05': "PPC (big-endian)",
    b'\x06': "IA64",
    b'\x07': "ARM (little-endian)",
    b'\x08': "ARMT (little-endian)",
    b'\x09': "SPARC",
    b'\x0A': "ARM64",
    b'\x0B': "RISCV",

    b'\x21': "LZMA2",   #FLZMA2 ?

    b'\x02\x03': "[Swap]",
    b'\x02\x03\x02': "Swap2",
    b'\x02\x03\x04': "Swap4",

    b'\x03\x01\x01': "LZMA",

    b'\x03\x03': "[Branch Codecs]",
    b'\x03\x03\x01': "[x86 Codecs]",
    b'\x03\x03\x01\x03': "BCJ",
    b'\x03\x03\x01\x1B': "BCJ (4 packed streams)",
    b'\x03\x03\x02\x05': "PPC (big-endian)",
    b'\x03\x03\x03\x01': "Alpha",
    b'\x03\x03\x04\x01': "IA64",
    b'\x03\x03\x05\x01': "ARM (little-endian)",
    b'\x03\x03\x06\x05': "M68 (big-endian)",
    b'\x03\x03\x07\x01': "ARMT (little-endian)",
    b'\x03\x03\x08\x05': "SPARC",

    b'\x03\x04\x01': "PPMD",

    b'\x03\x7F\x01': "experimental method.",

    b'\x04\x00': "Reserved",

    b'\x04\x01': "[Zip]",
    b'\x04\x01\x00': "Copy", # (not used. Use {00} instead)
    b'\x04\x01\x01': "Shrink",
    b'\x04\x01\x06': "Implode",
    b'\x04\x01\x08': "Deflate",
    b'\x04\x01\x09': "Deflate64",
    b'\x04\x01\x0A': "Imploding",
    b'\x04\x01\x0C': "BZip2", # (not used. Use {040202} instead)
    b'\x04\x01\x0E': "LZMA", # (LZMA-zip)

    b'\x04\x01\x5D': "ZSTD",
    b'\x04\x01\x5F': "xz",
    b'\x04\x01\x60': "Jpeg",
    b'\x04\x01\x61': "WavPack",
    b'\x04\x01\x62': "PPMd", # (PPMd-zip)
    b'\x04\x01\x63': "wzAES",

    b'\x04\x02\x02': "BZip2",

    b'\x04\x03': "[Rar]",
    b'\x04\x03\x01': "Rar1",
    b'\x04\x03\x02': "Rar2",
    b'\x04\x03\x03': "Rar3",
    b'\x04\x03\x05': "Rar5",

    b'\x04\x04': "[Arj]",
    b'\x04\x04\x01': "Arj(1,2,3)",
    b'\x04\x04\x02': "Arj4",

    b'\x04\x05': "[Z]",

    b'\x04\x06': "[Lzh]",

    b'\x04\x08': "[Cab]",

    b'\x04\x09': "[NSIS]",
    b'\x04\x09\x01': "DeflateNSIS",
    b'\x04\x09\x02': "BZip2NSIS",

    b'\x04\xF7': "External codecs", # (that are not included to 7-Zip)
    b'\x04\xF7\x10\x01': "LZHAM",

    b'\x04\xF7\x11\x01': "ZSTD",
    b'\x04\xF7\x11\x02': "BROTLI",
    b'\x04\xF7\x11\x04': "LZ4",
    b'\x04\xF7\x11\x05': "LZ5",
    b'\x04\xF7\x11\x06': "LIZARD",

    b'\x04\xF7\x12\x01': "WavPack2",
    b'\x04\xF7\x12\xFE': "eSplitter",
    b'\x04\xF7\x12\xFF': "RawSplitter",

    b'\x06\xF0\x01': "[AES]",
    b'\x06\xF0\x01\x00': "AES-128/ECB",
    b'\x06\xF0\x01\x01': "AES-128/CBC",
    b'\x06\xF0\x01\x02': "AES-128/CFB",
    b'\x06\xF0\x01\x03': "AES-128/OFB",
    b'\x06\xF0\x01\x04': "AES-128/CTR",
    b'\x06\xF0\x04\x00': "AES-192/ECB",
    b'\x06\xF0\x04\x01': "AES-192/CBC",
    b'\x06\xF0\x04\x02': "AES-192/CFB",
    b'\x06\xF0\x04\x03': "AES-192/OFB",
    b'\x06\xF0\x04\x04': "AES-192/CTR",
    b'\x06\xF0\x08\x00': "AES-256/ECB",
    b'\x06\xF0\x08\x01': "AES-256/CBC",
    b'\x06\xF0\x08\x02': "AES-256/CFB",
    b'\x06\xF0\x08\x03': "AES-256/OFB",
    b'\x06\xF0\x08\x04': "AES-256/CTR",
    b'\x06\xF0\x0C\x00': "AES/ECB",
    b'\x06\xF0\x0C\x01': "AES/CBC",
    b'\x06\xF0\x0C\x02': "AES/CFB",
    b'\x06\xF0\x0C\x03': "AES/OFB",
    b'\x06\xF0\x0C\x04': "AES/CTR",

    b'\x06\xF1\x01': "[Zip]",
    b'\x06\xF1\x01\x01': "ZipCrypto", # (Main Zip crypto algo)

    b'\x06\xF1\x03': "[RAR]",
    b'\x06\xF1\x03\x02': "<RAR No Name>",
    b'\x06\xF1\x03\x03': "Rar29AES", # (AES-128 + modified SHA-1)

    b'\x06\xF1\x07': "[7z]",
    b'\x06\xF1\x07\x01': "7zAES" # (AES-256 + SHA-256)
}

ATTRIBUTE_FLAGS = {
    0x00000001: ("ReadOnly", "R"),
    0x00000002: ("Hidden", "H"),
    0x00000004: ("System", "S"),
    0x00000010: ("Directory", "D"),
    0x00000020: ("Archive", "A"),
    # 0x00000040: ("Device", "v"),
    0x00000080: ("Normal", "N"),
    0x00000100: ("Temporary", "T"),
    0x00000200: ("SparseFile", "p"),
    0x00000400: ("ReparsePoint", "L"),
    0x00000800: ("Compressed", "C"),
    0x00001000: ("Offline", "O"),
    # 0x00002000: ("NotContentIndexed", "I"),
    0x00004000: ("Encrypted", "E"),
    # 0x00008000: ("IntegrityStream", "?"),
    0x00010000: ("Virtual", "V"),
    # 0x00020000: ("NoScrubData", "?"),
    0x00040000: ("RecallOnOpen", "M"),
    0x00080000: ("Pined", "p"),
    0x00100000: ("Unpinned", "U"),
    # 0x00200000: ("StrictlySequential", "?"),
    # 0x00400000: ("RecallOnDataAccess", "?"),
    # 0x00800000: ("StrictlySequential", "?"),
}

HASHER_IDS = {
    b'\x01': "CRC32",
    b'\x04': "CRC64",
    b'\x0A': "SHA256",
    b'\x02\x01': "SHA1",
    b'\x02\x02': "BLAKE2sp",
    b'\x02\x04': "BLAKE3",
    b'\x02\x05': "MD2",
    b'\x02\x06': "MD4",
    b'\x02\x07': "MD5",
    b'\x02\x08': "SHA384",
    b'\x02\x09': "SHA512",
    b'\x02\x0A': "SHA3-256",
    b'\x02\x0B': "SHA3-384",
    b'\x02\x0C': "SHA3-512",
    b'\x02\x0D': "XXH32",
    b'\x02\x0E': "XXH364"
}
#               Normal   ，    Bold     ， DoubleStruck，  Sans-serif ，Sans-serif bold，   Monospace
DEC_CHARS = ["0123456789", "𝟎𝟏𝟐𝟑𝟒𝟓𝟔𝟕𝟖𝟗", "𝟘𝟙𝟚𝟛𝟜𝟝𝟞𝟟𝟠𝟡", "𝟢𝟣𝟤𝟥𝟦𝟧𝟨𝟩𝟪𝟫", "𝟬𝟭𝟮𝟯𝟰𝟱𝟲𝟳𝟴𝟵", "𝟶𝟷𝟸𝟹𝟺𝟻𝟼𝟽𝟾𝟿"]
USE_GROUP = 1
JUST_LEN = 75
JUST_SIZE = 4

class ValueType(Enum):
    NONE = 0
    BYTE = 1
    ADDR = 2
    UINT64 = 3
    UINT32 = 4
    HEX = 5
    DECIMAL = 6
    RANGE = 7
    UINT64ARRAY = 8
    UINT32ARRAY = 9
    BYTEARRAY = 10
    STRING = 11


class Z7TreeNode:
    def __init__(self, offset: int, name: str, data_type: ValueType, value, byte_slice, size: int = None):
        self.offset = offset
        self.name = name
        self.data_type = data_type
        self.value = value
        self.byte_slice = byte_slice
        self.size = size if size is not None else len(byte_slice) if byte_slice is not None else None
        self.children: list[Z7TreeNode] = []
        self.parent: Z7TreeNode = None

    def add_child(self, child):
        self.children.append(child)
        child.parent = self


def print_root_tree(node, prefix=''):
    while node.parent:
        node = node.parent
    print_tree(node, prefix)


def print_tree(node, prefix='', is_last=True):
    branch = '   ' if node.parent is None else '└─ ' if is_last else '├─ '

    if node.size is None and node.byte_slice is not None:
        node.size = len(node.byte_slice)
    size_str = f'{dec(node.size, JUST_SIZE)}'
    if not node.offset is None:
        line = f'{node.offset:08X}:{size_str} {prefix}{branch}{node.name}'
    else:
        line = f'         {size_str} {branch}{node.name}'

    if not node.value is None:
        if node.data_type == ValueType.RANGE:
            line += ' '
        else:
            line += ' = '
        if node.data_type == ValueType.BYTE:
            line += f'{node.value:02X}'
        elif node.data_type == ValueType.ADDR:
            line += f'{node.value:08X}'
        elif node.data_type == ValueType.UINT64:
            line += f'{node.value:08X}'
        elif node.data_type == ValueType.UINT32:
            line += f'{node.value:08X}'
        elif node.data_type == ValueType.STRING:
            line += f'{node.value}'
        elif node.data_type == ValueType.DECIMAL:
            line += f'{dec(node.value)}'
        elif node.data_type == ValueType.RANGE:
            line += f"[{node.value[0]:08X}:{node.value[1]:08X}]"
        elif node.data_type == ValueType.UINT64ARRAY:
            line += f"[{','.join(f'{s:X}' for s in node.value)}]"
        elif node.data_type == ValueType.UINT32ARRAY:
            line += f"[{','.join(f'{s:X}' for s in node.value)}]"
        elif node.data_type == ValueType.BYTEARRAY:
            line += f"[{','.join(f'{s:02X}' for s in node.value)}]"
            f"[{node.value.hex().upper()}]"
        else:
            line += f'{node.value}'

    bs = None
    if node.byte_slice:
        if len(node.byte_slice) > 16:
            bs = ' '.join(f'{b:02X}' for b in node.byte_slice[:15]) + '...'
        else:
            bs = ' '.join(f'{b:02X}' for b in node.byte_slice)
    if bs:
        line = line.ljust(JUST_LEN) + f' | {bs}'
    print(line)
    new_prefix = prefix + ('   ' if is_last else '│  ')
    for i, child in enumerate(node.children):
        print_tree(child, new_prefix, i == len(node.children) - 1)


def dec(num, just=0):
    str_n = str(num)
    # if just > 0 and len(str_n) > just:
    #     just = len(str_n)
    num_str = str(num).rjust(just)
    result = ''.join(DEC_CHARS[USE_GROUP][int(digit)] if '0' <= digit <= '9' else digit for digit in num_str)
    return result
    # return "\x1b[38;5;186m" + result + "\x1b[0m"


def u16le_str(data: bytes, idx: int):
    """
    从 blob 中读取 count 个 UTF-16LE 文件名（以 0000 结尾）
    返回 list[str]
    """
    p = idx
    # 找下一个 UTF-16LE 的 NUL 终止符（2 字节）
    while p < len(data) - 1 and data[p:p + 2] != b'\x00\x00':
        p += 2
    if p >= len(data) - 1:
        raise ValueError('UTF-16LE 字符串未正常终止')

    raw = data[idx:p]           # 不含终止符
    name = raw.decode('utf-16le')
    p += 2                 # 跳过 0000，指向下一个名字
    return name, p - idx


def bytes2string(slice_bytes):
    return f"[{' '.join(f'{s:02X}' for s in slice_bytes)}]"


def nano1601(nano):
    # nano/100 times from 1601.01.01
    time_stamp = (nano / 10_000_000) - 11_644_473_600
    time = pendulum.from_timestamp(time_stamp, tz=pendulum.local_timezone())
    return time.strftime("%Y-%m-%d %H:%M:%S %Z")


def attributes_to_readable(attr):
    """将 32 位 Attributes 转换为可读格式"""
    if attr == 0:
        return ""
    flags = []
    abbrevs = []
    for flag, (name, abbrev) in ATTRIBUTE_FLAGS.items():
        if attr & flag:
            flags.append(name)
            abbrevs.append(abbrev)
    return f"{''.join(abbrevs)}({'|'.join(flags)})"


def uint64(data: bytes, offset: int):
    """
    解析 7z EncodedUInt64
    返回: (数值, 消耗的字节数)
    """
    first = data[offset]
    if first & 0x80 == 0:
        # 单字节 (最高位=0)
        return first, 1

    mask = 0x80
    additional = 0
    while first & mask:
        additional += 1
        mask >>= 1
    # num_additional = 前导1的数量
    if additional > 8:
        raise ValueError("Invalid EncodedUInt64 (too many leading ones)")

    # 特殊情况: 0xFF -> 8字节整数
    if additional == 8:
        val = 0
        for i in range(8):
            val = (val << 8) | data[offset + 1 + i]
        return val, 9

    # 低位部分
    low_mask = (1 << (8 - additional)) - 1
    val = first & low_mask

    # 读取额外字节（大端拼接）
    consumed = 1
    for i in range(additional):
        val = (val << 8) | data[offset + consumed]
        consumed += 1

    return val, consumed


def read_encoded_bit(data: bytes, num_bits: int, lsb_first: bool = False):
    consumed = (num_bits + 7) // 8
    bits = []
    for i in range(num_bits):
        byte_index = i // 8
        bit_index_in_byte = i % 8
        if byte_index >= len(data):
            # 如果数据不足，用 0 补齐
            bits.append('0')
            continue
        b = data[byte_index]
        if lsb_first:
            # 低位优先：bit0 对应 文件1
            bit = (b >> bit_index_in_byte) & 1
        else:
            # 高位优先：bit7 对应 文件1（即把字节里的位顺序反过来）
            bit = (b >> (7 - bit_index_in_byte)) & 1
        bits.append('1' if bit else '0')
    return "".join(bits), consumed


def parse_folder(data: bytes, idx: int, num: int, node: Z7TreeNode):
    num_coders, consumed = uint64(data, idx)
    coder_node = Z7TreeNode(idx, f'[{dec(num)}]NumCoders', ValueType.DECIMAL, num_coders, data[idx:idx + consumed])
    node.add_child(coder_node)
    idx += consumed
    context['num_coders'] = num_coders
    coder_list = []
    context["coder_list"] = coder_list
    num_in_streams_total = 0
    num_out_streams_total = 0
    for coder in range(num_coders):
        coder_dict = {}
        coder_list.append(coder_dict)
        codec_id_size, is_complex_coder, there_are_attributes = data[idx] & 0x0F, bool((data[idx] >> 4) & 1), bool((data[idx] >> 5) & 1)
        coder_node.add_child(Z7TreeNode(idx, f'[{dec(num)}][{dec(coder)}]CodecIdSize={dec(codec_id_size)},'
                f'IsComplexCoder={is_complex_coder},ThereAreAttributes={there_are_attributes}', ValueType.STRING, None, data[idx:idx + 1]))
        idx += 1
        codec_id = data[idx:idx + codec_id_size]
        coder_dict["codec_id"] = codec_id
        coder_dict["is_complex_coder"] = is_complex_coder
        codec_id_name = CODER_IDS.get(codec_id, "<UNKNOWN_CODER>")
        coder_node.add_child(Z7TreeNode(idx, f'[{dec(num)}][{dec(coder)}]CodecId', ValueType.STRING, codec_id_name, data[idx:idx + codec_id_size]))
        idx += codec_id_size
        if is_complex_coder:
            num_in_streams, consumed = uint64(data, idx)
            coder_node.add_child(Z7TreeNode(idx, f'NumInStreams[{dec(num)}][{dec(coder)}]', ValueType.DECIMAL, num_in_streams, data[idx:idx + consumed]))
            num_in_streams_total += num_in_streams
            coder_dict["num_in_streams"] = num_in_streams
            idx += consumed
            num_out_streams, consumed = uint64(data, idx)
            coder_node.add_child(Z7TreeNode(idx, f'NumOutStreams[{dec(num)}][{dec(coder)}]', ValueType.DECIMAL, num_out_streams, data[idx:idx + consumed]))
            num_out_streams_total += num_out_streams
            coder_dict["num_out_streams"] = num_out_streams
            idx += consumed
        else:
            num_in_streams_total += 1
            num_out_streams_total += 1
        # ? 这里有格式BUG，有时候会带附加属性
        if there_are_attributes:
            properties_size, consumed = uint64(data, idx)
            coder_node.add_child(Z7TreeNode(idx, f'PropertiesSize[{dec(num)}][{dec(coder)}]', ValueType.DECIMAL, properties_size, data[idx:idx + consumed]))
            idx += consumed
            properties = data[idx:idx + properties_size]
            coder_dict["properties"] = properties
            prop_str = ""
            if codec_id == b'\x03\x01\x01':  # LZMA (LZMA1)
                # props 应包含 5 字节属性 (1 byte: lc/lp/pb, 4 bytes: dict size little-endian)
                if len(properties) == 0:
                    # 若没有 props，则使用 liblzma 的默认设置（可能失败）
                    filters = [{"id": lzma.FILTER_LZMA1}]
                    prop_str = ""
                else:
                    first = properties[0]
                    # literal context bits, 字面量的上下文位数， 0-8
                    lc = first % 9
                    rem = first // 9
                    # literal position bits， 字面量的位置位数， 0-4
                    lp = rem % 5
                    # position bits 位置状态位数， 0-4
                    pb = rem // 5
                    if len(properties) < 5:
                        prop_str = f"lc={lc},lp={lp},pb={pb}"
                        filters = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb}]
                    # 字典大小
                    else:
                        dict_size = int.from_bytes(properties[1:5], 'little')
                        prop_str = f"lc={lc},lp={lp},pb={pb},dictSize={dict_size:X}"
                        filters = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}]
                coder_dict["filters"] = filters

            elif codec_id == b'\x21':
                if len(properties) == 0:
                    # 若没有 props，则使用 liblzma 的默认设置（可能失败）
                    filters = [{"id": lzma.FILTER_LZMA2}]
                    prop_str = ""
                else:
                    dictionarySizeBits = int(properties[0]) & 0xFF
                    if (dictionarySizeBits & ~0x3f) != 0 or dictionarySizeBits > 40:
                        prop_str = "invalid"
                        filters = []
                    else:
                        if dictionarySizeBits == 40:
                            dict_size = 0xFFFFFFFF
                        else:
                            dict_size = (2 | dictionarySizeBits & 0x1) << (dictionarySizeBits // 2 + 11);
                        prop_str = F"dictSize={dict_size:X}"
                        filters = [{"dict_size": dict_size}]
                coder_dict["filters"] = filters

            elif codec_id in (b'\x06\xf1\x07\x01', b'\x06\xF1\x07\x01'): # 7zAES
                um_cycles_power, salt, iv = parse_aes_props(properties)
                coder_dict["aes_arguments"] = um_cycles_power, salt, iv
                prop_str = f"UmCyclesPower={um_cycles_power}, salt={salt}, IV={''.join(f'{s:02X}' for s in iv)}"

            elif codec_id == b'\x03\x04\x01': #ppmd
                if len(properties) != 5:
                    continue
                order = properties[0]
                memSize, = struct.unpack("<I", properties[1:])
                coder_dict["ppmd_arguments"] = order, memSize
                prop_str = f"order={dec(order)}, memSize={dec(memSize)}"


            coder_node.add_child(Z7TreeNode(idx, f'Properties[{dec(num)}][{dec(coder)}]', ValueType.STRING, prop_str, data[idx:idx + properties_size]))
            idx += properties_size


    num_bind_pairs = num_out_streams_total - 1
    for nbp in range(num_bind_pairs):
        in_index, consumed = uint64(data, idx)
        node.add_child(Z7TreeNode(idx, f'InIndex[{dec(nbp)}]', ValueType.ADDR, in_index, data[idx:idx + consumed]))
        idx += consumed
        out_index, consumed = uint64(data, idx)
        node.add_child(Z7TreeNode(idx, f'OutIndex[{dec(nbp)}]', ValueType.ADDR, out_index, data[idx:idx + consumed]))
        idx + consumed

    num_packed_streams = num_in_streams_total - num_bind_pairs
    if num_packed_streams > 1:
        skip = 0
        index = []
        for nps in range(num_packed_streams):
            n_index, consumed = uint64(data, idx)
            index.append(n_index)
            skip += consumed
        node.add_child(Z7TreeNode(idx, f'Index[{dec(num_packed_streams)}]', ValueType.UINT64ARRAY, index, data[idx:idx + skip]))
        idx += skip
    return idx


def parse_signature_header(data: bytes, node: Z7TreeNode):
    head = Z7TreeNode(0, "SignatureHeader", ValueType.RANGE, [0, 31], data[0:SHL], SHL)

    magic = data[:6]
    if magic != MAGIC:
        raise ValueError("不是有效的 7z 文件")

    head.add_child(Z7TreeNode(0, "Magic", ValueType.STRING, "'7z'BCAF271C", magic))
    version = struct.unpack("<BB", data[6:8])
    head.add_child(Z7TreeNode(6, "Version", ValueType.STRING, f"{dec(version[0])}.{dec(version[1])}", data[6:8]))
    if version[0] != 0 or version[1] > 4:
        raise ValueError("不支持的 7z 版本")
    context["version"] = version
    start_header_crc, = struct.unpack("<I", data[8:12])
    next_header_offset, = struct.unpack("<Q", data[12:20])
    next_header_size, = struct.unpack("<Q", data[20:28])
    next_header_crc, = struct.unpack("<I", data[28:32])

    context["version"] = version
    head.add_child(Z7TreeNode(8, "StartHeaderCRC", ValueType.UINT32, start_header_crc, data[8:12]))
    head.add_child(Z7TreeNode(12, "NextHeaderOffset", ValueType.ADDR, next_header_offset, data[12:20]))
    head.add_child(Z7TreeNode(20, "NextHeaderSize", ValueType.UINT64, next_header_size, data[20:28]))
    head.add_child(Z7TreeNode(28, "NextHeaderCRC", ValueType.UINT32, next_header_crc, data[28:32]))
    node.add_child(head)
    return SHL + next_header_offset, next_header_size


def parse_next_header(data: bytes, idx: int, end: int, node: Z7TreeNode = None) -> int:
    if node is None:
        raise ValueError('Struct Fail.')
    while idx < end:
        b = data[idx]
        name = NODE_IDS.get(b, None)
        this = Z7TreeNode(idx, f'ID: {name}', ValueType.BYTE, b, data[idx:idx + 1], 1)
        idx += 1
        node.add_child(this)
        if name is None:
            print_root_tree(node)
            raise ValueError(f"Unknown ID={b:02X}.")

        if b == 0x00:  # kEnd
            node = node.parent
            break

        elif b == 0x01:  # kHadder
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x02:  # kArchiveProperties # not tested
            property_type = data[idx]
            this.add_child(Z7TreeNode(idx, 'PropertyType', ValueType.BYTE, property_type, None, 1))
            idx += 1
            if property_type != 0:
                property_size, consumed = uint64(data, idx)
                this.add_child(Z7TreeNode(idx, 'PropertySize', ValueType.UINT64, property_size, data[idx:idx + consumed]))
                idx += consumed
                if property_size > 0:
                    this.add_child(Z7TreeNode(idx, 'PropertyData', ValueType.STRING, bytes2string(data[idx:idx + property_size]), data[idx:property_size]))
                    idx += property_size

        elif b == 0x03:  # kAdditionalStreamsInfo
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x04:  # kMainStreamsInfo
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x05:  # kFilesInfo
            num_files, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'NumFiles', ValueType.DECIMAL, num_files, data[idx:idx + consumed]))
            context["num_files"] = num_files
            idx += consumed
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x06:  # kPackInfo
            pack_pos, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'PackPos', ValueType.ADDR, pack_pos, data[idx:idx + consumed]))
            idx += consumed
            context["pack_pos"] = pack_pos
            num_pack_streams, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'NumPackStreams', ValueType.DECIMAL, num_pack_streams, data[idx:idx + consumed]))
            idx += consumed
            context["num_pack_streams"] = num_pack_streams
            # 0x09 kSize, 0x0A kCRC, kEnd
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x07:  # kUnpackInfo
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x08:  # kSubStreamsInfo
            idx = parse_next_header(data, idx, end, this)

        elif b == 0x09:  # kSize
            parent_value = this.parent.value
            if parent_value == 0x06: # kPackInfo
                number = context.get("num_pack_streams")
                node_names = ['PackSizes', "pack_sizes"]
            elif parent_value == 0x08: #kSubStreamsInfo
                number = sum(context.get("num_unpack_streams_in_folders")) - 1
                node_names = ['SubUnpackSizes', "sub_unpack_sizes"]
            else:
                raise ValueError("Unknown Parent ID={parent_value:02X}.")
            pack_sizes = []
            skip = 0
            for num in range(number):
                pack_size, consumed = uint64(data, idx + skip)
                pack_sizes.append(pack_size)
                skip += consumed

            this.add_child(Z7TreeNode(idx, node_names[0], ValueType.UINT64ARRAY, pack_sizes, data[idx:idx + skip]))
            if parent_value == 0x08:
                # 补充省略的最后一个子文件解压后大小
                pack_sizes.append(sum(context["unpack_size"]) - sum(pack_sizes))
            context[node_names[1]] = pack_sizes
            idx += skip

        elif b == 0x0A:  # kCRC
            parent_value = this.parent.value
            num_defined:int = -1
            if parent_value == 0x06: # kPackInfo
                num_defined = context.get("num_pack_streams")
            elif parent_value == 0x07:
                num_defined = context.get("num_folders")
            elif parent_value == 0x08:
                num_streams = context.get("num_unpack_streams_in_folders")
                if num_streams is None:
                    num_defined = context.get("num_folders")
                else:
                    num_defined = sum(num_streams)
            else:
                raise ValueError(f"Unknown Parent ID={parent_value:02X}.")

            all_are_defined = data[idx]
            this.add_child(Z7TreeNode(idx, 'AllAreDefined', ValueType.BYTE, all_are_defined, data[idx:idx + 1]))
            idx += 1
            if num_defined == 0:
                continue

            if all_are_defined == 0:
                crc_defined, consumed = read_encoded_bit(data[idx:], num_defined)
                this.add_child(Z7TreeNode(idx, 'Defined', ValueType.STRING, crc_defined, data[idx:idx + consumed]))
                context["crc_defined"] = crc_defined
                idx += consumed
            else:
                crcs = []
                for num in range(num_defined):
                    crc, = struct.unpack("<I", data[idx + num * 4:idx + num * 4 + 4])
                    crcs.append(crc)
                this.add_child(Z7TreeNode(idx, 'CRCs', ValueType.UINT32ARRAY, crcs, data[idx:idx + num_defined * 4 + 4]))
                context["crcs"] = crcs
                idx += num_defined * 4

        elif b == 0x0B:  # kFolder
            num_folders, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'NumFolders', ValueType.DECIMAL, num_folders, data[idx:idx + consumed]))
            idx += consumed
            context["num_folders"] = num_folders
            external = data[idx]
            this.add_child(Z7TreeNode(idx, 'External', ValueType.STRING,
                f"{external} ({'Folders[NumFolders]' if external == 0 else 'DataStreamIndex'})", data[idx:idx + 1], 1))
            idx += 1
            if external == 0:
                for num in range(num_folders):
                    idx = parse_folder(data, idx, num, this)
            else:
                data_stream_index, consumed = uint64(data, idx)
                this.add_child(Z7TreeNode(idx, 'DataStreamIndex', ValueType.DECIMAL, data_stream_index, data[idx:idx + consumed]))
                idx += consumed

        elif b == 0x0C:  # kCodersUnpackSize
            num_coders = context.get('num_coders')
            skip = 0
            unpack_sizes = []
            for num in range(num_coders):
                unpack_size, consumed = uint64(data, idx + skip)
                unpack_sizes.append(unpack_size)
                skip += consumed
            this.add_child(Z7TreeNode(idx, 'UnPackSize', ValueType.UINT64ARRAY, unpack_sizes, data[idx:idx + skip]))
            context["unpack_size"] = unpack_sizes
            idx += skip

        elif b == 0x0D: # kNumUnPackStream
            num_folders = context.get("num_folders")
            skip = 0
            num_unpack_streams_in_folders = []
            for num in range(num_folders):
                num_unpack_streams, consumed = uint64(data, idx)
                num_unpack_streams_in_folders.append(num_unpack_streams)
                skip += consumed
            this.add_child(Z7TreeNode(idx, 'NumUnPackStreamsInFolders', ValueType.UINT64ARRAY, num_unpack_streams_in_folders, data[idx:idx + skip]))
            context["num_unpack_streams_in_folders"] = num_unpack_streams_in_folders
            idx += skip

        elif b == 0x0E: # kEmptyStream，未测试
            num_files = context.get("num_files")
            bits_len, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'BitsLength', ValueType.HEX, bits_len, data[idx:idx + consumed]))
            idx += consumed
            is_empty_stream, _ = read_encoded_bit(data[idx:idx + bits_len], num_files)
            this.add_child(Z7TreeNode(idx, 'IsEmptyStream', ValueType.STRING, is_empty_stream, data[idx:idx + consumed]))
            idx += bits_len
            context["is_empty_stream"] = is_empty_stream

        elif b == 0x0F: # kEmptyFile，未测试
            is_empty_stream = context["is_empty_stream"]
            bits_len, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'BitsLength', ValueType.HEX, bits_len, data[idx:idx + consumed]))
            idx += consumed
            is_empty_file, _ = read_encoded_bit(data[idx:idx + bits_len], is_empty_stream.count('1'))
            this.add_child(Z7TreeNode(idx, 'IsEmptyFile', ValueType.STRING, is_empty_file, data[idx:idx + consumed]))
            idx += bits_len
            context["is_empty_file"] = is_empty_file

        elif b == 0x10: # kAnti，未测试
            is_empty_stream = context["is_empty_stream"]
            bits_len, consumed = uint64(data, idx)
            this.add_child(Z7TreeNode(idx, 'BitsLength', ValueType.HEX, bits_len, data[idx:idx + consumed]))
            idx += consumed
            is_anti_file, _ = read_encoded_bit(data[idx:idx + bits_len], is_empty_stream.count('1'))
            this.add_child(Z7TreeNode(idx, 'IsAntiFile', ValueType.STRING, is_anti_file, data[idx:idx + consumed]))
            idx += bits_len
            context["is_anti_file"] = is_anti_file

        elif b == 0x11:  # kName
            # 文件名属性的开头是一个字节 0 (表示是否有外部文件)
            external = data[idx]
            this.add_child(Z7TreeNode(idx, 'External', ValueType.DECIMAL, external, data[idx:idx + 1]))
            idx += 1
            if external != 0:
                data_index, consumed = uint64(data, idx)
                this.add_child(Z7TreeNode(idx, 'DataIndex', ValueType.UINT64, external, data[idx:idx + consumed]))
                idx += consumed

            num_files = context.get("num_files")
            filenames = []
            is_empty_stream = context.get("is_empty_stream", "".rjust(num_files, "0"))
            is_empty_file = context.get("is_empty_file", "".rjust(len(is_empty_stream), "0"))
            is_anti_file = context.get("is_anti_file", "".rjust(len(is_empty_stream), "0"))
            # 名字部分是 UTF-16LE
            flag = ""
            for f in range(num_files):
                filename, consumed = u16le_str(data, idx)
                if is_empty_stream[f] == '0':
                    flag = "F"
                else:
                    if is_empty_file[f] == '0':
                        flag = "D"
                    else:
                        flag = "0"
                    if is_anti_file[f] == '1':
                        flag += "X"
                this.add_child(Z7TreeNode(idx, f'Name[{f}]', ValueType.STRING, f'{filename} ({flag})', data[idx:idx + consumed]))
                if flag == "F":
                    filenames.append(filename)
                idx += consumed
            context["filenames"] = filenames

        elif b == 0x12 or b == 0x13 or b == 0x14:  # kCTime, kATime, kMTime
            num_files = context.get("num_files")
            all_are_defined = data[idx]
            this.add_child(Z7TreeNode(idx, 'AllAreDefined', ValueType.BYTE, all_are_defined, data[idx:idx + 1]))
            idx += 1
            if all_are_defined == 0:
                time_defined, consumed = read_encoded_bit(data[idx:], num_files)
                this.add_child(Z7TreeNode(idx, 'TimeDefined', ValueType.STRING, time_defined, data[idx:idx + consumed]))
                idx += consumed
            external = data[idx]
            this.add_child(Z7TreeNode(idx, 'External', ValueType.BYTE, external, data[idx:idx + 1]))
            idx += 1
            if external != 0:
                data_index, consumed = uint64(data, idx)
                this.add_child(Z7TreeNode(idx, 'DataIndex', ValueType.UINT64, external, data[idx:idx + consumed]))
                idx += consumed

            version = context.get("version")
            for t in range(num_files):
                if version[1] >= 3:
                    nano, = struct.unpack("<Q", data[idx:idx + 8])
                    consumed = 8
                else:
                    nano, consumed = uint64(data, idx)

                time = nano1601(nano)
                this.add_child(Z7TreeNode(idx, 'Time', ValueType.STRING, time, data[idx:idx + 8]))
                idx += consumed

        elif b == 0x15:  # kAttributes
            all_are_defined = data[idx]
            this.add_child(Z7TreeNode(idx, 'AllAreDefined', ValueType.BYTE, all_are_defined, data[idx:idx + 1]))
            idx += 1
            num_files = context.get("num_files")
            if all_are_defined == 0:
                attributes_are_defined, consumed = read_encoded_bit(data[idx:], num_files)
                this.add_child(Z7TreeNode(idx, 'AttributesAreDefined', ValueType.STRING, attributes_are_defined, data[idx:idx + consumed]))
                idx += consumed
            external = data[idx]
            this.add_child(Z7TreeNode(idx, 'External', ValueType.BYTE, external, data[idx:idx + 1]))
            idx += 1
            if external != 0:
                data_index, consumed = uint64(data, idx)
                this.add_child(Z7TreeNode(idx, 'DataIndex', ValueType.UINT64, data_index, data[idx:idx + consumed]))
                idx += consumed
            for t in range(num_files):
                win_attr, = struct.unpack("<I", data[idx:idx + 4])
                str_attrs = attributes_to_readable(win_attr)
                this.add_child(Z7TreeNode(idx, 'Attributes', ValueType.STRING, f'{str_attrs}[{win_attr:08X}]', data[idx:idx + 4]))
                idx += 4

        elif b == 0x16: # kComment
            continue    # NOTHING

        elif b == 0x17: # kEncodedHeader 未测试
            context["is_encoded_header"] = True
            continue

        elif b == 0x18:  # kStartPos, not defined
            start_pos, = struct.unpack("<Q", data[idx:idx + 8])
            this.add_child(Z7TreeNode(idx, 'StartPos (not defined)', ValueType.ADDR, start_pos, data[idx:idx + 8]))
            idx += 8

        elif b == 0x19:  # kDummy
            skip = data[idx]
            this.add_child(Z7TreeNode(idx, f'Dummy[{skip}]', ValueType.BYTEARRAY, data[idx:idx + skip], data[idx:idx + skip]))
            idx += skip + 1

    return idx


def parse_7z_header(data: bytes, start: int, size: int, node: Z7TreeNode):
    end = start + size
    head = Z7TreeNode(start, "Header", ValueType.RANGE, [start, end - 1], data[start:end], size)
    node.add_child(head)

    # Step 3: 扫描节点
    idx = parse_next_header(data, start, end, head)
    if idx < end:
        head.add_child(Z7TreeNode(start, "UNKNOWN HEAD", ValueType.RANGE, [idx, end - 1], data[idx:end]))
    if end < len(data):
        node.add_child(Z7TreeNode(start, "UNKNOWN DATA", ValueType.RANGE, [end, len(data) - 1], data[end:]))

    return SHL, data[SHL:start]


# ---------- 主解码函数 ----------
def decode_packed_stream(this: Z7TreeNode, packed_data: bytes, eos: bool, password: str = None) -> (bytes, Z7TreeNode):
    """
    解码 packed_data，coders_info 是按 7z header 解析出的 coder 列表（顺序为 header 里出现的顺序）。
    每个 coder: {'id': bytes, 'props': bytes}
    7z 的 filter 链应用是反向的：要从 packed_data 开始按 coders_info 的逆序"反向应用"每个 coder。
    支持: LZMA (id b'\\x03\\x01\\x01'), LZMA2 (b'\\x21'), BCJ x86 (b'\\x03\\x03\\x01\\x03' 示例),
             BZIP2 (b'\\x04'), AES (常见 id b'\\x06\\xf1\\x07\\x01' 或变体)
    """
    coder_list = context["coder_list"]
    data = packed_data  # 当前数据，逐层解开（从最外层到最内层）
    for n, coder_dict in enumerate(coder_list):
        codec_id: bytes = coder_dict['codec_id']
        properties: bytes = coder_dict.get('properties', b'')

        if codec_id == b'\x03\x01\x01':  # LZMA (LZMA1)
            filters = coder_dict["filters"]
            if eos:
                data = lzma.decompress(data, format=lzma.FORMAT_RAW, filters=filters)
            else:
                decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
                data = decompressor.decompress(data) # has not EOS

        elif codec_id == b'\x21' or codec_id == b'\x02\x21':  # LZMA2 (some parsers use different ID forms)
            # LZMA2 不一定需要 props
            filters = [{"id": lzma.FILTER_LZMA2}]
            data = lzma.decompress(data, format=lzma.FORMAT_RAW, filters=filters)

        elif codec_id == b'\x03\x03\x01\x03' or codec_id.startswith(b'\x03\x03'):  # BCJ / x86 filter (heuristic)
            # BCJ 是一个预处理滤镜 -> 用 lzma filters 支持的 X86 filter
            data = lzma.decompress(data, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_X86}])

        elif codec_id in (b'\x04\x02\x02', b'\x04'):  # BZip2
            # BZip2 在 7z 中是裸 BZ2 数据
            data = bz2.decompress(data)

        elif codec_id in (b'\x06\xf1\x07\x01', b'\x06\xF1\x07\x01'):  # 常见的 7z AES coder id (字节序/大小写写法差异)
            # AES: 先解密，再继续下一层
            if password is None:
                raise ValueError("AES-encrypted stream requires a password")
            # 解析 props -> (nCyclesPower, salt, iv)
            num_cycles_power, salt, iv = coder_dict["aes_arguments"]
            key = derive_7z_aes_key(password, salt, num_cycles_power)
            data = aes256_cbc_decrypt(data, key, iv)

        elif codec_id == b'\x03\x04\x01': #ppmd
            order, mem = coder_dict["ppmd_arguments"]
            sizes = context.get("unpack_size")
            ppmd_decoder = pyppmd.Ppmd7Decoder(order, mem)
            data = ppmd_decoder.decode(data, sizes[n])

        elif codec_id != b'\x00':  # not Copy
            codec_id_name = CODER_IDS.get(codec_id, "<UNKNOWN_CODER>")
            raise NotImplementedError(f"Unsupported coder id: {codec_id.hex()} ({codec_id_name})")


        if not this is None:
            child = Z7TreeNode(0, f"decode[{CODER_IDS[codec_id]}]", ValueType.RANGE, [0, len(data) - 1], data)
            this.add_child(child)
            this = child
    # 最终 data 是解码后的原始明文（如果链完整且每步成功）
    return data, this


def parse_aes_props(properties: bytes):
    num_cycles_power = properties[0] & 0x3F
    salt_size = properties[0] & 0x80
    iv_size = properties[0] & 0x40
    iv = None
    salt = None
    if iv_size:
        iv_size = (properties[1] & 0x0F) + 1
        iv = properties[len(properties) - iv_size:]
    if salt_size:
        salt_size = (properties[1] & 0xF0) + 1
        salt = properties[2:salt_size + 2]
    return num_cycles_power, salt, iv


def derive_7z_aes_key(password: str, salt: bytes, num_cycles_power: int) -> bytes:
    """
    按 7-Zip 的 CKeyInfo::CalcKey 风格生成 AES key:
      - password 转为 UTF-16LE bytes
      - 对 i = 0..(1<<num_cycles_power)-1:
          sha.update(salt); sha.update(password_bytes); sha.update(i as little-endian 8 bytes)
      - 最后返回 sha.digest() (32 bytes)
    参考：7-Zip 源码 / 社区分析.
    """
    if salt is None:
        salt = b''
    pw = password.encode('utf-16le')
    rounds = 1 << num_cycles_power
    sha = hashlib.sha256()
    # 为避免生成一个巨大的中间 buffer，我们逐轮 update
    for i in range(rounds):
        sha.update(salt)
        sha.update(pw)
        sha.update(i.to_bytes(8, 'little'))
    return sha.digest()  # 32 bytes

# ---------- AES 解密（CBC+PKCS7） ----------
def aes256_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    if len(iv) != 16:
        if len(iv) == 8: # for 7z 9.20, format 0.3
            iv = iv + bytes(8)
        else:
            raise ValueError("AES-CBC IV must be 16 or 8 bytes")
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = cipher.decrypt(ciphertext)
    pt = unpad_pkcs7(pt)
    return pt


def unpad_pkcs7(data: bytes) -> bytes:
    """去掉 PKCS#7 填充（7z 在 AES-CBC 下使用 PKCS#7）"""
    if not data:
        return data
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        # 可能没有填充（或格式不对），直接返回原数据以便上层处理错误
        return data
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        # 填充不一致，仍返回原始（上层可判断）
        return data
    return data[:-pad_len]


def err_input():
    print("Usage: python 7zdec.py filepath\ndefault='test.7z'")


def get_input(argv):
    # 使用 getopt 解析命令行参数
    try:
        opts, args = getopt.getopt(argv, "p:h", ["password=", "help"])
    except getopt.GetoptError:
        err_input()
        sys.exit(2)

    password = ""
    for opt, arg in opts:
        if opt in ("-h", "--help"):
            err_input()
            sys.exit(0)
        elif opt in ("-p", "--password"):
            password = arg.lower()

    return password, args[0]


def main():

    _password, _args = get_input(sys.argv[1:])

    with (open(_args, "rb") as f):
        data = f.read()
        root = Z7TreeNode(None, _args, ValueType.RANGE, [0, len(data) - 1], None, len(data))
        try:
            next_header_offset, next_header_size = parse_signature_header(data, root)
            _,_ = parse_7z_header(data, next_header_offset, next_header_size, root)
            pack_pos = context.get("pack_pos", 0) + SHL
            pack_sizes = context.get("pack_sizes", [])

            if context.get("is_encoded_header"):
                pack_stream = data[pack_pos:pack_pos + pack_sizes[0]]
                encoded_node = Z7TreeNode(pack_pos, "PACKED-HEAD", ValueType.RANGE, [pack_pos, pack_pos + pack_sizes[0] - 1],
                                          pack_stream)
                root.add_child(encoded_node)
                unpacked_stream, _ = decode_packed_stream(None, pack_stream, False, _password)
                # decoded_node = Z7TreeNode(0, "UNPACKED-HEAD", None, None, unpacked_stream)
                # root.add_child(decoded_node)
                _, _ = parse_7z_header(unpacked_stream, 0, len(unpacked_stream), encoded_node)
                pack_pos = context.get("pack_pos", 0) + SHL
                pack_sizes = context.get("pack_sizes", [])
                ## TODO join root2 to root

            num_files = context["num_files"]
            filenames = context.get("filenames")
            sub_unpack_sizes = context.get("sub_unpack_sizes", None)
            file_num = 0
            for n, pack_size in enumerate(pack_sizes, 0):
                pack_stream = data[pack_pos:pack_pos + pack_size]
                encoded_node = Z7TreeNode(pack_pos, f"PACKED[{n}]", ValueType.RANGE, [pack_pos, pack_pos + pack_size - 1], pack_stream)
                root.add_child(encoded_node)
                unpacked_stream, unpacked_node = decode_packed_stream(encoded_node, pack_stream, False, _password) # LZMA mast eos=False
                ofs = 0
                while ofs < len(unpacked_stream):
                    if sub_unpack_sizes is None:
                        sub_unpack_sizes = [len(unpacked_stream)]
                    file_name = filenames[file_num] if file_num < len(filenames) else None
                    decoded_node = Z7TreeNode(ofs, file_name, None, None, unpacked_stream[ofs:sub_unpack_sizes[file_num]])
                    ofs += sub_unpack_sizes[file_num]
                    file_num += 1
                    unpacked_node.add_child(decoded_node)
                pack_pos += pack_size
        finally:
            print_tree(root)


if __name__ == "__main__":
    context = {}
    main()