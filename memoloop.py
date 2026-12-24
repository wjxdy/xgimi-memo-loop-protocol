"""XGIMI Memo Loop（极米记得 L1）协议的编解码。只用标准库，不含任何连接代码。

三条逻辑通道，对应 iOS ExternalAccessory 的三个协议名：
    jd.iap2.protocol02  控制：命令、状态、设置
    jd.iap2.protocol01  实时流：连着时边录边传
    jd.iap2.protocol03  离线流：断开期间录的，连上后补传
字段说明见 docs/protocol.md。
"""
import json
import struct

FRAME = 40          # 每帧 Opus 定长 40 字节
FRAME_MS = 20       # 每帧 20 毫秒
SAMPLE_RATE = 16000
FRAGMENT = 512      # 控制消息超过这个长度就拆片

# TLV 类型
T_TEXT, T_U32, T_TIME, T_JSON, T_RESULT, T_U16, T_U8 = 2, 3, 4, 5, 6, 7, 8


# ---------- 控制通道 ----------
def u8(v):
    return bytes([T_U8, 0, 0, 1, v])


def tlv(kind, value):
    return bytes([kind]) + len(value).to_bytes(3, 'big') + value


def encode(cmd, body=b'', seq=1, flags=1):
    """一条控制消息 → 要写进 protocol02 的字节（必要时自动拆片）。"""
    head = b'\xfa' + (len(body) + 9).to_bytes(3, 'big') + bytes([seq & 0xff, flags, cmd])
    out, room = b'', FRAGMENT - 9
    for i in range(0, max(len(body), 1), room):
        part = head + body[i:i + room]
        out += part + struct.pack('>H', sum(part) & 0xffff)
    return out


def tlvs(body):
    """载荷 → [(类型, 值)]，值按类型转好；认不出来的（如 0xa2 的日志）原样放在类型 None 下。"""
    out, i = [], 0
    while i + 4 <= len(body):
        kind, n = body[i], int.from_bytes(body[i + 1:i + 4], 'big')
        v = body[i + 4:i + 4 + n]
        if not 1 <= kind <= 8 or len(v) != n:
            return [(None, body)]
        if kind in (T_U32, T_TIME, T_RESULT, T_U16, T_U8):
            v = int.from_bytes(v, 'big')
        elif v[:1] == b'{':
            try:
                v = json.loads(v.rstrip(b'\0'))
            except ValueError:
                pass
        elif kind == T_TEXT:
            v = v.rstrip(b'\0').decode('utf-8', 'replace')
        out.append((kind, v))
        i += 4 + n
    return out if i == len(body) else [(None, body)]


def quiet_hours(*slots, days=127):
    """命令 3b 的载荷：每段 ('23:00', '07:00') 不录音，可跨零点；不给就是关掉。
    days 是星期位图，周日 1、周一 2 … 周六 64，跨零点时算开始那天。会替换手环里原来的全部时段。"""
    def sec(t):
        h, mi = map(int, t.split(':'))
        if not (0 <= h < 24 and 0 <= mi < 60):
            raise ValueError('时间要在 00:00～23:59：%s' % t)
        return h * 3600 + mi * 60
    out = [{'w': days, 's': sec(a), 'e': sec(b)} for a, b in slots]
    if len(out) > 8 or not 1 <= days <= 127 or any(x['s'] == x['e'] for x in out):
        raise ValueError('最多 8 段，星期 1～127，开始和结束不能相同')
    d = json.dumps({'pver': 2, 'enabled': int(bool(out)), 'slots': out}, separators=(',', ':'))
    return tlv(T_JSON, d.encode() + b'\0')


class Control:
    """控制通道的流式解析：feed(字节) → [(cmd, flags, seq, 载荷)]。校验错的字节会跳过。"""

    def __init__(self):
        self.buf, self.part, self.key = b'', b'', None

    def feed(self, data):
        out = []
        self.buf += data
        while True:
            i = self.buf.find(b'\xfa')
            if i < 0:
                self.buf = b''
                return out
            self.buf = self.buf[i:]
            if len(self.buf) < 9:
                return out
            total, key = int.from_bytes(self.buf[1:4], 'big'), self.buf[1:7]
            if not 9 <= total < 65536:
                self.buf = self.buf[1:]
                continue
            if key != self.key:
                self.part, self.key = b'', key
            size = min(FRAGMENT, total - len(self.part))
            if len(self.buf) < size:
                return out
            msg = self.buf[:size]
            if sum(msg[:-2]) & 0xffff != struct.unpack('>H', msg[-2:])[0]:
                self.buf, self.key = self.buf[1:], None
                continue
            self.part += msg[7:-2]
            self.buf = self.buf[size:]
            if len(self.part) >= total - 9:
                out.append((msg[6], msg[5], msg[4], self.part))
                self.key = None


# ---------- 音频通道 ----------
class Frame(bytes):
    """40 字节裸 Opus。final_range 是编码端的校验值（带帧头时才有），解码后应与 OPUS_GET_FINAL_RANGE 相等。"""
    final_range = None


def _frame(raw):
    f = Frame(raw[-FRAME:])
    if len(raw) == FRAME + 9:       # 00 | 长度 BE32 | final range BE32 | Opus
        f.final_range = int.from_bytes(raw[5:9], 'big')
    return f


class Offline:
    """离线流：feed(字节) → [(这段录音开始的秒数, 消息序号, [Frame])]。"""

    def __init__(self):
        self.buf = b''

    def feed(self, data):
        out, b, i = [], self.buf + data, 0
        while True:
            i = b.find(b'\x52\x32', i)
            if i < 0:
                self.buf = b[-1:] if b[-1:] == b'\x52' else b''
                return out
            if len(b) < i + 12:
                break
            size, seq, n = struct.unpack('>HHB', b[i + 2:i + 7])
            if not n or size not in (n * (FRAME + 2), n * (FRAME + 11)):
                i += 2
                continue
            if len(b) < i + 12 + size:
                break
            step = size // n
            raw = [b[i + 12 + k * step:i + 12 + (k + 1) * step] for k in range(n)]
            if any(int.from_bytes(r[:2], 'little') != step - 2 for r in raw):
                i += 2
                continue
            out.append((struct.unpack('>I', b[i + 7:i + 11])[0], seq, [_frame(r[2:]) for r in raw]))
            i += 12 + size
        self.buf = b[i:]
        return out


class Live:
    """实时流：feed(字节) → [(秒数, [8 个 Frame])]。"""
    HEAD = b'\x52\x91\x00\x00\x09\xff\x08'

    def __init__(self):
        self.buf = b''

    def feed(self, data):
        out, b, i = [], self.buf + data, 0
        while True:
            i = b.find(self.HEAD, i)
            if i < 0:
                keep = next((k for k in range(len(self.HEAD) - 1, 0, -1) if b.endswith(self.HEAD[:k])), 0)
                self.buf = b[len(b) - keep:] if keep else b''
                return out
            if len(b) < i + 17:
                break
            step = FRAME + 9 if b[i + 12:i + 17] == b'\0\0\0\0\x28' else FRAME
            end = i + 12 + 8 * step
            if len(b) < end:
                break
            out.append((struct.unpack('<I', b[i + 7:i + 11])[0],
                        [_frame(b[i + 12 + k * step:i + 12 + (k + 1) * step]) for k in range(8)]))
            i = end
        self.buf = b[i:]
        return out


# ---------- 存成能播放的文件 ----------
def _crc(data):
    r = 0
    for x in data:
        r ^= x << 24
        for _ in range(8):
            r = ((r << 1) ^ 0x04c11db7 if r & 0x80000000 else r << 1) & 0xffffffff
    return r


def ogg(frames):
    """裸 Opus 帧 → 标准 .opus 文件内容，ffmpeg / VLC 直接能放。"""
    out = []

    def page(packets, granule, flag):
        d = (b'OggS\0' + struct.pack('<BqIII', flag, granule, 1, len(out), 0) + bytes([len(packets)])
             + bytes(len(p) for p in packets) + b''.join(packets))
        out.append(d[:22] + struct.pack('<I', _crc(d)) + d[26:])

    page([b'OpusHead' + struct.pack('<BBHIhB', 1, 1, 0, SAMPLE_RATE, 0, 0)], 0, 2)
    page([b'OpusTags' + struct.pack('<I', 8) + b'memoloop' + struct.pack('<I', 0)], 0, 0)
    for i in range(0, len(frames), 200):
        chunk = frames[i:i + 200]
        page(chunk, (i + len(chunk)) * 960, 4 if i + 200 >= len(frames) else 0)
    return b''.join(out)
