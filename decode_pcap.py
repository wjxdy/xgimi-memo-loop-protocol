#!/usr/bin/env python3
"""把 iPhone 蓝牙抓包（pcapng）还原成控制命令和录音。

    python3 decode_pcap.py capture.pcapng                # 打印控制命令
    python3 decode_pcap.py capture.pcapng --audio out/   # 再把录音存成 .opus

需要 tshark（Wireshark 自带）。默认遮住序列号和蓝牙地址，--raw 才显示原值。
"""
import argparse
import collections
import datetime
import pathlib
import subprocess

import memoloop as m

NAMES = {
    0x01: '握手', 0x02: '设备信息', 0x03: '校时', 0x06: '设置与电量', 0x30: '离线批次开始', 0x31: '同意接收离线批次',
    0x3b: '写定时不录音', 0x3c: '录音状态上报', 0x7b: '持续录音心跳', 0x92: '读灯和震动', 0x94: '设提示灯', 0x96: '设震动', 0x98: '剩余秒数',
    0x9a: '读定时不录音', 0x9b: '时段里临时开录', 0x9c: '开录前检查', 0x9d: '能否录音上报', 0x9e: '录音开始时间', 0x9f: '未知', 0xa1: '请求离线同步 / 开机时长', 0xa2: '设备日志',
}


def acl(path):
    """→ (时间, 方向, 链路键, RFCOMM 载荷)。抓包没录到建连过程时 tshark 认不出 RFCOMM，就自己拆。"""
    out = subprocess.run(['tshark', '-r', path, '-Y', 'bthci_acl', '-T', 'fields', '-E', 'separator=|', '-e', 'frame.time_epoch',
                          '-e', 'hci_h4.direction', '-e', 'btl2cap.payload', '-e', 'data.data', '-e', 'btrfcomm.channel'],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        t, d, l2cap, data, channel = line.split('|')
        d = '手环→手机' if int(d, 16) else '手机→手环'
        if channel:
            yield float(t), d, 'ch' + channel, bytes.fromhex(data.replace(':', ''))
            continue
        b = bytes.fromhex((l2cap or data).replace(':', ''))
        if len(b) < 4 or b[1] & 0xef != 0xef:       # 只要 UIH 帧
            continue
        n, i = b[2] >> 1, 3
        if not b[2] & 1:
            n, i = n | b[3] << 7, 4
        i += b[1] >> 4 & 1                          # 带信用值时多一个字节
        yield float(t), d, b[0] >> 2, b[i:i + n]


def iap2(path):
    """iAP2 链路包：ff 5a | 总长 BE16 | 控制 | 序号 | 确认号 | 会话 | 头校验 | 载荷 | 载荷校验。去掉重传。"""
    buf, seen = collections.defaultdict(bytes), collections.defaultdict(lambda: collections.deque(maxlen=40))
    for t, d, link, data in acl(path):
        k = (d, link)
        b = buf[k] + data
        while True:
            i = b.find(b'\xff\x5a')
            if i < 0:
                b = b[-1:]
                break
            b = b[i:]
            if len(b) < 9:
                break
            size = int.from_bytes(b[2:4], 'big')
            if size < 9 or sum(b[:9]) & 0xff:
                b = b[2:]
                continue
            if len(b) < size:
                break
            seq, session, payload = b[5], b[7], b[9:size - 1]
            if len(payload) > 2 and seq not in seen[k]:
                seen[k].append(seq)
                yield t, d, session, payload
            b = b[size:]
        buf[k] = b


def show(v, raw):
    if isinstance(v, dict) and not raw:
        return {a: '***' if a in ('sn', 'mac') else b for a, b in v.items()}
    return v.hex(' ') if isinstance(v, bytes) else v


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('pcap')
    ap.add_argument('--audio', metavar='DIR')
    ap.add_argument('--raw', action='store_true', help='显示序列号和蓝牙地址')
    a = ap.parse_args()
    ctl, live, off = (collections.defaultdict(c) for c in (m.Control, m.Live, m.Offline))
    live_frames, off_frames = [], collections.defaultdict(list)
    for t, d, session, p in iap2(a.pcap):
        if p[:2] == b'\x40\x40':                    # iAP2 自己的控制消息（认证、开会话）
            continue
        k, data = (d, session, p[:2]), p[2:]        # 前两字节是 EA 会话号，后面才是手环的数据
        if data[:1] == b'\xfa' or ctl[k].buf:
            for cmd, flags, seq, body in ctl[k].feed(data):
                name = {(0x32, 0x0e): '离线批次结束', (0x32, 1): '停录 / 开录'}.get((cmd, flags), NAMES.get(cmd, '未知'))
                when = datetime.datetime.fromtimestamp(t).strftime('%H:%M:%S.%f')[:-3]
                print(when, d, '%02x' % cmd, 'fl=%02x' % flags, 'seq=%d' % seq, name, *(show(v, a.raw) for _, v in m.tlvs(body)))
        elif d == '手环→手机':
            for _, fs in live[k].feed(data):
                live_frames += fs
            for ts, _, fs in off[k].feed(data):
                off_frames[ts] += fs
    print('实时流 %.1f 秒，离线 %d 段共 %.1f 秒' % (len(live_frames) * .02, len(off_frames), sum(map(len, off_frames.values())) * .02))
    if a.audio:
        out = pathlib.Path(a.audio)
        out.mkdir(parents=True, exist_ok=True)
        if live_frames:
            (out / 'live.opus').write_bytes(m.ogg(live_frames))
        for ts, fs in off_frames.items():
            (out / ('offline_%d.opus' % ts)).write_bytes(m.ogg(fs))


if __name__ == '__main__':
    main()
