"""全部用编造的数据：python3 -m unittest discover tests"""
import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import memoloop as m  # noqa: E402


def opus(i):
    return b'\xb8' + bytes([i & 0xff]) * 39


def head(i):
    return b'\0' + struct.pack('>II', 40, 0x800000 + i)


def drip(parser, data, step):
    return [x for i in range(0, len(data), step) for x in parser.feed(data[i:i + step])]


class Control(unittest.TestCase):
    def test_known_bytes(self):
        self.assertEqual(m.encode(0x06, seq=9).hex(), 'fa00000909010601' + '13')
        self.assertEqual(m.encode(0x7b, m.u8(1), seq=0x0b).hex(), 'fa00000e0b017b0800000101' + '0199')

    def test_fragment_roundtrip_any_chunking(self):
        body = m.tlv(m.T_TEXT, b'{"x":"' + b'a' * 1200 + b'"}')
        data = m.encode(0x06, body, seq=3) + m.encode(0x32, m.u8(0), seq=4)
        self.assertEqual(data.count(b'\xfa\x00\x04'), 3)
        for step in (1, 7, 512, 5000):
            got = drip(m.Control(), data, step)
            self.assertEqual([(c, s) for c, _, s, _ in got], [(6, 3), (0x32, 4)])
            self.assertEqual(m.tlvs(got[0][3]), [(m.T_TEXT, {'x': 'a' * 1200})])

    def test_quiet_hours(self):
        body = m.quiet_hours(('23:00', '07:00'))
        self.assertEqual(body[:1] + body[-2:], b'\x05}\0')
        self.assertEqual(int.from_bytes(body[1:4], 'big'), len(body) - 4)
        self.assertEqual(m.tlvs(body), [(m.T_JSON, {'pver': 2, 'enabled': 1, 'slots': [{'w': 127, 's': 82800, 'e': 25200}]})])
        self.assertEqual(m.tlvs(m.quiet_hours())[0][1], {'pver': 2, 'enabled': 0, 'slots': []})
        for bad in ([('07:00', '07:00')], [('24:00', '07:00')], [('01:00', '02:00')] * 9):
            with self.assertRaises(ValueError):
                m.quiet_hours(*bad)
        with self.assertRaises(ValueError):
            m.quiet_hours(('01:00', '02:00'), days=128)

    def test_bad_checksum_skipped(self):
        bad = bytearray(m.encode(0x06, seq=1))
        bad[-1] ^= 1
        self.assertEqual([x[2] for x in m.Control().feed(bytes(bad) + m.encode(0x06, seq=2))], [2])


class Audio(unittest.TestCase):
    def test_offline_both_layouts(self):
        def msg(seq, ids, with_head):
            fs = [(b'\x31\0' + head(i) if with_head else b'\x28\0') + opus(i) for i in ids]
            d = b''.join(fs)
            return b'\x52\x32' + struct.pack('>HHBI', len(d), seq, len(ids), 1700000000) + b'\0' + d
        data = msg(0, range(11), False) + msg(1, range(11, 15), True)
        for step in (1, 100, 9999):
            got = drip(m.Offline(), data, step)
            self.assertEqual([(t, s) for t, s, _ in got], [(1700000000, 0), (1700000000, 1)])
            fs = got[0][2] + got[1][2]
            self.assertEqual(fs, [opus(i) for i in range(15)])
            self.assertEqual([f.final_range for f in fs], [None] * 11 + [0x800000 + i for i in range(11, 15)])

    def test_live_both_layouts(self):
        def msg(ids, with_head):
            return m.Live.HEAD + struct.pack('<I', 1700000000) + b'\xff' + b''.join((head(i) if with_head else b'') + opus(i) for i in ids)
        data = msg(range(8), True) + msg(range(8, 16), False)
        for step in (1, 100, 9999):
            got = drip(m.Live(), data, step)
            self.assertEqual([f for _, fs in got for f in fs], [opus(i) for i in range(16)])
            self.assertEqual(got[0][1][3].final_range, 0x800003)

    def test_ogg(self):
        b = m.ogg([opus(i) for i in range(450)])
        self.assertEqual(b.count(b'OggS'), 5)


if __name__ == '__main__':
    unittest.main()
