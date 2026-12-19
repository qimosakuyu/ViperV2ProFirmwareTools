"""Offline regression. Set VIPER_V2_STOCK to the exact original updater path.

The encoder checks always run. Real-image tests are explicitly skipped if the
original is not provided. No image is written, and no updater is executed.
"""
import os
from pathlib import Path
import struct
import unittest

import engine as e


class EncodingTests(unittest.TestCase):
    def test_every_movw_immediate(self):
        off = e.MOVW - e.BASE
        fixture = bytearray(off + 4)
        fixture[off:off+4] = bytes.fromhex('41f65833')
        fixture = bytes(fixture)
        self.assertEqual(e._decode_movw(fixture), 7000)
        for n in range(65536):
            h1, h2 = struct.unpack('<HH', e._encode_movw(fixture, n))
            # Independently reconstruct the four immediate fields and fixed bits.
            self.assertEqual((h1 & 15) << 12 | ((h1 >> 10) & 1) << 11 |
                             ((h2 >> 12) & 7) << 8 | h2 & 255, n)
            self.assertEqual(h1 & ~0x040F, 0xF241 & ~0x040F)
            self.assertEqual(h2 & ~0x70FF, 0x3358 & ~0x70FF)

    def test_invalid_thresholds(self):
        for n in (0, -1, 65536, 2**80, 1.0, '7000', None, True, False):
            with self.subTest(n=n), self.assertRaises(ValueError):
                e._threshold(n)

    def test_non_stock_rejected(self):
        for bad in (b'', bytes(e.SIZE), bytearray(e.SIZE), None):
            with self.subTest(type=type(bad)), self.assertRaises(ValueError):
                e.patch(bad, 7000)


@unittest.skipUnless(os.environ.get('VIPER_V2_STOCK'), 'set VIPER_V2_STOCK for original-image tests')
class OriginalImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = e.load(Path(os.environ['VIPER_V2_STOCK']))

    def test_stock_identity(self):
        self.assertEqual(len(self.stock), 85980)
        self.assertEqual(e._sha(self.stock), e.RAW_SHA256)
        self.assertEqual(e.patch(self.stock, 7000), self.stock)
        self.assertEqual(e.verify(self.stock, self.stock, 7000)['changed_bytes'], 0)

    def test_thresholds_and_scope(self):
        off = e.MOVW - e.BASE
        for n in (1, 2, 255, 256, 2047, 2048, 4095, 4096, 6999, 7000,
                  7001, 8192, 16000, 30000, 32767, 32768, 65534, 65535):
            with self.subTest(n=n):
                c = e.patch(self.stock, n)
                self.assertEqual(c[:off], self.stock[:off])
                self.assertEqual(c[off+4:], self.stock[off+4:])
                self.assertEqual(e._decode_movw(c), n)
                self.assertGreater(e.verify(self.stock, c, n)['thumb_vectors'], 0)

    def test_both_axes_and_all_previous_states(self):
        for n in (1, 256, 6999, 7000, 7001, 32768, 65535):
            c = e.patch(self.stock, n)
            points = {0, 65535, n-1, n}
            for x in points:
                for y in points:
                    for previous in range(256):
                        if x >= n or y >= n:
                            expected = None if previous == 3 else 0x2D710
                        else:
                            expected = None if previous == 4 else 0x2D9CA
                        self.assertEqual(e._route(c, x, y, previous), expected)

    def test_tamper_and_wrong_threshold(self):
        c = e.patch(self.stock, 7001)
        for off in (0, e.MOVW-e.BASE-1, e.MOVW-e.BASE, e.MOVW-e.BASE+3,
                    0x2D710-e.BASE, len(c)-1):
            bad = bytearray(c); bad[off] ^= 1
            with self.subTest(offset=off), self.assertRaises(ValueError):
                e.verify(self.stock, bytes(bad), 7001)
        with self.assertRaises(ValueError):
            e.verify(self.stock, c, 7000)
        with self.assertRaises(ValueError):
            e.verify(self.stock[:-1], c, 7001)
        with self.assertRaises(ValueError):
            e.verify(self.stock, c[:-1], 7001)
        bad = bytearray(self.stock); bad[0] ^= 1
        with self.assertRaises(ValueError):
            e.patch(bytes(bad), 7001)

    def test_wrong_input_file(self):
        with self.assertRaises(ValueError):
            e.load(Path(__file__))
        with self.assertRaises(FileNotFoundError):
            e.load(Path(__file__).with_name('not-an-updater-do-not-create.exe'))


if __name__ == '__main__':
    unittest.main()
