#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for COMOS-W PPM framebuffer parser and serial readiness validator."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('comos_w_readiness', ROOT / 'tests/comos/comos-w-qemu-readiness.py')
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _make_ppm(width: int, height: int, pixels: bytes, header_comment: str = '') -> bytes:
    comment = f'# {header_comment}\n' if header_comment else ''
    return f'P6\n{comment}{width} {height}\n255\n'.encode('ascii') + pixels


class ComosWReadinessTests(unittest.TestCase):
    def test_valid_gui_framebuffer_passes(self):
        w, h = 640, 480
        buf = bytearray(w * h * 3)
        for y in range(h):
            for x in range(w):
                idx = (y * w + x) * 3
                buf[idx] = (x * 7) % 256
                buf[idx + 1] = 200
                buf[idx + 2] = (y * 5) % 256
        with tempfile.TemporaryDirectory() as tmp:
            ppm = Path(tmp) / 'screen.ppm'
            ppm.write_bytes(_make_ppm(w, h, bytes(buf), header_comment='QEMU screendump'))
            pw, ph, pixels = MOD.parse_ppm_p6(ppm)
            metrics = MOD.analyze_framebuffer(pw, ph, pixels)
            MOD.assert_graphical_ui_rendered(metrics)
            self.assertGreaterEqual(metrics['non_black_ratio'], 0.99)
            self.assertGreaterEqual(metrics['unique_sampled_colors'], 16)

    def test_black_and_console_screens_rejected_for_gui(self):
        w, h = 640, 480
        black = bytes(w * h * 3)
        console = bytearray(w * h * 3)
        for x in range(0, 64, 8):
            idx = x * 3
            console[idx:idx + 3] = b'\xaa\xaa\xaa'
        with tempfile.TemporaryDirectory() as tmp:
            p_black = Path(tmp) / 'black.ppm'
            p_black.write_bytes(_make_ppm(w, h, black))
            m_black = MOD.analyze_framebuffer(*MOD.parse_ppm_p6(p_black))
            with self.assertRaises(ValueError):
                MOD.assert_graphical_ui_rendered(m_black)

            p_con = Path(tmp) / 'console.ppm'
            p_con.write_bytes(_make_ppm(w, h, bytes(console)))
            m_con = MOD.analyze_framebuffer(*MOD.parse_ppm_p6(p_con))
            with self.assertRaises(ValueError):
                MOD.assert_graphical_ui_rendered(m_con)
            # Console return check should accept console screen when GUI differs.
            gui_metrics = {'frame_sha256': '0' * 64}
            MOD.assert_console_returned(m_con, gui_metrics)

    def test_invalid_ppm_format_and_dimensions_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_magic = Path(tmp) / 'p3.ppm'
            bad_magic.write_text('P3\n640 480\n255\n0 0 0\n')
            with self.assertRaises(ValueError):
                MOD.parse_ppm_p6(bad_magic)

            small = Path(tmp) / 'small.ppm'
            small.write_bytes(_make_ppm(320, 240, bytes(320 * 240 * 3)))
            with self.assertRaises(ValueError):
                MOD.parse_ppm_p6(small)

            trunc = Path(tmp) / 'trunc.ppm'
            trunc.write_bytes(_make_ppm(640, 480, bytes(100)))
            with self.assertRaises(ValueError):
                MOD.parse_ppm_p6(trunc)

    def test_serial_readiness_positive_and_negative(self):
        good = (
            b'COMOS-BOOT: RAM root mounted read-only; switching to init\n'
            b'GRAPH: stage=drm DRM card0 driver=bochs-drm\n'
            b'GRAPH: stage=drm connector=/sys/class/drm/card0/card0-Virtual-1/status status=connected\n'
            b'GRAPH: stage=session starting Weston and sis-graph as UID 1000\n'
        )
        res = MOD.validate_serial_readiness(good, client='sis-graph')
        self.assertEqual(res['fatal_markers'], [])

        for bad in (
            good.replace(b'status=connected', b'status=disconnected'),
            good + b'\nKernel panic - not syncing\n',
            good + b'\nGRAPH-SESSION: FAIL weston exited\n',
        ):
            with self.assertRaises(ValueError):
                MOD.validate_serial_readiness(bad, client='sis-graph')


if __name__ == '__main__':
    unittest.main(verbosity=2)
